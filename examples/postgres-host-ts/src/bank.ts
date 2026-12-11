/**
 * A tiny bank on PostgreSQL through drizzle-orm/node-postgres: a withdrawal reads alice's balance
 * inside a transaction and, when it covers the amount, debits it. With `lockRows` off the read is
 * a plain SELECT, so two concurrent transactions can both read the same balance before either
 * debits it (the `double-spend` bug); with it on the read is SELECT ... FOR UPDATE, and the second
 * waits for the first to commit.
 */
import { eq, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { integer, pgTable, varchar } from "drizzle-orm/pg-core";
import type { Pool } from "pg";

export const accounts = pgTable("accounts", {
  id: varchar("id", { length: 16 }).primaryKey(),
  balance: integer("balance").notNull(),
});

/** What a withdrawal found: either it was made, or the balance did not cover it. */
export type Withdrawal = { ok: true } | { ok: false; balance: number };

export interface Bank {
  withdraw(account: string, amount: number): Promise<Withdrawal>;
}

/** A bank over `pool`, reading rows for update when `lockRows` is set. */
export function bank(pool: Pool, opts: { lockRows: boolean }): Bank {
  const db = drizzle(pool);
  return {
    async withdraw(account, amount) {
      return db.transaction(async (tx) => {
        const read = tx.select().from(accounts).where(eq(accounts.id, account));
        const rows = opts.lockRows ? await read.for("update") : await read;
        const row = rows[0];
        if (row === undefined) throw new Error(`bank: no account ${account}`);
        if (row.balance < amount) return { ok: false, balance: row.balance };
        await tx
          .update(accounts)
          .set({ balance: sql`${accounts.balance} - ${amount}` })
          .where(eq(accounts.id, account));
        return { ok: true };
      });
    },
  };
}

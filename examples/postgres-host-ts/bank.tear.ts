/**
 * Two withdrawals from one account on a real PostgreSQL server, with tear choosing the order their
 * statements reach it. The app is an ordinary drizzle-orm/node-postgres pool on `trial.url`:
 * nothing in it knows about tear.
 *
 * Works with either an owned local `postgres` binary (`TEAR_POSTGRES` or `postgres` on PATH) via
 * `postgresServer()`, or an existing Docker/external PostgreSQL server via `TEAR_POSTGRES_URL`
 * using `postgresProxy()`:
 *
 *   TEAR_POSTGRES=/opt/homebrew/opt/postgresql@17/bin/postgres \
 *     tear test examples/postgres-host-ts/bank.tear.ts --plant-bug --schedule random
 *
 *   TEAR_POSTGRES_URL=postgres://postgres:tear@127.0.0.1:5432/postgres \
 *     tear test examples/postgres-host-ts/bank.tear.ts --plant-bug --schedule random
 */
import {
  postgresProxy,
  postgresServer,
  type PostgresHost,
  type PostgresProxyHost,
  type PostgresTrial,
} from "@anomaly/tear/host/db";
import { assert, choice, expect, host, test } from "@anomaly/tear/mbt";
import { Pool } from "pg";
import { bank, type Bank, type Withdrawal } from "./src/bank.ts";

const START = 100;
const ACCOUNT = "alice";

export interface Withdraw {
  op: "withdraw";
  amount: number;
}

type Act = { bank: Withdraw };

interface State {
  withdrawn: number;
}

export interface BankApp {
  readonly bank: Bank;
  readonly trial: PostgresTrial;
  readonly pool: Pool;
}

async function migrate({ url }: { readonly url: string }): Promise<void> {
  const pool = new Pool({ connectionString: url, max: 1 });
  try {
    await pool.query("CREATE TABLE IF NOT EXISTS accounts (id VARCHAR(16) NOT NULL PRIMARY KEY, balance INT NOT NULL)");
  } finally {
    await pool.end();
  }
}

const EXTERNAL_URL = process.env["TEAR_POSTGRES_URL"];

const db: PostgresHost | PostgresProxyHost =
  EXTERNAL_URL !== undefined && EXTERNAL_URL.length > 0
    ? postgresProxy({
        url: EXTERNAL_URL,
        setup: migrate,
        async reset({ query }) {
          await query("TRUNCATE TABLE accounts");
        },
        gates: { pollMs: 1, ioDeadlineMs: 5_000, deadlockGraceMs: 200 },
      })
    : postgresServer({
        setup: migrate,
        gates: { pollMs: 1, ioDeadlineMs: 5_000, deadlockGraceMs: 200 },
      });

export const bankHost = host<BankApp, Withdraw, Withdrawal, number>({
  async open(ctx) {
    const trial = await db.trial();
    await trial.query(`INSERT INTO accounts (id, balance) VALUES ('${ACCOUNT}', ${START})`);

    const pool = new Pool({
      connectionString: trial.url,
      max: 4,
      idleTimeoutMillis: 600_000,
    });
    // pg.Pool emits 'error' on idle clients when trial.close() drops proxy sockets.
    pool.on("error", () => {});
    // Warm the two connections a concurrent step uses in deterministic order (c1, c2).
    const c1 = await pool.connect();
    const c2 = await pool.connect();
    c1.release();
    c2.release();

    return { bank: bank(pool, { lockRows: ctx.bug !== "double-spend" }), trial, pool };
  },

  act: (app, action) => app.bank.withdraw(ACCOUNT, action.amount),

  async observe(app) {
    const result = await app.trial.query(`SELECT balance FROM accounts WHERE id = '${ACCOUNT}'`);
    const balance = result.rows[0]?.[0];
    if (balance === undefined || balance === null) throw new Error("bank: alice is gone");
    return Number(balance);
  },

  async close(app) {
    await app.trial.close();
    await app.pool.end().catch(() => {});
  },

  scheduler: (app) => app.trial.gates,
});

export default test<Act, State, { bank: typeof bankHost }>({
  id: "bank-postgres-host",
  description: "two withdrawals from one account through the PostgreSQL proxy",
  maxSteps: 4,
  concurrency: 2,
  bug: "double-spend",
  hosts: { bank: bankHost },
  state: () => ({ withdrawn: 0 }),
  choices() {
    return [
      choice<Act>({ bank: { op: "withdraw", amount: 60 } }, 3),
      choice<Act>({ bank: { op: "withdraw", amount: 30 } }, 2),
      choice<Act>({ bank: { op: "withdraw", amount: 80 } }),
    ];
  },
  act(w, a) {
    w.hosts.bank.send(a.bank);
  },
  reply(w, sent, reply) {
    const withdrawal = reply as Withdrawal;
    if (withdrawal.ok) w.state.withdrawn += sent.action.amount;
  },
  check(w) {
    const balance = w.snapshots.bank;
    expect(balance, "balance").toEqual(START - w.state.withdrawn);
    assert(balance >= 0, "no-overdraft", "alice holds " + balance + ": two withdrawals spent the same balance");
  },
});

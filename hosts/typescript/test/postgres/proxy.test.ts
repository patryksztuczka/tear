/**
 * Integration tests for the PostgreSQL wire proxy, scoped lock probe (`pg_stat_activity` +
 * `pg_blocking_pids`), `DbGates` scheduling, lock-timeout rewriting (`57014` → `55P03`),
 * deadlock breaking (`40P01`), extended query protocol (`pg` / Drizzle), and `observe` reads.
 *
 * Runs against a real PostgreSQL 13+ server whenever `TEAR_POSTGRES_URL` (e.g. Docker Postgres)
 * or `TEAR_POSTGRES` (local binary) is set.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Pool } from "pg";
import { eq, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/node-postgres";
import { integer, pgTable, varchar } from "drizzle-orm/pg-core";
import { host, serveTestsOn, type Test } from "../../src/index.ts";
import {
  connectPostgres,
  pgLockProbe,
  postgresProxy,
  postgresServer,
  type PostgresHost,
  type PostgresProxyHost,
  type PostgresTrial,
} from "../../src/db/postgres/index.ts";
import { act, check, close, fromLines, open, replies, settle, turn } from "../wire.ts";

const PG_URL = process.env["TEAR_POSTGRES_URL"];
const PG_BIN = process.env["TEAR_POSTGRES"];
const HAS_PG = (PG_URL !== undefined && PG_URL.length > 0) || (PG_BIN !== undefined && PG_BIN.length > 0);
const describePg = HAS_PG ? describe : describe.skip;

const accounts = pgTable("pg_test_accounts", {
  id: varchar("id", { length: 16 }).primaryKey(),
  balance: integer("balance").notNull(),
});

function createDbHost(): PostgresHost | PostgresProxyHost {
  if (PG_URL !== undefined && PG_URL.length > 0) {
    return postgresProxy({
      url: PG_URL,
      async setup({ url }) {
        const pool = new Pool({ connectionString: url, max: 1 });
        try {
          await pool.query("DROP TABLE IF EXISTS pg_test_accounts");
          await pool.query("CREATE TABLE pg_test_accounts (id VARCHAR(16) PRIMARY KEY, balance INT NOT NULL)");
          await pool.query("DROP TABLE IF EXISTS pg_test_notes");
          await pool.query("CREATE TABLE pg_test_notes (id SERIAL PRIMARY KEY, body VARCHAR(32) NOT NULL)");
        } finally {
          await pool.end();
        }
      },
      async reset({ query }) {
        await query("TRUNCATE TABLE pg_test_accounts, pg_test_notes RESTART IDENTITY");
      },
    });
  }
  return postgresServer({
    binary: PG_BIN,
    async setup({ url }) {
      const pool = new Pool({ connectionString: url, max: 1 });
      try {
        await pool.query("CREATE TABLE pg_test_accounts (id VARCHAR(16) PRIMARY KEY, balance INT NOT NULL)");
        await pool.query("CREATE TABLE pg_test_notes (id SERIAL PRIMARY KEY, body VARCHAR(32) NOT NULL)");
      } finally {
        await pool.end();
      }
    },
  });
}

describe("pgLockProbe unit filtering", () => {
  test("scopes waits and edges to tracked PIDs and deduplicates edges", async () => {
    const probe = pgLockProbe({
      connect: async () => ({
        processId: 1,
        secretKey: 1,
        query: async () => ({
          columns: ["pid", "blocker"],
          rows: [
            ["101", "100"],
            ["101", "100"], // duplicate edge
            ["101", "101"], // self edge
            ["102", "999"], // untracked holder: waiter still reported, edge dropped
            ["888", "100"], // untracked waiter: ignored completely
          ],
          commandTag: "SELECT 5",
        }),
        close: async () => {},
      }),
    });

    await probe.track("100");
    await probe.track("101");
    await probe.track("102");

    const snap = await probe.snapshot();
    expect([...snap.waiting].sort()).toEqual(["101", "102"]);
    expect(snap.edges).toEqual([["101", "100"]]);

    probe.untrack("101");
    const afterUntrack = await probe.snapshot();
    expect([...afterUntrack.waiting]).toEqual(["102"]);
    expect(afterUntrack.edges).toEqual([]);
    probe.close();
  });

  test("rejects non-numeric PIDs in track and interrupt", async () => {
    const probe = pgLockProbe({
      connect: async () => {
        throw new Error("should not connect");
      },
    });
    await expect(probe.track("abc")).rejects.toThrow(/backend PID/);
    await expect(probe.interrupt("1; DROP TABLE x")).rejects.toThrow(/not a number/);
    probe.close();
  });
});

describePg("PostgreSQL wire proxy against real PostgreSQL", () => {
  let dbHost: PostgresHost | PostgresProxyHost;

  beforeAll(() => {
    dbHost = createDbHost();
  });

  afterAll(async () => {
    await dbHost.close();
  });

  test("extended query protocol, prepared statements and Drizzle transactions run through the proxy", async () => {
    const trial = await dbHost.trial();
    const pool = new Pool({ connectionString: trial.url, max: 2 });
    pool.on("error", () => {});
    try {
      trial.gates.begin(undefined);
      const db = drizzle(pool);
      await trial.query("INSERT INTO pg_test_accounts (id, balance) VALUES ('alice', 100)");

      // Named prepared statement (Parse + Bind + Execute + Sync, then reused Bind + Execute + Sync).
      const r1 = await pool.query({ name: "get_acct", text: "SELECT balance FROM pg_test_accounts WHERE id = $1", values: ["alice"] });
      expect(r1.rows).toEqual([{ balance: 100 }]);
      const r2 = await pool.query({ name: "get_acct", text: "SELECT balance FROM pg_test_accounts WHERE id = $1", values: ["alice"] });
      expect(r2.rows).toEqual([{ balance: 100 }]);

      // Drizzle transaction using parameterized Extended Query Protocol.
      await db.transaction(async (tx) => {
        const rows = await tx.select().from(accounts).where(eq(accounts.id, "alice")).for("update");
        expect(rows[0]?.balance).toBe(100);
        await tx
          .update(accounts)
          .set({ balance: sql`${accounts.balance} - 25` })
          .where(eq(accounts.id, "alice"));
      });
      await trial.gates.settle();

      const check = await trial.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice'");
      expect(check.rows).toEqual([["75"]]);
    } finally {
      await trial.close();
      await pool.end().catch(() => {});
    }
  }, 30_000);

  test("rejects wrong password with SCRAM-SHA-256 auth failure", async () => {
    const trial = await dbHost.trial();
    try {
      const parsed = new URL(trial.url);
      await expect(
        connectPostgres({
          host: parsed.hostname,
          port: Number(parsed.port),
          user: decodeURIComponent(parsed.username),
          password: "definitely-wrong-password",
          database: decodeURIComponent(parsed.pathname.slice(1)),
        }),
      ).rejects.toThrow(/authentication failed/i);
    } finally {
      await trial.close();
    }
  }, 15_000);

  test("schedule random finds check-then-act double spend and replays identically", async () => {
    async function runTrial(schedule: Parameters<PostgresTrial["gates"]["begin"]>[0], lockRows: boolean) {
      const trial = await dbHost.trial({ gates: { pollMs: 1, ioDeadlineMs: 5_000, deadlockGraceMs: 250 } });
      await trial.query("INSERT INTO pg_test_accounts (id, balance) VALUES ('alice', 100)");
      const pool = new Pool({ connectionString: trial.url, max: 4 });
      pool.on("error", () => {});
      try {
        // Warm 2 connections in deterministic order (c1, c2).
        const c1 = await pool.connect();
        const c2 = await pool.connect();
        c1.release();
        c2.release();

        const db = drizzle(pool);
        const withdraw = async (amount: number): Promise<boolean> =>
          db.transaction(async (tx) => {
            const read = tx.select().from(accounts).where(eq(accounts.id, "alice"));
            const rows = lockRows ? await read.for("update") : await read;
            if ((rows[0]?.balance ?? 0) < amount) return false;
            await tx
              .update(accounts)
              .set({ balance: sql`${accounts.balance} - ${amount}` })
              .where(eq(accounts.id, "alice"));
            return true;
          });

        trial.gates.beginStep();
        trial.gates.begin(schedule);
        const [a, b] = await Promise.all([withdraw(60), withdraw(60)]);
        const settled = await trial.gates.settle();
        expect(settled.settled).toBe(true);
        const log = trial.gates.log();
        const bal = Number((await trial.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice'")).rows[0]![0]);
        return { a, b, bal, log };
      } finally {
        await trial.close();
        await pool.end().catch(() => {});
      }
    }

    // Without FOR UPDATE, searching random schedules must find a double spend (bal === -20).
    let foundSeed: number | null = null;
    let foundLog: ReturnType<PostgresTrial["gates"]["log"]> | null = null;
    for (let seed = 1; seed <= 40; seed++) {
      const res = await runTrial({ strategy: "random", seed: BigInt(seed) }, false);
      if (res.bal < 0) {
        foundSeed = seed;
        foundLog = res.log;
        expect(res.a).toBe(true);
        expect(res.b).toBe(true);
        expect(res.bal).toBe(-20);
        break;
      }
    }
    expect(foundSeed).not.toBeNull();

    // Replay the exact recorded log: must reproduce -20 identically.
    const replayDecisions = foundLog!.decisions.map((d, at) => ({ at, pick: d.pick }));
    const replay = await runTrial({ replay: replayDecisions }, false);
    expect(replay.bal).toBe(-20);
    expect(replay.log.decisions).toEqual(foundLog!.decisions);

    // With SELECT ... FOR UPDATE on the exact same seeds, balance never goes below 0.
    for (let seed = 1; seed <= 10; seed++) {
      const safe = await runTrial({ strategy: "random", seed: BigInt(seed) }, true);
      expect(safe.bal).toBe(40);
      expect(Number(safe.a) + Number(safe.b)).toBe(1);
    }
  }, 60_000);

  test("onStuck timeout cancels blocked statement and rewrites 57014 to 55P03 lock timeout", async () => {
    const trial = await dbHost.trial({ gates: { pollMs: 1, onStuck: "timeout", ioDeadlineMs: 5_000 } });
    await trial.query("INSERT INTO pg_test_accounts (id, balance) VALUES ('alice', 100)");
    const pool = new Pool({ connectionString: trial.url, max: 2 });
    pool.on("error", () => {});
    const c1 = await pool.connect();
    const c2 = await pool.connect();
    c1.on("error", () => {});
    c2.on("error", () => {});
    try {
      trial.gates.beginStep();
      trial.gates.begin(undefined);

      await c1.query("BEGIN");
      await c1.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE");

      // c2 blocks on c1's row lock while c1 never commits -> DbGates picks c2 as timeout victim.
      await c2.query("BEGIN");
      let caught: { code?: string; message?: string } | null = null;
      try {
        await c2.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE");
      } catch (err) {
        caught = err as { code?: string; message?: string };
      }
      expect(caught?.code).toBe("55P03");
      expect(caught?.message).toContain("lock timeout");

      await c2.query("ROLLBACK");
      await c1.query("COMMIT");
      await trial.gates.settle();
    } finally {
      c1.release();
      c2.release();
      await trial.close();
      await pool.end().catch(() => {});
    }
  }, 30_000);

  test("real PostgreSQL deadlock (40P01) is broken by the server within deadlockGraceMs", async () => {
    const trial = await dbHost.trial({ gates: { pollMs: 1, onStuck: "fail", deadlockGraceMs: 500, ioDeadlineMs: 5_000 } });
    await trial.query("INSERT INTO pg_test_accounts (id, balance) VALUES ('alice', 100), ('bob', 100)");
    const pool = new Pool({ connectionString: trial.url, max: 2 });
    pool.on("error", () => {});
    const c1 = await pool.connect();
    const c2 = await pool.connect();
    c1.on("error", () => {});
    c2.on("error", () => {});
    try {
      trial.gates.beginStep();
      trial.gates.begin(undefined);

      await c1.query("BEGIN");
      await c2.query("BEGIN");
      await c1.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE");
      await c2.query("SELECT balance FROM pg_test_accounts WHERE id = 'bob' FOR UPDATE");

      // Cross-lock: c1 wants bob, c2 wants alice → PostgreSQL detects deadlock and aborts one with 40P01.
      const results = await Promise.allSettled([
        c1.query("SELECT balance FROM pg_test_accounts WHERE id = 'bob' FOR UPDATE").then(() => c1.query("COMMIT")),
        c2.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE").then(() => c2.query("COMMIT")),
      ]);
      const settled = await trial.gates.settle();
      expect(settled.settled).toBe(true);

      const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
      expect(rejected).toHaveLength(1);
      expect((rejected[0]!.reason as { code?: string }).code).toBe("40P01");
      await c1.query("ROLLBACK").catch(() => {});
      await c2.query("ROLLBACK").catch(() => {});
    } finally {
      c1.release();
      c2.release();
      await trial.close();
      await pool.end().catch(() => {});
    }
  }, 30_000);

  test("onStuck fail reports the blocked statement and holder connection", async () => {
    const trial = await dbHost.trial({ gates: { pollMs: 1, onStuck: "fail", ioDeadlineMs: 5_000 } });
    await trial.query("INSERT INTO pg_test_accounts (id, balance) VALUES ('alice', 100)");
    const pool = new Pool({ connectionString: trial.url, max: 2 });
    pool.on("error", () => {});
    const c1 = await pool.connect();
    const c2 = await pool.connect();
    c1.on("error", () => {});
    c2.on("error", () => {});
    try {
      trial.gates.beginStep();
      trial.gates.begin(undefined);

      await c1.query("BEGIN");
      await c1.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE");
      await c2.query("BEGIN");
      const blocked = c2.query("SELECT balance FROM pg_test_accounts WHERE id = 'alice' FOR UPDATE").catch(() => {});

      const settled = await trial.gates.settle();
      expect(settled.settled).toBe(false);
      expect(settled.reason).toBe("io");
      expect(settled.pendingIo.join(" ")).toContain("SELECT pg_test_accounts FOR UPDATE waits on a lock held by c1");

      await trial.abort();
      await blocked;
    } finally {
      c1.release();
      c2.release();
      await trial.close();
      await pool.end().catch(() => {});
    }
  }, 30_000);

  test("re-asserts lock_timeout = 0 after app lowers it via SET lock_timeout", async () => {
    const trial = await dbHost.trial({ gates: { pollMs: 1 } });
    const pool = new Pool({ connectionString: trial.url, max: 1 });
    pool.on("error", () => {});
    const c1 = await pool.connect();
    try {
      trial.gates.begin(undefined);
      await c1.query("SET lock_timeout = '5ms'");
      const res = await c1.query<{ lock_timeout: string }>("SHOW lock_timeout");
      expect(res.rows[0]?.lock_timeout).toBe("0");
    } finally {
      c1.release();
      await trial.close();
      await pool.end().catch(() => {});
    }
  }, 15_000);

  test("observe reads through trial.url without hanging", async () => {
    interface App {
      readonly trial: PostgresTrial;
      readonly pool: Pool;
    }
    let app: App | null = null;
    const appHost = host<App, string, number, { count: number }>({
      async open() {
        const trial = await dbHost.trial();
        const pool = new Pool({ connectionString: trial.url, max: 2 });
        pool.on("error", () => {});
        (await pool.connect()).release();
        app = { trial, pool };
        return app;
      },
      async act(a, action) {
        await a.pool.query("INSERT INTO pg_test_notes (body) VALUES ($1)", [action]);
        return action.length;
      },
      async observe(a) {
        const res = await a.pool.query<{ n: string }>("SELECT COUNT(*) AS n FROM pg_test_notes");
        return { count: Number(res.rows[0]?.n ?? 0) };
      },
      scheduler: (a) => a.trial.gates,
      async close(a) {
        await a.trial.close();
        await a.pool.end().catch(() => {});
      },
    });
    const t: Test<string, undefined, { app: typeof appHost }> = {
      kind: "tear-test",
      id: "observe-postgres",
      hosts: { app: appHost },
      choices: () => [],
      act(w, action) {
        w.hosts.app.send(action);
      },
      async check(w) {
        const res = await app!.pool.query<{ n: string }>("SELECT COUNT(*) AS n FROM pg_test_notes");
        expect(Number(res.rows[0]!.n)).toBe(w.step);
      },
    };
    const frames: string[] = [];
    await serveTestsOn([t], fromLines([open(1), act(2, "hello"), turn(3), settle(4), check(5), close(6)]), (frame) =>
      frames.push(frame),
    );
    const got = replies(frames);
    expect(got[0]).toMatchObject({ id: 1, ok: true });
    expect(got[1]).toMatchObject({ id: 2, ok: true, result: 5 });
    expect(got[3]).toMatchObject({ id: 4, ok: true, result: { count: 1 } });
    expect(got[4]).toMatchObject({ id: 5, ok: true });
  }, 30_000);
});

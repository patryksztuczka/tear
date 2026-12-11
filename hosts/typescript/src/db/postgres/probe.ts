/**
 * The lock probe the PostgreSQL proxy's gates poll: `pg_stat_activity` + `pg_blocking_pids(pid)`
 * reads scoped to this proxy's own upstream backend PIDs, through one monitor connection.
 *
 * Unlike MySQL's `performance_schema`, PostgreSQL exposes backend process ids directly in both
 * `BackendKeyData` and `pg_stat_activity.pid`, and `pg_blocking_pids(pid)` computes exact wait-for
 * edges across row locks (`transactionid` / `tuple`), relation/DDL locks, and advisory locks
 * directly from shared memory with no cache lag.
 *
 * A monitor that dies is reopened on the next operation. `interrupt` calls `pg_cancel_backend(pid)`
 * to cancel the blocked statement while leaving the session open.
 */
import { PostgresServerError, type PostgresClient } from "./client.ts";
import type { LockProbe, LockSnapshot } from "../types.ts";

export type PostgresSession = PostgresClient;

export interface ScopedPgLockProbe extends LockProbe {
  /** Starts watching an upstream backend PID (as a decimal string). */
  track(serverId: string): Promise<void>;
  /** Stops watching it (the session closed). */
  untrack(serverId: string): void;
}

export interface ScopedPgLockProbeOptions {
  /** Opens a monitor session; called lazily, and again whenever the previous one died. */
  readonly connect: () => Promise<PostgresSession>;
}

const CLOSED = "pgLockProbe: the probe is closed";
const PID_PATTERN = /^[1-9][0-9]*$/;

/**
 * Reads every active backend currently sleeping on a heavyweight lock (`wait_event_type = 'Lock'`)
 * together with every blocking PID reported by PostgreSQL's own lock manager (`pg_blocking_pids`).
 * Filtering to tracked PIDs happens in TypeScript so the query stays flat regardless of pool size.
 */
const LOCK_WAITS_QUERY =
  "SELECT a.pid, b.blocker " +
  "FROM pg_stat_activity a " +
  "LEFT JOIN LATERAL unnest(pg_blocking_pids(a.pid)) AS b(blocker) ON true " +
  "WHERE a.wait_event_type = 'Lock' AND a.state = 'active'";

type MonitorState =
  | { readonly phase: "idle" }
  | { readonly phase: "opening"; readonly done: Promise<PostgresSession> }
  | { readonly phase: "open"; readonly session: PostgresSession }
  | { readonly phase: "closed" };

/** Creates a scoped PostgreSQL lock probe. */
export function pgLockProbe(opts: ScopedPgLockProbeOptions): ScopedPgLockProbe {
  return new ScopedPgProbe(opts.connect);
}

class ScopedPgProbe implements ScopedPgLockProbe {
  private readonly connect: () => Promise<PostgresSession>;
  private state: MonitorState = { phase: "idle" };
  private readonly tracked = new Set<string>();
  private chain: Promise<unknown> = Promise.resolve();
  private closing = false;
  private pending = 0;

  constructor(connect: () => Promise<PostgresSession>) {
    this.connect = connect;
  }

  track(serverId: string): Promise<void> {
    if (!PID_PATTERN.test(serverId)) {
      return Promise.reject(new Error(`pgLockProbe: "${serverId}" is not a backend PID`));
    }
    this.tracked.add(serverId);
    return Promise.resolve();
  }

  untrack(serverId: string): void {
    this.tracked.delete(serverId);
  }

  snapshot(): Promise<LockSnapshot> {
    if (this.tracked.size === 0) {
      return Promise.resolve({ waiting: new Set<string>(), edges: [] });
    }
    return this.operation(async (session) => {
      const result = await session.query(LOCK_WAITS_QUERY);
      const waiting = new Set<string>();
      const edges: Array<readonly [string, string]> = [];
      const seen = new Set<string>();
      for (const row of result.rows) {
        const waiter = pidOf(row[0]);
        if (waiter === null || !this.tracked.has(waiter)) continue;
        waiting.add(waiter);
        const holder = pidOf(row[1]);
        if (holder === null || !this.tracked.has(holder) || holder === waiter) continue;
        const key = `${waiter}>${holder}`;
        if (seen.has(key)) continue;
        seen.add(key);
        edges.push([waiter, holder]);
      }
      return { waiting, edges };
    });
  }

  interrupt(serverId: string): Promise<void> {
    if (!PID_PATTERN.test(serverId)) {
      return Promise.reject(
        new Error(`pgLockProbe: refusing to pg_cancel_backend a PID that is not a number: ${serverId}`),
      );
    }
    return this.operation(async (session) => {
      await session.query(`SELECT pg_cancel_backend(${serverId})`);
    });
  }

  close(): void {
    if (this.closing) return;
    this.closing = true;
    if (this.pending === 0) this.release();
  }

  private operation<T>(work: (session: PostgresSession) => Promise<T>): Promise<T> {
    this.pending++;
    const result = this.serial(() => this.attempt(work));
    const finish = (): void => {
      this.pending--;
      if (this.closing && this.pending === 0) this.release();
    };
    result.then(finish, finish);
    return result;
  }

  private serial<T>(work: () => Promise<T>): Promise<T> {
    const result = this.chain.then(work, work);
    this.chain = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  private async attempt<T>(work: (session: PostgresSession) => Promise<T>): Promise<T> {
    const session = await this.session();
    try {
      return await work(session);
    } catch (error) {
      if (error instanceof PostgresServerError || this.closing) throw error;
      await this.discard();
      return work(await this.session());
    }
  }

  private async session(): Promise<PostgresSession> {
    const state = this.state;
    if (state.phase === "open") return state.session;
    if (state.phase === "closed" || this.closing) throw new Error(CLOSED);
    if (state.phase === "opening") return state.done;

    const done = this.connect();
    this.state = { phase: "opening", done };
    try {
      const session = await done;
      if (this.closing) {
        this.state = { phase: "closed" };
        await closeQuietly(session);
        throw new Error(CLOSED);
      }
      this.state = { phase: "open", session };
      return session;
    } catch (error) {
      if (this.state.phase === "opening" && this.state.done === done) this.state = { phase: "idle" };
      throw error;
    }
  }

  private async discard(): Promise<void> {
    const state = this.state;
    this.state = { phase: "idle" };
    if (state.phase === "open") await closeQuietly(state.session);
  }

  private release(): void {
    const state = this.state;
    this.state = { phase: "closed" };
    if (state.phase === "open") void closeQuietly(state.session);
  }
}

function pidOf(value: string | null | undefined): string | null {
  if (value === null || value === undefined) return null;
  const trimmed = value.trim();
  return PID_PATTERN.test(trimmed) ? trimmed : null;
}

async function closeQuietly(session: PostgresSession): Promise<void> {
  try {
    await session.close();
  } catch {
    // Best effort: the monitor only observes.
  }
}

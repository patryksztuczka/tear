/**
 * The owned `postgres` process a host runs: one unmodified PostgreSQL server, started lazily on
 * tmpfs, kept warm across trials, and reset between them via PostgreSQL's native
 * `CREATE DATABASE ... TEMPLATE`.
 *
 * Each host process owns one server: one datadir copied from a pristine `initdb` cache, one
 * Unix socket directory (`-h ""`, never TCP), and one trial database recreated from the template
 * database on every `resetDatabase`. Because `CREATE DATABASE ... TEMPLATE` copies the entire
 * database catalog and data files directly, tables, views, triggers, sequences, enums, extensions
 * and functions return to their exact template state without per-table DDL reconstruction.
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { acquireCacheLock, pruneTemplateCache } from "../mysql/server.ts";
import { connectPostgres, type PostgresClient } from "./client.ts";

/** SQL session abstraction for administering the owned server. */
export interface PgSqlSession {
  query(sql: string): Promise<{ readonly rows: ReadonlyArray<ReadonlyArray<string | null>> }>;
  close(): Promise<void> | void;
}

export type PgSqlConnect = (database?: string) => Promise<PgSqlSession>;

/** What the setup callback receives: the socket and credentials for the template database. */
export interface PostgresSetupTarget {
  /** Directory containing `.s.PGSQL.5432` (for libpq/pg `host`). */
  readonly socketDir: string;
  /** Full Unix socket file path (`.s.PGSQL.5432`). */
  readonly socketPath: string;
  readonly user: string;
  /** The template database the callback builds the app's schema in. */
  readonly database: string;
}

export interface PostgresServerOptions {
  /** Opens admin sessions against the owned server's Unix socket; defaults to `client.ts`. */
  readonly connect?: PgSqlConnect;
  /** Builds the template database once per server (migrations and seed data). */
  readonly setup?: (target: PostgresSetupTarget) => Promise<void>;
  /** Path to `postgres`; defaults to `TEAR_POSTGRES`, then `postgres` on `PATH`. */
  readonly binary?: string;
  /** Where the pristine cache and this process's datadir live; defaults to tmpfs when present. */
  readonly root?: string;
  /** Template database name (default `tear_template`). */
  readonly template?: string;
  /** Role the app and `setup` connect as (default `postgres`). */
  readonly user?: string;
  /** Extra `postgres` arguments appended last so they override tear's defaults. */
  readonly postgresArgs?: readonly string[];
  /**
   * Opt-in cross-process template cache key derived from what `setup` builds (e.g. migrations
   * hash). The first host process runs `setup`, stops `postgres` cleanly and caches the datadir;
   * concurrent and later processes with the same key copy it instead of re-running `setup`.
   */
  readonly templateKey?: string;
}

const DEFAULT_TEMPLATE = "tear_template";
const ADMIN_USER = "postgres";
const ADMIN_DB = "postgres";
const DEFAULT_USER = ADMIN_USER;
const SOCKET_PORT = 5432;
const SELF_CHECK_DATABASE = "tear_selfcheck";
const SELF_CHECK_WAIT_MS = 3_000;
const START_TIMEOUT_MS = 60_000;
const STOP_TIMEOUT_MS = 30_000;
const RETIRE_TIMEOUT_MS = 5_000;
const SOCKET_PATH_LIMIT = 100;

type Lifecycle =
  | { readonly phase: "idle" }
  | { readonly phase: "starting"; readonly done: Promise<RunningServer> }
  | { readonly phase: "running"; readonly running: RunningServer }
  | { readonly phase: "stopping"; readonly done: Promise<void> }
  | { readonly phase: "stopped" };

interface RunningServer {
  readonly binary: string;
  readonly version: string;
  readonly directory: string;
  readonly socketPath: string;
  readonly pid: number;
  readonly templateDatabase: string;
}

export interface ResolvedPostgres {
  readonly binary: string;
  readonly initdb: string;
  readonly version: string;
  readonly major: number;
}

interface TemplateCache {
  readonly postgres: string;
  readonly directory: string;
  readonly lock: string;
}

/**
 * One owned `postgres` server. `start()` is idempotent and lazy; `stop()` shuts the server down
 * cleanly and removes this process's datadir. Exit and signal handlers clean up automatically.
 */
export class PostgresServer {
  private readonly options: PostgresServerOptions;
  private lifecycle: Lifecycle = { phase: "idle" };
  private address: { readonly socketDir: string; readonly socketPath: string; readonly user: string } | null = null;
  private handlers: { readonly exit: () => void; readonly signal: (signal: NodeJS.Signals) => void } | null = null;
  private run: { readonly directory: string; pid: number | null } | null = null;

  constructor(options: PostgresServerOptions = {}) {
    this.options = options;
  }

  /** Full path to the Unix domain socket file (`.s.PGSQL.5432`); throws before `start()`. */
  get socketPath(): string {
    if (this.address === null) throw new Error("PostgreSQL server is not running: call start() first");
    return this.address.socketPath;
  }

  /** Directory containing the Unix domain socket; throws before `start()`. */
  get socketDir(): string {
    if (this.address === null) throw new Error("PostgreSQL server is not running: call start() first");
    return this.address.socketDir;
  }

  get user(): string {
    return this.options.user ?? DEFAULT_USER;
  }

  get templateDatabase(): string {
    return this.options.template ?? DEFAULT_TEMPLATE;
  }

  get pid(): number | undefined {
    return this.lifecycle.phase === "running" ? this.lifecycle.running.pid : undefined;
  }

  get version(): string | undefined {
    return this.lifecycle.phase === "running" ? this.lifecycle.running.version : undefined;
  }

  async start(): Promise<void> {
    const state = this.lifecycle;
    if (state.phase === "running") return;
    if (state.phase === "starting") {
      await state.done;
      return;
    }
    if (state.phase === "stopping") {
      await state.done;
      throw new Error("PostgreSQL server is stopping; create a new PostgresServer instead of restarting this one");
    }
    if (state.phase === "stopped") {
      throw new Error("PostgreSQL server was stopped; create a new PostgresServer instead of restarting this one");
    }

    const done = this.launch();
    this.lifecycle = { phase: "starting", done };
    try {
      const running = await done;
      this.lifecycle = { phase: "running", running };
    } catch (error) {
      this.address = null;
      this.lifecycle = { phase: "stopped" };
      throw error;
    }
  }

  async stop(): Promise<void> {
    const state = this.lifecycle;
    if (state.phase === "stopped") return;
    if (state.phase === "idle") {
      this.lifecycle = { phase: "stopped" };
      return;
    }
    if (state.phase === "starting") {
      try {
        await state.done;
      } catch {
        return;
      }
    }
    const started = this.lifecycle;
    if (started.phase === "stopping") {
      await started.done;
      return;
    }
    if (started.phase !== "running") return;

    const done = this.shutdown(started.running);
    this.lifecycle = { phase: "stopping", done };
    await done;
    this.lifecycle = { phase: "stopped" };
  }

  /** Opens an administrative session against the owned server's Unix socket. */
  async connect(database: string = ADMIN_DB): Promise<PgSqlSession> {
    const address = this.address;
    if (address === null) throw new Error("PostgreSQL server is not running: call start() first");
    const factory =
      this.options.connect ??
      ((name?: string) =>
        connectPostgres({ socketPath: address.socketPath, user: address.user, database: name ?? ADMIN_DB }));
    return factory(database);
  }

  /** Ensures role `name` exists as a superuser login role (matching `trust` over the Unix socket). */
  async ensureUser(name: string): Promise<void> {
    if (name === ADMIN_USER) return;
    const session = await this.connect(ADMIN_DB);
    try {
      const found = await session.query(`SELECT 1 FROM pg_roles WHERE rolname = ${quoteString(name)}`);
      if (found.rows.length === 0) {
        await session.query(`CREATE ROLE ${ident(name)} LOGIN SUPERUSER`);
      }
    } finally {
      await session.close();
    }
  }

  /**
   * Resets trial database `name` back to an exact copy of the template database using PostgreSQL's
   * native `DROP DATABASE ... WITH (FORCE)` and `CREATE DATABASE ... TEMPLATE`.
   */
  async resetDatabase(name: string): Promise<void> {
    const running = this.requireRunning();
    if (name === running.templateDatabase) {
      throw new Error("resetDatabase: the template database cannot be reset");
    }
    const admin = await this.connect(ADMIN_DB);
    try {
      await this.terminateDatabaseSessions(admin, name);
      await this.terminateDatabaseSessions(admin, running.templateDatabase);
      await admin.query(`DROP DATABASE IF EXISTS ${ident(name)} WITH (FORCE)`);
      await admin.query(
        `CREATE DATABASE ${ident(name)} TEMPLATE ${ident(running.templateDatabase)} OWNER ${ident(this.user)}`,
      );
    } finally {
      await admin.close();
    }
  }

  /**
   * Terminates every upstream backend PID from a finished trial and waits until `pg_stat_activity`
   * no longer lists any of them, so no leftover lock or transaction can leak into the next trial.
   */
  async retireSessions(pids: readonly number[]): Promise<void> {
    if (pids.length === 0) return;
    const valid = pids.filter((pid) => Number.isInteger(pid) && pid > 0);
    if (valid.length === 0) return;
    const list = valid.join(", ");
    const admin = await this.connect(ADMIN_DB);
    try {
      await admin.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid IN (${list})`);
      const deadline = Date.now() + RETIRE_TIMEOUT_MS;
      for (;;) {
        const res = await admin.query(`SELECT COUNT(*) FROM pg_stat_activity WHERE pid IN (${list})`);
        const remaining = Number(res.rows[0]?.[0] ?? 0);
        if (remaining === 0) return;
        if (Date.now() > deadline) {
          throw new Error(
            `PostgreSQL server: sessions ${list} did not end within ${RETIRE_TIMEOUT_MS / 1000} s (${remaining} remaining)`,
          );
        }
        await delay(2);
      }
    } finally {
      await admin.close();
    }
  }

  private requireRunning(): RunningServer {
    const state = this.lifecycle;
    if (state.phase !== "running") throw new Error("PostgreSQL server is not running: call start() first");
    return state.running;
  }

  private async launch(): Promise<RunningServer> {
    if (isRoot()) {
      throw new Error("PostgreSQL server: postgres refuses to run as root; run tests as a non-root user");
    }
    const resolved = resolvePostgres(this.options.binary);
    const base = path.join(this.options.root ?? tmpfsRoot(), "tear-postgres-" + currentUid());
    ensurePrivateRoot(base);
    await sweepStaleRuns(base);

    const directory = path.join(base, "run-" + process.pid.toString(36) + "-" + randomTag());
    const datadir = path.join(directory, "data");
    const socketPath = path.join(directory, `.s.PGSQL.${SOCKET_PORT}`);
    const logPath = path.join(directory, "err.log");
    if (Buffer.byteLength(socketPath, "utf8") > SOCKET_PATH_LIMIT) {
      throw new Error(
        `PostgreSQL server: the socket path is too long for a Unix socket (${socketPath}); set the root option to a shorter directory`,
      );
    }

    const cache =
      this.options.templateKey === undefined ? null : templateCache(resolved, base, this.options.templateKey);
    if (cache !== null) mkdirSync(path.dirname(cache.directory), { recursive: true, mode: 0o700 });
    let cached = cache === null ? null : readTemplateCache(cache);
    let releaseLock: (() => void) | null = null;
    if (cache !== null && cached === null) {
      releaseLock = await acquireCacheLock(cache.lock);
      cached = readTemplateCache(cache);
    }

    try {
      const pristine = cached === null ? await ensurePristine(resolved, base) : null;
      mkdirSync(directory, { mode: 0o700 });
      this.run = { directory, pid: null };
      this.installHandlers();
      const copy = await runCommand(["cp", "-a", cached ?? pristine!, datadir], childEnv());
      if (copy.code !== 0) {
        rmSync(directory, { recursive: true, force: true });
        throw new Error("PostgreSQL server: copying the datadir failed: " + copy.output.slice(-2000));
      }
      // PostgreSQL requires data directory permissions 0700.
      chmodSync(datadir, 0o700);

      let child = spawnPostgres(resolved, datadir, directory, logPath, this.options.postgresArgs ?? []);
      this.run.pid = child.pid;
      this.address = { socketDir: directory, socketPath, user: ADMIN_USER };

      try {
        await this.waitReady(socketPath, child.pid, logPath, child);
        await this.selfCheck();
        if (cached === null) {
          await this.prepareTemplate(directory, socketPath);
          if (cache !== null) {
            await this.closeOtherSessions();
            const clean = await stopChildCleanly(child);
            this.run.pid = null;
            if (!clean) {
              throw new Error(
                `PostgreSQL server: postgres did not exit cleanly after setup; refusing to save an unclean template at ${cache.directory}`,
              );
            }
            await saveTemplateCache(cache, datadir);
            pruneTemplateCache(path.dirname(cache.directory));
            releaseLock?.();
            releaseLock = null;
            child = spawnPostgres(resolved, datadir, directory, logPath, this.options.postgresArgs ?? []);
            this.run.pid = child.pid;
            await this.waitReady(socketPath, child.pid, logPath, child);
          }
        }
        return {
          binary: resolved.binary,
          version: resolved.version,
          directory,
          socketPath,
          pid: child.pid,
          templateDatabase: this.templateDatabase,
        };
      } catch (error) {
        this.address = null;
        const livePid = this.run?.pid ?? null;
        try {
          if (livePid !== null) await stopChild(livePid);
        } finally {
          rmSync(directory, { recursive: true, force: true });
          this.run = null;
          this.removeHandlers();
        }
        throw error;
      }
    } catch (error) {
      this.removeHandlers();
      this.run = null;
      rmSync(directory, { recursive: true, force: true });
      throw error;
    } finally {
      releaseLock?.();
    }
  }

  private async waitReady(
    socketPath: string,
    pid: number,
    logPath: string,
    child: Bun.Subprocess<"ignore", "ignore", "ignore">,
  ): Promise<void> {
    const deadline = Date.now() + START_TIMEOUT_MS;
    for (;;) {
      if (!isAlive(pid) || child.exitCode !== null) {
        throw new Error("PostgreSQL server: postgres exited during startup\n" + logTail(logPath));
      }
      if (existsSync(socketPath)) {
        try {
          const session = await this.connect(ADMIN_DB);
          try {
            await session.query("SELECT 1");
          } finally {
            await session.close();
          }
          return;
        } catch {
          // Server may still be recovering or starting up.
        }
      }
      if (Date.now() > deadline) {
        throw new Error(
          `PostgreSQL server: postgres did not accept connections within ${START_TIMEOUT_MS / 1000} s (socket ${socketPath})\n` +
            logTail(logPath),
        );
      }
      await delay(20);
    }
  }

  /**
   * Proves the lock probe works on this server: `lock_timeout` is disabled, a row lock wait is
   * visible in `pg_stat_activity` + `pg_blocking_pids`, and a relation/DDL lock wait is too.
   */
  private async selfCheck(): Promise<void> {
    const admin = await this.connect(ADMIN_DB);
    try {
      const lt = await admin.query("SHOW lock_timeout");
      const lockTimeout = (lt.rows[0]?.[0] ?? "").trim();
      if (lockTimeout !== "0") {
        throw new Error(selfCheckFailure(`lock_timeout is ${lockTimeout}, expected 0 (disabled)`));
      }
      await admin.query(`DROP DATABASE IF EXISTS ${ident(SELF_CHECK_DATABASE)} WITH (FORCE)`);
      await admin.query(`CREATE DATABASE ${ident(SELF_CHECK_DATABASE)}`);

      const db = await this.connect(SELF_CHECK_DATABASE);
      try {
        await db.query("CREATE TABLE row_lock (id INT PRIMARY KEY)");
        await db.query("INSERT INTO row_lock VALUES (1)");
        await db.query("CREATE TABLE ddl_lock (id INT PRIMARY KEY)");
      } finally {
        await db.close();
      }

      await this.checkWait(
        admin,
        "a row lock",
        ["BEGIN", "SELECT id FROM row_lock WHERE id = 1 FOR UPDATE"],
        "SELECT id FROM row_lock WHERE id = 1 FOR UPDATE",
      );
      await this.checkWait(
        admin,
        "a relation DDL lock",
        ["BEGIN", "SELECT id FROM ddl_lock LIMIT 1"],
        "ALTER TABLE ddl_lock ADD COLUMN extra INT",
      );
    } finally {
      await admin.query(`DROP DATABASE IF EXISTS ${ident(SELF_CHECK_DATABASE)} WITH (FORCE)`).catch(() => {});
      await admin.close();
    }
  }

  private async checkWait(
    admin: PgSqlSession,
    what: string,
    holderSql: readonly string[],
    waiterSql: string,
  ): Promise<void> {
    const holder = await this.connect(SELF_CHECK_DATABASE);
    const waiter = await this.connect(SELF_CHECK_DATABASE);
    const holderPid = await backendPid(holder);
    const waiterPid = await backendPid(waiter);
    let blocked: Promise<unknown> | null = null;
    try {
      for (const sql of holderSql) await holder.query(sql);
      blocked = waiter.query(waiterSql);
      const deadline = Date.now() + SELF_CHECK_WAIT_MS;
      let seen = false;
      while (Date.now() <= deadline) {
        const probe = await admin.query(
          `SELECT a.pid, b.blocker FROM pg_stat_activity a ` +
            `LEFT JOIN LATERAL unnest(pg_blocking_pids(a.pid)) AS b(blocker) ON true ` +
            `WHERE a.pid = ${waiterPid} AND a.wait_event_type = 'Lock' AND a.state = 'active'`,
        );
        if (probe.rows.some((row) => Number(row[0]) === waiterPid && Number(row[1]) === holderPid)) {
          seen = true;
          break;
        }
        await delay(5);
      }
      if (!seen) throw new Error(selfCheckFailure(`${what} was not visible in pg_stat_activity / pg_blocking_pids`));
    } finally {
      await holder.query("COMMIT").catch(() => {});
      if (blocked !== null) {
        const settled = await Promise.race([
          blocked.then(
            () => true,
            () => true,
          ),
          delay(3_000).then(() => false),
        ]);
        if (!settled) {
          await admin.query(`SELECT pg_terminate_backend(${waiterPid})`).catch(() => {});
          await blocked.catch(() => {});
        }
      }
      await holder.close();
      await waiter.close();
    }
  }

  private async prepareTemplate(socketDir: string, socketPath: string): Promise<void> {
    const database = this.templateDatabase;
    await this.ensureUser(this.user);
    const admin = await this.connect(ADMIN_DB);
    try {
      await admin.query(`DROP DATABASE IF EXISTS ${ident(database)} WITH (FORCE)`);
      await admin.query(`CREATE DATABASE ${ident(database)} OWNER ${ident(this.user)}`);
    } finally {
      await admin.close();
    }

    if (this.options.setup !== undefined) {
      await this.options.setup({ socketDir, socketPath, user: this.user, database });
    }

    // Ensure no connections linger on the template database so CREATE DATABASE ... TEMPLATE never blocks.
    const cleanup = await this.connect(ADMIN_DB);
    try {
      await this.terminateDatabaseSessions(cleanup, database);
    } finally {
      await cleanup.close();
    }
  }

  private async terminateDatabaseSessions(admin: PgSqlSession, database: string): Promise<void> {
    await admin.query(
      `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${quoteString(database)} AND pid <> pg_backend_pid()`,
    );
    const deadline = Date.now() + 5_000;
    while (Date.now() < deadline) {
      const res = await admin.query(
        `SELECT COUNT(*) FROM pg_stat_activity WHERE datname = ${quoteString(database)} AND pid <> pg_backend_pid()`,
      );
      if (Number(res.rows[0]?.[0] ?? 0) === 0) return;
      await delay(5);
    }
  }

  private async closeOtherSessions(): Promise<void> {
    const session = await this.connect(ADMIN_DB);
    try {
      await session.query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'",
      );
    } finally {
      await session.close();
    }
  }

  private async shutdown(running: RunningServer): Promise<void> {
    try {
      await this.closeOtherSessions();
    } catch {
      // Server may already be gone.
    }
    this.address = null;
    try {
      await endProcess(running.directory, running.pid);
    } finally {
      this.run = null;
      this.removeHandlers();
    }
  }

  private installHandlers(): void {
    const exit = (): void => {
      const run = this.run;
      if (run === null) return;
      if (run.pid !== null) {
        try {
          // SIGQUIT triggers PostgreSQL immediate shutdown synchronously.
          process.kill(run.pid, "SIGQUIT");
        } catch {
          // Already gone.
        }
      }
      try {
        rmSync(run.directory, { recursive: true, force: true });
      } catch {
        // Best effort on exit.
      }
    };
    const signal = (sig: NodeJS.Signals): void => {
      void (async () => {
        try {
          await this.stop();
        } finally {
          process.kill(process.pid, sig);
        }
      })();
    };
    process.once("exit", exit);
    process.once("SIGINT", signal);
    process.once("SIGTERM", signal);
    this.handlers = { exit, signal };
  }

  private removeHandlers(): void {
    const handlers = this.handlers;
    if (handlers === null) return;
    process.off("exit", handlers.exit);
    process.off("SIGINT", handlers.signal);
    process.off("SIGTERM", handlers.signal);
    this.handlers = null;
  }
}

/** Resolves `TEAR_POSTGRES`, then `postgres` on `PATH`, locates `initdb`, and requires PostgreSQL 13+. */
export function resolvePostgres(explicit?: string): ResolvedPostgres {
  const configured = explicit ?? process.env["TEAR_POSTGRES"] ?? "";
  let binary: string | null;
  if (configured.length > 0) {
    binary = path.resolve(configured);
    if (!isExecutable(binary)) {
      throw new Error(
        `TEAR_POSTGRES points at ${configured}, which is not an executable file. Point it at a PostgreSQL 13+ postgres binary.`,
      );
    }
  } else {
    binary = Bun.which("postgres");
    if (binary === null) {
      throw new Error(
        "no postgres found: set TEAR_POSTGRES to a PostgreSQL 13 or newer postgres binary, or put it on PATH " +
          "(or use postgresProxy({ url }) against an existing Docker/external PostgreSQL server).",
      );
    }
  }

  binary = realpathSync(binary);
  const output = postgresVersionOutput(binary);
  const { version, major } = assertPostgresVersion(output, binary);
  const initdb = path.join(path.dirname(binary), "initdb");
  if (!isExecutable(initdb)) {
    throw new Error(`PostgreSQL server: initdb was not found next to ${binary} (expected ${initdb})`);
  }
  return { binary, initdb, version, major };
}

/** Parses `postgres --version` output and refuses PostgreSQL versions older than 13. */
export function assertPostgresVersion(output: string, binary: string): { readonly version: string; readonly major: number } {
  const match = /\bPostgreSQL\)\s+(\d+)(?:\.(\d+))?(?:\.(\d+))?/i.exec(output) ?? /\b(\d+)\.(\d+)(?:\.(\d+))?\b/.exec(output);
  if (match === null) {
    throw new Error(`could not read a version from ${binary} --version: ${output.trim()}`);
  }
  const major = Number(match[1]);
  const minor = match[2] === undefined ? 0 : Number(match[2]);
  const version = match[3] === undefined ? `${major}.${minor}` : `${major}.${minor}.${match[3]}`;
  if (major < 13) {
    throw new Error(
      `${binary} is PostgreSQL ${version}; tear's Postgres host needs PostgreSQL 13 or newer (for DROP DATABASE ... WITH (FORCE) and SCRAM-SHA-256).`,
    );
  }
  return { version, major };
}

function postgresVersionOutput(binary: string): string {
  const result = Bun.spawnSync({ cmd: [binary, "--version"], env: childEnv() });
  const output = result.stdout.toString() + result.stderr.toString();
  if (result.exitCode !== 0) {
    throw new Error(
      `PostgreSQL server: ${binary} --version failed (exit ${result.exitCode})` +
        (output.trim().length > 0 ? ": " + output.trim() : ""),
    );
  }
  return output;
}

function spawnPostgres(
  resolved: ResolvedPostgres,
  datadir: string,
  directory: string,
  logPath: string,
  extra: readonly string[],
): Bun.Subprocess<"ignore", "ignore", "ignore"> {
  return Bun.spawn({
    cmd: [
      resolved.binary,
      "-D",
      datadir,
      "-k",
      directory,
      "-p",
      String(SOCKET_PORT),
      "-h",
      "",
      "-c",
      "fsync=off",
      "-c",
      "synchronous_commit=off",
      "-c",
      "full_page_writes=off",
      "-c",
      "wal_level=minimal",
      "-c",
      "max_wal_senders=0",
      "-c",
      "autovacuum=off",
      "-c",
      "shared_buffers=32MB",
      "-c",
      "max_connections=64",
      "-c",
      "deadlock_timeout=10ms",
      "-c",
      "lock_timeout=0",
      "-c",
      "statement_timeout=0",
      "-c",
      "idle_in_transaction_session_timeout=0",
      "-c",
      "logging_collector=off",
      "-c",
      "log_min_messages=warning",
      ...extra,
    ],
    env: childEnv(),
    stdin: "ignore",
    stdout: Bun.file(logPath),
    stderr: Bun.file(logPath),
  }) as unknown as Bun.Subprocess<"ignore", "ignore", "ignore">;
}

async function ensurePristine(resolved: ResolvedPostgres, base: string): Promise<string> {
  const pristine = path.join(base, "pristine-" + resolved.version);
  const ready = (): boolean => existsSync(path.join(pristine, "PG_VERSION"));
  if (ready()) return pristine;

  const release = await acquireCacheLock(pristine + ".lock");
  try {
    if (ready()) return pristine;
    const staging = pristine + ".tmp-" + process.pid.toString(36) + "-" + randomTag();
    rmSync(staging, { recursive: true, force: true });
    mkdirSync(staging, { recursive: true, mode: 0o700 });
    const result = await runCommand(
      [
        resolved.initdb,
        "-D",
        staging,
        "-U",
        ADMIN_USER,
        "--auth=trust",
        "--no-sync",
        "--encoding=UTF8",
        "--locale=C",
      ],
      childEnv(),
    );
    if (result.code !== 0) {
      rmSync(staging, { recursive: true, force: true });
      throw new Error("PostgreSQL server: initdb failed:\n" + result.output.slice(-4000));
    }
    try {
      renameSync(staging, pristine);
    } catch {
      rmSync(staging, { recursive: true, force: true });
      if (!ready()) throw new Error("PostgreSQL server: initializing the pristine datadir failed at " + pristine);
    }
    return pristine;
  } finally {
    release();
  }
}

function templateCache(resolved: ResolvedPostgres, base: string, key: string): TemplateCache {
  const digest = createHash("sha256").update(resolved.version + "\0" + key).digest("hex").slice(0, 24);
  const directory = path.join(base, "templates", "v" + resolved.version.replaceAll(".", "-") + "-" + digest);
  return { postgres: resolved.version, directory, lock: directory + ".lock" };
}

function readTemplateCache(cache: TemplateCache): string | null {
  try {
    if (!existsSync(path.join(cache.directory, "ready"))) return null;
    const meta = JSON.parse(readFileSync(path.join(cache.directory, "meta.json"), "utf8")) as {
      readonly version?: unknown;
      readonly postgres?: unknown;
    };
    if (meta.version !== 1 || meta.postgres !== cache.postgres) return null;
    const dataDirectory = path.join(cache.directory, "data");
    if (!existsSync(path.join(dataDirectory, "PG_VERSION"))) return null;
    return dataDirectory;
  } catch {
    return null;
  }
}

async function saveTemplateCache(cache: TemplateCache, datadir: string): Promise<void> {
  const prefix = path.basename(cache.directory) + ".tmp-";
  for (const entry of readdirSync(path.dirname(cache.directory))) {
    if (entry.startsWith(prefix)) rmSync(path.join(path.dirname(cache.directory), entry), { recursive: true, force: true });
  }
  const staging = cache.directory + ".tmp-" + process.pid.toString(36) + "-" + randomTag();
  rmSync(staging, { recursive: true, force: true });
  mkdirSync(staging, { mode: 0o700 });
  try {
    const copy = await runCommand(["cp", "-a", datadir, path.join(staging, "data")], childEnv());
    if (copy.code !== 0) {
      throw new Error("PostgreSQL server: copying the template datadir failed: " + copy.output.slice(-2000));
    }
    writeFileSync(path.join(staging, "meta.json"), JSON.stringify({ version: 1, postgres: cache.postgres }));
    writeFileSync(path.join(staging, "ready"), "");
    rmSync(cache.directory, { recursive: true, force: true });
    renameSync(staging, cache.directory);
  } catch (error) {
    rmSync(staging, { recursive: true, force: true });
    throw error;
  }
}

async function backendPid(session: PgSqlSession): Promise<number> {
  const res = await session.query("SELECT pg_backend_pid()");
  return Number(res.rows[0]?.[0] ?? 0);
}

async function endProcess(directory: string, pid: number): Promise<void> {
  await stopChild(pid);
  rmSync(directory, { recursive: true, force: true });
}

async function stopChild(pid: number): Promise<void> {
  try {
    // SIGINT is PostgreSQL's "fast shutdown" (disconnects clients and shuts down cleanly).
    process.kill(pid, "SIGINT");
  } catch {
    // Already gone.
  }
  if (!(await waitGone(pid, STOP_TIMEOUT_MS))) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already gone.
    }
    await waitGone(pid, 5_000);
  }
}

async function stopChildCleanly(child: Bun.Subprocess<"ignore", "ignore", "ignore">): Promise<boolean> {
  try {
    child.kill("SIGINT");
  } catch {
    // Already gone.
  }
  const exited = await Promise.race([child.exited.then(() => true), delay(STOP_TIMEOUT_MS).then(() => false)]);
  if (!exited) {
    try {
      child.kill("SIGKILL");
    } catch {
      // Already gone.
    }
    await child.exited;
    return false;
  }
  return child.exitCode === 0;
}

async function waitGone(pid: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isAlive(pid)) return true;
    await delay(20);
  }
  return !isAlive(pid);
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function sweepStaleRuns(base: string): Promise<void> {
  let entries: string[];
  try {
    entries = readdirSync(base);
  } catch {
    return;
  }
  for (const name of entries) {
    const match = /^run-([0-9a-z]+)-/.exec(name);
    if (match === null) continue;
    const owner = Number.parseInt(match[1]!, 36);
    if (!Number.isInteger(owner) || owner <= 0 || isAlive(owner)) continue;
    const dir = path.join(base, name);
    const pgPid = readPostmasterPid(path.join(dir, "data", "postmaster.pid"));
    if (pgPid !== null && isAlive(pgPid)) {
      await stopChild(pgPid);
    }
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Best effort.
    }
  }
}

function readPostmasterPid(file: string): number | null {
  try {
    const firstLine = readFileSync(file, "utf8").split("\n")[0]?.trim() ?? "";
    const pid = Number(firstLine);
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

function ensurePrivateRoot(base: string): void {
  if (existsSync(base)) {
    const st = lstatSync(base);
    if (st.isSymbolicLink()) {
      throw new Error(`PostgreSQL server: refusing to use symbolic link root at ${base}`);
    }
    if (!st.isDirectory()) {
      throw new Error(`PostgreSQL server: ${base} exists and is not a directory`);
    }
    if ((st.mode & 0o077) !== 0) chmodSync(base, 0o700);
    return;
  }
  mkdirSync(base, { recursive: true, mode: 0o700 });
}

function tmpfsRoot(): string {
  if (process.platform === "linux" && existsSync("/dev/shm")) return "/dev/shm";
  return os.tmpdir();
}

function currentUid(): string {
  return typeof process.getuid === "function" ? String(process.getuid()) : "user";
}

function isRoot(): boolean {
  return typeof process.getuid === "function" && process.getuid() === 0;
}

function isExecutable(file: string): boolean {
  try {
    const st = statSync(file);
    return st.isFile() && (st.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

function childEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (key.startsWith("TEAR_") || key === "LD_PRELOAD" || key === "DYLD_INSERT_LIBRARIES") continue;
    out[key] = value;
  }
  return out;
}

async function runCommand(cmd: string[], env: Record<string, string>): Promise<{ readonly code: number; readonly output: string }> {
  const child = Bun.spawn({ cmd, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()]);
  const code = await child.exited;
  return { code, output: stdout + stderr };
}

function logTail(logPath: string): string {
  try {
    return readFileSync(logPath, "utf8").slice(-2000);
  } catch {
    return "";
  }
}

function selfCheckFailure(reason: string): string {
  return `PostgreSQL server self-check failed: ${reason}`;
}

function randomTag(): string {
  return Math.random().toString(36).slice(2, 10);
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function ident(name: string): string {
  return '"' + name.replaceAll('"', '""') + '"';
}

function quoteString(value: string): string {
  return "'" + value.replaceAll("'", "''") + "'";
}

export type { PostgresClient };

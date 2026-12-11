/**
 * The public PostgreSQL proxy hosts:
 *
 * - `postgresServer()` owns an unmodified `postgres` process on tmpfs with one gated listener and
 *   one ungated (admin) listener whose ports stay put for the life of the host, resetting the trial
 *   database from a template on every `trial()` (exact counterpart to `mysqlServer()`).
 * - `postgresProxy()` puts the same gated and admin wire listeners in front of an existing
 *   PostgreSQL server (e.g. Docker / Testcontainers via `TEAR_POSTGRES_URL`), so every Postgres
 *   client (`pg`, `postgres`, `@effect/sql-pg`, `drizzle-orm`, `psql`) works unchanged even when
 *   you don't own a local `postgres` binary.
 */
import { randomBytes } from "node:crypto";
import { declareExtraProcesses } from "../../processes.ts";
import { DbGates, type DbGatesOptions } from "../gates.ts";
import { connectPostgres, type PostgresClient, type PostgresQueryResult } from "./client.ts";
import { pgLockProbe, type ScopedPgLockProbe } from "./probe.ts";
import { PostgresProxyListener, type PostgresUpstream } from "./proxy.ts";
import { PostgresServer, type PostgresSetupTarget } from "./server.ts";

/** What `postgresServer().setup` receives: an ungated URL into the template database. */
export interface PostgresTrialTarget {
  /** Ungated URL to the template database, for the app's migrations and seed data. */
  readonly url: string;
  readonly socketDir: string;
  readonly socketPath: string;
  readonly user: string;
  readonly database: string;
}

export interface PostgresHostOptions {
  /** Builds the template database once per host (migrations and seed data). */
  readonly setup?: (target: PostgresTrialTarget) => Promise<void>;
  /** The database each trial gets (default `app`). */
  readonly database?: string;
  /** The role the app and host log in as (default `postgres`). */
  readonly user?: string;
  /** Gate options shared by every trial (defaults `weightSettleMs: 0`, since PG lock queues are FIFO). */
  readonly gates?: DbGatesOptions;
  /** Path to `postgres`; defaults to `TEAR_POSTGRES`, then `postgres` on `PATH`. */
  readonly binary?: string;
  /** Extra `postgres` arguments appended last so they override tear's defaults. */
  readonly postgresArgs?: readonly string[];
  /** Opt-in cross-process template cache key (hash of migrations). */
  readonly templateKey?: string;
  /** Override tmpfs root for datadirs and sockets. */
  readonly root?: string;
}

export interface PostgresTrialOptions {
  readonly gates?: DbGatesOptions;
}

/** One trial's app-facing endpoints and scheduler. */
export interface PostgresTrial {
  /** What the app connects to: the gated listener (`postgres://user:secret@127.0.0.1:<port>/<db>`). */
  readonly url: string;
  /** The same database through the ungated listener (seeding, observation). */
  readonly adminUrl: string;
  /** The scheduler to return from the host's `scheduler`. */
  readonly gates: DbGates;
  /** An ungated query against the trial database (never a choice point). */
  query(sql: string): Promise<PostgresQueryResult>;
  /** Ends the trial's client connections, tears the gates down, and releases the probe. */
  close(): Promise<void>;
  /** Drops the trial's client connections and retires upstream backends immediately. */
  abort(): Promise<void>;
}

const DEFAULT_DATABASE = "app";
const DEFAULT_USER = "postgres";

/** Makes a lazy owned PostgreSQL proxy host; sugar for `new PostgresHost(opts)`. */
export function postgresServer(options: PostgresHostOptions = {}): PostgresHost {
  return new PostgresHost(options);
}

export class PostgresHost {
  private readonly options: PostgresHostOptions;
  private server: PostgresServer | null = null;
  private gated: PostgresProxyListener | null = null;
  private admin: PostgresProxyListener | null = null;
  private starting: Promise<void> | null = null;
  private current: PostgresTrialSession | null = null;
  private readonly secret = randomBytes(24).toString("base64url");

  constructor(options: PostgresHostOptions = {}) {
    this.options = options;
    declareExtraProcesses(1);
  }

  get database(): string {
    return this.options.database ?? DEFAULT_DATABASE;
  }

  get user(): string {
    return this.options.user ?? DEFAULT_USER;
  }

  async trial(options: PostgresTrialOptions = {}): Promise<PostgresTrial> {
    await this.start();
    const server = this.requireServer();
    if (this.current !== null) await this.current.close();
    await server.ensureUser(this.user);
    await server.resetDatabase(this.database);

    const gates = new DbGates({ weightSettleMs: 0, quietSettleMs: 3, ...this.options.gates, ...options.gates });
    const probe = pgLockProbe({
      connect: () => connectPostgres({ socketPath: server.socketPath, user: this.user, database: this.database }),
    });
    const trial = new PostgresTrialSession({
      closeTrial: (session) => this.closeTrial(session),
      abortTrial: (session) => this.abortTrial(session),
      connectAdmin: () => connectPostgres({ socketPath: server.socketPath, user: this.user, database: this.database }),
      gates,
      probe,
      url: this.urlFor(this.gated!, this.database),
      adminUrl: this.urlFor(this.admin!, this.database),
    });
    this.gated!.beginTrial({ gates, probe });
    this.current = trial;
    trial.registerAbort();
    return trial;
  }

  async close(): Promise<void> {
    if (this.current !== null) await this.current.close();
    const listeners = [this.gated, this.admin];
    this.gated = null;
    this.admin = null;
    await Promise.all(listeners.map((listener) => listener?.close() ?? Promise.resolve()));
    const server = this.server;
    this.server = null;
    this.starting = null;
    await server?.stop();
  }

  private async closeTrial(trial: PostgresTrialSession): Promise<void> {
    await trial.awaitAbort();
    if (this.current !== trial) {
      await trial.release();
      return;
    }
    this.current = null;
    const pids = [...(this.gated?.endTrial() ?? []), ...(this.admin?.endTrial() ?? [])];
    trial.gates.teardown();
    trial.probe.close();
    await trial.release();
    await this.requireServer().retireSessions(pids);
  }

  private async abortTrial(trial: PostgresTrialSession): Promise<void> {
    if (this.current !== trial) return;
    const pids = [...(this.gated?.endTrial() ?? []), ...(this.admin?.endTrial() ?? [])];
    try {
      await this.requireServer().retireSessions(pids);
    } catch {
      // Best effort during abort.
    }
  }

  private async start(): Promise<void> {
    if (this.server !== null) return;
    if (this.starting !== null) return this.starting;
    this.starting = this.launch();
    try {
      await this.starting;
    } catch (error) {
      this.starting = null;
      throw error;
    }
  }

  private async launch(): Promise<void> {
    const password = (): string => this.secret;
    const gated = new PostgresProxyListener({
      upstream: () => ({ socketPath: this.requireServer().socketPath }),
      password,
      gated: true,
    });
    const admin = new PostgresProxyListener({
      upstream: () => ({ socketPath: this.requireServer().socketPath }),
      password,
      gated: false,
    });
    let server: PostgresServer | null = null;
    try {
      await Promise.all([gated.listen(), admin.listen()]);
      this.gated = gated;
      this.admin = admin;
      const setup = this.options.setup;
      server = new PostgresServer({
        user: this.user,
        ...(this.options.binary === undefined ? {} : { binary: this.options.binary }),
        ...(this.options.postgresArgs === undefined ? {} : { postgresArgs: this.options.postgresArgs }),
        ...(this.options.templateKey === undefined ? {} : { templateKey: this.options.templateKey }),
        ...(this.options.root === undefined ? {} : { root: this.options.root }),
        ...(setup === undefined
          ? {}
          : {
              setup: (target: PostgresSetupTarget) =>
                setup({ url: this.urlFor(admin, target.database), ...target }),
            }),
      });
      this.server = server;
      await server.start();
    } catch (error) {
      this.gated = null;
      this.admin = null;
      this.server = null;
      await server?.stop();
      await Promise.all([gated.close(), admin.close()]);
      throw error;
    }
  }

  private requireServer(): PostgresServer {
    if (this.server === null) throw new Error("PostgreSQL host is not started: call trial() first");
    return this.server;
  }

  private urlFor(listener: PostgresProxyListener, database: string): string {
    return buildPostgresUrl(this.user, this.secret, listener.port, database);
  }
}

// --- External server proxy host (`postgresProxy`) ----------------------------------------------

export interface PostgresProxyOptions {
  /** Connection URL to an existing PostgreSQL server (`postgres://user:pass@host:port/db`). */
  readonly url: string;
  /** Runs once when the proxy starts (e.g. schema migrations), receiving the ungated admin URL. */
  readonly setup?: (target: { readonly url: string; readonly database: string; readonly user: string }) => Promise<void>;
  /** Runs before each trial (e.g. TRUNCATE / re-seed), receiving the ungated admin URL and query helper. */
  readonly reset?: (target: {
    readonly url: string;
    query(sql: string): Promise<PostgresQueryResult>;
  }) => Promise<void>;
  /** Gate options shared by every trial (defaults `weightSettleMs: 0`). */
  readonly gates?: DbGatesOptions;
}

export interface ParsedPostgresUrl {
  readonly upstream: PostgresUpstream;
  readonly user: string;
  readonly password: string;
  readonly database: string;
}

/** Parses a `postgres://` or `postgresql://` connection URL into upstream target and credentials. */
export function parsePostgresUrl(rawUrl: string): ParsedPostgresUrl {
  const url = new URL(rawUrl);
  if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") {
    throw new Error(`parsePostgresUrl: expected postgres:// or postgresql:// URL, got ${url.protocol}`);
  }
  const user = decodeURIComponent(url.username || DEFAULT_USER);
  const password = decodeURIComponent(url.password || "");
  const database = decodeURIComponent(url.pathname.replace(/^\//, "") || user);
  const queryHost = url.searchParams.get("host");
  const port = url.port.length > 0 ? Number(url.port) : 5432;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new Error(`parsePostgresUrl: invalid port in ${rawUrl}`);
  }
  if (queryHost !== null && queryHost.startsWith("/")) {
    const socketPath = queryHost.includes(".s.PGSQL.") ? queryHost : `${queryHost}/.s.PGSQL.${port}`;
    return { upstream: { socketPath, password }, user, password, database };
  }
  const host = queryHost ?? (url.hostname || "127.0.0.1");
  return { upstream: { host, port, password }, user, password, database };
}

/**
 * Makes a lazy PostgreSQL wire proxy host in front of an existing PostgreSQL server (for example a
 * Docker or Testcontainers instance at `TEAR_POSTGRES_URL`). Every Postgres driver works through
 * `trial.url` unchanged, with full `DbGates` scheduling and `pg_stat_activity` lock probing.
 */
export function postgresProxy(options: PostgresProxyOptions): PostgresProxyHost {
  return new PostgresProxyHost(options);
}

export class PostgresProxyHost {
  private readonly options: PostgresProxyOptions;
  private readonly parsed: ParsedPostgresUrl;
  private gated: PostgresProxyListener | null = null;
  private admin: PostgresProxyListener | null = null;
  private starting: Promise<void> | null = null;
  private current: PostgresTrialSession | null = null;
  private readonly secret = randomBytes(24).toString("base64url");

  constructor(options: PostgresProxyOptions) {
    this.options = options;
    this.parsed = parsePostgresUrl(options.url);
  }

  get database(): string {
    return this.parsed.database;
  }

  get user(): string {
    return this.parsed.user;
  }

  async trial(options: PostgresTrialOptions = {}): Promise<PostgresTrial> {
    await this.start();
    if (this.current !== null) await this.current.close();

    if (this.options.reset !== undefined) {
      const adminSession = await this.connectUpstream();
      try {
        await this.options.reset({
          url: buildPostgresUrl(this.parsed.user, this.secret, this.admin!.port, this.parsed.database),
          query: (sql) => adminSession.query(sql),
        });
      } finally {
        await adminSession.close();
      }
    }

    const gates = new DbGates({ weightSettleMs: 0, quietSettleMs: 3, ...this.options.gates, ...options.gates });
    const probe = pgLockProbe({ connect: () => this.connectUpstream() });
    const trial = new PostgresTrialSession({
      closeTrial: (session) => this.closeTrial(session),
      abortTrial: (session) => this.abortTrial(session),
      connectAdmin: () => this.connectUpstream(),
      gates,
      probe,
      url: buildPostgresUrl(this.parsed.user, this.secret, this.gated!.port, this.parsed.database),
      adminUrl: buildPostgresUrl(this.parsed.user, this.secret, this.admin!.port, this.parsed.database),
    });
    this.gated!.beginTrial({ gates, probe });
    this.current = trial;
    trial.registerAbort();
    return trial;
  }

  async close(): Promise<void> {
    if (this.current !== null) await this.current.close();
    const listeners = [this.gated, this.admin];
    this.gated = null;
    this.admin = null;
    this.starting = null;
    await Promise.all(listeners.map((listener) => listener?.close() ?? Promise.resolve()));
  }

  private async closeTrial(trial: PostgresTrialSession): Promise<void> {
    await trial.awaitAbort();
    if (this.current !== trial) {
      await trial.release();
      return;
    }
    this.current = null;
    const pids = [...(this.gated?.endTrial() ?? []), ...(this.admin?.endTrial() ?? [])];
    trial.gates.teardown();
    trial.probe.close();
    await trial.release();
    await this.retireSessions(pids);
  }

  private async abortTrial(trial: PostgresTrialSession): Promise<void> {
    if (this.current !== trial) return;
    const pids = [...(this.gated?.endTrial() ?? []), ...(this.admin?.endTrial() ?? [])];
    try {
      await this.retireSessions(pids);
    } catch {
      // Best effort during abort.
    }
  }

  private async retireSessions(pids: readonly number[]): Promise<void> {
    const valid = pids.filter((pid) => Number.isInteger(pid) && pid > 0);
    if (valid.length === 0) return;
    const list = valid.join(", ");
    const admin = await this.connectUpstream();
    try {
      await admin.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid IN (${list})`);
      const deadline = Date.now() + 5_000;
      for (;;) {
        const res = await admin.query(`SELECT COUNT(*) FROM pg_stat_activity WHERE pid IN (${list})`);
        if (Number(res.rows[0]?.[0] ?? 0) === 0) return;
        if (Date.now() > deadline) return;
        await new Promise((resolve) => setTimeout(resolve, 2));
      }
    } finally {
      await admin.close();
    }
  }

  private async start(): Promise<void> {
    if (this.gated !== null) return;
    if (this.starting !== null) return this.starting;
    this.starting = this.launch();
    try {
      await this.starting;
    } catch (error) {
      this.starting = null;
      throw error;
    }
  }

  private async launch(): Promise<void> {
    const password = (): string => this.secret;
    const gated = new PostgresProxyListener({
      upstream: () => this.parsed.upstream,
      password,
      gated: true,
    });
    const admin = new PostgresProxyListener({
      upstream: () => this.parsed.upstream,
      password,
      gated: false,
    });
    try {
      await Promise.all([gated.listen(), admin.listen()]);
      this.gated = gated;
      this.admin = admin;
      if (this.options.setup !== undefined) {
        await this.options.setup({
          url: buildPostgresUrl(this.parsed.user, this.secret, admin.port, this.parsed.database),
          database: this.parsed.database,
          user: this.parsed.user,
        });
      }
    } catch (error) {
      this.gated = null;
      this.admin = null;
      await Promise.all([gated.close(), admin.close()]);
      throw error;
    }
  }

  private connectUpstream(): Promise<PostgresClient> {
    const up = this.parsed.upstream;
    if (up.socketPath !== undefined) {
      return connectPostgres({
        socketPath: up.socketPath,
        user: this.parsed.user,
        password: this.parsed.password,
        database: this.parsed.database,
      });
    }
    return connectPostgres({
      host: up.host,
      port: up.port,
      user: this.parsed.user,
      password: this.parsed.password,
      database: this.parsed.database,
    });
  }
}

// --- Shared trial session ----------------------------------------------------------------------

class PostgresTrialSession implements PostgresTrial {
  readonly url: string;
  readonly adminUrl: string;
  readonly gates: DbGates;
  readonly probe: ScopedPgLockProbe;
  private readonly closeTrialFn: (session: PostgresTrialSession) => Promise<void>;
  private readonly abortTrialFn: (session: PostgresTrialSession) => Promise<void>;
  private readonly connectAdmin: () => Promise<PostgresClient>;
  private session: PostgresClient | null = null;
  private closed = false;
  private abortPromise: Promise<void> | null = null;
  private unregisterAbort: (() => void) | null = null;

  constructor(options: {
    readonly closeTrial: (session: PostgresTrialSession) => Promise<void>;
    readonly abortTrial: (session: PostgresTrialSession) => Promise<void>;
    readonly connectAdmin: () => Promise<PostgresClient>;
    readonly gates: DbGates;
    readonly probe: ScopedPgLockProbe;
    readonly url: string;
    readonly adminUrl: string;
  }) {
    this.closeTrialFn = options.closeTrial;
    this.abortTrialFn = options.abortTrial;
    this.connectAdmin = options.connectAdmin;
    this.gates = options.gates;
    this.probe = options.probe;
    this.url = options.url;
    this.adminUrl = options.adminUrl;
  }

  async query(sql: string): Promise<PostgresQueryResult> {
    if (this.closed) throw new Error("PostgresTrial: the trial is closed");
    if (this.session === null) {
      this.session = await this.connectAdmin();
    }
    return this.session.query(sql);
  }

  registerAbort(): void {
    this.unregisterAbort?.();
    this.unregisterAbort = this.gates.onAbort(() => void this.abort());
  }

  abort(): Promise<void> {
    this.abortPromise ??= this.abortTrialFn(this);
    return this.abortPromise;
  }

  async awaitAbort(): Promise<void> {
    if (this.abortPromise !== null) await this.abortPromise;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.unregisterAbort?.();
    this.unregisterAbort = null;
    await this.closeTrialFn(this);
  }

  async release(): Promise<void> {
    const session = this.session;
    this.session = null;
    if (session !== null) await session.close().catch(() => {});
  }
}

function buildPostgresUrl(user: string, secret: string, port: number, database: string): string {
  return (
    "postgres://" +
    encodeURIComponent(user) +
    ":" +
    encodeURIComponent(secret) +
    "@127.0.0.1:" +
    port +
    "/" +
    encodeURIComponent(database)
  );
}

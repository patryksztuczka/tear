/**
 * The PostgreSQL wire-protocol v3 proxy: a loopback TCP listener that relays every client
 * connection to one upstream PostgreSQL backend (over a Unix socket or TCP) and hands each
 * statement (Simple Query or Extended Query Parse/Bind/Execute/Sync cycle) to `DbGates` when a
 * trial is bound to it.
 *
 * Auth terminates on both legs: the client authenticates with SCRAM-SHA-256 against the proxy's
 * secret, and the proxy logs in upstream using the upstream server's credentials (trust on an owned
 * Unix socket, or the configured password on an external server). Prepared statements and portals
 * are tracked per connection so every `Execute` carries its SQL label into `DbGates`.
 *
 * Three rewrites happen here:
 * - A tear-chosen lock-wait timeout's `57014` (`query_canceled`) becomes `55P03`
 *   (`lock_not_available`, "canceling statement due to lock timeout").
 * - `CancelRequest` and `pg_cancel_backend` / `pg_terminate_backend` naming a synthetic backend
 *   PID target the mapped upstream backend (and never leak to a real unrelated PID).
 * - Any `SET lock_timeout` / `SET statement_timeout` is re-asserted back to `0` upstream so
 *   PostgreSQL never fires a wall-clock timeout before `DbGates` decides.
 */
import net from "node:net";
import { tokenizeSql, type DbGates, type SqlToken } from "../gates.ts";
import type { GatedConnection, StatementHandle } from "../types.ts";
import {
  PG_BACKEND,
  PG_FRONTEND,
  PG_SQLSTATE,
  PgMessageReader,
  PgStartupReader,
  buildAuthOk,
  buildBackendKeyData,
  buildErrorResponse,
  buildReadyForQuery,
  encodeCancelRequest,
  encodeQuery,
  encodeStartupMessage,
  encodeTerminate,
  parseBackendKeyData,
  parseBindMessage,
  parseErrorFields,
  parseExecuteMessage,
  parseParseMessage,
  parseQueryMessage,
  parseReadyForQuery,
  parseTargetMessage,
  rewriteErrorResponse,
  type PgMessage,
  type PgStartupFrame,
} from "./protocol.ts";
import {
  scramChallengeFor,
  startServerSasl,
  startUpstreamAuth,
  stepServerSasl,
  stepUpstreamAuth,
} from "./handshake.ts";
import type { ScopedPgLockProbe } from "./probe.ts";

/** Upstream connection target for the PostgreSQL proxy. */
export type PostgresUpstream =
  | { readonly socketPath: string; readonly host?: undefined; readonly port?: undefined; readonly password?: string }
  | { readonly host: string; readonly port: number; readonly socketPath?: undefined; readonly password?: string };

/** The gates and probe a trial binds to the gated listener. */
export interface PgProxyBinding {
  readonly gates: DbGates;
  readonly probe: ScopedPgLockProbe;
}

export interface PgProxyListenerOptions {
  /** Resolves the upstream server target when a connection is accepted. */
  upstream(): PostgresUpstream;
  /** The password the app must authenticate with via SCRAM-SHA-256. */
  password(): string;
  /** A gated listener serves only while a trial is bound; an ungated one (admin) always serves. */
  readonly gated: boolean;
}

const LOCK_TIMEOUT_MESSAGE = "canceling statement due to lock timeout";
const CONNECTION_CLOSING = "PostgresProxy: the connection closed";
const REASSERT_TIMEOUTS_SQL = "SET lock_timeout = 0; SET statement_timeout = 0";
const TIMEOUT_VARIABLES = new Set(["lock_timeout", "statement_timeout", "idle_in_transaction_session_timeout"]);

/**
 * First synthetic backend PID exposed in `BackendKeyData`. OS PIDs on Linux/macOS sit well below
 * this range (or can be distinguished), so synthetic PIDs are unambiguous for cancel/signal rewrites.
 */
export const PG_SYNTHETIC_PID_BASE = 1_000_000;

/** Deterministic synthetic cancel secret derived from synthetic PID. */
function syntheticSecretFor(syntheticPid: number): number {
  return ((syntheticPid * 2654435761) ^ 0x5a5a5a5a) & 0x7fffffff;
}

/** Whether a SQL string assigns `lock_timeout`, `statement_timeout`, or `idle_in_transaction_session_timeout`. */
export function assignsPgTimeout(sql: string): boolean {
  const tokens = tokenizeSql(sql);
  let statement: SqlToken[] = [];
  let depth = 0;

  const consider = (): boolean => {
    if (statement.length === 0) return false;
    const first = statement[0]!;
    if (first.kind === "word" && first.text.toUpperCase() === "SET") {
      // SET [SESSION | LOCAL] <name> [= | TO] ...
      let idx = 1;
      const scope = statement[idx];
      if (scope?.kind === "word" && (scope.text.toUpperCase() === "SESSION" || scope.text.toUpperCase() === "LOCAL")) {
        idx++;
      }
      const name = statement[idx];
      if (name !== undefined && (name.kind === "word" || name.kind === "quoted")) {
        if (TIMEOUT_VARIABLES.has(name.text.toLowerCase())) return true;
      }
    }
    if (
      first.kind === "word" &&
      first.text.toUpperCase() === "RESET" &&
      statement[1] !== undefined &&
      (statement[1].kind === "word" || statement[1].kind === "quoted")
    ) {
      const target = statement[1].text.toLowerCase();
      if (target === "all" || TIMEOUT_VARIABLES.has(target)) return true;
    }
    // `set_config('lock_timeout', ...)` in SELECT/PERFORM
    for (let i = 0; i < statement.length; i++) {
      const tok = statement[i]!;
      if (tok.kind === "word" && tok.text.toLowerCase() === "set_config") {
        // Conservative: re-assert if SQL text mentions any timeout variable alongside set_config.
        const lower = sql.toLowerCase();
        for (const v of TIMEOUT_VARIABLES) if (lower.includes(v)) return true;
      }
    }
    return false;
  };

  for (const token of tokens) {
    if (token.kind === "punct" && token.text === "(") depth++;
    else if (token.kind === "punct" && token.text === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && token.kind === "punct" && token.text === ";") {
      if (consider()) return true;
      statement = [];
      continue;
    }
    statement.push(token);
  }
  return consider();
}

const PG_SIGNAL_FN = /\b(pg_(?:cancel|terminate)_backend\s*\(\s*)(\d+)(\s*\))/gi;

/** Rewrites `pg_cancel_backend(syntheticPid)` / `pg_terminate_backend(syntheticPid)` in SQL. */
function rewriteBackendSignals(
  sql: string,
  registry: PgProxyRegistry | null,
): { readonly sql: string; readonly changed: boolean } {
  if (registry === null) return { sql, changed: false };
  let changed = false;
  const rewritten = sql.replace(PG_SIGNAL_FN, (full, prefix: string, num: string, suffix: string) => {
    const id = Number(num);
    if (id < PG_SYNTHETIC_PID_BASE) return full;
    const target = registry.lookup(id);
    if (target === undefined || target.serverPid === null) {
      // Replace unknown synthetic PID with -1 so PostgreSQL returns false cleanly instead of hitting an unrelated backend.
      changed = true;
      return `${prefix}-1${suffix}`;
    }
    changed = true;
    return `${prefix}${target.serverPid}${suffix}`;
  });
  return { sql: rewritten, changed };
}

/** Tracks expected responses for a Flush (`'H'`) extended-query batch that has no trailing Sync (`'S'`). */
type FlushExpectation = "parse" | "bind" | "close" | "describe-stmt" | "describe-portal" | "execute";

class FlushTracker {
  private readonly pending: FlushExpectation[];
  private index = 0;
  private describeSawParams = false;

  constructor(expectations: readonly FlushExpectation[]) {
    this.pending = [...expectations];
  }

  /** Feeds one non-async backend message; returns true once the flushed batch is complete. */
  push(type: number): boolean {
    if (type === PG_BACKEND.ERROR_RESPONSE) return true;
    if (this.index >= this.pending.length) return true;
    const current = this.pending[this.index]!;
    switch (current) {
      case "parse":
        if (type === PG_BACKEND.PARSE_COMPLETE) this.index++;
        break;
      case "bind":
        if (type === PG_BACKEND.BIND_COMPLETE) this.index++;
        break;
      case "close":
        if (type === PG_BACKEND.CLOSE_COMPLETE) this.index++;
        break;
      case "describe-stmt":
        if (!this.describeSawParams && type === PG_BACKEND.PARAMETER_DESCRIPTION) {
          this.describeSawParams = true;
        } else if (type === PG_BACKEND.ROW_DESCRIPTION || type === PG_BACKEND.NO_DATA) {
          this.describeSawParams = false;
          this.index++;
        }
        break;
      case "describe-portal":
        if (type === PG_BACKEND.ROW_DESCRIPTION || type === PG_BACKEND.NO_DATA) {
          this.index++;
        }
        break;
      case "execute":
        if (
          type === PG_BACKEND.COMMAND_COMPLETE ||
          type === PG_BACKEND.PORTAL_SUSPENDED ||
          type === PG_BACKEND.EMPTY_QUERY
        ) {
          this.index++;
        }
        break;
    }
    return this.index >= this.pending.length;
  }
}

interface BufferedExtMessage {
  readonly msg: PgMessage;
  readonly sql?: string;
  readonly statementName?: string;
  readonly portalName?: string;
  readonly closeTarget?: { readonly target: "S" | "P"; readonly name: string };
  readonly flushExpectation?: FlushExpectation;
}

interface Task {
  readonly kind: "query" | "extended-sync" | "extended-flush" | "terminate" | "unsupported";
  readonly gated: boolean;
  readonly raw: Buffer;
  readonly sql: string | undefined;
  readonly reassert: boolean;
  readonly flushTracker: FlushTracker | null;
  readonly unsupportedMessage?: string;
  state: "queued" | "sent" | "done" | "failed";
  handle: StatementHandle | null;
  finish(code?: string): void;
  errorCode: string | undefined;
  copyIn: boolean;
  reasserting: boolean;
  heldReady: Buffer | null;
}

type Lifecycle =
  | { readonly phase: "handshake" }
  | { readonly phase: "commands" }
  | { readonly phase: "closed" };

export interface PgProxyRegistry {
  lookup(syntheticPid: number): PgRelayConnection | undefined;
  remove(connection: PgRelayConnection): void;
}

/** One client connection relaying to one upstream PostgreSQL backend. */
export class PgRelayConnection {
  readonly id: number;
  readonly secretKey: number;
  private readonly client: net.Socket;
  private readonly upstreamTarget: PostgresUpstream;
  private readonly password: () => string;
  private readonly binding: PgProxyBinding | null;
  private readonly registry: PgProxyRegistry | null;
  private upstream: net.Socket | null = null;
  private lifecycle: Lifecycle = { phase: "handshake" };
  private gated: GatedConnection | null = null;
  private probe: ScopedPgLockProbe | null = null;
  private realPid: number | null = null;
  private realSecret: number | null = null;
  private readonly statements = new Map<string, string>();
  private readonly portals = new Map<string, string>();
  private extendedBuffer: BufferedExtMessage[] = [];
  private readonly queue: Task[] = [];
  private inFlight: Task | null = null;
  private closing = false;

  constructor(options: {
    readonly id: number;
    readonly client: net.Socket;
    readonly upstream: PostgresUpstream;
    readonly password: () => string;
    readonly binding: PgProxyBinding | null;
    readonly registry: PgProxyRegistry | null;
  }) {
    this.id = options.id;
    this.secretKey = syntheticSecretFor(options.id);
    this.client = options.client;
    this.upstreamTarget = options.upstream;
    this.password = options.password;
    this.binding = options.binding;
    this.registry = options.registry;
    this.client.setNoDelay(true);
    this.client.on("close", () => this.destroy());
    this.client.on("error", () => this.destroy());
  }

  get serverPid(): number | null {
    return this.realPid;
  }

  get serverSecretKey(): number | null {
    return this.realSecret;
  }

  /** Runs startup + SCRAM auth on client leg and upstream login, then relays commands. */
  async open(): Promise<void> {
    const clientQueue = new ClientHandshakeQueue(this.client);
    let startup: Extract<PgStartupFrame, { readonly kind: "startup" }>;
    try {
      for (;;) {
        const frame = await clientQueue.nextStartup();
        if (frame.kind === "ssl-request" || frame.kind === "gssenc-request") {
          this.client.write(Buffer.from("N", "ascii"));
          continue;
        }
        if (frame.kind === "cancel-request") {
          await this.forwardCancelRequest(frame.pid, frame.secretKey);
          this.destroy();
          return;
        }
        startup = frame;
        break;
      }
    } catch {
      this.destroy();
      return;
    }

    // Track handshake I/O only for real sessions (not CancelRequests).
    let settleHandshake: () => void = () => {};
    if (this.binding !== null) {
      const handshake = new Promise<void>((resolve) => {
        settleHandshake = resolve;
      });
      try {
        this.probe = this.binding.probe;
        this.gated = this.binding.gates.connection({
          serverId: () => (this.realPid === null ? undefined : String(this.realPid)),
          probe: this.probe,
        });
        this.binding.gates.track("connect " + this.gated.name, handshake);
      } catch {
        settleHandshake();
        this.destroy();
        return;
      }
    }

    try {
      const user = startup.params["user"] ?? "";
      if (user.length === 0) {
        this.rejectClient(
          buildErrorResponse({
            severity: "FATAL",
            sqlState: PG_SQLSTATE.INVALID_AUTHORIZATION,
            message: "no PostgreSQL user name specified in startup packet",
          }),
        );
        return;
      }

      // Authenticate client via SCRAM-SHA-256 against the proxy's secret.
      const expectedPassword = this.password();
      let serverFinalMsg: Buffer | null = null;
      if (expectedPassword.length > 0) {
        const challenge = scramChallengeFor(this.id);
        const started = startServerSasl(expectedPassword, challenge);
        let sasl = started.state;
        this.client.write(started.prompt);
        while (sasl.phase === "await-initial" || sasl.phase === "await-final") {
          const msg = await clientQueue.nextMessage();
          const step = stepServerSasl(sasl, msg);
          sasl = step.state;
          if (step.reply !== null) this.client.write(step.reply);
        }
        if (sasl.phase === "failed") {
          this.rejectClient(
            buildErrorResponse({
              severity: "FATAL",
              sqlState: PG_SQLSTATE.INVALID_PASSWORD,
              message: `password authentication failed for user "${user}"`,
            }),
          );
          return;
        }
        serverFinalMsg = sasl.serverFinal;
      }

      // Connect upstream and authenticate.
      const upstream =
        this.upstreamTarget.socketPath !== undefined
          ? net.connect({ path: this.upstreamTarget.socketPath })
          : net.connect({ host: this.upstreamTarget.host, port: this.upstreamTarget.port });
      upstream.setNoDelay(true);
      this.upstream = upstream;
      upstream.on("close", () => this.destroy());
      upstream.on("error", () => this.destroy());
      const upstreamQueue = new UpstreamMessageQueue(upstream);

      await new Promise<void>((resolve, reject) => {
        upstream.once("connect", () => resolve());
        upstream.once("error", reject);
      });

      upstream.write(encodeStartupMessage(startup.params));

      let auth = startUpstreamAuth(user, this.upstreamTarget.password ?? "");
      while (auth.phase === "authenticating") {
        const msg = await upstreamQueue.next();
        if (msg.type === PG_BACKEND.NOTICE_RESPONSE || msg.type === PG_BACKEND.PARAMETER_STATUS) continue;
        const step = stepUpstreamAuth(auth, msg);
        auth = step.state;
        if (step.reply !== null) upstream.write(step.reply);
      }
      if (auth.phase === "failed") {
        this.rejectClient(
          buildErrorResponse({
            severity: auth.severity,
            sqlState: auth.sqlState || PG_SQLSTATE.INVALID_AUTHORIZATION,
            message: auth.message,
          }),
        );
        return;
      }

      const paramMessages: Buffer[] = [];
      let readyMsg: Buffer | null = null;
      for (;;) {
        const msg = await upstreamQueue.next();
        if (msg.type === PG_BACKEND.PARAMETER_STATUS) {
          paramMessages.push(msg.raw);
        } else if (msg.type === PG_BACKEND.BACKEND_KEY_DATA) {
          const key = parseBackendKeyData(msg.body);
          this.realPid = key.pid;
          this.realSecret = key.secretKey;
        } else if (msg.type === PG_BACKEND.READY_FOR_QUERY) {
          readyMsg = msg.raw;
          break;
        } else if (msg.type === PG_BACKEND.ERROR_RESPONSE) {
          this.rejectClient(msg.raw);
          return;
        }
      }

      // Always ensure session lock_timeout and statement_timeout are 0 on upstream (covers both
      // external Postgres servers with non-zero defaults and client startup `options`).
      if (this.binding !== null) {
        upstream.write(encodeQuery(REASSERT_TIMEOUTS_SQL));
        for (;;) {
          const msg = await upstreamQueue.next();
          if (msg.type === PG_BACKEND.READY_FOR_QUERY) break;
        }
      }

      if (this.realPid !== null && this.probe !== null) {
        await this.probe.track(String(this.realPid));
      }
      if (this.closing || this.lifecycle.phase !== "handshake") return;

      // Finish client-side handshake.
      const handshakeReply: Buffer[] = [];
      if (serverFinalMsg !== null) handshakeReply.push(serverFinalMsg);
      handshakeReply.push(buildAuthOk());
      handshakeReply.push(...paramMessages);
      handshakeReply.push(buildBackendKeyData(this.id, this.secretKey));
      handshakeReply.push(readyMsg ?? buildReadyForQuery("I"));
      this.client.write(Buffer.concat(handshakeReply));

      this.lifecycle = { phase: "commands" };
      upstreamQueue.attach(
        (msg) => this.onUpstreamMessage(msg),
        () => this.client.cork(),
        () => this.client.uncork(),
      );
      clientQueue.attach((msg) => this.onClientMessage(msg));
    } catch {
      this.destroy();
    } finally {
      settleHandshake();
    }
  }

  destroy(): void {
    if (this.lifecycle.phase === "closed") return;
    this.lifecycle = { phase: "closed" };
    this.closing = true;
    this.registry?.remove(this);
    if (this.gated !== null) {
      this.gated.close(new Error(CONNECTION_CLOSING));
      if (this.realPid !== null) this.probe?.untrack(String(this.realPid));
    }
    this.extendedBuffer = [];
    for (const task of this.queue.splice(0)) task.state = "failed";
    const inFlight = this.inFlight;
    this.inFlight = null;
    if (inFlight !== null && inFlight.state === "sent") {
      inFlight.state = "done";
      inFlight.finish("PROTOCOL_CONNECTION_LOST");
    }
    this.client.destroy();
    this.upstream?.destroy();
  }

  private async forwardCancelRequest(syntheticPid: number, secretKey: number): Promise<void> {
    const target = this.registry?.lookup(syntheticPid);
    if (target === undefined || target.serverPid === null || target.serverSecretKey === null) return;
    if (target.secretKey !== secretKey) return;
    const realPid = target.serverPid;
    const realSecret = target.serverSecretKey;
    const upstream =
      this.upstreamTarget.socketPath !== undefined
        ? net.connect({ path: this.upstreamTarget.socketPath })
        : net.connect({ host: this.upstreamTarget.host, port: this.upstreamTarget.port });
    await new Promise<void>((resolve) => {
      upstream.once("error", () => resolve());
      upstream.once("close", () => resolve());
      upstream.once("connect", () => {
        upstream.end(encodeCancelRequest(realPid, realSecret), () => resolve());
      });
    });
  }

  // --- commands -------------------------------------------------------------------------------

  private onClientMessage(msg: PgMessage): void {
    if (this.lifecycle.phase !== "commands" || this.closing) return;

    // COPY IN stream data goes straight through to the active upstream COPY command.
    if (
      msg.type === PG_FRONTEND.COPY_DATA ||
      msg.type === PG_FRONTEND.COPY_DONE ||
      msg.type === PG_FRONTEND.COPY_FAIL
    ) {
      if (this.inFlight !== null && this.inFlight.copyIn) {
        this.upstream?.write(msg.raw);
        if (msg.type === PG_FRONTEND.COPY_DONE || msg.type === PG_FRONTEND.COPY_FAIL) {
          this.inFlight.copyIn = false;
        }
      }
      return;
    }

    if (msg.type === PG_FRONTEND.TERMINATE) {
      this.enqueueTask({
        kind: "terminate",
        gated: false,
        raw: msg.raw,
        sql: undefined,
        reassert: false,
        flushTracker: null,
        state: "queued",
        handle: null,
        finish: () => {},
        errorCode: undefined,
        copyIn: false,
        reasserting: false,
        heldReady: null,
      });
      return;
    }

    if (msg.type === PG_FRONTEND.QUERY) {
      let sql: string;
      try {
        sql = parseQueryMessage(msg.body);
      } catch {
        this.destroy();
        return;
      }
      const rewritten = this.binding === null ? { sql, changed: false } : rewriteBackendSignals(sql, this.registry);
      const raw = rewritten.changed ? encodeQuery(rewritten.sql) : msg.raw;
      this.enqueueTask({
        kind: "query",
        gated: true,
        raw,
        sql,
        reassert: this.binding !== null && assignsPgTimeout(sql),
        flushTracker: null,
        state: "queued",
        handle: null,
        finish: () => {},
        errorCode: undefined,
        copyIn: false,
        reasserting: false,
        heldReady: null,
      });
      return;
    }

    if (
      msg.type === PG_FRONTEND.PARSE ||
      msg.type === PG_FRONTEND.BIND ||
      msg.type === PG_FRONTEND.DESCRIBE ||
      msg.type === PG_FRONTEND.EXECUTE ||
      msg.type === PG_FRONTEND.CLOSE ||
      msg.type === PG_FRONTEND.FLUSH ||
      msg.type === PG_FRONTEND.SYNC
    ) {
      this.handleExtendedMessage(msg);
      return;
    }

    if (msg.type === PG_FRONTEND.FUNCTION_CALL) {
      this.enqueueTask({
        kind: "unsupported",
        gated: false,
        raw: msg.raw,
        sql: undefined,
        reassert: false,
        flushTracker: null,
        unsupportedMessage: "Postgres proxy: fast-path FunctionCall is not supported",
        state: "queued",
        handle: null,
        finish: () => {},
        errorCode: undefined,
        copyIn: false,
        reasserting: false,
        heldReady: null,
      });
      return;
    }

    this.destroy();
  }

  private handleExtendedMessage(msg: PgMessage): void {
    try {
      switch (msg.type) {
        case PG_FRONTEND.PARSE: {
          const parsed = parseParseMessage(msg.body);
          this.statements.set(parsed.statement, parsed.sql);
          this.extendedBuffer.push({
            msg,
            sql: parsed.sql,
            statementName: parsed.statement,
            flushExpectation: "parse",
          });
          return;
        }
        case PG_FRONTEND.BIND: {
          const bound = parseBindMessage(msg.body);
          const sql = this.statements.get(bound.statement);
          if (sql !== undefined) this.portals.set(bound.portal, sql);
          this.extendedBuffer.push({
            msg,
            sql,
            portalName: bound.portal,
            statementName: bound.statement,
            flushExpectation: "bind",
          });
          return;
        }
        case PG_FRONTEND.DESCRIBE: {
          const desc = parseTargetMessage(msg.body);
          this.extendedBuffer.push({
            msg,
            flushExpectation: desc.target === "S" ? "describe-stmt" : "describe-portal",
          });
          return;
        }
        case PG_FRONTEND.EXECUTE: {
          const exec = parseExecuteMessage(msg.body);
          const sql = this.portals.get(exec.portal);
          this.extendedBuffer.push({
            msg,
            sql,
            portalName: exec.portal,
            flushExpectation: "execute",
          });
          return;
        }
        case PG_FRONTEND.CLOSE: {
          const closed = parseTargetMessage(msg.body);
          if (closed.target === "S") this.statements.delete(closed.name);
          else this.portals.delete(closed.name);
          this.extendedBuffer.push({
            msg,
            closeTarget: closed,
            flushExpectation: "close",
          });
          return;
        }
        case PG_FRONTEND.SYNC: {
          const batch = this.extendedBuffer;
          this.extendedBuffer = [];
          const raw = Buffer.concat([...batch.map((entry) => entry.msg.raw), msg.raw]);
          const executed = batch.filter((entry) => entry.msg.type === PG_FRONTEND.EXECUTE);
          const gated = executed.length > 0;
          const sqls = executed.map((entry) => entry.sql).filter((s): s is string => s !== undefined);
          const sql = sqls.length > 0 ? sqls.join("; ") : undefined;
          const reassert = this.binding !== null && sqls.some((s) => assignsPgTimeout(s));
          this.enqueueTask({
            kind: "extended-sync",
            gated,
            raw,
            sql,
            reassert,
            flushTracker: null,
            state: "queued",
            handle: null,
            finish: () => {},
            errorCode: undefined,
            copyIn: false,
            reasserting: false,
            heldReady: null,
          });
          return;
        }
        case PG_FRONTEND.FLUSH: {
          const batch = this.extendedBuffer;
          this.extendedBuffer = [];
          const raw = Buffer.concat([...batch.map((entry) => entry.msg.raw), msg.raw]);
          const executed = batch.filter((entry) => entry.msg.type === PG_FRONTEND.EXECUTE);
          const gated = executed.length > 0;
          const sqls = executed.map((entry) => entry.sql).filter((s): s is string => s !== undefined);
          const sql = sqls.length > 0 ? sqls.join("; ") : undefined;
          const expectations = batch
            .map((entry) => entry.flushExpectation)
            .filter((e): e is FlushExpectation => e !== undefined);
          this.enqueueTask({
            kind: "extended-flush",
            gated,
            raw,
            sql,
            reassert: false,
            flushTracker: new FlushTracker(expectations),
            state: "queued",
            handle: null,
            finish: () => {},
            errorCode: undefined,
            copyIn: false,
            reasserting: false,
            heldReady: null,
          });
          return;
        }
      }
    } catch {
      this.destroy();
    }
  }

  private enqueueTask(task: Task): void {
    if (this.gated !== null) this.submitGated(task);
    else this.submitDirect(task);
  }

  private submitGated(task: Task): void {
    let handle: StatementHandle | undefined;
    let finished = false;
    let finishedCode: string | undefined;
    task.finish = (code?: string) => {
      if (handle === undefined) {
        finished = true;
        finishedCode = code;
      } else {
        handle.done(code);
      }
    };
    let submitted: StatementHandle;
    try {
      submitted = this.gated!.submit({
        sql: task.sql,
        gated: task.gated,
        send: () => this.sendTask(task),
        fail: () => this.failTask(task),
      });
    } catch {
      this.destroy();
      return;
    }
    handle = submitted;
    task.handle = submitted;
    if (finished) submitted.done(finishedCode);
  }

  private submitDirect(task: Task): void {
    this.queue.push(task);
    this.pump();
  }

  private pump(): void {
    if (this.gated !== null || this.inFlight !== null || this.closing) return;
    const task = this.queue.shift();
    if (task !== undefined) this.sendTask(task);
  }

  private sendTask(task: Task): void {
    const upstream = this.upstream;
    if (this.lifecycle.phase !== "commands" || this.closing || upstream === null) {
      this.failTask(task);
      return;
    }
    this.inFlight = task;
    task.state = "sent";
    if (task.kind === "terminate") {
      this.closing = true;
      this.client.end();
      upstream.end(encodeTerminate());
      this.finishTask(task);
      return;
    }
    if (task.kind === "unsupported") {
      this.client.write(
        buildErrorResponse({
          sqlState: PG_SQLSTATE.FEATURE_NOT_SUPPORTED,
          message: task.unsupportedMessage ?? "Postgres proxy: unsupported command",
        }),
      );
      this.client.write(buildReadyForQuery("I"));
      this.finishTask(task, PG_SQLSTATE.FEATURE_NOT_SUPPORTED);
      return;
    }
    if (task.kind === "extended-flush" && task.flushTracker !== null && task.raw.length === 5) {
      // Bare Flush with no preceding messages expects no backend replies.
      upstream.write(task.raw);
      this.finishTask(task);
      return;
    }
    upstream.write(task.raw);
  }

  private finishTask(task: Task, code?: string): void {
    if (task.state === "done" || task.state === "failed") return;
    task.state = "done";
    if (this.inFlight === task) this.inFlight = null;
    task.finish(code);
    if (this.gated === null) this.pump();
  }

  private failTask(task: Task): void {
    if (task.state === "done" || task.state === "failed") return;
    task.state = "failed";
    if (this.inFlight === task) this.inFlight = null;
  }

  // --- responses ------------------------------------------------------------------------------

  private onUpstreamMessage(msg: PgMessage): void {
    if (this.lifecycle.phase !== "commands" || this.closing) return;

    // Asynchronous backend messages can arrive at any time, even between commands.
    if (
      msg.type === PG_BACKEND.NOTICE_RESPONSE ||
      msg.type === PG_BACKEND.NOTIFICATION_RESPONSE ||
      msg.type === PG_BACKEND.PARAMETER_STATUS
    ) {
      if (this.inFlight?.reasserting !== true) this.client.write(msg.raw);
      return;
    }

    const task = this.inFlight;
    if (task === null) {
      // Fatal backend shutdown notice when idle: forward to client and close.
      if (msg.type === PG_BACKEND.ERROR_RESPONSE) this.client.write(msg.raw);
      this.destroy();
      return;
    }

    // Swallowing responses from our injected `SET lock_timeout = 0; SET statement_timeout = 0`.
    if (task.reasserting) {
      if (msg.type === PG_BACKEND.READY_FOR_QUERY) {
        task.reasserting = false;
        const held = task.heldReady;
        task.heldReady = null;
        if (held !== null) this.client.write(held);
        this.finishTask(task, task.errorCode);
      }
      return;
    }

    if (msg.type === PG_BACKEND.COPY_IN_RESPONSE) {
      task.copyIn = true;
      this.client.write(msg.raw);
      return;
    }

    let out = msg.raw;
    if (msg.type === PG_BACKEND.ERROR_RESPONSE) {
      const err = parseErrorFields(msg.body);
      task.errorCode = err.sqlState || "ERROR";
      if (task.handle !== null && task.handle.timedOut() && err.sqlState === PG_SQLSTATE.QUERY_CANCELED) {
        out = rewriteErrorResponse(msg.body, {
          sqlState: PG_SQLSTATE.LOCK_NOT_AVAILABLE,
          message: LOCK_TIMEOUT_MESSAGE,
        });
        task.errorCode = PG_SQLSTATE.LOCK_NOT_AVAILABLE;
      }
    }

    if (task.kind === "extended-flush" && task.flushTracker !== null) {
      this.client.write(out);
      if (task.flushTracker.push(msg.type)) {
        this.finishTask(task, task.errorCode);
      }
      return;
    }

    if (msg.type === PG_BACKEND.READY_FOR_QUERY) {
      let txStatus: "I" | "T" | "E" = "I";
      try {
        txStatus = parseReadyForQuery(msg.body);
      } catch {
        // Keep default if malformed.
      }
      if (task.reassert && txStatus !== "E") {
        // Hold client's ReadyForQuery until our injected timeout reset finishes upstream.
        task.reasserting = true;
        task.heldReady = out;
        this.upstream?.write(encodeQuery(REASSERT_TIMEOUTS_SQL));
        return;
      }
      this.client.write(out);
      this.finishTask(task, task.errorCode);
      return;
    }

    this.client.write(out);
  }

  private rejectClient(errorPacket: Buffer): void {
    this.closing = true;
    this.client.end(errorPacket);
    this.upstream?.end();
  }
}

/** A loopback TCP listener; one per trial (gated) and one for admin work (ungated). */
export class PostgresProxyListener implements PgProxyRegistry {
  private readonly options: PgProxyListenerOptions;
  private readonly server: net.Server;
  private readonly live = new Map<number, PgRelayConnection>();
  private trial: PgProxyBinding | null = null;
  private nextIndex = 0;
  private portValue: number | null = null;

  constructor(options: PgProxyListenerOptions) {
    this.options = options;
    this.server = net.createServer({ allowHalfOpen: false }, (socket) => this.accept(socket));
    this.server.on("error", () => {});
  }

  listen(): Promise<number> {
    return new Promise<number>((resolve, reject) => {
      const failed = (error: Error): void => reject(error);
      this.server.once("error", failed);
      this.server.listen(0, "127.0.0.1", () => {
        this.server.off("error", failed);
        const address = this.server.address();
        if (address === null || typeof address === "string") {
          reject(new Error("PostgresProxy: the listener has no port"));
          return;
        }
        this.portValue = address.port;
        resolve(address.port);
      });
    });
  }

  get port(): number {
    if (this.portValue === null) throw new Error("PostgresProxy: call listen() first");
    return this.portValue;
  }

  beginTrial(binding: PgProxyBinding): void {
    if (!this.options.gated) throw new Error("PostgresProxy: the admin listener has no trial");
    this.trial = binding;
    this.nextIndex = 0;
  }

  /**
   * Refuses new connections and closes the trial's live ones, returning the upstream backend PIDs
   * it closed so the host can terminate and wait until they are gone.
   */
  endTrial(): readonly number[] {
    this.trial = null;
    this.nextIndex = 0;
    const pids: number[] = [];
    for (const connection of [...this.live.values()]) {
      const pid = connection.serverPid;
      if (pid !== null) pids.push(pid);
      connection.destroy();
    }
    this.live.clear();
    return pids;
  }

  async close(): Promise<void> {
    this.endTrial();
    if (this.portValue === null) return;
    this.portValue = null;
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  lookup(syntheticPid: number): PgRelayConnection | undefined {
    return this.live.get(syntheticPid);
  }

  remove(connection: PgRelayConnection): void {
    if (this.live.get(connection.id) === connection) this.live.delete(connection.id);
  }

  private accept(socket: net.Socket): void {
    if (this.options.gated && this.trial === null) {
      socket.destroy();
      return;
    }
    let upstream: PostgresUpstream;
    try {
      upstream = this.options.upstream();
    } catch {
      socket.destroy();
      return;
    }
    const id = PG_SYNTHETIC_PID_BASE + ++this.nextIndex;
    const connection = new PgRelayConnection({
      id,
      client: socket,
      upstream,
      password: () => this.options.password(),
      binding: this.options.gated ? this.trial : null,
      registry: this,
    });
    this.live.set(id, connection);
    void connection.open();
  }
}

// --- Socket queues for handshake → command handoff ---------------------------------------------

class ClientHandshakeQueue {
  private readonly socket: net.Socket;
  private readonly startupParser = new PgStartupReader();
  private readonly msgParser = new PgMessageReader();
  private readonly startups: PgStartupFrame[] = [];
  private readonly messages: PgMessage[] = [];
  private startupWaiter: {
    readonly resolve: (frame: PgStartupFrame) => void;
    readonly reject: (error: Error) => void;
  } | null = null;
  private msgWaiter: {
    readonly resolve: (msg: PgMessage) => void;
    readonly reject: (error: Error) => void;
  } | null = null;
  private listener: ((msg: PgMessage) => void) | null = null;
  private startupDone = false;
  private error: Error | null = null;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on("data", (chunk) => this.feed(chunk));
    socket.on("error", (err) => this.fail(err));
    socket.on("close", () => this.fail(new Error(CONNECTION_CLOSING)));
  }

  nextStartup(): Promise<PgStartupFrame> {
    const frame = this.startups.shift();
    if (frame !== undefined) return Promise.resolve(frame);
    if (this.error !== null) return Promise.reject(this.error);
    return new Promise<PgStartupFrame>((resolve, reject) => {
      this.startupWaiter = { resolve, reject };
    });
  }

  nextMessage(): Promise<PgMessage> {
    const msg = this.messages.shift();
    if (msg !== undefined) return Promise.resolve(msg);
    if (this.error !== null) return Promise.reject(this.error);
    return new Promise<PgMessage>((resolve, reject) => {
      this.msgWaiter = { resolve, reject };
    });
  }

  attach(listener: (msg: PgMessage) => void): void {
    this.listener = listener;
    while (this.messages.length > 0) {
      const msg = this.messages.shift()!;
      listener(msg);
    }
  }

  private feed(chunk: Buffer): void {
    try {
      if (!this.startupDone) {
        const frames = this.startupParser.push(chunk);
        for (const frame of frames) {
          if (frame.kind === "startup" || frame.kind === "cancel-request") {
            this.startupDone = true;
          }
          const waiter = this.startupWaiter;
          if (waiter !== null) {
            this.startupWaiter = null;
            waiter.resolve(frame);
          } else {
            this.startups.push(frame);
          }
        }
        if (this.startupDone) {
          const rest = this.startupParser.drainRemainder();
          if (rest.length > 0) this.pushRegular(rest);
        }
        return;
      }
      this.pushRegular(chunk);
    } catch (err) {
      this.socket.destroy();
      this.fail(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private pushRegular(chunk: Buffer): void {
    const parsed = this.msgParser.push(chunk);
    for (const msg of parsed) {
      if (this.listener !== null) {
        this.listener(msg);
        continue;
      }
      const waiter = this.msgWaiter;
      if (waiter !== null) {
        this.msgWaiter = null;
        waiter.resolve(msg);
      } else {
        this.messages.push(msg);
      }
    }
  }

  private fail(err: Error): void {
    if (this.error === null) this.error = err;
    const sw = this.startupWaiter;
    this.startupWaiter = null;
    sw?.reject(this.error);
    const mw = this.msgWaiter;
    this.msgWaiter = null;
    mw?.reject(this.error);
  }
}

class UpstreamMessageQueue {
  private readonly socket: net.Socket;
  private readonly parser = new PgMessageReader();
  private readonly queue: PgMessage[] = [];
  private waiter: {
    readonly resolve: (msg: PgMessage) => void;
    readonly reject: (error: Error) => void;
  } | null = null;
  private listener: ((msg: PgMessage) => void) | null = null;
  private beforeBatch: (() => void) | null = null;
  private afterBatch: (() => void) | null = null;
  private error: Error | null = null;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on("data", (chunk) => this.feed(chunk));
    socket.on("error", (err) => this.fail(err));
    socket.on("close", () => this.fail(new Error(CONNECTION_CLOSING)));
  }

  next(): Promise<PgMessage> {
    const msg = this.queue.shift();
    if (msg !== undefined) return Promise.resolve(msg);
    if (this.error !== null) return Promise.reject(this.error);
    return new Promise<PgMessage>((resolve, reject) => {
      this.waiter = { resolve, reject };
    });
  }

  attach(listener: (msg: PgMessage) => void, beforeBatch?: () => void, afterBatch?: () => void): void {
    this.listener = listener;
    this.beforeBatch = beforeBatch ?? null;
    this.afterBatch = afterBatch ?? null;
    if (this.queue.length > 0) {
      this.beforeBatch?.();
      try {
        while (this.queue.length > 0) {
          listener(this.queue.shift()!);
        }
      } finally {
        this.afterBatch?.();
      }
    }
  }

  private feed(chunk: Buffer): void {
    let parsed: PgMessage[];
    try {
      parsed = this.parser.push(chunk);
    } catch (err) {
      this.socket.destroy();
      this.fail(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    if (this.listener !== null) {
      if (parsed.length === 0) return;
      this.beforeBatch?.();
      try {
        for (const msg of parsed) this.listener(msg);
      } finally {
        this.afterBatch?.();
      }
      return;
    }
    for (const msg of parsed) {
      const waiter = this.waiter;
      if (waiter !== null) {
        this.waiter = null;
        waiter.resolve(msg);
      } else {
        this.queue.push(msg);
      }
    }
  }

  private fail(err: Error): void {
    if (this.error === null) this.error = err;
    const w = this.waiter;
    this.waiter = null;
    w?.reject(this.error);
  }
}

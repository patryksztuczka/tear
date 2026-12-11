/**
 * A minimal zero-dependency PostgreSQL v3 client over a Unix socket or TCP, for the proxy's
 * monitor and admin sessions. It speaks the Simple Query protocol only: connect, authenticate
 * (`trust`, `cleartext`, `md5`, or `SCRAM-SHA-256`), serialize one statement at a time, and return
 * rows as UTF-8 strings or nulls.
 */
import net from "node:net";
import {
  PG_BACKEND,
  PgMessageReader,
  PgProtocolError,
  encodeQuery,
  encodeStartupMessage,
  encodeTerminate,
  parseBackendKeyData,
  parseCommandComplete,
  parseDataRow,
  parseErrorFields,
  parseRowDescription,
  type PgMessage,
} from "./protocol.ts";
import { startUpstreamAuth, stepUpstreamAuth } from "./handshake.ts";

/** An error PostgreSQL answered with: its SQLSTATE, severity and message are preserved. */
export class PostgresServerError extends Error {
  override readonly name = "PostgresServerError";
  readonly sqlState: string;
  readonly severity: string;

  constructor(sqlState: string, message: string, severity = "ERROR") {
    super(message);
    this.sqlState = sqlState;
    this.severity = severity;
  }
}

export type PostgresConnectOptions = (
  | { readonly socketPath: string; readonly host?: undefined; readonly port?: undefined }
  | { readonly host: string; readonly port: number; readonly socketPath?: undefined }
) & {
  readonly user: string;
  readonly database?: string;
  readonly password?: string;
  readonly applicationName?: string;
};

export interface PostgresQueryResult {
  readonly columns: string[];
  /** Row values as UTF-8 text, or null for SQL NULL. */
  readonly rows: (string | null)[][];
  /** The last CommandComplete tag (e.g. `SELECT 1`, `UPDATE 2`, `COMMIT`). */
  readonly commandTag: string;
}

export interface PostgresClient {
  /** The backend process id (`pg_backend_pid()`), read from `BackendKeyData`. */
  readonly processId: number;
  /** The backend cancel secret key, read from `BackendKeyData`. */
  readonly secretKey: number;
  query(sql: string): Promise<PostgresQueryResult>;
  close(): Promise<void>;
}

/** Connects, authenticates, and returns a client whose queries are serialized. */
export async function connectPostgres(options: PostgresConnectOptions): Promise<PostgresClient> {
  const socket =
    options.socketPath !== undefined
      ? net.connect({ path: options.socketPath })
      : net.connect({ host: options.host, port: options.port });
  socket.setNoDelay(true);
  const reader = new MessageQueue(socket);
  try {
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", () => resolve());
      socket.once("error", reject);
    });

    const params: Record<string, string> = {
      user: options.user,
      database: options.database ?? options.user,
      client_encoding: "UTF8",
    };
    if (options.applicationName !== undefined) params["application_name"] = options.applicationName;
    socket.write(encodeStartupMessage(params));

    let auth = startUpstreamAuth(options.user, options.password ?? "");
    let processId = 0;
    let secretKey = 0;

    while (auth.phase === "authenticating") {
      const msg = await reader.next();
      if (msg.type === PG_BACKEND.NOTICE_RESPONSE || msg.type === PG_BACKEND.PARAMETER_STATUS) continue;
      const step = stepUpstreamAuth(auth, msg);
      auth = step.state;
      if (step.reply !== null) socket.write(step.reply);
    }
    if (auth.phase === "failed") {
      throw new PostgresServerError(auth.sqlState, auth.message, auth.severity);
    }

    for (;;) {
      const msg = await reader.next();
      if (msg.type === PG_BACKEND.BACKEND_KEY_DATA) {
        const key = parseBackendKeyData(msg.body);
        processId = key.pid;
        secretKey = key.secretKey;
      } else if (msg.type === PG_BACKEND.READY_FOR_QUERY) {
        break;
      } else if (msg.type === PG_BACKEND.ERROR_RESPONSE) {
        const err = parseErrorFields(msg.body);
        throw new PostgresServerError(err.sqlState, err.message, err.severity);
      }
      // ParameterStatus, NoticeResponse, NotificationResponse are ignored during startup.
    }

    return new Client(socket, reader, processId, secretKey);
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

class Client implements PostgresClient {
  readonly processId: number;
  readonly secretKey: number;
  private readonly socket: net.Socket;
  private readonly reader: MessageQueue;
  private chain: Promise<unknown> = Promise.resolve();
  private closed = false;

  constructor(socket: net.Socket, reader: MessageQueue, processId: number, secretKey: number) {
    this.socket = socket;
    this.reader = reader;
    this.processId = processId;
    this.secretKey = secretKey;
  }

  query(sql: string): Promise<PostgresQueryResult> {
    const run = this.chain.then(() => this.execute(sql));
    this.chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    this.reader.close(new Error("PostgresClient: closed"));
    await new Promise<void>((resolve) => {
      socketEnd(this.socket, encodeTerminate(), resolve);
    });
  }

  private async execute(sql: string): Promise<PostgresQueryResult> {
    if (this.closed) throw new Error("PostgresClient: the connection is closed");
    this.socket.write(encodeQuery(sql));

    let columns: string[] = [];
    let rows: (string | null)[][] = [];
    let commandTag = "";
    let serverError: PostgresServerError | null = null;

    for (;;) {
      const msg = await this.reader.next();
      switch (msg.type) {
        case PG_BACKEND.ROW_DESCRIPTION:
          columns = parseRowDescription(msg.body);
          rows = [];
          break;
        case PG_BACKEND.DATA_ROW:
          rows.push(parseDataRow(msg.body));
          break;
        case PG_BACKEND.COMMAND_COMPLETE:
          commandTag = parseCommandComplete(msg.body);
          break;
        case PG_BACKEND.EMPTY_QUERY:
          break;
        case PG_BACKEND.ERROR_RESPONSE: {
          const err = parseErrorFields(msg.body);
          serverError = new PostgresServerError(err.sqlState, err.message, err.severity);
          break;
        }
        case PG_BACKEND.READY_FOR_QUERY:
          if (serverError !== null) throw serverError;
          return { columns, rows, commandTag };
        case PG_BACKEND.NOTICE_RESPONSE:
        case PG_BACKEND.PARAMETER_STATUS:
        case PG_BACKEND.NOTIFICATION_RESPONSE:
          // Asynchronous backend notifications do not end the query.
          break;
        default:
          throw new PgProtocolError(`unexpected backend message 0x${msg.type.toString(16)} in simple query`);
      }
    }
  }
}

function socketEnd(socket: net.Socket, data: Buffer, done: () => void): void {
  if (socket.destroyed) {
    done();
    return;
  }
  let finished = false;
  const finish = (): void => {
    if (finished) return;
    finished = true;
    done();
  };
  socket.once("close", finish);
  socket.end(data, finish);
}

class MessageQueue {
  private readonly socket: net.Socket;
  private readonly parser = new PgMessageReader();
  private readonly queue: PgMessage[] = [];
  private waiter: { readonly resolve: (msg: PgMessage) => void; readonly reject: (error: Error) => void } | null = null;
  private error: Error | null = null;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on("data", (chunk) => this.feed(chunk));
    socket.on("error", (error) => this.close(error));
    socket.on("close", () => this.close(new Error("PostgresClient: the connection closed")));
  }

  next(): Promise<PgMessage> {
    const msg = this.queue.shift();
    if (msg !== undefined) return Promise.resolve(msg);
    if (this.error !== null) return Promise.reject(this.error);
    return new Promise<PgMessage>((resolve, reject) => {
      this.waiter = { resolve, reject };
    });
  }

  close(error: Error): void {
    if (this.error === null) this.error = error;
    const waiter = this.waiter;
    this.waiter = null;
    if (waiter !== null && this.error !== null) waiter.reject(this.error);
  }

  private feed(chunk: Buffer): void {
    let messages: PgMessage[];
    try {
      messages = this.parser.push(chunk);
    } catch (error) {
      this.socket.destroy();
      this.close(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    for (const msg of messages) {
      const waiter = this.waiter;
      if (waiter !== null) {
        this.waiter = null;
        waiter.resolve(msg);
      } else {
        this.queue.push(msg);
      }
    }
  }
}

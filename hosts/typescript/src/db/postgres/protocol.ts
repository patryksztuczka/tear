/**
 * PostgreSQL wire protocol v3 framing, message parsers and packet builders.
 *
 * The proxy relays almost every message verbatim, parsing only message boundaries, startup frames,
 * auth exchanges, Parse/Bind/Describe/Execute/Close metadata and ErrorResponse fields so any
 * PostgreSQL v3 client (`pg`, `postgres`, `@effect/sql-pg`, `drizzle-orm`, `libpq`/`psql`) works
 * unchanged.
 */

export class PgProtocolError extends Error {
  override readonly name = "PgProtocolError";
}

/** Startup protocol version 3.0 (`(3 << 16) | 0`). */
export const PG_PROTOCOL_V3 = 196_608;
/** SSLRequest startup code (`(1234 << 16) | 5679`). */
export const PG_SSL_REQUEST_CODE = 80_877_103;
/** GSSENCRequest startup code (`(1234 << 16) | 5680`). */
export const PG_GSSENC_REQUEST_CODE = 80_877_104;
/** CancelRequest startup code (`(1234 << 16) | 5678`). */
export const PG_CANCEL_REQUEST_CODE = 80_877_102;

/** Maximum frame length accepted from a client during startup (1 MiB). */
const MAX_STARTUP_LENGTH = 1_048_576;

/** Frontend (client → server) 1-byte message types after startup. */
export const PG_FRONTEND = {
  QUERY: 0x51, // 'Q'
  PARSE: 0x50, // 'P'
  BIND: 0x42, // 'B'
  DESCRIBE: 0x44, // 'D'
  EXECUTE: 0x45, // 'E'
  CLOSE: 0x43, // 'C'
  FLUSH: 0x48, // 'H'
  SYNC: 0x53, // 'S'
  PASSWORD: 0x70, // 'p' (PasswordMessage / SASLInitialResponse / SASLResponse)
  TERMINATE: 0x58, // 'X'
  COPY_DATA: 0x64, // 'd'
  COPY_DONE: 0x63, // 'c'
  COPY_FAIL: 0x66, // 'f'
  FUNCTION_CALL: 0x46, // 'F'
} as const;

/** Backend (server → client) 1-byte message types. */
export const PG_BACKEND = {
  AUTH: 0x52, // 'R'
  BACKEND_KEY_DATA: 0x4b, // 'K'
  BIND_COMPLETE: 0x32, // '2'
  CLOSE_COMPLETE: 0x33, // '3'
  COMMAND_COMPLETE: 0x43, // 'C'
  COPY_DATA: 0x64, // 'd'
  COPY_DONE: 0x63, // 'c'
  COPY_IN_RESPONSE: 0x47, // 'G'
  COPY_OUT_RESPONSE: 0x48, // 'H'
  COPY_BOTH_RESPONSE: 0x57, // 'W'
  DATA_ROW: 0x44, // 'D'
  EMPTY_QUERY: 0x49, // 'I'
  ERROR_RESPONSE: 0x45, // 'E'
  FUNCTION_CALL_RESPONSE: 0x56, // 'V'
  NO_DATA: 0x6e, // 'n'
  NOTICE_RESPONSE: 0x4e, // 'N'
  NOTIFICATION_RESPONSE: 0x41, // 'A'
  PARAMETER_DESCRIPTION: 0x74, // 't'
  PARAMETER_STATUS: 0x53, // 'S'
  PARSE_COMPLETE: 0x31, // '1'
  PORTAL_SUSPENDED: 0x73, // 's'
  READY_FOR_QUERY: 0x5a, // 'Z'
  ROW_DESCRIPTION: 0x54, // 'T'
} as const;

/** Authentication message subtypes (`'R'` body's leading int32). */
export const PG_AUTH = {
  OK: 0,
  CLEARTEXT: 3,
  MD5: 5,
  SASL: 10,
  SASL_CONTINUE: 11,
  SASL_FINAL: 12,
} as const;

/** PostgreSQL SQLSTATE codes relevant to the proxy and gates. */
export const PG_SQLSTATE = {
  INVALID_AUTHORIZATION: "28000",
  INVALID_PASSWORD: "28P01",
  UNIQUE_VIOLATION: "23505",
  IN_FAILED_SQL_TRANSACTION: "25P02",
  DEADLOCK_DETECTED: "40P01",
  LOCK_NOT_AVAILABLE: "55P03",
  QUERY_CANCELED: "57014",
  ADMIN_SHUTDOWN: "57P01",
  FEATURE_NOT_SUPPORTED: "0A000",
  PROTOCOL_VIOLATION: "08P01",
} as const;

/** One regular PostgreSQL v3 message (`[type:1][length:4][body:length-4]`). */
export interface PgMessage {
  readonly type: number;
  readonly body: Buffer;
  /** The full wire frame (`1 + length` bytes), ready to relay verbatim. */
  readonly raw: Buffer;
}

/** A decoded startup-phase client message (no 1-byte type tag). */
export type PgStartupFrame =
  | { readonly kind: "ssl-request"; readonly raw: Buffer }
  | { readonly kind: "gssenc-request"; readonly raw: Buffer }
  | { readonly kind: "cancel-request"; readonly pid: number; readonly secretKey: number; readonly raw: Buffer }
  | {
      readonly kind: "startup";
      readonly version: number;
      readonly params: Readonly<Record<string, string>>;
      readonly raw: Buffer;
    };

/**
 * Incremental reader for the startup phase before regular typed messages begin. Handles
 * `SSLRequest`, `GSSENCRequest`, `CancelRequest`, and `StartupMessage`, and preserves any
 * trailing bytes so regular message reading starts seamlessly at the exact boundary.
 */
export class PgStartupReader {
  private buffered: Buffer<ArrayBufferLike> = Buffer.alloc(0);

  push(chunk: Buffer): PgStartupFrame[] {
    if (chunk.length > 0) {
      this.buffered = this.buffered.length === 0 ? chunk : Buffer.concat([this.buffered, chunk]);
    }
    const frames: PgStartupFrame[] = [];
    while (this.buffered.length >= 4) {
      const length = this.buffered.readInt32BE(0);
      if (length < 8 || length > MAX_STARTUP_LENGTH) {
        throw new PgProtocolError(`invalid startup message length: ${length}`);
      }
      if (this.buffered.length < length) break;
      const raw = this.buffered.subarray(0, length);
      this.buffered = this.buffered.subarray(length);
      frames.push(parseStartupFrame(raw));
      if (frames[frames.length - 1]!.kind === "startup" || frames[frames.length - 1]!.kind === "cancel-request") {
        break;
      }
    }
    return frames;
  }

  /** Any bytes received after the StartupMessage (e.g. pipelined auth or queries). */
  drainRemainder(): Buffer {
    const rest = this.buffered;
    this.buffered = Buffer.alloc(0);
    return rest;
  }
}

export function parseStartupFrame(raw: Buffer): PgStartupFrame {
  if (raw.length < 8) throw new PgProtocolError("truncated startup frame");
  const code = raw.readInt32BE(4);
  if (code === PG_SSL_REQUEST_CODE) {
    if (raw.length !== 8) throw new PgProtocolError("invalid SSLRequest length");
    return { kind: "ssl-request", raw };
  }
  if (code === PG_GSSENC_REQUEST_CODE) {
    if (raw.length !== 8) throw new PgProtocolError("invalid GSSENCRequest length");
    return { kind: "gssenc-request", raw };
  }
  if (code === PG_CANCEL_REQUEST_CODE) {
    if (raw.length !== 16) throw new PgProtocolError("invalid CancelRequest length");
    return {
      kind: "cancel-request",
      pid: raw.readInt32BE(8),
      secretKey: raw.readInt32BE(12),
      raw,
    };
  }
  if (code !== PG_PROTOCOL_V3) {
    throw new PgProtocolError(`unsupported PostgreSQL protocol version: ${code}`);
  }
  const params: Record<string, string> = {};
  let offset = 8;
  while (offset < raw.length) {
    if (raw[offset] === 0) {
      offset++;
      break;
    }
    const key = readPgCString(raw, offset);
    offset = key.next;
    if (offset >= raw.length) throw new PgProtocolError("truncated startup parameter value");
    const value = readPgCString(raw, offset);
    offset = value.next;
    params[key.value] = value.value;
  }
  return { kind: "startup", version: code, params, raw };
}

/** Incremental reader for regular typed PostgreSQL v3 messages (`[type:1][len:4][body]`). */
export class PgMessageReader {
  private buffered: Buffer<ArrayBufferLike> = Buffer.alloc(0);

  push(chunk: Buffer): PgMessage[] {
    if (chunk.length > 0) {
      this.buffered = this.buffered.length === 0 ? chunk : Buffer.concat([this.buffered, chunk]);
    }
    const messages: PgMessage[] = [];
    while (this.buffered.length >= 5) {
      const type = this.buffered[0]!;
      const length = this.buffered.readInt32BE(1);
      if (length < 4) throw new PgProtocolError(`invalid PostgreSQL message length: ${length}`);
      const frameSize = 1 + length;
      if (this.buffered.length < frameSize) break;
      const raw = this.buffered.subarray(0, frameSize);
      const body = raw.subarray(5);
      this.buffered = this.buffered.subarray(frameSize);
      messages.push({ type, body, raw });
    }
    return messages;
  }
}

/** Reads a NUL-terminated UTF-8 string starting at `offset`. */
export function readPgCString(buf: Buffer, offset: number): { readonly value: string; readonly next: number } {
  const zero = buf.indexOf(0, offset);
  if (zero < 0) throw new PgProtocolError("unterminated C-string in PostgreSQL message");
  return { value: buf.toString("utf8", offset, zero), next: zero + 1 };
}

/** Encodes a regular typed PostgreSQL message (`[type:1][len:4][body]`). */
export function encodeMessage(type: number, body: Buffer = Buffer.alloc(0)): Buffer {
  const out = Buffer.allocUnsafe(5 + body.length);
  out[0] = type;
  out.writeInt32BE(4 + body.length, 1);
  if (body.length > 0) body.copy(out, 5);
  return out;
}

/** Encodes a v3 StartupMessage from key-value parameters. */
export function encodeStartupMessage(params: Readonly<Record<string, string>>): Buffer {
  const parts: Buffer[] = [];
  for (const [key, value] of Object.entries(params)) {
    parts.push(Buffer.from(key, "utf8"), Buffer.from([0]), Buffer.from(value, "utf8"), Buffer.from([0]));
  }
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  const out = Buffer.allocUnsafe(8 + body.length);
  out.writeInt32BE(8 + body.length, 0);
  out.writeInt32BE(PG_PROTOCOL_V3, 4);
  body.copy(out, 8);
  return out;
}

/** Encodes a 16-byte CancelRequest startup frame. */
export function encodeCancelRequest(pid: number, secretKey: number): Buffer {
  const out = Buffer.allocUnsafe(16);
  out.writeInt32BE(16, 0);
  out.writeInt32BE(PG_CANCEL_REQUEST_CODE, 4);
  out.writeInt32BE(pid, 8);
  out.writeInt32BE(secretKey, 12);
  return out;
}

export function encodeQuery(sql: string): Buffer {
  return encodeMessage(PG_FRONTEND.QUERY, Buffer.concat([Buffer.from(sql, "utf8"), Buffer.from([0])]));
}

export function encodeTerminate(): Buffer {
  return encodeMessage(PG_FRONTEND.TERMINATE);
}

export function encodePasswordMessage(payload: string | Buffer): Buffer {
  if (Buffer.isBuffer(payload)) return encodeMessage(PG_FRONTEND.PASSWORD, payload);
  return encodeMessage(PG_FRONTEND.PASSWORD, Buffer.concat([Buffer.from(payload, "utf8"), Buffer.from([0])]));
}

export function buildAuthOk(): Buffer {
  const body = Buffer.allocUnsafe(4);
  body.writeInt32BE(PG_AUTH.OK, 0);
  return encodeMessage(PG_BACKEND.AUTH, body);
}

export function buildAuthCleartext(): Buffer {
  const body = Buffer.allocUnsafe(4);
  body.writeInt32BE(PG_AUTH.CLEARTEXT, 0);
  return encodeMessage(PG_BACKEND.AUTH, body);
}

export function buildAuthMd5(salt: Buffer): Buffer {
  if (salt.length !== 4) throw new PgProtocolError("MD5 salt must be 4 bytes");
  const body = Buffer.allocUnsafe(8);
  body.writeInt32BE(PG_AUTH.MD5, 0);
  salt.copy(body, 4);
  return encodeMessage(PG_BACKEND.AUTH, body);
}

export function buildAuthSasl(mechanisms: readonly string[]): Buffer {
  const parts: Buffer[] = [Buffer.allocUnsafe(4)];
  parts[0]!.writeInt32BE(PG_AUTH.SASL, 0);
  for (const mech of mechanisms) {
    parts.push(Buffer.from(mech, "utf8"), Buffer.from([0]));
  }
  parts.push(Buffer.from([0]));
  return encodeMessage(PG_BACKEND.AUTH, Buffer.concat(parts));
}

export function buildAuthSaslContinue(data: string | Buffer): Buffer {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const body = Buffer.allocUnsafe(4 + payload.length);
  body.writeInt32BE(PG_AUTH.SASL_CONTINUE, 0);
  payload.copy(body, 4);
  return encodeMessage(PG_BACKEND.AUTH, body);
}

export function buildAuthSaslFinal(data: string | Buffer): Buffer {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data, "utf8");
  const body = Buffer.allocUnsafe(4 + payload.length);
  body.writeInt32BE(PG_AUTH.SASL_FINAL, 0);
  payload.copy(body, 4);
  return encodeMessage(PG_BACKEND.AUTH, body);
}

export function buildBackendKeyData(pid: number, secretKey: number): Buffer {
  const body = Buffer.allocUnsafe(8);
  body.writeInt32BE(pid, 0);
  body.writeInt32BE(secretKey, 4);
  return encodeMessage(PG_BACKEND.BACKEND_KEY_DATA, body);
}

export function parseBackendKeyData(body: Buffer): { readonly pid: number; readonly secretKey: number } {
  if (body.length !== 8) throw new PgProtocolError(`invalid BackendKeyData length: ${body.length}`);
  return { pid: body.readInt32BE(0), secretKey: body.readInt32BE(4) };
}

export function buildParameterStatus(name: string, value: string): Buffer {
  return encodeMessage(
    PG_BACKEND.PARAMETER_STATUS,
    Buffer.concat([Buffer.from(name, "utf8"), Buffer.from([0]), Buffer.from(value, "utf8"), Buffer.from([0])]),
  );
}

export function buildReadyForQuery(status: "I" | "T" | "E" = "I"): Buffer {
  return encodeMessage(PG_BACKEND.READY_FOR_QUERY, Buffer.from(status, "ascii"));
}

export function parseReadyForQuery(body: Buffer): "I" | "T" | "E" {
  if (body.length !== 1) throw new PgProtocolError(`invalid ReadyForQuery length: ${body.length}`);
  const ch = String.fromCharCode(body[0]!);
  if (ch !== "I" && ch !== "T" && ch !== "E") {
    throw new PgProtocolError(`invalid ReadyForQuery status: ${ch}`);
  }
  return ch;
}

export interface PgErrorFields {
  readonly severity: string;
  readonly sqlState: string;
  readonly message: string;
  readonly fields: ReadonlyMap<string, string>;
}

/** Parses an ErrorResponse or NoticeResponse body into its field map. */
export function parseErrorFields(body: Buffer): PgErrorFields {
  const fields = new Map<string, string>();
  let offset = 0;
  while (offset < body.length) {
    const code = body[offset]!;
    offset++;
    if (code === 0) break;
    const str = readPgCString(body, offset);
    offset = str.next;
    fields.set(String.fromCharCode(code), str.value);
  }
  return {
    severity: fields.get("V") ?? fields.get("S") ?? "ERROR",
    sqlState: fields.get("C") ?? "",
    message: fields.get("M") ?? "",
    fields,
  };
}

/** Builds a valid PostgreSQL ErrorResponse (`'E'`) wire message. */
export function buildErrorResponse(options: {
  readonly severity?: string;
  readonly sqlState: string;
  readonly message: string;
  readonly detail?: string;
}): Buffer {
  const severity = options.severity ?? "ERROR";
  const parts: Buffer[] = [
    Buffer.from([0x53]), // 'S'
    Buffer.from(severity, "utf8"),
    Buffer.from([0]),
    Buffer.from([0x56]), // 'V'
    Buffer.from(severity, "utf8"),
    Buffer.from([0]),
    Buffer.from([0x43]), // 'C'
    Buffer.from(options.sqlState, "utf8"),
    Buffer.from([0]),
    Buffer.from([0x4d]), // 'M'
    Buffer.from(options.message, "utf8"),
    Buffer.from([0]),
  ];
  if (options.detail !== undefined) {
    parts.push(Buffer.from([0x44]), Buffer.from(options.detail, "utf8"), Buffer.from([0]));
  }
  parts.push(Buffer.from([0]));
  return encodeMessage(PG_BACKEND.ERROR_RESPONSE, Buffer.concat(parts));
}

/** Rewrites an ErrorResponse's SQLSTATE and message, keeping severity and other diagnostic fields. */
export function rewriteErrorResponse(
  body: Buffer,
  replacement: { readonly sqlState: string; readonly message: string },
): Buffer {
  const parsed = parseErrorFields(body);
  const parts: Buffer[] = [];
  let wroteCode = false;
  let wroteMessage = false;
  for (const [key, value] of parsed.fields) {
    const nextValue = key === "C" ? replacement.sqlState : key === "M" ? replacement.message : value;
    if (key === "C") wroteCode = true;
    if (key === "M") wroteMessage = true;
    parts.push(Buffer.from(key, "ascii"), Buffer.from(nextValue, "utf8"), Buffer.from([0]));
  }
  if (!wroteCode) {
    parts.push(Buffer.from("C", "ascii"), Buffer.from(replacement.sqlState, "utf8"), Buffer.from([0]));
  }
  if (!wroteMessage) {
    parts.push(Buffer.from("M", "ascii"), Buffer.from(replacement.message, "utf8"), Buffer.from([0]));
  }
  parts.push(Buffer.from([0]));
  return encodeMessage(PG_BACKEND.ERROR_RESPONSE, Buffer.concat(parts));
}

/** Parses a Parse (`'P'`) message body: statement name and SQL query string. */
export function parseParseMessage(body: Buffer): { readonly statement: string; readonly sql: string } {
  const stmt = readPgCString(body, 0);
  const sql = readPgCString(body, stmt.next);
  return { statement: stmt.value, sql: sql.value };
}

/** Parses a Bind (`'B'`) message body: portal name and prepared statement name. */
export function parseBindMessage(body: Buffer): { readonly portal: string; readonly statement: string } {
  const portal = readPgCString(body, 0);
  const statement = readPgCString(body, portal.next);
  return { portal: portal.value, statement: statement.value };
}

/** Parses a Describe (`'D'`) or Close (`'C'`) message body. */
export function parseTargetMessage(body: Buffer): { readonly target: "S" | "P"; readonly name: string } {
  if (body.length < 2) throw new PgProtocolError("truncated Describe/Close message");
  const ch = String.fromCharCode(body[0]!);
  if (ch !== "S" && ch !== "P") throw new PgProtocolError(`invalid Describe/Close target: ${ch}`);
  const name = readPgCString(body, 1);
  return { target: ch, name: name.value };
}

/** Parses an Execute (`'E'`) message body: portal name and maxRows. */
export function parseExecuteMessage(body: Buffer): { readonly portal: string; readonly maxRows: number } {
  const portal = readPgCString(body, 0);
  if (portal.next + 4 > body.length) throw new PgProtocolError("truncated Execute message");
  const maxRows = body.readInt32BE(portal.next);
  return { portal: portal.value, maxRows };
}

/** Parses a Query (`'Q'`) message body. */
export function parseQueryMessage(body: Buffer): string {
  return readPgCString(body, 0).value;
}

/** Parses a RowDescription (`'T'`) body into column names. */
export function parseRowDescription(body: Buffer): string[] {
  if (body.length < 2) throw new PgProtocolError("truncated RowDescription");
  const count = body.readInt16BE(0);
  const columns: string[] = [];
  let offset = 2;
  for (let i = 0; i < count; i++) {
    const name = readPgCString(body, offset);
    columns.push(name.value);
    offset = name.next + 18; // tableOid(4) + attrNum(2) + typeOid(4) + typeSize(2) + typeMod(4) + format(2)
    if (offset > body.length) throw new PgProtocolError("truncated RowDescription field");
  }
  return columns;
}

/** Parses a text-format DataRow (`'D'`) body into UTF-8 strings or nulls. */
export function parseDataRow(body: Buffer): (string | null)[] {
  if (body.length < 2) throw new PgProtocolError("truncated DataRow");
  const count = body.readInt16BE(0);
  const values: (string | null)[] = [];
  let offset = 2;
  for (let i = 0; i < count; i++) {
    if (offset + 4 > body.length) throw new PgProtocolError("truncated DataRow length");
    const len = body.readInt32BE(offset);
    offset += 4;
    if (len < 0) {
      values.push(null);
    } else {
      if (offset + len > body.length) throw new PgProtocolError("truncated DataRow value");
      values.push(body.toString("utf8", offset, offset + len));
      offset += len;
    }
  }
  return values;
}

/** Parses a CommandComplete (`'C'`) tag. */
export function parseCommandComplete(body: Buffer): string {
  return readPgCString(body, 0).value;
}

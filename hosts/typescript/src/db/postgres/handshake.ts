/**
 * PostgreSQL authentication helpers for both legs of the proxy:
 *
 * - Client-facing server-side SCRAM-SHA-256 (plus cleartext/MD5 helpers), terminating auth at the
 *   proxy with a deterministic per-connection nonce and salt.
 * - Upstream client-side authentication (`trust`, `cleartext`, `md5`, and `SCRAM-SHA-256`), used
 *   both by the proxy's upstream leg and by `client.ts` (monitor and admin sessions).
 */
import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from "node:crypto";
import {
  PG_AUTH,
  PG_BACKEND,
  PG_FRONTEND,
  PgProtocolError,
  buildAuthSasl,
  buildAuthSaslContinue,
  buildAuthSaslFinal,
  encodeMessage,
  encodePasswordMessage,
  parseErrorFields,
  readPgCString,
  type PgMessage,
} from "./protocol.ts";

export const SCRAM_MECHANISM = "SCRAM-SHA-256";
const DEFAULT_SCRAM_ITERATIONS = 4096;

function hmacSha256(key: Buffer, data: string | Buffer): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function sha256(data: Buffer): Buffer {
  return createHash("sha256").update(data).digest();
}

function xorBuffers(a: Buffer, b: Buffer): Buffer {
  if (a.length !== b.length) throw new PgProtocolError("SCRAM buffer length mismatch");
  const out = Buffer.allocUnsafe(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}

function md5Hex(input: string | Buffer): string {
  return createHash("md5").update(input).digest("hex");
}

/** Computes PostgreSQL's `md5<hex(md5(hex(md5(password + user)) + salt))>` password response. */
export function computePgMd5Password(user: string, password: string, salt: Buffer): string {
  const inner = md5Hex(password + user);
  const outer = md5Hex(Buffer.concat([Buffer.from(inner, "utf8"), salt]));
  return "md5" + outer;
}

// --- Client-side (proxy → upstream, and monitor/admin client) -----------------------------------

export type UpstreamAuthState =
  | {
      readonly phase: "authenticating";
      readonly user: string;
      readonly password: string;
      readonly scram?: ScramClientContext;
    }
  | { readonly phase: "ok" }
  | { readonly phase: "failed"; readonly sqlState: string; readonly message: string; readonly severity: string };

interface ScramClientContext {
  readonly clientNonce: string;
  readonly clientFirstBare: string;
  readonly serverSignature?: Buffer;
}

export function startUpstreamAuth(user: string, password: string): UpstreamAuthState {
  return { phase: "authenticating", user, password };
}

/**
 * Advances upstream authentication on each backend `'R'` or `'E'` message. Returns the next state
 * and an optional wire reply to send upstream.
 */
export function stepUpstreamAuth(
  state: UpstreamAuthState,
  message: PgMessage,
): { readonly state: UpstreamAuthState; readonly reply: Buffer | null } {
  if (state.phase !== "authenticating") return { state, reply: null };
  if (message.type === PG_BACKEND.ERROR_RESPONSE) {
    const err = parseErrorFields(message.body);
    return {
      state: { phase: "failed", sqlState: err.sqlState, message: err.message, severity: err.severity },
      reply: null,
    };
  }
  if (message.type !== PG_BACKEND.AUTH) {
    throw new PgProtocolError(`expected Authentication ('R') during upstream login, got 0x${message.type.toString(16)}`);
  }
  if (message.body.length < 4) throw new PgProtocolError("truncated Authentication message");
  const authType = message.body.readInt32BE(0);
  switch (authType) {
    case PG_AUTH.OK:
      return { state: { phase: "ok" }, reply: null };
    case PG_AUTH.CLEARTEXT:
      return { state, reply: encodePasswordMessage(state.password) };
    case PG_AUTH.MD5: {
      if (message.body.length < 8) throw new PgProtocolError("truncated AuthenticationMD5Password");
      const salt = message.body.subarray(4, 8);
      return { state, reply: encodePasswordMessage(computePgMd5Password(state.user, state.password, salt)) };
    }
    case PG_AUTH.SASL: {
      const mechanisms = parseSaslMechanisms(message.body.subarray(4));
      if (!mechanisms.includes(SCRAM_MECHANISM)) {
        throw new PgProtocolError(`upstream SASL does not offer ${SCRAM_MECHANISM}: ${mechanisms.join(", ")}`);
      }
      const clientNonce = randomBytes(18).toString("base64");
      const clientFirstBare = `n=,r=${clientNonce}`;
      const clientFirst = `n,,${clientFirstBare}`;
      const payload = encodeSaslInitialResponse(SCRAM_MECHANISM, Buffer.from(clientFirst, "utf8"));
      return {
        state: { ...state, scram: { clientNonce, clientFirstBare } },
        reply: encodeMessage(PG_FRONTEND.PASSWORD, payload),
      };
    }
    case PG_AUTH.SASL_CONTINUE: {
      const ctx = state.scram;
      if (ctx === undefined) throw new PgProtocolError("unexpected AuthenticationSASLContinue");
      const serverFirst = message.body.subarray(4).toString("utf8");
      const attrs = parseScramAttributes(serverFirst);
      const serverNonce = attrs.get("r");
      const saltB64 = attrs.get("s");
      const iterStr = attrs.get("i");
      if (serverNonce === undefined || saltB64 === undefined || iterStr === undefined) {
        throw new PgProtocolError("malformed SCRAM server-first-message");
      }
      if (!serverNonce.startsWith(ctx.clientNonce)) {
        throw new PgProtocolError("SCRAM server nonce does not extend client nonce");
      }
      const iterations = Number(iterStr);
      if (!Number.isInteger(iterations) || iterations < 1) {
        throw new PgProtocolError(`invalid SCRAM iteration count: ${iterStr}`);
      }
      const salt = Buffer.from(saltB64, "base64");
      const saltedPassword = pbkdf2Sync(state.password, salt, iterations, 32, "sha256");
      const clientKey = hmacSha256(saltedPassword, "Client Key");
      const storedKey = sha256(clientKey);
      const clientFinalWithoutProof = `c=biws,r=${serverNonce}`;
      const authMessage = `${ctx.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`;
      const clientSignature = hmacSha256(storedKey, authMessage);
      const clientProof = xorBuffers(clientKey, clientSignature);
      const serverKey = hmacSha256(saltedPassword, "Server Key");
      const serverSignature = hmacSha256(serverKey, authMessage);
      const clientFinal = `${clientFinalWithoutProof},p=${clientProof.toString("base64")}`;
      return {
        state: { ...state, scram: { ...ctx, serverSignature } },
        reply: encodeMessage(PG_FRONTEND.PASSWORD, Buffer.from(clientFinal, "utf8")),
      };
    }
    case PG_AUTH.SASL_FINAL: {
      const ctx = state.scram;
      if (ctx?.serverSignature === undefined) throw new PgProtocolError("unexpected AuthenticationSASLFinal");
      const serverFinal = message.body.subarray(4).toString("utf8");
      const attrs = parseScramAttributes(serverFinal);
      const v = attrs.get("v");
      if (v === undefined) throw new PgProtocolError("missing server signature in SCRAM server-final-message");
      const got = Buffer.from(v, "base64");
      if (got.length !== ctx.serverSignature.length || !timingSafeEqual(got, ctx.serverSignature)) {
        throw new PgProtocolError("SCRAM server signature verification failed");
      }
      return { state, reply: null };
    }
    default:
      throw new PgProtocolError(`unsupported upstream PostgreSQL authentication type: ${authType}`);
  }
}

function parseSaslMechanisms(buf: Buffer): string[] {
  const mechanisms: string[] = [];
  let offset = 0;
  while (offset < buf.length && buf[offset] !== 0) {
    const entry = readPgCString(buf, offset);
    mechanisms.push(entry.value);
    offset = entry.next;
  }
  return mechanisms;
}

function encodeSaslInitialResponse(mechanism: string, initial: Buffer): Buffer {
  const mechBuf = Buffer.from(mechanism, "utf8");
  const out = Buffer.allocUnsafe(mechBuf.length + 1 + 4 + initial.length);
  mechBuf.copy(out, 0);
  out[mechBuf.length] = 0;
  out.writeInt32BE(initial.length, mechBuf.length + 1);
  initial.copy(out, mechBuf.length + 5);
  return out;
}

// --- Server-side (client → proxy SCRAM-SHA-256) -------------------------------------------------

export interface ScramServerChallenge {
  readonly serverNonceSuffix: string;
  readonly salt: Buffer;
  readonly iterations: number;
}

/** Deterministic per-connection SCRAM challenge parameters (auth terminates at the proxy). */
export function scramChallengeFor(connectionId: number): ScramServerChallenge {
  const digest = createHash("sha256").update(`tear-pg-proxy:${connectionId}`).digest();
  return {
    serverNonceSuffix: digest.subarray(0, 18).toString("base64"),
    salt: digest.subarray(16, 32),
    iterations: DEFAULT_SCRAM_ITERATIONS,
  };
}

export type ServerSaslState =
  | { readonly phase: "await-initial"; readonly password: string; readonly challenge: ScramServerChallenge }
  | {
      readonly phase: "await-final";
      readonly password: string;
      readonly challenge: ScramServerChallenge;
      readonly clientFirstBare: string;
      readonly serverFirst: string;
      readonly fullNonce: string;
    }
  | { readonly phase: "authenticated"; readonly serverFinal: Buffer }
  | { readonly phase: "failed"; readonly reason: string };

/** Begins a SCRAM-SHA-256 handshake against an incoming client connection. */
export function startServerSasl(
  password: string,
  challenge: ScramServerChallenge,
): { readonly state: ServerSaslState; readonly prompt: Buffer } {
  return {
    state: { phase: "await-initial", password, challenge },
    prompt: buildAuthSasl([SCRAM_MECHANISM]),
  };
}

/** Processes one client `'p'` message during server-side SCRAM-SHA-256 authentication. */
export function stepServerSasl(
  state: ServerSaslState,
  message: PgMessage,
): { readonly state: ServerSaslState; readonly reply: Buffer | null } {
  if (message.type !== PG_FRONTEND.PASSWORD) {
    return { state: { phase: "failed", reason: "expected SASL response" }, reply: null };
  }
  if (state.phase === "await-initial") {
    let mechanism: string;
    let initialData: string;
    try {
      const parsed = readPgCString(message.body, 0);
      mechanism = parsed.value;
      if (parsed.next + 4 > message.body.length) {
        return { state: { phase: "failed", reason: "truncated SASL initial response" }, reply: null };
      }
      const len = message.body.readInt32BE(parsed.next);
      if (len < 0 || parsed.next + 4 + len > message.body.length) {
        return { state: { phase: "failed", reason: "invalid SASL initial response length" }, reply: null };
      }
      initialData = message.body.subarray(parsed.next + 4, parsed.next + 4 + len).toString("utf8");
    } catch {
      return { state: { phase: "failed", reason: "malformed SASL initial response" }, reply: null };
    }
    if (mechanism !== SCRAM_MECHANISM) {
      return { state: { phase: "failed", reason: `unsupported SASL mechanism: ${mechanism}` }, reply: null };
    }
    // GS2 header: "n,," or "y,," (no channel binding).
    const firstComma = initialData.indexOf(",");
    const secondComma = firstComma < 0 ? -1 : initialData.indexOf(",", firstComma + 1);
    if (secondComma < 0) {
      return { state: { phase: "failed", reason: "malformed SCRAM client-first-message" }, reply: null };
    }
    const gs2Flag = initialData.slice(0, firstComma);
    if (gs2Flag !== "n" && gs2Flag !== "y") {
      return { state: { phase: "failed", reason: "channel binding is not supported" }, reply: null };
    }
    const clientFirstBare = initialData.slice(secondComma + 1);
    const attrs = parseScramAttributes(clientFirstBare);
    const clientNonce = attrs.get("r");
    if (clientNonce === undefined || clientNonce.length === 0) {
      return { state: { phase: "failed", reason: "missing client nonce" }, reply: null };
    }
    const fullNonce = clientNonce + state.challenge.serverNonceSuffix;
    const serverFirst = `r=${fullNonce},s=${state.challenge.salt.toString("base64")},i=${state.challenge.iterations}`;
    return {
      state: {
        phase: "await-final",
        password: state.password,
        challenge: state.challenge,
        clientFirstBare,
        serverFirst,
        fullNonce,
      },
      reply: buildAuthSaslContinue(serverFirst),
    };
  }

  if (state.phase === "await-final") {
    const clientFinal = message.body.toString("utf8");
    const proofIdx = clientFinal.lastIndexOf(",p=");
    if (proofIdx < 0) {
      return { state: { phase: "failed", reason: "missing client proof" }, reply: null };
    }
    const clientFinalWithoutProof = clientFinal.slice(0, proofIdx);
    const proofB64 = clientFinal.slice(proofIdx + 3);
    const attrs = parseScramAttributes(clientFinalWithoutProof);
    if (attrs.get("r") !== state.fullNonce) {
      return { state: { phase: "failed", reason: "SCRAM nonce mismatch" }, reply: null };
    }
    const saltedPassword = pbkdf2Sync(state.password, state.challenge.salt, state.challenge.iterations, 32, "sha256");
    const clientKey = hmacSha256(saltedPassword, "Client Key");
    const storedKey = sha256(clientKey);
    const authMessage = `${state.clientFirstBare},${state.serverFirst},${clientFinalWithoutProof}`;
    const clientSignature = hmacSha256(storedKey, authMessage);
    const expectedProof = xorBuffers(clientKey, clientSignature);
    const gotProof = Buffer.from(proofB64, "base64");
    if (gotProof.length !== expectedProof.length || !timingSafeEqual(gotProof, expectedProof)) {
      return { state: { phase: "failed", reason: "password authentication failed" }, reply: null };
    }
    const serverKey = hmacSha256(saltedPassword, "Server Key");
    const serverSignature = hmacSha256(serverKey, authMessage);
    const serverFinal = buildAuthSaslFinal(`v=${serverSignature.toString("base64")}`);
    return {
      state: { phase: "authenticated", serverFinal },
      reply: null,
    };
  }

  return { state: { phase: "failed", reason: "unexpected SASL state" }, reply: null };
}

function parseScramAttributes(text: string): Map<string, string> {
  const attrs = new Map<string, string>();
  for (const part of text.split(",")) {
    const eq = part.indexOf("=");
    if (eq > 0) attrs.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return attrs;
}

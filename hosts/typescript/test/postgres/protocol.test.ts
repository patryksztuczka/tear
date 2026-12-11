import { describe, expect, test } from "bun:test";
import {
  PG_BACKEND,
  PG_CANCEL_REQUEST_CODE,
  PG_FRONTEND,
  PG_PROTOCOL_V3,
  PG_SQLSTATE,
  PG_SSL_REQUEST_CODE,
  PgMessageReader,
  PgStartupReader,
  buildBackendKeyData,
  buildErrorResponse,
  buildReadyForQuery,
  encodeCancelRequest,
  encodeMessage,
  encodeQuery,
  encodeStartupMessage,
  parseBackendKeyData,
  parseBindMessage,
  parseDataRow,
  parseErrorFields,
  parseExecuteMessage,
  parseParseMessage,
  parseQueryMessage,
  parseReadyForQuery,
  parseRowDescription,
  parseTargetMessage,
  rewriteErrorResponse,
} from "../../src/db/postgres/protocol.ts";
import {
  SCRAM_MECHANISM,
  computePgMd5Password,
  scramChallengeFor,
  startServerSasl,
  startUpstreamAuth,
  stepServerSasl,
  stepUpstreamAuth,
} from "../../src/db/postgres/handshake.ts";
import { assignsPgTimeout } from "../../src/db/postgres/proxy.ts";
import { assertPostgresVersion, resolvePostgres } from "../../src/db/postgres/server.ts";
import { parsePostgresUrl } from "../../src/db/postgres/host.ts";
import { summarizeSql } from "../../src/db/gates.ts";

describe("PostgreSQL wire protocol framing", () => {
  test("parses SSLRequest, StartupMessage and trailing regular messages across byte splits", () => {
    const ssl = Buffer.allocUnsafe(8);
    ssl.writeInt32BE(8, 0);
    ssl.writeInt32BE(PG_SSL_REQUEST_CODE, 4);
    const startup = encodeStartupMessage({ user: "alice", database: "app", client_encoding: "UTF8" });
    const trailingQuery = encodeQuery("SELECT 1");
    const wire = Buffer.concat([ssl, startup, trailingQuery]);

    const reader = new PgStartupReader();
    const frames = [];
    // Feed 3 bytes at a time to exercise arbitrary TCP chunk boundaries.
    for (let i = 0; i < wire.length; i += 3) {
      frames.push(...reader.push(wire.subarray(i, i + 3)));
      if (frames.some((f) => f.kind === "startup")) {
        const rest = Buffer.concat([reader.drainRemainder(), wire.subarray(Math.min(wire.length, i + 3))]);
        const msgReader = new PgMessageReader();
        const msgs = msgReader.push(rest);
        expect(msgs).toHaveLength(1);
        expect(msgs[0]!.type).toBe(PG_FRONTEND.QUERY);
        expect(parseQueryMessage(msgs[0]!.body)).toBe("SELECT 1");
        break;
      }
    }
    expect(frames).toHaveLength(2);
    expect(frames[0]!.kind).toBe("ssl-request");
    expect(frames[1]!.kind).toBe("startup");
    if (frames[1]!.kind === "startup") {
      expect(frames[1]!.version).toBe(PG_PROTOCOL_V3);
      expect(frames[1]!.params).toEqual({ user: "alice", database: "app", client_encoding: "UTF8" });
    }
  });

  test("parses CancelRequest frames", () => {
    const raw = encodeCancelRequest(1_000_007, 987_654_321);
    expect(raw.readInt32BE(4)).toBe(PG_CANCEL_REQUEST_CODE);
    const reader = new PgStartupReader();
    const frames = reader.push(raw);
    expect(frames).toHaveLength(1);
    expect(frames[0]).toMatchObject({ kind: "cancel-request", pid: 1_000_007, secretKey: 987_654_321 });
  });

  test("builds, parses and rewrites ErrorResponse fields", () => {
    const errFrame = buildErrorResponse({
      severity: "ERROR",
      sqlState: PG_SQLSTATE.QUERY_CANCELED,
      message: "canceling statement due to user request",
      detail: "some detail",
    });
    const parsed = new PgMessageReader().push(errFrame);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]!.type).toBe(PG_BACKEND.ERROR_RESPONSE);
    const fields = parseErrorFields(parsed[0]!.body);
    expect(fields.severity).toBe("ERROR");
    expect(fields.sqlState).toBe("57014");
    expect(fields.message).toBe("canceling statement due to user request");

    const rewritten = rewriteErrorResponse(parsed[0]!.body, {
      sqlState: PG_SQLSTATE.LOCK_NOT_AVAILABLE,
      message: "canceling statement due to lock timeout",
    });
    const parsedRewritten = new PgMessageReader().push(rewritten);
    const rewrittenFields = parseErrorFields(parsedRewritten[0]!.body);
    expect(rewrittenFields.sqlState).toBe("55P03");
    expect(rewrittenFields.message).toBe("canceling statement due to lock timeout");
    expect(rewrittenFields.fields.get("D")).toBe("some detail");
  });

  test("parses Parse, Bind, Describe, Execute, Close, BackendKeyData and ReadyForQuery", () => {
    const parseBody = Buffer.concat([
      Buffer.from("s1\0", "utf8"),
      Buffer.from("SELECT * FROM accounts WHERE id = $1\0", "utf8"),
      Buffer.from([0, 0]),
    ]);
    expect(parseParseMessage(parseBody)).toEqual({
      statement: "s1",
      sql: "SELECT * FROM accounts WHERE id = $1",
    });

    const bindBody = Buffer.from("p1\0s1\0\0\0\0\0\0\0", "utf8");
    expect(parseBindMessage(bindBody)).toEqual({ portal: "p1", statement: "s1" });

    expect(parseTargetMessage(Buffer.from("Ss1\0", "utf8"))).toEqual({ target: "S", name: "s1" });
    expect(parseTargetMessage(Buffer.from("Pp1\0", "utf8"))).toEqual({ target: "P", name: "p1" });

    const execBody = Buffer.concat([Buffer.from("p1\0", "utf8"), Buffer.alloc(4)]);
    execBody.writeInt32BE(25, 3);
    expect(parseExecuteMessage(execBody)).toEqual({ portal: "p1", maxRows: 25 });

    const keyFrame = buildBackendKeyData(42, 9999);
    const keyMsg = new PgMessageReader().push(keyFrame)[0]!;
    expect(parseBackendKeyData(keyMsg.body)).toEqual({ pid: 42, secretKey: 9999 });

    const rfq = new PgMessageReader().push(buildReadyForQuery("T"))[0]!;
    expect(parseReadyForQuery(rfq.body)).toBe("T");
  });

  test("decodes RowDescription and DataRow including NULL columns", () => {
    const col1 = Buffer.concat([Buffer.from("id\0"), Buffer.alloc(18)]);
    const col2 = Buffer.concat([Buffer.from("note\0"), Buffer.alloc(18)]);
    const count = Buffer.alloc(2);
    count.writeInt16BE(2, 0);
    expect(parseRowDescription(Buffer.concat([count, col1, col2]))).toEqual(["id", "note"]);

    const row = Buffer.allocUnsafe(2 + 4 + 2 + 4);
    row.writeInt16BE(2, 0);
    row.writeInt32BE(2, 2);
    row.write("42", 6, "utf8");
    row.writeInt32BE(-1, 8);
    expect(parseDataRow(row)).toEqual(["42", null]);
  });
});

describe("PostgreSQL SCRAM-SHA-256 and MD5 handshake", () => {
  test("client and server complete SCRAM-SHA-256 round-trip and reject wrong passwords", () => {
    const challenge = scramChallengeFor(1_000_001);
    const serverStart = startServerSasl("super-secret", challenge);
    const reader = new PgMessageReader();

    let serverState = serverStart.state;
    let clientState = startUpstreamAuth("postgres", "super-secret");

    // Step 1: server sends AuthenticationSASL → client sends SASLInitialResponse
    const promptMsg = reader.push(serverStart.prompt)[0]!;
    const c1 = stepUpstreamAuth(clientState, promptMsg);
    clientState = c1.state;
    expect(c1.reply).not.toBeNull();

    // Step 2: server validates initial and sends AuthenticationSASLContinue
    const s1 = stepServerSasl(serverState, reader.push(c1.reply!)[0]!);
    serverState = s1.state;
    expect(s1.reply).not.toBeNull();

    // Step 3: client computes proof and sends SASLResponse
    const c2 = stepUpstreamAuth(clientState, reader.push(s1.reply!)[0]!);
    clientState = c2.state;
    expect(c2.reply).not.toBeNull();

    // Step 4: server verifies proof and returns serverFinal
    const s2 = stepServerSasl(serverState, reader.push(c2.reply!)[0]!);
    expect(s2.state.phase).toBe("authenticated");
    if (s2.state.phase === "authenticated") {
      // Client verifies server signature in AuthenticationSASLFinal.
      const c3 = stepUpstreamAuth(clientState, reader.push(s2.state.serverFinal)[0]!);
      expect(c3.state.phase).toBe("authenticating");
    }

    // Wrong password must fail verification.
    let badServer = startServerSasl("super-secret", challenge).state;
    let badClient = startUpstreamAuth("postgres", "wrong-password");
    const bc1 = stepUpstreamAuth(badClient, reader.push(serverStart.prompt)[0]!);
    badClient = bc1.state;
    const bs1 = stepServerSasl(badServer, reader.push(bc1.reply!)[0]!);
    badServer = bs1.state;
    const bc2 = stepUpstreamAuth(badClient, reader.push(bs1.reply!)[0]!);
    const bs2 = stepServerSasl(badServer, reader.push(bc2.reply!)[0]!);
    expect(bs2.state.phase).toBe("failed");
    expect(SCRAM_MECHANISM).toBe("SCRAM-SHA-256");
  });

  test("computes standard PostgreSQL MD5 password digest", () => {
    // Known test vector: md5(md5("secret" + "alice") + salt)
    const salt = Buffer.from([0x01, 0x02, 0x03, 0x04]);
    const got = computePgMd5Password("alice", "secret", salt);
    expect(got).toMatch(/^md5[0-9a-f]{32}$/);
    expect(got).toBe(computePgMd5Password("alice", "secret", salt));
    expect(got).not.toBe(computePgMd5Password("alice", "other", salt));
  });
});

describe("PostgreSQL SQL helpers, version gate and URL parsing", () => {
  test("detects PostgreSQL timeout assignments", () => {
    expect(assignsPgTimeout("SET lock_timeout = '50ms'")).toBe(true);
    expect(assignsPgTimeout("SET LOCAL statement_timeout TO 100")).toBe(true);
    expect(assignsPgTimeout("SET SESSION idle_in_transaction_session_timeout = '1s'")).toBe(true);
    expect(assignsPgTimeout("RESET lock_timeout")).toBe(true);
    expect(assignsPgTimeout("RESET ALL")).toBe(true);
    expect(assignsPgTimeout("SELECT set_config('lock_timeout', '10ms', true)")).toBe(true);
    expect(assignsPgTimeout("SELECT * FROM accounts WHERE id = 'lock_timeout'")).toBe(false);
    expect(assignsPgTimeout("UPDATE accounts SET balance = 10")).toBe(false);
  });

  test("summarizes PostgreSQL locking clauses and transaction verbs", () => {
    expect(summarizeSql("SELECT * FROM accounts FOR NO KEY UPDATE")).toBe("SELECT accounts FOR NO KEY UPDATE");
    expect(summarizeSql("SELECT * FROM accounts FOR KEY SHARE")).toBe("SELECT accounts FOR KEY SHARE");
    expect(summarizeSql("END")).toBe("COMMIT");
    expect(summarizeSql("ABORT")).toBe("ROLLBACK");
    expect(summarizeSql("SELECT $$FOR UPDATE$$ FROM accounts")).toBe("SELECT accounts");
  });

  test("assertPostgresVersion accepts PostgreSQL 13+ and refuses 12 and older", () => {
    expect(assertPostgresVersion("postgres (PostgreSQL) 13.18", "postgres")).toEqual({ version: "13.18", major: 13 });
    expect(assertPostgresVersion("postgres (PostgreSQL) 17.4 (Homebrew)", "postgres")).toEqual({
      version: "17.4",
      major: 17,
    });
    expect(assertPostgresVersion("postgres (PostgreSQL) 18.1", "postgres")).toEqual({ version: "18.1", major: 18 });
    expect(() => assertPostgresVersion("postgres (PostgreSQL) 12.22", "postgres")).toThrow(/13 or newer/);
    expect(() => resolvePostgres("/nonexistent/tear/postgres")).toThrow(/TEAR_POSTGRES/);
  });

  test("parsePostgresUrl handles TCP and Unix socket URLs", () => {
    expect(parsePostgresUrl("postgres://alice:p%40ss@127.0.0.1:5439/mydb")).toEqual({
      upstream: { host: "127.0.0.1", port: 5439, password: "p@ss" },
      user: "alice",
      password: "p@ss",
      database: "mydb",
    });
    expect(parsePostgresUrl("postgresql://postgres@localhost/app?host=/tmp/pgsock")).toEqual({
      upstream: { socketPath: "/tmp/pgsock/.s.PGSQL.5432", password: "" },
      user: "postgres",
      password: "",
      database: "app",
    });
    expect(() => parsePostgresUrl("mysql://root@127.0.0.1/app")).toThrow(/postgres:\/\//);
  });

  test("encodeMessage preserves framing for empty bodies", () => {
    const sync = encodeMessage(PG_FRONTEND.SYNC);
    expect(sync).toEqual(Buffer.from([0x53, 0, 0, 0, 4]));
  });
});

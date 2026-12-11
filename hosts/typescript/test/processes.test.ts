import { describe, expect, test } from "bun:test";
import { host, testInfo } from "../src/index.ts";
import { declareExtraProcesses, extraProcesses } from "../src/processes.ts";
import { mysqlServer } from "../src/db/mysql/host.ts";
import { postgresServer } from "../src/db/postgres/host.ts";

const counter = () => host({ open: () => ({ n: 0 }), act: () => null });

describe("declaring the processes a host process runs", () => {
  test("a declaration adds to the count, and describe reports it plus the host itself", () => {
    const before = extraProcesses();
    expect(() => declareExtraProcesses(-1)).toThrow(/whole number/);
    expect(() => declareExtraProcesses(1.5)).toThrow(/whole number/);
    declareExtraProcesses(1);
    expect(extraProcesses()).toBe(before + 1);

    const info = testInfo({ kind: "tear-test", id: "t", hosts: { app: counter() }, choices: () => [] });
    expect(info.processes).toBe(1 + before + 1);
  });

  test("mysqlServer() declares its owned mysqld at construction", () => {
    const before = extraProcesses();
    mysqlServer();
    expect(extraProcesses()).toBe(before + 1);
    const info = testInfo({ kind: "tear-test", id: "bank", hosts: { app: counter() }, choices: () => [] });
    expect(info.processes).toBe(1 + before + 1);
  });

  test("postgresServer() declares its owned postgres at construction", () => {
    const before = extraProcesses();
    postgresServer();
    expect(extraProcesses()).toBe(before + 1);
    const info = testInfo({ kind: "tear-test", id: "pg-bank", hosts: { app: counter() }, choices: () => [] });
    expect(info.processes).toBe(1 + before + 1);
  });
});

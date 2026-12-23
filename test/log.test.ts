import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type Decision, openLog, verifyLog } from "../src/log";
import { tempDir } from "./helpers";

const decision = (n: number): Decision => ({ action: "refuse", ecosystem: "npm", name: `p${n}`, versions: ["1.0.0"], rule: "too-fresh", detail: "x" });
const filled = (lines = 5) => {
  const dir = tempDir();
  const log = openLog(dir);
  const entries = Array.from({ length: lines }, (_, i) => log(decision(i)));
  return { dir, entries, file: join(dir, "decisions.jsonl") };
};
const edit = (file: string, change: (lines: string[]) => string[]) => writeFileSync(file, `${change(readFileSync(file, "utf8").trim().split("\n")).join("\n")}\n`);

describe("decision log", () => {
  test("one JSON line per decision, private to the user, chained", () => {
    const { dir, file, entries } = filled();
    expect(verifyLog(dir)).toMatchObject({ ok: true, lines: 5, first: 1, head: { seq: 5, hash: entries[4]!.hash } });
    if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
  });

  test("an edited, removed, swapped or added line shows", () => {
    const changes: ((lines: string[]) => string[])[] = [
      (l) => l.map((x, i) => (i === 2 ? x.replace("too-fresh", "withdrawn") : x)),
      (l) => l.filter((_, i) => i !== 2),
      (l) => [l[0]!, l[2]!, l[1]!, l[3]!, l[4]!],
      (l) => [...l.slice(0, 3), l[2]!, ...l.slice(3)],
      (l) => l.map((x, i) => (i === 1 ? `${x} ` : x)),
      (l) => l.map((x, i) => (i === 1 ? "{" : x)),
    ];
    for (const change of changes) {
      const { dir, file } = filled();
      edit(file, change);
      expect(verifyLog(dir).ok).toBe(false);
    }
  });

  test("a log cut at its end, or rewritten whole, shows only against a head kept elsewhere", () => {
    const { dir, file, entries } = filled();
    const head = { seq: 5, hash: entries[4]!.hash };
    expect(verifyLog(dir, head).ok).toBe(true);
    edit(file, (l) => l.slice(0, 3));
    expect(verifyLog(dir).ok).toBe(true);
    expect(verifyLog(dir, head).ok).toBe(false);
    rmSync(file);
    for (let i = 0; i < 6; i++) openLog(dir)(decision(i + 10));
    expect(verifyLog(dir).ok).toBe(true);
    expect(verifyLog(dir, head).ok).toBe(false);
  });

  test("rotation keeps the chain, drops the oldest files and says where it starts", () => {
    const dir = tempDir();
    const log = openLog(dir, { maxBytes: 1000, keep: 2 });
    const first = log(decision(0));
    for (let i = 1; i < 30; i++) log(decision(i));
    expect(readdirSync(dir).filter((f) => f.endsWith(".jsonl")).length).toBeLessThanOrEqual(3);
    const result = verifyLog(dir);
    expect(result).toMatchObject({ ok: true, head: { seq: 30 } });
    expect(result.first).toBeGreaterThan(1);
    expect(verifyLog(dir, first).problems[0]).toContain("older than the oldest line kept");
  });

  test("several processes write one chain", async () => {
    const dir = tempDir();
    const script = `import { openLog } from ${JSON.stringify(join(import.meta.dir, "..", "src", "log.ts"))};
      const log = openLog(${JSON.stringify(dir)}, { maxBytes: 20000 });
      for (let i = 0; i < 50; i++) log(${JSON.stringify(decision(0))});`;
    writeFileSync(join(dir, "writer.ts"), script);
    const codes = await Promise.all(Array.from({ length: 4 }, () => Bun.spawn([process.execPath, join(dir, "writer.ts")], { stderr: "inherit" }).exited));
    expect(codes).toEqual([0, 0, 0, 0]);
    expect(verifyLog(dir)).toMatchObject({ ok: true, lines: 200, head: { seq: 200 } });
  });

  test("a damaged last line stops the log instead of starting a new chain", () => {
    const { dir, file } = filled();
    edit(file, (l) => [...l, '{"seq":'] );
    expect(() => openLog(dir)(decision(9))).toThrow("damaged");
  });

  test("lock timeout is monotonic when wall clock jumps backwards and terminates on NaN busyMs", () => {
    const dir = tempDir();
    const lock = new Database(join(dir, "decisions.lock"), { create: true });
    lock.run("BEGIN IMMEDIATE");
    const origNow = Date.now;
    const origSleep = Bun.sleepSync;
    try {
      // Wall clock jumps backwards by 10 minutes after the first call.
      const base = origNow();
      let calls = 0;
      const start = performance.now();
      Date.now = () => {
        calls++;
        if (performance.now() - start > 500) return base + 1e9;
        return calls === 1 ? base : base - 600_000;
      };
      const log = openLog(dir, { busyMs: 80 });
      expect(() => log(decision(1))).toThrow("database is locked");
      expect(performance.now() - start).toBeLessThan(250);

      // NaN busyMs must throw immediately instead of looping forever.
      Date.now = origNow;
      let sleeps = 0;
      (Bun as { sleepSync: typeof origSleep }).sleepSync = (ms: number) => {
        sleeps++;
        if (sleeps >= 5) throw new Error("infinite loop");
        return origSleep(ms);
      };
      expect(() => openLog(dir, { busyMs: NaN })(decision(2))).toThrow("database is locked");
      expect(sleeps).toBe(0);
    } finally {
      Date.now = origNow;
      (Bun as { sleepSync: typeof origSleep }).sleepSync = origSleep;
      lock.close();
    }
  });

  test("only SQLITE_BUSY and SQLITE_BUSY_RECOVERY are retried; SQLITE_BUSY_SNAPSHOT fails immediately", () => {
    const dir = tempDir();
    const origRun = Database.prototype.run;
    let attempts = 0;
    try {
      const log = openLog(dir, { busyMs: 200 });
      Database.prototype.run = function (sql: string, ...args: unknown[]) {
        if (sql === "BEGIN IMMEDIATE") {
          attempts++;
          throw Object.assign(new Error("database snapshot stale"), { code: "SQLITE_BUSY_SNAPSHOT" });
        }
        return origRun.call(this, sql, ...(args as []));
      };
      expect(() => log(decision(1))).toThrow("snapshot stale");
      expect(attempts).toBe(1);
    } finally {
      Database.prototype.run = origRun;
    }
  });

  test("lock retry sleeps integer ms and does not busy-spin in the last millisecond", () => {
    const dir = tempDir();
    const lock = new Database(join(dir, "decisions.lock"), { create: true });
    lock.run("BEGIN IMMEDIATE");
    const origRun = Database.prototype.run;
    let attempts = 0;
    try {
      const log = openLog(dir, { busyMs: 0.5 });
      Database.prototype.run = function (sql: string, ...args: unknown[]) {
        if (sql === "BEGIN IMMEDIATE") attempts++;
        return origRun.call(this, sql, ...(args as []));
      };
      expect(() => log(decision(1))).toThrow("database is locked");
      expect(attempts).toBeLessThanOrEqual(2);
    } finally {
      Database.prototype.run = origRun;
      lock.close();
    }
  });
});

test("an empty current file after a failed rotation keeps the last archived head", () => {
  const dir = tempDir();
  const log = openLog(dir, { maxBytes: 1 });
  log(decision(1));
  log(decision(2));
  writeFileSync(join(dir, "decisions.jsonl"), "");
  expect(log(decision(3)).seq).toBe(2);
  expect(verifyLog(dir)).toMatchObject({ ok: true, lines: 2 });
});

test("do not concatenate a new entry onto an unterminated record", () => {
  const { dir, file } = filled(1);
  const partial = readFileSync(file, "utf8").trimEnd();
  writeFileSync(file, partial);
  expect(() => openLog(dir)(decision(2))).toThrow("last line");
  expect(readFileSync(file, "utf8")).toBe(partial);
});

test("zero archived files keeps the current log and its sequence only", () => {
  const dir = tempDir();
  const log = openLog(dir, { maxBytes: 1, keep: 0 });
  for (let i = 0; i < 4; i++) log(decision(i));
  expect(verifyLog(dir)).toMatchObject({ ok: true, lines: 1, first: 4, head: { seq: 4 } });
});

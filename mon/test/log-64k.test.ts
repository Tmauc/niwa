import { expect, test } from "bun:test";
import { chmodSync } from "node:fs";
import { openLog, verifyLog } from "../src/log";
import { tempDir, world } from "./helpers";

test("a hidden-version list with long version strings never bricks the decision log", () => {
  const dir = tempDir();
  const log = openLog(dir);
  const longVersions = Array.from({ length: 200 }, (_, i) => `1.0.0+${"a".repeat(400)}-${i}`);
  log({ action: "hide", ecosystem: "crates.io", name: "x", versions: longVersions, rule: "too-fresh", detail: "d" });
  expect(verifyLog(dir).ok).toBe(true);
  expect(() => log({ action: "refuse", ecosystem: "npm", name: "y", versions: ["1.0.0"], rule: "too-fresh", detail: "d" })).not.toThrow();
  expect(verifyLog(dir)).toMatchObject({ ok: true, lines: 2, head: { seq: 2 } });
});

test("an unwritable log directory does not turn a 403 refusal into a 500", async () => {
  using w = world();
  w.add("onlynew", { "1.0.0": { days: 1 } }, { latest: "1.0.0" });
  chmodSync(w.logDir, 0o555);
  try {
    expect((await w.get("/npm/onlynew")).status).toBe(403);
  } finally {
    chmodSync(w.logDir, 0o700);
  }
});

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)("a failed hide log is retried when the registry document is refreshed", async () => {
  using w = world();
  w.add("mixed", { "1.0.0": {}, "2.0.0": { days: 1 } }, { latest: "2.0.0" });
  chmodSync(w.logDir, 0o555);
  try {
    expect((await w.get("/npm/mixed")).status).toBe(200);
    expect(w.decisions()).toEqual([]);
  } finally {
    chmodSync(w.logDir, 0o700);
  }
  w.state.now = () => Date.now() + 3600_000;
  expect((await w.get("/npm/mixed")).status).toBe(200);
  expect(w.decisions().map(d => d.action)).toEqual(["hide"]);
});

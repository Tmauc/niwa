import { expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openLog } from "../src/log";
import { tempDir } from "./helpers";

function mon(home: string, ...args: string[]) {
  const p = Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), ...args], { env: { HOME: home, PATH: "/usr/bin:/bin" }, cwd: home });
  return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
}

test("usage and policy errors exit with 2, and an invalid policy stops the gate from starting", async () => {
  const home = tempDir();
  for (const args of [[], ["nope"], ["env", "--shell", "zork"], ["env", "--dry-run"], ["log", "verify", "--head", "x"], ["serve", "--port", "1"]]) expect([args, mon(home, ...args).code]).toEqual([args, 2]);
  expect(mon(home, "--help").code).toBe(0);
  await Bun.write(join(home, ".config/mon/policy.json"), '{"allow": []}');
  expect(mon(home, "serve")).toMatchObject({ code: 2, out: expect.stringContaining("policy.allow: unknown key") });
});

test("mon log and mon log verify", () => {
  const home = tempDir();
  const dir = join(home, ".local/state/mon");
  const last = [1, 2].map((n) => openLog(dir)({ action: "refuse", ecosystem: "npm", name: `p${n}`, versions: ["1.0.0"], rule: "too-fresh", detail: "d" })).at(-1)!;
  expect(mon(home, "log").out).toContain("refuse  npm p2 1.0.0  too-fresh: d");
  const ok = mon(home, "log", "verify", "--head", `2:${last.hash}`);
  expect(ok.code).toBe(0);
  expect(ok.out).toContain(`head 2:${last.hash}`);
  const file = join(dir, "decisions.jsonl");
  writeFileSync(file, readFileSync(file, "utf8").split("\n")[0]! + "\n");
  expect(mon(home, "log", "verify").code).toBe(0);
  expect(mon(home, "log", "verify", "--head", `2:${last.hash}`).code).toBe(1);
});

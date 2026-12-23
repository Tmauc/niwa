import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fix } from "../src/fix";
import { check } from "../src/ship";
import { nullDevice, type Env } from "../src/process";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, spawnToolSync, writeTeireConfig } from "./config-fixture";

const NIWA = TEST_NIWA;
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const root = mkdtempSync(join(tmpdir(), "teire-atk06-")); folders.push(root);
  const repo = join(root, "repo"), dir = join(root, "state/teire/item-7"), home = join(root, "home");
  for (const d of [repo, dir, home, join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: process.env.PATH, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: join(root, "state"), NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root) };
  const devNull = nullDevice();
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", `core.hooksPath=${devNull}`, "-c", "commit.gpgsign=false", ...args], { cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q", "--initial-branch=main"); git("config", "user.name", "T"); git("config", "user.email", "t@localhost");
  git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo","packageManager":"bun@1.3.10"}\n');
  writeFileSync(join(repo, "bun.lock"), "{}\n");
  writeFileSync(join(repo, "bunfig.toml"), "[install]\nexact = true\n");
  git("add", "-A"); git("commit", "-qm", "Fixture");
  const base = git("rev-parse", "HEAD");
  writeFileSync(join(root, "niwa.json"), "{}"); writeFileSync(join(dir, "niwa.json"), "{}");
  const scan = spawnToolSync([NIWA, "check", "K001", "--repo", repo, "--json"], { env });
  const keys = (JSON.parse(scan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key)).filter(k => ["BUN-AGE", "BUN-BUILDS"].includes(k.split("|")[2]!));
  writeFileSync(join(dir, "keys.txt"), keys.join("\n") + "\n");
  writeFileSync(join(dir, "lot.json"), JSON.stringify({ version: 1, item: 7, origin: repo, repo: "demo", defaultBranch: "main", base, commands: [], createdAt: new Date().toISOString() }));
  return { root, repo, dir, env, git, base, keys };
}

test.skipIf(!HAS_NIWA)("after a failed fix, keys-fixed.txt is cleaned up so retrying fix does not fail with EACCES", async () => {
  const s = setup();
  // Cause first verification to fail (config mismatch).
  writeFileSync(join(s.root, "niwa.json"), JSON.stringify({ ignore: [{ kata: "K001", reason: "x" }] }));
  const first = await fix(7, s.env);
  expect(first.verdict).toBe("fail");
  expect(existsSync(join(s.dir, "keys-fixed.txt"))).toBe(false);
  // Restore config and retry: must succeed, not throw EACCES.
  writeFileSync(join(s.root, "niwa.json"), "{}");
  const second = await fix(7, s.env);
  expect(second.verdict).toBe("pass");
}, 60_000);

test.skipIf(!HAS_NIWA)("lot.fix allowFlags only permits bunfig.toml or pyproject.toml, not Makefile", async () => {
  const s = setup();
  writeFileSync(join(s.repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n");
  writeFileSync(join(s.repo, "Makefile"), "test:\n\t@echo hijacked\n");
  s.git("add", "-A"); s.git("commit", "-qm", "Fix plus Makefile");
  const candidate = s.git("rev-parse", "HEAD");
  writeFileSync(join(s.dir, "keys-fixed.txt"), s.keys.join("\n") + "\n");
  const lot = JSON.parse(readFileSync(join(s.dir, "lot.json"), "utf8"));
  lot.fix = { commit: candidate, left: [] };
  writeFileSync(join(s.dir, "lot.json"), JSON.stringify(lot));
  const receipt = await check(7, s.repo, s.env);
  expect(receipt.verdict).toBe("fail");
  expect(receipt.reasons.map(r => r.code)).toContain("sensitive-diff");
}, 60_000);

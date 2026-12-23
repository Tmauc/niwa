import { expect } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { delimiter, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { execute, nullDevice, resolveLauncher, type Env } from "../src/process";
import type { Receipt } from "../src/verify";

import { TEST_NIWA, HAS_NIWA, HAS_SANDBOX, HAS_GITLEAKS, fakeGithubToken, spawnToolSync, writeFakeTool } from "./config-fixture";

export const ROOT = resolve(import.meta.dir, "..");
export const NIWA = TEST_NIWA;
export { HAS_NIWA, HAS_SANDBOX, HAS_GITLEAKS };
export const SHA = "11bd71901bbe5b1630ceea73d27597364c9af683";
export const ID = "github.com/example/demo";
export const KEY = `${ID}|K001|CI-PIN|.github/workflows/ci.yml|actions/checkout@v4`;
export const folders: string[] = [];

/** For the afterEach of each test file. */
export const cleanup = () => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); };

export function fixture(initial = "v4") {
  if (!existsSync(NIWA)) throw new Error("Tests require Niwa; set TEIRE_TEST_NIWA to its launcher");
  const root = mkdtempSync(join(tmpdir(), "teire-test-")); folders.push(root);
  const repo = join(root, "repo"), bin = join(root, "bin"), home = join(root, "home");
  for (const dir of [repo, bin, home, join(root, "tmp"), join(repo, ".github/workflows")]) mkdirSync(dir, { recursive: true });
  const env: Env = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", NIWA_CONFIG: join(root, "actual.json") };
  const devNull = nullDevice();
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", ...args], {
      cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8",
    });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const write = (path: string, value: string) => { mkdirSync(resolve(repo, path, ".."), { recursive: true }); writeFileSync(join(repo, path), value); };
  const workflow = (ref: string) => write(".github/workflows/ci.yml", `name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@${ref}\n`);
  const commit = () => { git("add", "-A"); git("commit", "-qm", "Update fixture"); return git("rev-parse", "HEAD"); };
  git("init", "-q", "--initial-branch=main"); git("config", "user.name", "Teire Test"); git("config", "user.email", "test@localhost");
  git("remote", "add", "origin", "https://github.com/example/demo.git");
  workflow(initial);
  const base = commit();
  writeFileSync(join(root, "actual.json"), "{}"); writeFileSync(join(root, "frozen.json"), "{}"); writeFileSync(join(root, "keys"), KEY + "\n");
  // Never reach the network or the user's real keychain from tests.
  writeFakeTool(bin, "security", "process.exit(1);\n");
  writeFakeTool(bin, "gh", `
import { existsSync } from "node:fs";
import { join } from "node:path";
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("gh version test"); process.exit(0); }
const base = join(${JSON.stringify(bin)}, "gh");
if (existsSync(base + ".blocked")) { console.error("network unavailable"); process.exit(1); }
const ep = args[1] ?? "";
if (ep === "repos/actions/checkout/commits/${SHA}") console.log('{"sha":"${SHA}"}');
else if (ep === "repos/actions/checkout/git/ref/tags/v4" || ep === "repos/actions/checkout/git/ref/tags/v4.2.2") {
  if (existsSync(base + ".mismatch")) console.log('{"object":{"type":"commit","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}');
  else if (existsSync(base + ".annotated")) console.log('{"object":{"type":"tag","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}');
  else console.log('{"object":{"type":"commit","sha":"${SHA}"}}');
} else if (ep === "repos/actions/checkout/git/tags/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") console.log('{"object":{"type":"commit","sha":"${SHA}"}}');
else { console.error("gh: Not Found (HTTP 404)"); process.exit(1); }
`);
  const teireLauncher = resolveLauncher(join(ROOT, "teire"));
  const check = async (extra: string[] = [], useBase = base, withConfig = true) => {
    const out = join(root, `receipt-${Math.random().toString(16).slice(2)}.json`);
    const result = await execute([teireLauncher, "verify", "--worktree", repo, "--base", useBase, "--keys", join(root, "keys"), "--out", out,
      "--niwa", NIWA, ...(withConfig ? ["--config", join(root, "frozen.json")] : []), ...extra], ROOT, env, 30_000);
    if (!existsSync(out)) throw new Error(`No receipt: ${result.stdout}\n${result.stderr}`);
    const receipt = JSON.parse(readFileSync(out, "utf8")) as Receipt;
    expect(receipt.cleanup.baseWorktreeRemoved).toBe(true);
    expect(receipt.cleanup.candidateWorktreeRemoved).toBe(true);
    expect(git("worktree", "list", "--porcelain").match(/^worktree /gm)?.length).toBe(1);
    return { receipt, code: result.code, patch: readFileSync(`${out}.patch`, "utf8"), out };
  };
  return { root, repo, bin, env, git, write, workflow, commit, base, check };
}
export const reasons = (receipt: Receipt) => receipt.reasons.map(r => r.code);

export const pinOk = `${SHA} # v4.2.2`;
export const wf = (steps: string) => `name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n${steps}`;

export const TOKEN = fakeGithubToken("Zq8vR2kLm4Xw9Tn3Yp7Hc1Bd6Fj0Gs5Ua2Ke");
export async function k003(f: ReturnType<typeof fixture>) {
  f.write("src/config.js", `export const githubToken = "${TOKEN}";\n`); const base = f.commit();
  const r = spawnToolSync([NIWA, "check", "K003", "--repo", f.repo, "--config", join(f.root, "frozen.json"), "--json"], { env: f.env });
  const keys = (JSON.parse(r.stdout) as any[]).filter(x => x.scope === "repo").flatMap(x => x.findings.map((y: any) => y.key));
  
  writeFileSync(join(f.root, "keys"), keys.join("\n") + "\n");
  return base;
}

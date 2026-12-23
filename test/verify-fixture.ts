import { expect } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { execute, redact, type Env } from "../src/process";
import type { Receipt } from "../src/verify";
import { parse } from "../src/index";

import { TEST_NIWA, HAS_NIWA, fakeGithubToken } from "./config-fixture";

export const ROOT = resolve(import.meta.dir, "..");
export const NIWA = TEST_NIWA;
export { HAS_NIWA };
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
  const env: Env = { PATH: `${bin}:${process.env.PATH}`, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", NIWA_CONFIG: join(root, "actual.json") };
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", ...args], {
      cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8",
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
  writeFileSync(join(bin, "security"), "#!/bin/sh\nexit 1\n"); chmodSync(join(bin, "security"), 0o755);
  writeFileSync(join(bin, "gh"), `#!/bin/sh
if [ "$1" = "--version" ]; then echo 'gh version test'; exit 0; fi
if [ -f "$0.blocked" ]; then echo 'network unavailable' >&2; exit 1; fi
case "$2" in
  repos/actions/checkout/commits/${SHA}) echo '{"sha":"${SHA}"}' ;;
  repos/actions/checkout/git/ref/tags/v4|repos/actions/checkout/git/ref/tags/v4.2.2)
    if [ -f "$0.mismatch" ]; then echo '{"object":{"type":"commit","sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}';
    elif [ -f "$0.annotated" ]; then echo '{"object":{"type":"tag","sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}';
    else echo '{"object":{"type":"commit","sha":"${SHA}"}}'; fi ;;
  repos/actions/checkout/git/tags/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb) echo '{"object":{"type":"commit","sha":"${SHA}"}}' ;;
  *) echo 'gh: Not Found (HTTP 404)' >&2; exit 1 ;;
esac
`); chmodSync(join(bin, "gh"), 0o755);
  const check = async (extra: string[] = [], useBase = base, withConfig = true) => {
    const out = join(root, `receipt-${Math.random().toString(16).slice(2)}.json`);
    const result = await execute([join(ROOT, "teire"), "verify", "--worktree", repo, "--base", useBase, "--keys", join(root, "keys"), "--out", out,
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
  const r = spawnSync(NIWA, ["check", "K003", "--repo", f.repo, "--config", join(f.root, "frozen.json"), "--json"], { env: f.env, encoding: "utf8" });
  const keys = (JSON.parse(r.stdout) as any[]).filter(x => x.scope === "repo").flatMap(x => x.findings.map((y: any) => y.key));
  
  writeFileSync(join(f.root, "keys"), keys.join("\n") + "\n");
  return base;
}

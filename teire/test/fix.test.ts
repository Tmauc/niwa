import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { execute, nullDevice, resolveLauncher, type Env } from "../src/process";
import type { Fixed } from "../src/fix";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, spawnToolSync, writeTeireConfig } from "./config-fixture";

const ROOT = resolve(import.meta.dir, "..");
const NIWA = TEST_NIWA;
const ID = `github.com/${TEST_OWNER}/demo`;
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** A prepared lot on a disposable Bun repository, as `prepare` leaves it (which itself needs a GitHub remote to fetch). */
function lot(rules: string[], options: { before?: (repo: string, git: (...a: string[]) => string) => void; commands?: string[] } = {}) {
  const root = mkdtempSync(join(tmpdir(), "teire-fix-")); folders.push(root);
  const repo = join(root, "repo"), dir = join(root, "state/teire/item-7"), home = join(root, "home");
  for (const d of [repo, dir, home, join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: process.env.PATH, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: join(root, "state"), NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root) };
  const devNull = nullDevice();
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", `core.hooksPath=${devNull}`, "-c", "commit.gpgsign=false", ...args], { cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q", "--initial-branch=main"); git("config", "user.name", "Test"); git("config", "user.email", "test@localhost");
  git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{\n  "name": "demo",\n  "packageManager": "bun@1.3.10"\n}\n');
  writeFileSync(join(repo, "bun.lock"), "{}\n");
  writeFileSync(join(repo, "bunfig.toml"), "# kept\n[install]\nexact = true\n");
  options.before?.(repo, git);
  git("add", "-A"); git("commit", "-qm", "Fixture");
  writeFileSync(join(root, "niwa.json"), "{}"); writeFileSync(join(dir, "niwa.json"), "{}");
  const scan = spawnToolSync([NIWA, "check", "K001", "--repo", repo, "--json"], { env });
  const present = (JSON.parse(scan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key));
  const keys = present.filter(k => rules.includes(k.split("|")[2]!));
  writeFileSync(join(dir, "keys.txt"), keys.join("\n") + "\n");
  writeFileSync(join(dir, "lot.json"), JSON.stringify({ version: 1, item: 7, origin: repo, repo: "demo", defaultBranch: "main", base: git("rev-parse", "HEAD"), commands: options.commands ?? [], createdAt: new Date().toISOString() }));
  const teireLauncher = resolveLauncher(join(ROOT, "teire"));
  const teire = (...args: string[]) => execute([teireLauncher, ...args], ROOT, env, 60_000);
  const fix = async () => { const r = await teire("fix", "--item", "7"); return { code: r.code, stderr: r.stderr, out: (r.stdout ? JSON.parse(r.stdout) : null) as Fixed }; };
  const untouched = () => { expect(git("worktree", "list", "--porcelain").match(/^worktree /gm)?.length).toBe(1); expect(git("branch", "--list", "teire/*")).toBe(""); expect(git("status", "--porcelain")).toBe(""); };
  return { root, repo, dir, git, keys, fix, teire, untouched };
}

test.skipIf(!HAS_NIWA)("a lot niwa can fix ends as a verified commit, without any agent", async () => {
  const l = lot(["BUN-AGE", "BUN-BUILDS"]);
  expect(l.keys).toHaveLength(2);
  writeTeireConfig(l.root, { commitAuthor: "Mona Lisa <1+octocat@users.noreply.github.com>" });
  const { code, out } = await l.fix();
  expect(out.reasons).toEqual([]); expect(code).toBe(0);
  expect(out).toMatchObject({ verdict: "pass", partial: false, branch: "teire/item-7", left: [] });
  expect(out.fixed.sort()).toEqual([...l.keys].sort());
  expect(l.git("log", "-1", "--format=%an <%ae> %s", out.commit!)).toBe("Mona Lisa <1+octocat@users.noreply.github.com> chore(security): apply niwa K001 fixes");
  expect(l.git("show", "--name-only", "--format=", out.commit!)).toBe("bunfig.toml");
  expect(l.git("show", `${out.commit}:bunfig.toml`)).toContain("# kept");
  expect(JSON.parse(readFileSync(join(l.dir, "lot.json"), "utf8")).verified.candidate).toBe(out.commit);
  expect(l.git("status", "--porcelain")).toBe("");
}, 60_000);

test.skipIf(!HAS_NIWA)("the permission to edit bunfig.toml stops at that exact commit", async () => {
  const l = lot(["BUN-AGE", "BUN-BUILDS"]);
  const { out } = await l.fix();
  const tree = out.worktree!;
  writeFileSync(join(tree, "bunfig.toml"), readFileSync(join(tree, "bunfig.toml"), "utf8") + '\n[test]\npreload = ["./x.ts"]\n');
  l.git("-C", tree, "commit", "-qam", "Added by someone else");
  const again = await l.teire("check", "--item", "7", "--worktree", tree);
  expect(again.code).toBe(1); expect(again.stdout).toContain("sensitive-diff");
}, 60_000);

test.skipIf(!HAS_NIWA)("keys niwa cannot fix are left, never claimed", async () => {
  const l = lot(["BUN-AGE", "BUN-NPM"]);
  const { code, out } = await l.fix();
  expect(code).toBe(4); expect(out.verdict).toBe("pass"); expect(out.partial).toBe(true);
  expect(out.fixed.map(k => k.split("|")[2])).toEqual(["BUN-AGE"]);
  expect(out.left.map(k => k.split("|")[2])).toEqual(["BUN-NPM"]);
  expect(out.niwa).toContain("by hand");
}, 60_000);

test.skipIf(!HAS_NIWA)("nothing niwa can fix: no commit, no branch", async () => {
  const l = lot(["BUN-NPM"], { before: repo => writeFileSync(join(repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n") });
  const { code, out } = await l.fix();
  expect(code).toBe(3); expect(out).toMatchObject({ verdict: "nothing-fixable", commit: null, fixed: [], left: l.keys });
  l.untouched();
}, 60_000);

test.skipIf(!HAS_NIWA)("neither hooks nor checkout filters of the repository run", async () => {
  const l = lot(["BUN-AGE", "BUN-BUILDS"], { before: (repo, git) => {
    writeFileSync(join(repo, ".gitattributes"), "*.toml filter=evil\n");
    git("config", "filter.evil.smudge", `touch ${join(dirname(repo), "ran-smudge")}; cat`);
    git("config", "filter.evil.clean", `cat`);
    mkdirSync(join(repo, ".git/hooks"), { recursive: true });
    for (const hook of ["pre-commit", "post-checkout", "post-commit", "commit-msg"]) {
      writeFileSync(join(repo, ".git/hooks", hook), `#!/bin/sh\ntouch ${join(dirname(repo), `ran-${hook}`)}\n`); chmodSync(join(repo, ".git/hooks", hook), 0o755);
    }
  } });
  await l.fix();
  expect(readdirSync(l.root).filter(f => f.startsWith("ran-"))).toEqual([]);
}, 60_000);

test.skipIf(!HAS_NIWA)("a failed verification leaves only the receipt", async () => {
  const l = lot(["BUN-AGE", "BUN-BUILDS"]);
  writeFileSync(join(l.root, "niwa.json"), JSON.stringify({ ignore: [{ kata: "K001", reason: "hide it" }] }));
  const { code, out } = await l.fix();
  expect(code).toBe(1); expect(out.commit).toBeNull(); expect(out.fixed).toEqual([]); expect(out.reasons.join()).toContain("config-changed");
  expect(readdirSync(l.dir).some(f => /^receipt-\d+\.json$/.test(f))).toBe(true);
  expect(existsSync(join(l.dir, "tree"))).toBe(false); expect(JSON.parse(readFileSync(join(l.dir, "lot.json"), "utf8")).fix).toBeUndefined();
  l.untouched();
}, 60_000);

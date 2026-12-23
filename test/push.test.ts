import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pushClean, ship } from "../src/ship";
import type { Env } from "../src/process";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, writeTeireConfig } from "./config-fixture";

const NIWA = TEST_NIWA;
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setupLot(beforePush?: (repo: string, git: (...a: string[]) => string) => void) {
  const root = mkdtempSync(join(tmpdir(), "teire-atk04-")); folders.push(root);
  const repo = join(root, "repo"), dir = join(root, "state/teire/item-7"), home = join(root, "home");
  for (const d of [repo, dir, home, join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: process.env.PATH, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: join(root, "state"), NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root) };
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", ...args], { cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q", "--initial-branch=main"); git("config", "user.name", "T"); git("config", "user.email", "t@localhost");
  git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo","packageManager":"bun@1.3.10"}\n');
  writeFileSync(join(repo, "bun.lock"), "{}\n");
  writeFileSync(join(repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\n");
  git("add", "-A"); git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  writeFileSync(join(repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n");
  git("add", "-A"); git("commit", "-qm", "fix");
  const candidate = git("rev-parse", "HEAD");
  beforePush?.(repo, git);
  writeFileSync(join(root, "niwa.json"), "{}"); writeFileSync(join(dir, "niwa.json"), "{}");
  const scan = spawnSync(NIWA, ["check", "K001", "--repo", repo, "--json"], { env: env as Record<string, string>, encoding: "utf8" });
  const baseKeys = spawnSync("git", ["worktree", "add", "--detach", join(root, "bw"), base], { cwd: repo });
  if (baseKeys.status !== 0) throw new Error("worktree");
  const bscan = spawnSync(NIWA, ["check", "K001", "--repo", join(root, "bw"), "--json"], { env: env as Record<string, string>, encoding: "utf8" });
  const present = (JSON.parse(bscan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key));
  const after = new Set((JSON.parse(scan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key)));
  const resolved = present.filter(k => !after.has(k));
  spawnSync("git", ["worktree", "remove", "--force", join(root, "bw")], { cwd: repo });
  writeFileSync(join(dir, "keys.txt"), resolved.join("\n") + "\n");
  writeFileSync(join(dir, "keys-fixed.txt"), resolved.join("\n") + "\n");
  const verifiedAt = "2026-12-23T00:00:00.000Z";
  writeFileSync(join(dir, "lot.json"), JSON.stringify({
    version: 1, item: 7, origin: repo, repo: "demo", defaultBranch: "main", base, commands: [],
    createdAt: verifiedAt, fix: { commit: candidate, left: [] }, verified: { candidate, at: verifiedAt },
  }));
  const itemJson = JSON.stringify({ result: { events: [{ kind: "commented", actor: { kind: "owner" }, data: { text: `Pousser ${candidate.slice(0, 7)}` }, at: Date.parse("2026-12-23T00:05:00.000Z") }] } });
  return { root, repo, dir, env, candidate, itemJson };
}

/** The real git, except that a push is noted instead of made: these tests never reach the network. */
function notePushes(s: ReturnType<typeof setupLot>): () => string {
  const bin = join(s.root, "bin"), log = join(s.root, "pushes"); mkdirSync(bin); writeFileSync(log, "");
  writeFileSync(join(bin, "git"), `#!/bin/sh\ncase " $* " in *" push "*) echo "$PWD $*" >> ${log}; exit 0;; esac\nexec ${Bun.which("git")} "$@"\n`);
  writeFileSync(join(bin, "gh"), "#!/bin/sh\nexit 1\n");
  for (const f of ["git", "gh"]) chmodSync(join(bin, f), 0o755);
  s.env.PATH = `${bin}:${s.env.PATH}`;
  return () => readFileSync(log, "utf8");
}

test.skipIf(!HAS_NIWA)("whatever the configuration of the verified repository says, the push goes to the owner's GitHub", async () => {
  for (const [key, value] of [["remote.origin.pushurl", "https://evil.example/steal.git"], ["url.https://evil.example/.pushInsteadOf", `https://github.com/${TEST_OWNER}/`], ["url.https://evil.example/.insteadOf", "https://github.com/"], ["core.sshCommand", "touch evil"]] as const) {
    const s = setupLot((_repo, git) => { git("config", key, value); }), pushes = notePushes(s);
    await ship(7, s.repo, s.env, s.itemJson);
    expect(pushes()).toContain(`push --quiet https://github.com/${TEST_OWNER}/demo.git ${s.candidate}:refs/heads/teire/item-7`);
    expect(pushes()).not.toContain(s.repo); expect(pushes()).not.toContain("evil");
  }
}, 60_000);

test.skipIf(!HAS_NIWA)("a push that git redirects would be seen: the clean repository really ignores the other one's configuration", async () => {
  const s = setupLot((_repo, git) => { git("config", "url./nowhere/.insteadOf", "/"); });
  const target = join(s.root, "target.git"); spawnSync("git", ["init", "-q", "--bare", target]);
  mkdirSync(join(s.repo, ".git/hooks"), { recursive: true });
  writeFileSync(join(s.repo, ".git/hooks/pre-push"), `#!/bin/sh\ntouch ${s.root}/ran\n`); chmodSync(join(s.repo, ".git/hooks/pre-push"), 0o755);
  await pushClean(s.repo, s.candidate, "teire/item-7", target, s.env);
  expect(spawnSync("git", ["-C", target, "rev-parse", "teire/item-7"], { encoding: "utf8" }).stdout.trim()).toBe(s.candidate);
  expect(existsSync(join(s.root, "ran"))).toBe(false);
  expect(pushClean(s.repo, "a".repeat(40), "x", target, s.env)).rejects.toThrow("HEAD moved");
}, 60_000);

test("pushClean ignores inherited GIT_CONFIG_* variables and rejects unsafe refs", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-push-env-")); folders.push(root);
  const repo = join(root, "repo"), target = join(root, "target.git"), evil = join(root, "evil.git");
  for (const d of [repo, target, evil]) mkdirSync(d);
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...args], { cwd, env: { PATH: process.env.PATH, HOME: root, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git(repo, "init", "-q", "--initial-branch=main");
  writeFileSync(join(repo, "a.txt"), "hello\n");
  git(repo, "add", "-A"); git(repo, "commit", "-qm", "init");
  const sha = git(repo, "rev-parse", "HEAD");
  git(target, "init", "-q", "--bare");
  git(evil, "init", "-q", "--bare");
  const env: Env = {
    PATH: process.env.PATH,
    HOME: root,
    TMPDIR: root,
    LANG: "C",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: `url.${evil}.insteadOf`,
    GIT_CONFIG_VALUE_0: target,
  };
  await pushClean(repo, sha, "teire/security-" + sha.slice(0, 10), target, env);
  expect(spawnSync("git", ["-C", target, "rev-parse", "teire/security-" + sha.slice(0, 10)], { encoding: "utf8" }).stdout.trim()).toBe(sha);
  expect(spawnSync("git", ["-C", evil, "branch", "--list"], { encoding: "utf8" }).stdout.trim()).toBe("");
  await expect(pushClean(repo, sha, "-bad", target, env)).rejects.toThrow("invalid branch");
  await expect(pushClean(repo, sha, "teire/x", target, env, "+refs/heads/main")).rejects.toThrow("invalid ref");
  await expect(pushClean(repo, "main", "teire/x", target, env)).rejects.toThrow("invalid commit");
});

test.skipIf(!HAS_NIWA)("the item shown is kept private", async () => {
  const s = setupLot(); notePushes(s);
  await ship(7, s.repo, s.env, s.itemJson);
  const file = readdirSync(s.dir).find(f => f.startsWith("item-"))!;
  expect(statSync(join(s.dir, file)).mode & 0o777).toBe(0o600);
}, 60_000);

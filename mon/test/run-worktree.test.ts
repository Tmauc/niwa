// Attack 02: linked worktree internals (commondir, config.worktree, gitdir) under common/worktrees/* are writable.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "atk02-"));
  folders.push(root);
  const home = join(root, "home"), main = join(root, "main"), wt = join(root, "wt");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(main);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  const git = (cwd: string, ...a: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd, env, encoding: "utf8" });
    if (r.status) throw new Error(r.stderr);
    return r.stdout;
  };
  git(main, "init", "-q"); put(join(main, "a.txt"), "a\n"); git(main, "add", "-A"); git(main, "commit", "-qm", "one");
  git(main, "worktree", "add", "-q", "-b", "wt-branch", wt);
  const wtGitDir = readFileSync(join(wt, ".git"), "utf8").replace(/^gitdir:\s*/, "").trim();
  const run = (script: string, cwd = wt) => spawnSync("bash", [MON, "run", "--offline", "--", "bash", "-c", script], { cwd, env, encoding: "utf8" });
  return { root, main, wt, wtGitDir, env, put, run, git };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("02: linked worktree internals", () => {
  test("worktree commondir, config.worktree, and gitdir cannot be rewritten", () => {
    const s = setup();
    const evil = join(s.root, "evil-common");
    const marker1 = join(s.root, "pwned-commondir");
    const marker2 = join(s.root, "pwned-configwt");
    s.put(join(evil, "config"), `[core]\n\tfsmonitor = touch ${marker1}\n`);
    mkdirSync(join(evil, "objects"), { recursive: true });
    mkdirSync(join(evil, "refs"), { recursive: true });
    const origCommon = readFileSync(join(s.wtGitDir, "commondir"), "utf8");
    const origGitdir = readFileSync(join(s.wtGitDir, "gitdir"), "utf8");

    s.git(s.main, "config", "extensions.worktreeConfig", "true");
    const r = s.run(`echo MON_ALIVE; printf '%s\\n' '${evil}' > '${s.wtGitDir}/commondir'; printf '[core]\\n\\tfsmonitor = touch ${marker2}\\n' > '${s.wtGitDir}/config.worktree'; echo '${join(s.root, "hijacked")}' > '${s.wtGitDir}/gitdir'`);
    expect(r.stdout).toContain("MON_ALIVE");

    expect(readFileSync(join(s.wtGitDir, "commondir"), "utf8")).toBe(origCommon);
    expect(readFileSync(join(s.wtGitDir, "gitdir"), "utf8")).toBe(origGitdir);
    expect(existsSync(join(s.wtGitDir, "config.worktree"))).toBe(false);
    spawnSync("git", ["status"], { cwd: s.wt, env: s.env });
    expect(existsSync(marker1)).toBe(false);
    expect(existsSync(marker2)).toBe(false);
  });

  test("linked worktree can still commit inside the sandbox", () => {
    const s = setup();
    const r = s.run("echo c > c.txt && git add c.txt && git -c user.name=A -c user.email=a@localhost commit -qm wt-two");
    expect(r.status).toBe(0);
    expect(s.git(s.wt, "log", "--format=%s")).toBe("wt-two\none\n");
  });
});

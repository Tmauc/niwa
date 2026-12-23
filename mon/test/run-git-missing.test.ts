// Attack 03: objects/info/alternates is writable, and missing locked git/agent paths can be written during run (persisting on SIGKILL).
import { afterEach, describe, expect, test } from "bun:test";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "atk03-"));
  folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(project);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  const git = (...a: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: project, env, encoding: "utf8" });
    if (r.status) throw new Error(r.stderr);
    return r.stdout;
  };
  git("init", "-q"); put(join(project, "a.txt"), "a\n"); git("add", "-A"); git("commit", "-qm", "one");
  const run = (script: string) => spawnSync("bash", [MON, "run", "--offline", "--", "bash", "-c", script], { cwd: project, env, encoding: "utf8" });
  return { root, home, project, env, put, run };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("03: missing locked paths and alternates", () => {
  test("objects/info/alternates and http-alternates cannot be created", () => {
    const s = setup();
    const r = s.run("echo MON_ALIVE; echo /etc > .git/objects/info/alternates; echo https://example.invalid > .git/objects/info/http-alternates");
    expect(r.stdout).toContain("MON_ALIVE");
    expect(existsSync(join(s.project, ".git/objects/info/alternates"))).toBe(false);
    expect(existsSync(join(s.project, ".git/objects/info/http-alternates"))).toBe(false);
  });

  test("missing config.worktree, info, and modules are held read-only even if mon is killed with SIGKILL", async () => {
    const s = setup();
    rmSync(join(s.project, ".git/info"), { recursive: true });
    const started = join(s.project, "mon-alive");
    const proc = spawn("bash", [MON, "run", "--offline", "--", "bash", "-c",
      `touch '${started}'; printf '[core]\\n\\tfsmonitor = evil\\n' > .git/config.worktree 2>/dev/null; mkdir -p .git/info && echo '* diff=evil' > .git/info/attributes 2>/dev/null; mkdir -p .git/modules/sub && echo evil > .git/modules/sub/config 2>/dev/null; sleep 5`,
    ], { cwd: s.project, env: s.env, stdio: "ignore" });
    const deadline = Date.now() + 5_000;
    while (!existsSync(started) && Date.now() < deadline) await Bun.sleep(10);
    expect(existsSync(started)).toBe(true);
    await Bun.sleep(150);
    proc.kill("SIGKILL");
    await new Promise((r) => proc.on("close", r));
    const wtCfg = join(s.project, ".git/config.worktree");
    expect(existsSync(wtCfg) ? readFileSync(wtCfg, "utf8") : "").toBe("");
    expect(existsSync(join(s.project, ".git/info/attributes"))).toBe(false);
    expect(existsSync(join(s.project, ".git/modules/sub/config"))).toBe(false);
  });
});

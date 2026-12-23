// Attack 01: planting .git/commondir in a normal repository hijacks git outside the sandbox.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "atk01-"));
  folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(project);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  const git = (cwd: string, ...a: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd, env, encoding: "utf8" });
    if (r.status) throw new Error(r.stderr);
    return r.stdout;
  };
  git(project, "init", "-q"); put(join(project, "a.txt"), "a\n"); git(project, "add", "-A"); git(project, "commit", "-qm", "one");
  const run = (script: string) => spawnSync("bash", [MON, "run", "--offline", "--", "bash", "-c", script], { cwd: project, env, encoding: "utf8" });
  return { root, project, env, put, run, git };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("01: .git/commondir", () => {
  test("a sandboxed command cannot plant .git/commondir to execute code on host git status", () => {
    const s = setup();
    const evil = join(s.root, "evil-common");
    const marker = join(s.root, "pwned");
    s.put(join(evil, "config"), `[core]\n\tfsmonitor = touch ${marker}\n`);
    mkdirSync(join(evil, "objects"), { recursive: true });
    mkdirSync(join(evil, "refs"), { recursive: true });
    const r = s.run(`echo MON_ALIVE; printf '%s\\n' '${evil}' > .git/commondir`);
    expect(r.stdout).toContain("MON_ALIVE");
    expect(existsSync(join(s.project, ".git/commondir"))).toBe(false);
    spawnSync("git", ["status"], { cwd: s.project, env: s.env });
    expect(existsSync(marker)).toBe(false);
    expect(r.status).not.toBe(0);
  });

  test("normal git status and commit still work inside the sandbox", () => {
    const s = setup();
    const r = s.run("echo b > b.txt && git add b.txt && git -c user.name=A -c user.email=a@localhost commit -qm two && git status --short");
    expect(r.status).toBe(0);
    expect(s.git(s.project, "log", "--format=%s")).toBe("two\none\n");
  });
});

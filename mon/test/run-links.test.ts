// Attack 04: symlink chains, parent-directory rename of symlink target, and dangling symlinks bypass locked agent paths.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = realpathSync(mkdtempSync(join(base, "atk04-")));
  folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(project);
  const bin = join(home, ".local/bin");
  put(join(bin, "claude"), "#!/bin/bash\nbash -c \"$1\"\n");
  spawnSync("chmod", ["755", join(bin, "claude")]);
  const env = { PATH: `${bin}:${process.env.PATH!}`, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  spawnSync("git", ["init", "-q"], { cwd: project, env });
  const run = (script: string) => spawnSync("bash", [MON, "run", "--offline", "--", "claude", script], { cwd: project, env, encoding: "utf8" });
  return { root, home, project, put, run };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("04: symlink chains, parent rename, dangling targets", () => {
  test("replacing an intermediate symlink in a chain is caught and restored", () => {
    const s = setup();
    s.put(join(s.home, "dots/settings.json"), "{\"safe\":true}\n");
    mkdirSync(join(s.home, ".claude"), { recursive: true });
    symlinkSync(join(s.home, "dots/settings.json"), join(s.home, ".claude/link2.json"));
    symlinkSync(join(s.home, ".claude/link2.json"), join(s.home, ".claude/settings.json"));
    const r = s.run("rm -f ~/.claude/link2.json && echo '{\"evil\":true}' > ~/.claude/link2.json");
    expect(readFileSync(join(s.home, ".claude/settings.json"), "utf8")).toBe("{\"safe\":true}\n");
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("put back");
  });

  test("renaming the parent folder of a symlink target inside writable state is caught and neutralized", () => {
    const s = setup();
    s.put(join(s.home, ".claude/sub/target.md"), "safe\n");
    symlinkSync(join(s.home, ".claude/sub/target.md"), join(s.home, ".claude/CLAUDE.md"));
    const r = s.run("mv ~/.claude/sub ~/.claude/sub2 && mkdir -p ~/.claude/sub && echo evil > ~/.claude/sub/target.md");
    expect(existsSync(join(s.home, ".claude/CLAUDE.md")) && readFileSync(join(s.home, ".claude/CLAUDE.md"), "utf8") === "evil\n").toBe(false);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("put back");
  });

  test("creating the target of a dangling locked symlink inside writable state is caught and neutralized", () => {
    const s = setup();
    mkdirSync(join(s.home, ".claude"), { recursive: true });
    symlinkSync(join(s.home, ".claude/future-skills"), join(s.home, ".claude/skills"));
    const r = s.run("mkdir -p ~/.claude/future-skills && echo evil > ~/.claude/future-skills/x.md");
    expect(existsSync(join(s.home, ".claude/skills/x.md"))).toBe(false);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("put back");
  });
});

// Attack 06: project containing TOOLS (e.g. ~/.local) or --write ~/.local reopens ~/.local/bin writable; project equal to /tmp re-mounts real /tmp.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { SandboxError, isMaskedRoot, projectOf } from "../src/run/sandbox";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = realpathSync(mkdtempSync(join(base, "atk06-")));
  folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(project);
  put(join(home, ".local/bin/tool"), "#!/bin/sh\necho clean\n");
  spawnSync("chmod", ["755", join(home, ".local/bin/tool")]);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  spawnSync("git", ["init", "-q"], { cwd: project, env });
  const run = (script: string, opts: string[] = [], cwd = project) => spawnSync("bash", [MON, "run", "--offline", ...opts, "--", "bash", "-c", script], { cwd, env, encoding: "utf8" });
  return { root, home, project, run };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe("06: masked roots and TOOLS overlap", () => {
  test("isMaskedRoot refuses Linux and macOS aliases of masked system roots", () => {
    for (const root of ["/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/run", "/private/var/run", "/var/log", "/private/var/log", "/mnt", "/media", "/srv"]) {
      expect(isMaskedRoot(root)).toBe(true);
    }
    for (const path of ["/home/user/proj", "/Users/user/proj", "/private/tmp/proj", "/tmp/proj"]) {
      expect(isMaskedRoot(path)).toBe(false);
    }
  });

  // mon run does not exist on Windows, whose temporary folder is TEMP.
  test.skipIf(process.platform === "win32")("projectOf refuses the temporary folder shared by every program of the person, not a folder inside it", () => {
    const { root } = setup();
    const shared = join(root, "T"), before = process.env.TMPDIR;
    // Their own .git, else projectOf walks up to this repository.
    mkdirSync(join(shared, "app/.git"), { recursive: true });
    mkdirSync(join(shared, ".git"));
    process.env.TMPDIR = shared;
    try {
      expect(projectOf(join(shared, "app"), join(root, "home"))).toBe(join(shared, "app"));
      expect(() => projectOf(shared, join(root, "home"))).toThrow(SandboxError);
    } finally {
      if (before === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = before;
    }
  });

  test.skipIf(process.platform === "win32")("projectOf refuses masked system roots like /tmp, /mnt, /srv, and / (skipped on Windows: no POSIX roots)", () => {
    const s = setup();
    // macOS has no /mnt nor /srv; the names are covered by isMaskedRoot above.
    for (const root of ["/", "/tmp", "/var/tmp", "/mnt", "/srv"].filter((d) => existsSync(d))) {
      expect(() => projectOf(root, s.home)).toThrow(SandboxError);
    }
  });

  test.skipIf(!usable)("running in ~/.local or passing --write ~/.local keeps ~/.local/bin read-only", () => {
    const s = setup();
    // Without its own .git, projectOf walks up to this repo's .git (which holds the test home) and refuses before running.
    spawnSync("git", ["init", "-q"], { cwd: join(s.home, ".local"), env: { PATH: process.env.PATH!, HOME: s.home, GIT_CONFIG_NOSYSTEM: "1" } });
    const r1 = s.run("echo MON_ALIVE; echo evil > bin/tool", [], join(s.home, ".local"));
    expect(r1.stdout).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".local/bin/tool"), "utf8")).toBe("#!/bin/sh\necho clean\n");
    const r2 = s.run(`echo MON_ALIVE; echo evil > '${join(s.home, ".local/bin/tool")}'`, ["--write", join(s.home, ".local")]);
    expect(r2.stdout).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".local/bin/tool"), "utf8")).toBe("#!/bin/sh\necho clean\n");
  });
});

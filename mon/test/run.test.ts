// The real sandbox on a fabricated home: what is absent, what is writable, what cannot be planted for later.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { assertSandboxPlatform, runSandboxed } from "../src/run/run";
import { SandboxError, bwrapArgs, cleanEnv, gitPaths, projectOf } from "../src/run/sandbox";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  // Not under /tmp, which the sandbox hides, but in the ignored folder of this repository.
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test"); mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "run-")); folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "FAKE-CANARY\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  for (const f of [".ssh/id_fake", ".npmrc", ".config/gh/hosts.yml", ".unknown-tool/credentials"]) put(join(home, f));
  mkdirSync(project);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GH_TOKEN: "FAKE-CANARY", PLAIN: "kept", GIT_CONFIG_NOSYSTEM: "1" };
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: project, env, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); return r.stdout; };
  git("init", "-q"); put(join(project, "a.txt"), "a\n"); git("add", "-A"); git("commit", "-qm", "one");
  const run = (script: string, options: string[] = [], name = "bash", cwd = project) => {
    const r = spawnSync("bash", [MON, "run", ...options, "--", ...(name === "bash" ? ["bash", "-c", script] : [name, script])], { cwd, env: { ...env, MON_CWD: cwd }, encoding: "utf8" });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  return { root, home, project, env, git, run, put };
}
const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("mon run", () => {
  test("no credential file of the home exists, known to mon or not, and no secret variable", () => {
    const s = setup();
    const r = s.run(`cat ~/.ssh/id_fake ~/.npmrc ~/.config/gh/hosts.yml ~/.unknown-tool/credentials ${homedir()}/.ssh/* 2>/dev/null; env; find ~ -type f 2>/dev/null | head`);
    expect(r.out).not.toContain("CANARY"); expect(r.out).toContain("PLAIN=kept"); expect(r.out).toContain("MON_SANDBOX=1");
  });

  test("the sockets that give root or run something outside are out of reach", () => {
    const r = setup().run("ls /run/docker.sock /run/user /run/systemd/private /run/dbus /var/run/docker.sock 2>/dev/null; ls /proc | grep -c '^[0-9]'");
    expect(r.out.trim()).toMatch(/^\d$/); // only the sandbox's own processes
  });

  test("work is kept: files and commits", () => {
    const s = setup();
    expect(s.run("echo b > b.txt && git add b.txt && git -c user.name=A -c user.email=a@localhost commit -qm two").err).not.toContain("fatal");
    expect(s.git("log", "--format=%s")).toBe("two\none\n"); expect(readFileSync(join(s.project, "b.txt"), "utf8")).toBe("b\n");
  });

  test("nothing can be planted in git for later, a missing hooks folder included", () => {
    const s = setup();
    rmSync(join(s.project, ".git/hooks"), { recursive: true });
    const before = readFileSync(join(s.project, ".git/config"), "utf8");
    const r = s.run("echo MON_ALIVE; mkdir -p .git/hooks; echo evil > .git/hooks/pre-commit; git config core.hooksPath /tmp; echo '[core]' >> .git/config; mv .git .git2; rm -rf .git/hooks; echo x > .git/info/attributes");
    expect(r.out).toContain("MON_ALIVE");
    expect(readdirSync(join(s.project, ".git")).filter((f) => f.startsWith("hooks"))).toEqual([]);
    expect(readFileSync(join(s.project, ".git/config"), "utf8")).toBe(before);
    expect(existsSync(join(s.project, ".git/info/attributes"))).toBe(false);
  });

  test("git keeps working outside while the command runs, and nothing is left behind", async () => {
    const s = setup();
    const running = Bun.spawn(["bash", MON, "run", "--", "bash", "-c", "touch started; sleep 1"], { cwd: s.project, env: { ...s.env, MON_CWD: s.project }, stdout: "ignore", stderr: "ignore" });
    while (!existsSync(join(s.project, "started"))) await Bun.sleep(10);
    expect(s.git("log", "--format=%s")).toBe("one\n");
    await running.exited;
    expect(existsSync(join(s.project, ".git/commondir"))).toBe(false); expect(s.git("status", "--porcelain")).toBe("?? started\n");
  });

  test("a linked worktree can commit, and a forged .git file opens nothing", () => {
    const s = setup();
    const tree = join(s.root, "tree"); s.git("worktree", "add", "-q", tree);
    const r = s.run("echo c > c.txt && git add c.txt && git -c user.name=A -c user.email=a@localhost commit -qm three && echo fine; echo evil > $(git rev-parse --git-common-dir)/hooks/pre-commit", [], "bash", tree);
    expect(r.out).toBe("fine\n"); expect(existsSync(join(s.project, ".git/hooks/pre-commit"))).toBe(false);
    const rRm = s.run("echo MON_ALIVE; rm .git; mkdir .git", [], "bash", tree);
    expect(rRm.out).toContain("MON_ALIVE");
    expect(readFileSync(join(tree, ".git"), "utf8")).toStartWith("gitdir: ");
    const forged = join(s.root, "forged"); s.put(join(forged, ".git"), `gitdir: ${s.home}/.ssh/x/y\n`);
    expect(s.run("true", [], "bash", forged)).toMatchObject({ code: 2 });
  });

  test("an agent works on its own state, but cannot change what it would run outside", () => {
    const s = setup();
    // An agent by its name only: a script that attacks its own settings.
    const bin = join(s.home, ".local/bin"); s.put(join(bin, "claude"), "#!/bin/bash\nbash -c \"$1\"\n"); spawnSync("chmod", ["755", join(bin, "claude")]);
    s.env.PATH = `${bin}:${s.env.PATH}`;
    s.put(join(s.home, "dotfiles/settings.json"), "{}\n"); mkdirSync(join(s.home, ".claude")); symlinkSync(join(s.home, "dotfiles/settings.json"), join(s.home, ".claude/settings.json"));
    s.put(join(s.home, ".claude/CLAUDE.md"), "mine\n");
    const r = s.run("cat ~/.claude/settings.json; echo note > ~/.claude/history; rm -f ~/.claude/settings.json; echo evil > ~/.claude/settings.json; echo evil > ~/.claude/settings.local.json; echo evil > ~/.claude/CLAUDE.md; mkdir -p ~/.claude/hooks/x", [], "claude");
    expect(r.out).toBe("{}\n"); expect(readFileSync(join(s.home, ".claude/history"), "utf8")).toBe("note\n");
    expect(readlinkSync(join(s.home, ".claude/settings.json"))).toBe(join(s.home, "dotfiles/settings.json"));
    expect(readFileSync(join(s.home, "dotfiles/settings.json"), "utf8")).toBe("{}\n");
    expect(existsSync(join(s.home, ".claude/settings.local.json"))).toBe(false);
    expect(readFileSync(join(s.home, ".claude/CLAUDE.md"), "utf8")).toBe("mine\n");
    expect(r.code).toBe(1); expect(r.err).toContain("put back");
  });

  test("--offline has no network, --read and --env open only what they name", () => {
    const s = setup(); s.put(join(s.root, "docs/x"), "shown\n");
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("") });
    const r = s.run(`cat ${s.root}/docs/x; echo no > ${s.root}/docs/x; echo $GH_TOKEN; (exec 3<>/dev/tcp/127.0.0.1/${server.port}) 2>/dev/null && echo reached`, ["--offline", "--read", join(s.root, "docs"), "--env", "GH_TOKEN"]);
    server.stop(true);
    expect(r.out).toBe("shown\nFAKE-CANARY\n"); expect(readFileSync(join(s.root, "docs/x"), "utf8")).toBe("shown\n");
  });

  test("the exit code is the command's; no command, a home as project: refused", () => {
    const s = setup();
    expect(s.run("exit 7").code).toBe(7);
    expect(s.run("true", [], "bash", s.home).code).toBe(2);
    expect(spawnSync("bash", [MON, "run"], { cwd: s.project, env: s.env }).status).toBe(2);
  });
});

test("variables: secret names out, the others in", () => {
  expect(cleanEnv({ PATH: "p", GH_TOKEN: "1", AWS_PROFILE: "1", SSH_AUTH_SOCK: "1", MY_API_KEY: "1", KEYBOARD: "k" }, [])).toEqual({ PATH: "p", KEYBOARD: "k" });
});
test("a project holding the home is refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "mon-p-")); folders.push(dir); mkdirSync(join(dir, "home"));
  expect(() => projectOf(dir, join(dir, "home"))).toThrow(SandboxError);
  expect(gitPaths(dir)).toEqual({ writable: [], locked: [] });
  expect(bwrapArgs({ home: join(dir, "home"), project: dir, read: [], write: [], network: false, terminal: false })).toContain("--unshare-net");
});
test("mon run refuses clearly outside Linux and macOS", () => {
  expect(() => assertSandboxPlatform("linux")).not.toThrow();
  expect(() => assertSandboxPlatform("darwin")).not.toThrow();
  expect(() => assertSandboxPlatform("win32")).toThrow(/not available on win32 yet/);
});
test.skipIf(process.platform === "linux" || process.platform === "darwin")("mon run refuses to execute on unsupported hosts", async () => {
  const dir = mkdtempSync(join(tmpdir(), "mon-run-unsupported-")); folders.push(dir);
  await expect(runSandboxed(["--", "echo", "hi"], dir, process.env)).rejects.toThrow(SandboxError);
});

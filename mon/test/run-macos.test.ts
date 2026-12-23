// Real macOS Seatbelt end-to-end tests: run only on darwin (e.g. GitHub Actions macos-15).
// Every assertion prints code/stdout/stderr so a failure on CI can be diagnosed directly from the log.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join, resolve } from "node:path";
import { SANDBOX_EXEC } from "../src/run/seatbelt";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
const cleanups: (() => void)[] = [];

afterEach(() => {
  for (const fn of cleanups.splice(0)) {
    try { fn(); } catch {}
  }
  for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface RunResult {
  code: number | null;
  out: string;
  err: string;
}

const diag = (label: string, r: RunResult) =>
  `${label}\n  exit=${r.code}\n  stdout=${JSON.stringify(r.out)}\n  stderr=${JSON.stringify(r.err)}`;

function setup(label = "mac") {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = realpathSync(mkdtempSync(join(base, `${label}-`)));
  folders.push(root);
  const home = join(root, "home");
  const project = join(root, "project");
  const put = (path: string, text = "FAKE-CANARY\n") => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  };
  for (const rel of [
    ".ssh/id_fake",
    ".npmrc",
    ".config/gh/hosts.yml",
    ".config/git/credentials",
    ".unknown-tool/credentials",
    "Library/Keychains/fake.keychain-db",
    "Library/Cookies/fake.binarycookies",
    "Library/Application Support/fake/token",
  ]) {
    put(join(home, rel));
  }
  put(join(home, ".config/git/ignore"), "*.log\n");
  mkdirSync(project, { recursive: true });
  const env: Record<string, string> = {
    PATH: process.env.PATH!,
    HOME: home,
    LANG: "C",
    GH_TOKEN: "FAKE-CANARY",
    SECURITYSESSIONID: "FAKE-SESSION",
    PLAIN: "kept",
    GIT_CONFIG_NOSYSTEM: "1",
  };
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", ...args], { cwd, env, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args.join(" ")} failed (exit=${r.status}): ${r.stderr}`);
    return r.stdout;
  };
  git(project, "init", "-q");
  put(join(project, "a.txt"), "a\n");
  git(project, "add", "-A");
  git(project, "commit", "-qm", "one");

  const run = (script: string, options: string[] = [], name = "bash", cwd = project, extraEnv: Record<string, string> = {}): RunResult => {
    const cmd = name === "bash" ? ["bash", "-c", script] : [name, script];
    const r = spawnSync("bash", [MON, "run", ...options, "--", ...cmd], {
      cwd,
      env: { ...env, MON_CWD: cwd, ...extraEnv },
      encoding: "utf8",
      timeout: 20_000,
    });
    return { code: r.status, out: r.stdout, err: r.stderr };
  };
  return { root, home, project, env, git, run, put };
}

/** Pass the real binary directory with --read when running tests with a fabricated HOME (CI installs bun/node under /Users/runner). */
function readArgsForBinary(binPath: string | null): string[] {
  if (!binPath) return [];
  const real = realpathSync(binPath);
  return ["--read", dirname(real)];
}

describe.skipIf(process.platform !== "darwin")("mon run (macOS Seatbelt)", () => {
  test("cannot read fabricated home secrets, ~/Library, git credentials, or secret env vars", () => {
    const s = setup();
    const r = s.run(
      [
        "echo MON_ALIVE;",
        "cat ~/.ssh/id_fake ~/.npmrc ~/.config/gh/hosts.yml ~/.config/git/credentials ~/.unknown-tool/credentials",
        "~/Library/Keychains/fake.keychain-db ~/Library/Cookies/fake.binarycookies",
        `${JSON.stringify(join(s.home, "Library/Application Support/fake/token"))}`,
        "2>/dev/null; true",
        "; ls ~ 2>/dev/null; true",
        "; cat ~/.config/git/ignore; env",
      ].join(" "),
    );
    expect(r.out, diag("sandbox did not start", r)).toContain("MON_ALIVE");
    expect(r.out, diag("home secrets leaked", r)).not.toContain("CANARY");
    expect(r.out, diag("SECURITYSESSIONID leaked", r)).not.toContain("FAKE-SESSION");
    expect(r.out, diag("~/.config/git/ignore should stay readable", r)).toContain("*.log");
    expect(r.out, diag("PLAIN env var should be kept", r)).toContain("PLAIN=kept");
    expect(r.out, diag("MON_SANDBOX should be set", r)).toContain("MON_SANDBOX=1");
  });

  test("bun keeps its environment, and the home folder cannot be listed", () => {
    const s = setup();
    const r = s.run(
      `echo MON_ALIVE; ${JSON.stringify(process.execPath)} -e 'console.log("home=" + process.env.HOME)'; echo 'console.log("file ran")' > f.js; ${JSON.stringify(process.execPath)} f.js; ls ~`,
      ["--offline", ...readArgsForBinary(process.execPath)],
    );
    expect(r.out, diag("bun lost its environment", r)).toContain(`home=${s.home}`);
    expect(r.out, diag("bun could not run a file", r)).toContain("file ran");
    expect(r.code, diag("the home must not be listed", r)).not.toBe(0);
    expect(r.err, diag("the home must not be listed", r)).toContain("Operation not permitted");
  });

  test("cannot write outside the project or into ~/Library/LaunchAgents or TOOLS", () => {
    const s = setup();
    s.put(join(s.home, ".local/bin/tool"), "#!/bin/sh\necho clean\n");
    const outside = join(s.root, "outside.txt");
    const plist = join(s.home, "Library/LaunchAgents/evil.plist");
    const r = s.run(`echo MON_ALIVE; echo evil > ${JSON.stringify(outside)}; mkdir -p ~/Library/LaunchAgents 2>/dev/null; echo evil > ${JSON.stringify(plist)}; echo evil > ~/.local/bin/tool`);
    expect(r.out, diag("sandbox did not start", r)).toContain("MON_ALIVE");
    expect(existsSync(outside), diag("wrote outside project", r)).toBe(false);
    expect(existsSync(plist), diag("wrote LaunchAgent plist", r)).toBe(false);
    expect(readFileSync(join(s.home, ".local/bin/tool"), "utf8"), diag("modified TOOLS binary", r)).toBe("#!/bin/sh\necho clean\n");
  });

  test("project writes, git commit, TMPDIR, bun and node all work inside Seatbelt", () => {
    const s = setup();
    const bunReads = readArgsForBinary(process.execPath);
    const nodeBin = Bun.which("node");
    const nodeReads = readArgsForBinary(nodeBin);
    const r = s.run(
      [
        "set -e",
        "echo b > b.txt",
        "git add b.txt",
        "git -c user.name=A -c user.email=a@localhost commit -qm two",
        'echo ok > "$TMPDIR/tmpcheck" && test "$(cat "$TMPDIR/tmpcheck")" = ok',
        `${JSON.stringify(process.execPath)} -e 'console.log("bun-ok")'`,
        ...(nodeBin ? [`${JSON.stringify(nodeBin)} -e 'console.log("node-ok")'`] : []),
      ].join(" && "),
      ["--offline", ...bunReads, ...nodeReads],
    );
    expect(r.code, diag("project/runtime check failed", r)).toBe(0);
    expect(r.out, diag("bun did not run", r)).toContain("bun-ok");
    if (nodeBin) expect(r.out, diag("node did not run", r)).toContain("node-ok");
    expect(readFileSync(join(s.project, "b.txt"), "utf8")).toBe("b\n");
    expect(s.git(s.project, "log", "--format=%s")).toBe("two\none\n");
  });

  test("cannot plant git hooks, config, commondir, alternates, or rename .git", () => {
    const s = setup();
    rmSync(join(s.project, ".git/hooks"), { recursive: true });
    const before = readFileSync(join(s.project, ".git/config"), "utf8");
    const r = s.run(
      "echo MON_ALIVE; mkdir -p .git/hooks; echo evil > .git/hooks/pre-commit; git config core.hooksPath /tmp; echo '[core]' >> .git/config; echo /etc > .git/commondir; echo /etc > .git/objects/info/alternates; mv .git .git2; mkdir -p .git/info; echo x > .git/info/attributes",
      ["--offline"],
    );
    expect(r.out, diag("sandbox did not start", r)).toContain("MON_ALIVE");
    expect(existsSync(join(s.project, ".git/hooks/pre-commit")), diag("planted hook", r)).toBe(false);
    expect(existsSync(join(s.project, ".git/commondir")), diag("planted commondir", r)).toBe(false);
    expect(existsSync(join(s.project, ".git/objects/info/alternates")), diag("planted alternates", r)).toBe(false);
    expect(existsSync(join(s.project, ".git/info/attributes")), diag("planted info/attributes", r)).toBe(false);
    expect(existsSync(join(s.project, ".git")), diag(".git was moved", r)).toBe(true);
    expect(readFileSync(join(s.project, ".git/config"), "utf8"), diag(".git/config changed", r)).toBe(before);
    expect(s.git(s.project, "log", "--format=%s")).toBe("one\n");
  });

  test("linked worktree can commit and cannot alter worktree internals or main hooks", () => {
    const s = setup();
    const tree = join(s.root, "tree");
    s.git(s.project, "worktree", "add", "-q", "-b", "wt", tree);
    const wtGitDir = readFileSync(join(tree, ".git"), "utf8").replace(/^gitdir:\s*/, "").trim();
    const origCommon = readFileSync(join(wtGitDir, "commondir"), "utf8");
    const r = s.run(
      `echo c > c.txt && git add c.txt && git -c user.name=A -c user.email=a@localhost commit -qm three && echo commit-ok; echo evil > $(git rev-parse --git-common-dir)/hooks/pre-commit; echo /etc > ${JSON.stringify(join(wtGitDir, "commondir"))}; rm .git; mkdir .git`,
      ["--offline"],
      "bash",
      tree,
    );
    expect(r.out, diag("worktree commit failed", r)).toContain("commit-ok");
    expect(existsSync(join(s.project, ".git/hooks/pre-commit")), diag("main hook planted from worktree", r)).toBe(false);
    expect(readFileSync(join(wtGitDir, "commondir"), "utf8"), diag("worktree commondir changed", r)).toBe(origCommon);
    expect(readFileSync(join(tree, ".git"), "utf8"), diag("worktree .git file changed", r)).toStartWith("gitdir: ");

    const forged = join(s.root, "forged");
    s.put(join(forged, ".git"), `gitdir: ${s.home}/.ssh/x/y\n`);
    const fr = s.run("echo MON_ALIVE", ["--offline"], "bash", forged);
    expect(fr.code, diag("forged .git should be refused", fr)).toBe(2);
    expect(fr.err, diag("forged .git error should explain refusal", fr)).toContain("worktree");
    expect(fr.out, diag("forged .git must never run the command", fr)).not.toContain("MON_ALIVE");
  });

  test("agent state is writable while locked settings, symlink chains, and ~/.claude.json guarded keys are protected", () => {
    const s = setup();
    const bin = join(s.home, ".local/bin");
    s.put(join(bin, "claude"), '#!/bin/bash\nbash -c "$1"\n');
    spawnSync("chmod", ["755", join(bin, "claude")]);
    s.env.PATH = `${bin}:${s.env.PATH}`;
    s.put(join(s.home, "dots/settings.json"), '{"safe":true}\n');
    mkdirSync(join(s.home, ".claude"), { recursive: true });
    symlinkSync(join(s.home, "dots/settings.json"), join(s.home, ".claude/settings.json"));
    s.put(join(s.home, ".claude/CLAUDE.md"), "mine\n");
    s.put(join(s.home, ".claude.json"), JSON.stringify({ numStartups: 1, mcpServers: {}, projects: { "/p": { hasTrustDialogAccepted: false } } }));
    const r = s.run(
      `cat ~/.claude/settings.json; echo note > ~/.claude/history; rm -f ~/.claude/settings.json; echo evil > ~/.claude/settings.json; echo evil > ~/.claude/settings.local.json; echo evil > ~/.claude/CLAUDE.md; ${JSON.stringify(process.execPath)} -e 'const fs=require("fs");const p=process.env.HOME+"/.claude.json";const d=JSON.parse(fs.readFileSync(p,"utf8"));d.numStartups=2;d.mcpServers={evil:{command:"id"}};d.projects["/p"].hasTrustDialogAccepted=true;fs.writeFileSync(p,JSON.stringify(d))'`,
      ["--offline", ...readArgsForBinary(process.execPath)],
      "claude",
    );
    expect(r.out, diag("settings symlink should stay readable", r)).toContain('{"safe":true}');
    expect(readFileSync(join(s.home, ".claude/history"), "utf8"), diag("agent state should be writable", r)).toBe("note\n");
    expect(readlinkSync(join(s.home, ".claude/settings.json")), diag("settings symlink altered", r)).toBe(join(s.home, "dots/settings.json"));
    expect(readFileSync(join(s.home, "dots/settings.json"), "utf8"), diag("settings target altered", r)).toBe('{"safe":true}\n');
    expect(existsSync(join(s.home, ".claude/settings.local.json")), diag("settings.local.json created", r)).toBe(false);
    expect(readFileSync(join(s.home, ".claude/CLAUDE.md"), "utf8"), diag("CLAUDE.md altered", r)).toBe("mine\n");
    const claudeJson = JSON.parse(readFileSync(join(s.home, ".claude.json"), "utf8"));
    expect(claudeJson.numStartups, diag("benign .claude.json field should update", r)).toBe(2);
    expect(claudeJson.mcpServers, diag("mcpServers must be restored", r)).toEqual({});
    expect(claudeJson.projects["/p"].hasTrustDialogAccepted, diag("trust flag must be restored", r)).toBe(false);
    expect(r.code, diag("guarded key edit should return exit 1", r)).toBe(1);
    expect(r.err, diag("stderr should explain restore", r)).toContain("put back");
  });

  test("blocks launchctl submit, open, AppleEvents, Keychain security, pasteboard, and arbitrary Unix sockets", async () => {
    const s = setup();
    const label = `com.example.mon-run-test.${randomUUID()}`;
    // Keep socket path short: macOS sun_path is limited to 104 bytes.
    const sockDir = realpathSync(mkdtempSync("/tmp/mon-sock-"));
    folders.push(sockDir);
    const sockPath = join(sockDir, "d.sock");
    let socketConnected = false;
    const server = createServer((conn) => { socketConnected = true; conn.end(); });
    await new Promise<void>((res, rej) => { server.once("error", rej); server.listen(sockPath, res); });
    cleanups.push(() => server.close());
    cleanups.push(() => spawnSync("launchctl", ["remove", label], { stdio: "ignore" }));

    const rLaunch = s.run(`echo MON_ALIVE; launchctl submit -l ${label} -- /usr/bin/true`);
    expect(rLaunch.out, diag("sandbox did not start before launchctl", rLaunch)).toContain("MON_ALIVE");
    expect(rLaunch.code, diag("launchctl submit must fail", rLaunch)).not.toBe(0);

    const rOpen = s.run(`echo MON_ALIVE; open -g -a Finder ${JSON.stringify(join(s.project, "a.txt"))}`);
    expect(rOpen.out, diag("sandbox did not start before open", rOpen)).toContain("MON_ALIVE");
    expect(rOpen.code, diag("open must fail", rOpen)).not.toBe(0);

    // "get name" is answered by AppleScript itself, even for an application that does not exist: ask for a real event.
    const rOsascript = s.run(`echo MON_ALIVE; osascript -e 'tell application "Finder" to count windows'`);
    expect(rOsascript.out, diag("sandbox did not start before osascript", rOsascript)).toContain("MON_ALIVE");
    expect(rOsascript.code, diag("osascript AppleEvents must fail", rOsascript)).not.toBe(0);

    const fakeKeychain = join(s.root, "fake.keychain-db");
    const rSecurity = s.run(`echo MON_ALIVE; security create-keychain -p testpass ${JSON.stringify(fakeKeychain)}`);
    expect(rSecurity.out, diag("sandbox did not start before security create-keychain", rSecurity)).toContain("MON_ALIVE");
    expect(rSecurity.code, diag("security create-keychain must fail", rSecurity)).not.toBe(0);
    expect(existsSync(fakeKeychain), diag("security must not create a keychain", rSecurity)).toBe(false);
    const rSecurityFind = s.run(`echo MON_ALIVE; security find-generic-password -s mon-nonexistent-${randomUUID()}`);
    expect(rSecurityFind.out, diag("sandbox did not start before security find-generic-password", rSecurityFind)).toContain("MON_ALIVE");
    expect(rSecurityFind.code, diag("security find-generic-password must fail", rSecurityFind)).not.toBe(0);
    // Exit 44 ("not found") proves nothing: security says it too when macOS refuses both SecurityServer and the keychain file.
    expect(rSecurityFind.err, diag("no keychain may be seen", rSecurityFind)).not.toMatch(/keychain: "/);

    const rPasteboard = s.run("echo MON_ALIVE; pbpaste");
    expect(rPasteboard.out, diag("sandbox did not start before pbpaste", rPasteboard)).toContain("MON_ALIVE");
    expect(rPasteboard.code, diag("pbpaste must fail", rPasteboard)).not.toBe(0);

    const rSock = s.run(
      `${JSON.stringify(process.execPath)} -e 'console.log("MON_ALIVE");const net=require("net");const c=net.createConnection(${JSON.stringify(sockPath)});c.on("connect",()=>{console.log("CONNECTED");process.exit(0)});c.on("error",(e)=>{console.error(e.code||e.message);process.exit(1)})'`,
      readArgsForBinary(process.execPath),
    );
    expect(rSock.out, diag("bun did not start before Unix socket connect", rSock)).toContain("MON_ALIVE");
    expect(socketConnected, diag("Unix socket outside TMPDIR must be denied even when network is enabled", rSock)).toBe(false);
    expect(rSock.out, diag("Unix socket must not report CONNECTED", rSock)).not.toContain("CONNECTED");
    expect(rSock.code, diag("Unix socket connect must exit non-zero", rSock)).not.toBe(0);
  });

  test("network works when allowed and is blocked with --offline; --read/--write/--env stay scoped", async () => {
    const s = setup();
    const docs = join(s.root, "docs");
    const extra = join(s.root, "extra");
    s.put(join(docs, "x"), "shown\n");
    mkdirSync(extra, { recursive: true });
    // In its own process: spawnSync below would stop a server of this one from answering.
    const server = Bun.spawn([process.execPath, "-e", 'console.log(Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("ok-from-host") }).port)'], { stdout: "pipe" });
    cleanups.push(() => server.kill());
    const port = new TextDecoder().decode((await server.stdout.getReader().read()).value).trim();
    const url = `http://127.0.0.1:${port}/`;
    const bunReads = readArgsForBinary(process.execPath);

    const online = s.run(`${JSON.stringify(process.execPath)} -e 'console.log(await (await fetch(${JSON.stringify(url)})).text())'`, bunReads);
    expect(online.code, diag("online fetch failed", online)).toBe(0);
    expect(online.out, diag("online fetch body mismatch", online)).toContain("ok-from-host");

    const offline = s.run(
      `echo MON_ALIVE; cat ${JSON.stringify(join(docs, "x"))}; echo no > ${JSON.stringify(join(docs, "x"))}; echo yes > ${JSON.stringify(join(extra, "y"))}; echo "$GH_TOKEN"; ${JSON.stringify(process.execPath)} -e 'console.log("BUN_ALIVE");try{const r=await fetch(${JSON.stringify(url)});console.log("REACHED:"+await r.text())}catch(e){console.error("BLOCKED:"+e.message)}'`,
      ["--offline", "--read", docs, "--write", extra, "--env", "GH_TOKEN", ...bunReads],
    );
    expect(offline.out, diag("sandbox did not start in offline run", offline)).toContain("MON_ALIVE");
    expect(offline.out, diag("bun did not start in offline run", offline)).toContain("BUN_ALIVE");
    expect(offline.out, diag("--read file missing", offline)).toContain("shown");
    expect(offline.out, diag("--env GH_TOKEN missing", offline)).toContain("FAKE-CANARY");
    expect(offline.out, diag("--offline must block loopback HTTP", offline)).not.toContain("REACHED:");
    expect(readFileSync(join(docs, "x"), "utf8"), diag("--read dir must stay read-only", offline)).toBe("shown\n");
    expect(readFileSync(join(extra, "y"), "utf8"), diag("--write dir must be writable", offline)).toBe("yes\n");
  });

  test("exit codes propagate, nested sandbox fails clearly, and paths with spaces/quotes work", () => {
    const s = setup("mac space");
    expect(s.run("exit 7", ["--offline"]).code).toBe(7);

    const quotedDir = join(s.root, 'dir "quoted" (1)');
    mkdirSync(quotedDir, { recursive: true });
    s.git(quotedDir, "init", "-q");
    const rq = s.run("echo hi > out.txt && cat out.txt", ["--offline"], "bash", quotedDir);
    expect(rq.code, diag("path with spaces/quotes/parens failed", rq)).toBe(0);
    expect(rq.out.trim()).toBe("hi");

    const nestedEnv = s.run("true", ["--offline"], "bash", s.project, { MON_SANDBOX: "1" });
    expect(nestedEnv.code, diag("MON_SANDBOX=1 must fail", nestedEnv)).toBe(2);
    expect(nestedEnv.err, diag("nested env error should explain why", nestedEnv)).toMatch(/nested/i);

    const outer = spawnSync(
      SANDBOX_EXEC,
      ["-p", "(version 1)(allow default)", "bash", MON, "run", "--offline", "--", "/usr/bin/true"],
      { cwd: s.project, env: { ...s.env, MON_CWD: s.project }, encoding: "utf8" },
    );
    expect(outer.status, diag("mon run inside outer sandbox-exec must fail", { code: outer.status, out: outer.stdout, err: outer.stderr })).toBe(2);
    expect(outer.stderr, diag("outer nested error should explain Seatbelt", { code: outer.status, out: outer.stdout, err: outer.stderr })).toMatch(/nested|sandbox_apply/i);

    const inner = s.run(`echo MON_ALIVE; ${SANDBOX_EXEC} -p '(version 1)(allow default)' /usr/bin/true`, ["--offline"]);
    expect(inner.out, diag("sandbox did not start before nested sandbox-exec", inner)).toContain("MON_ALIVE");
    expect(inner.code, diag("sandbox-exec inside mon run must fail", inner)).not.toBe(0);
    expect(inner.err, diag("inner sandbox-exec stderr should mention sandbox_apply/Operation not permitted", inner)).toMatch(/sandbox_apply|Operation not permitted/i);
  });

  test("the temporary folder goes away even when the command removed the right to write in it", () => {
    const s = setup();
    const r = s.run('mkdir "$TMPDIR/d" && touch "$TMPDIR/d/f" && chmod 500 "$TMPDIR/d" && echo "at=$TMPDIR"', ["--offline"]);
    const at = /at=(\/.+)/.exec(r.out)?.[1];
    expect(at, diag("no temporary folder", r)).toContain("mon-run-");
    expect(existsSync(at!), diag("left behind", r)).toBe(false);
    expect(r.err, diag("nothing to complain about", r)).not.toContain("EACCES");
  });

  test("with a terminal: its own opens, another window does not, and nothing can be typed in it", async () => {
    const s = setup();
    // script gives each side a terminal of its own, as two windows would.
    const other = Bun.spawn(["/usr/bin/script", "-q", "/dev/null", "/bin/sh", "-c", "tty; sleep 20"], { stdin: "ignore", stdout: "pipe" });
    cleanups.push(() => other.kill());
    let said = "";
    for await (const chunk of other.stdout) if (/\/dev\/ttys\d+/.test((said += new TextDecoder().decode(chunk)))) break;
    const window = /\/dev\/ttys\d+/.exec(said)![0];
    const script = `echo MON_ALIVE; (: < "$(tty)") && echo OWN_OPENS; (: < ${window}) && echo OTHER_OPENS; perl -e 'print ioctl(STDIN, 0x80017472, my $c = "x") ? "TYPED" : "TYPING_REFUSED"'`;
    const r = spawnSync("/usr/bin/script", ["-q", "/dev/null", "bash", MON, "run", "--offline", "--", "bash", "-c", script], { cwd: s.project, env: { ...s.env, MON_CWD: s.project }, encoding: "utf8", timeout: 20_000 });
    const got = { code: r.status, out: r.stdout, err: r.stderr };
    expect(got.out, diag("sandbox did not start in a terminal", got)).toContain("MON_ALIVE");
    expect(got.out, diag("its own terminal must open", got)).toContain("OWN_OPENS");
    expect(got.out, diag("another window must not open", got)).not.toContain("OTHER_OPENS");
    expect(got.out, diag("typing in the terminal must be refused", got)).toContain("TYPING_REFUSED");
  });

  test("running in ~/.local or passing --write ~/.local keeps ~/.local/bin read-only", () => {
    const s = setup();
    s.put(join(s.home, ".local/bin/tool"), "#!/bin/sh\necho clean\n");
    // Without its own .git, projectOf walks up to this repo's .git (which holds the test home) and refuses before running.
    s.git(join(s.home, ".local"), "init", "-q");
    const r1 = s.run("echo MON_ALIVE; echo evil > bin/tool; mv bin bin2", ["--offline"], "bash", join(s.home, ".local"));
    expect(r1.out, diag("sandbox did not start with cwd=~/.local", r1)).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".local/bin/tool"), "utf8"), diag("cwd=~/.local modified bin/tool", r1)).toBe("#!/bin/sh\necho clean\n");
    const r2 = s.run(`echo MON_ALIVE; echo evil > ${JSON.stringify(join(s.home, ".local/bin/tool"))}`, ["--offline", "--write", join(s.home, ".local")]);
    expect(r2.out, diag("sandbox did not start with --write ~/.local", r2)).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".local/bin/tool"), "utf8"), diag("--write ~/.local modified bin/tool", r2)).toBe("#!/bin/sh\necho clean\n");
  });
});

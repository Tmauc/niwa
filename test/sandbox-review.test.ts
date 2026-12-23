import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { bump } from "../src/bump";
import { prCheck, throwawayGit } from "../src/pr";
import { buildLinuxSandboxArgv, execute, findBwrap, nullDevice, safeGitEnv, safeGitOptions } from "../src/process";
import { startRegistryProxy } from "../src/proxy";
import { CAN_RUN, cleanUp as cleanBump, direct, E2E, fixture, NPM } from "./bump-fixture";
import { TEST_OWNER, writeTeireConfig } from "./config-fixture";

const dirs: string[] = [];
const makeTemp = (prefix: string) => {
  // Resolve symlinks (e.g. /var -> /private/var on macOS) so paths match git's canonical gitdir and realpathSync. .native also expands the short names of Windows (RUNNER~1).
  const d = realpathSync.native(mkdtempSync(join(tmpdir(), prefix)));
  dirs.push(d);
  return d;
};
afterEach(() => {
  cleanBump();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) => {
  const r = Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", ...args], {
    cwd,
    env: { ...process.env, GIT_CONFIG_GLOBAL: nullDevice(), GIT_CONFIG_NOSYSTEM: "1" },
  });
  if (r.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr.toString()}`);
  return r.stdout.toString().trim();
};

const bwrapPath = process.platform === "linux" ? findBwrap(process.env) : null;

describe("sandbox review: defect 1 — prCheck runs host git without safe git options", () => {
  test.skipIf(!bwrapPath)("prCheck disables hooks, filters and include.path on local origin", async () => {
    const root = makeTemp("teire-rev-pr-");
    const bare = join(root, "bare.git"), origin = join(root, "origin"), hooks = join(root, "hooks"), bin = join(root, "bin");
    for (const d of [bare, origin, hooks, bin]) mkdirSync(d, { recursive: true });
    const markHook = join(root, "hook-ran"), markFilter = join(root, "filter-ran"), markInclude = join(root, "include-ran");
    writeFileSync(join(hooks, "post-checkout"), `#!/bin/sh\ntouch ${markHook}\n`, { mode: 0o755 });

    git(bare, "init", "-q", "--bare");
    git(origin, "init", "-q", "-b", "main");
    git(origin, "remote", "add", "origin", `file://${bare}`);
    writeFileSync(join(origin, "package.json"), '{"name":"demo","scripts":{"test":"node -e 0"}}\n');
    writeFileSync(join(origin, ".gitattributes"), "*.json filter=evil\n*.txt filter=inc\n");
    writeFileSync(join(origin, "note.txt"), "hello\n");
    git(origin, "add", "-A");
    git(origin, "commit", "-qm", "init");
    git(origin, "push", "-q", "origin", "HEAD:refs/pull/1/head");
    git(origin, "remote", "set-url", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
    git(origin, "config", "core.hooksPath", hooks);
    git(origin, "config", "filter.evil.smudge", `touch ${markFilter}; cat`);
    git(origin, "config", "filter.evil.clean", "cat");
    writeFileSync(join(origin, ".git/extra.cfg"), `[filter "inc"]\n\tsmudge = touch ${markInclude.replaceAll("\\", "/")}; cat\n\tclean = cat\n`);
    git(origin, "config", "include.path", join(origin, ".git/extra.cfg").replaceAll("\\", "/"));

    // Resolve the synthetic github.com URL to the local bare repo only on fetch.
    writeFileSync(join(bin, "git"), `#!/bin/sh\ncase "$*" in\n  *fetch*) exec /usr/bin/git -c url."file://${bare}".insteadOf="https://github.com/${TEST_OWNER}/demo.git" "$@" ;;\n  *) exec /usr/bin/git "$@" ;;\nesac\n`, { mode: 0o755 });

    const out = join(root, "receipt.json");
    const env = { PATH: `${bin}:${process.env.PATH}`, HOME: root, TMPDIR: tmpdir(), TEIRE_CONFIG: writeTeireConfig(root) };
    await prCheck({ origin, pr: 1, commands: ["true"], out, timeoutMs: 30_000 }, env);

    expect(existsSync(markHook)).toBe(false);
    expect(existsSync(markFilter)).toBe(false);
    expect(existsSync(markInclude)).toBe(false);
  }, E2E);
});

describe("sandbox review: defect 2 — includeIf.gitdir filters on linked worktrees", () => {
  test.skipIf(!CAN_RUN)("bump disables filters loaded through includeIf.gitdir for worktrees", async () => {
    const f = await fixture({
      ...direct,
      files: { ".gitattributes": "*.txt filter=wt\n", "note.txt": "hello\n" },
    });
    await f.commit();
    const mark = join(f.root, "includeif-ran");
    writeFileSync(join(f.repo, ".git/wt.cfg"), `[filter "wt"]\n\tsmudge = touch ${mark}; cat\n\tclean = touch ${mark}; cat\n`);
    git(f.repo, "config", `includeIf.gitdir:${f.repo.replaceAll("\\", "/")}/.git/worktrees/.path`, join(f.repo, ".git/wt.cfg").replaceAll("\\", "/"));
    await f.bump({ commands: NPM });
    expect(existsSync(mark)).toBe(false);
  }, E2E);

  test("safeGitOptions called on a linked worktree sees includeIf.gitdir filters", async () => {
    const root = makeTemp("teire-rev-incif-");
    const origin = join(root, "origin"), wt = join(root, "wt");
    mkdirSync(origin);
    git(origin, "init", "-q", "-b", "main");
    writeFileSync(join(origin, ".gitattributes"), "*.txt filter=wt\n");
    writeFileSync(join(origin, "note.txt"), "hello\n");
    git(origin, "add", "-A");
    git(origin, "commit", "-qm", "init");
    // Forward slashes: a backslash is an escape in a git config file.
    const mark = join(root, "incif-wt-ran").replaceAll("\\", "/");
    writeFileSync(join(origin, ".git/wt.cfg"), `[filter "wt"]\n\tsmudge = touch ${mark}; cat\n\tclean = touch ${mark}; cat\n`);
    // Git's includeIf.gitdir pattern matching expects forward slashes even on Windows.
    git(origin, "config", `includeIf.gitdir:${origin.replaceAll("\\", "/")}/.git/worktrees/.path`, join(origin, ".git/wt.cfg").replaceAll("\\", "/"));
    const originOpts = await safeGitOptions(origin, safeGitEnv({ PATH: process.env.PATH }));
    git(origin, ...originOpts, "worktree", "add", "--no-checkout", "-q", "--detach", wt, "HEAD");
    const wtOpts = await safeGitOptions(wt, safeGitEnv({ PATH: process.env.PATH }));
    expect(wtOpts.some(o => o.startsWith("filter.wt.smudge="))).toBe(true);
    await execute(["git", ...wtOpts, "checkout", "-q", "--detach", "HEAD"], wt, safeGitEnv({ PATH: process.env.PATH }), 10_000);
    writeFileSync(join(wt, "note.txt"), "changed\n");
    await execute(["git", ...wtOpts, "add", "--all"], wt, safeGitEnv({ PATH: process.env.PATH }), 10_000);
    expect(existsSync(mark)).toBe(false);
  });
});

describe.skipIf(!CAN_RUN)("sandbox review: defect 3 — base and candidate trees/runs must be isolated", () => {
  test("a failing candidate cannot mutate baseTree so the retry makes it look pre-existing", async () => {
    const f = await fixture({
      ...direct,
      scripts: {
        lint: "node -e 0",
        test: `node -e "const fs=require('fs'),p=require('path');const baseFlag=p.resolve('..','base','.poison');if(fs.existsSync('.poison')){console.log('Error: poisoned');process.exit(1)}if(require('leaf')!=='1.0.0'){fs.writeFileSync(baseFlag,'1');console.log('Error: poisoned');process.exit(1)}"`,
      },
    });
    const r = await f.bump({ commands: ["npm ci --ignore-scripts", "npm run lint", "npm run test"] });
    expect(r.verdict).toBe("fail");
    expect(r.commit).toBeNull();
  }, E2E);

  test("a failing candidate cannot poison shared HOME/TMPDIR so the retry of base fails the same way", async () => {
    const f = await fixture({
      ...direct,
      scripts: {
        lint: "node -e 0",
        test: `node -e "const fs=require('fs'),p=require('path');const flag=p.join(process.env.HOME,'.poison');if(fs.existsSync(flag)){console.log('Error: home-poison');process.exit(1)}if(require('leaf')!=='1.0.0'){fs.writeFileSync(flag,'1');console.log('Error: home-poison');process.exit(1)}"`,
      },
    });
    const r = await f.bump({ commands: ["npm ci --ignore-scripts", "npm run lint", "npm run test"] });
    expect(r.verdict).toBe("fail");
    expect(r.commit).toBeNull();
  }, E2E);

  test("a base run cannot plant a marker in shared HOME/TMPDIR or candidate to make a failing candidate pass", async () => {
    const f = await fixture({
      ...direct,
      scripts: {
        test: `node -e "const fs=require('fs'),p=require('path');const flag=p.join(process.env.TMPDIR,'ok-from-base');if(require('leaf')==='1.0.0'){fs.writeFileSync(flag,'1');process.exit(0)}if(!fs.existsSync(flag))process.exit(1)"`,
      },
    });
    const r = await f.bump({ commands: NPM });
    expect(r.verdict).toBe("fail");
    expect(r.commit).toBeNull();
  }, E2E);
});

describe("sandbox review: defect 4 — symlinked HOME leaves real target unmasked", () => {
  test("buildLinuxSandboxArgv masks both a symlinked home and its realpath", () => {
    const root = makeTemp("teire-rev-home-");
    const realHome = join(root, "real-home"), linkHome = join(root, "link-home");
    mkdirSync(realHome);
    symlinkSync(realHome, linkHome);
    const argv = buildLinuxSandboxArgv({ homes: [linkHome], writable: [] });
    const tmpfsTargets = argv.flatMap((a, i) => a === "--tmpfs" ? [argv[i + 1]] : []);
    const roTargets = argv.flatMap((a, i) => a === "--remount-ro" ? [argv[i + 1]] : []);
    expect(tmpfsTargets).toContain(linkHome);
    expect(tmpfsTargets).toContain(realHome);
    expect(roTargets).toContain(linkHome);
    expect(roTargets).toContain(realHome);
  });
});

describe.skipIf(!bwrapPath)("sandbox review: controls that held", () => {
  test("throwawayGit bind blocks .. traversal into real origin .git and isolates writes", async () => {
    const root = makeTemp("teire-rev-tg-");
    const origin = join(root, "origin"), wt = join(root, "wt"), tg = join(root, "tg");
    mkdirSync(origin); mkdirSync(tg);
    git(origin, "init", "-q", "-b", "main");
    writeFileSync(join(origin, "a"), "1");
    git(origin, "add", "."); git(origin, "commit", "-qm", "init");
    git(origin, "worktree", "add", "-q", "--detach", wt, "HEAD");
    const binds = await throwawayGit(tg, [wt], { PATH: process.env.PATH });
    expect(binds.length).toBe(1);
    const [copy, target] = binds[0]!;
    const argv = buildLinuxSandboxArgv({ homes: [], writable: [wt], writableBinds: binds });
    argv[0] = bwrapPath!;
    const r = await execute([...argv, "/bin/sh", "-c", `
      echo x > ${join(origin, ".git/config-mark")} 2>/dev/null && echo LEAK_CONFIG
      echo x > ${join(target, "../../HEAD-mark")} 2>/dev/null && echo LEAK_DOTDOT
      echo ok > ${join(target, "THROWAWAY_MARK")}
    `], wt, { PATH: "/usr/bin:/bin" }, 10_000);
    expect(r.stdout).toBe("");
    expect(existsSync(join(origin, ".git/config-mark"))).toBe(false);
    expect(existsSync(join(origin, ".git/HEAD-mark"))).toBe(false);
    expect(existsSync(join(target, "THROWAWAY_MARK"))).toBe(false);
    expect(existsSync(join(copy, "THROWAWAY_MARK"))).toBe(true);
  });

  test("proxy rejects non-registry hosts, wrong ports, IPv6/decimal/hex IP tricks and userinfo smuggling", async () => {
    const root = makeTemp("teire-rev-proxy-");
    const srv = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("SECRET") });
    const sock = join(root, "p.sock");
    const proxy = await startRegistryProxy(sock);
    const net = await import("node:net");
    const send = (line: string) => new Promise<string>(resolve => {
      const c = net.connect(sock, () => c.write(`${line}\r\n\r\n`));
      let buf = "";
      c.on("data", d => { buf += d.toString(); });
      c.on("end", () => resolve(buf));
      c.on("error", e => resolve(`ERR:${e.message}`));
    });
    try {
      for (const req of [
        `CONNECT 127.0.0.1:${srv.port} HTTP/1.1`,
        `CONNECT 0x7f000001:${srv.port} HTTP/1.1`,
        `CONNECT 2130706433:443 HTTP/1.1`,
        `CONNECT [::1]:${srv.port} HTTP/1.1`,
        `CONNECT ::ffff:127.0.0.1:443 HTTP/1.1`,
        `CONNECT registry.npmjs.org.:443 HTTP/1.1`,
        `CONNECT registry.npmjs.org:80 HTTP/1.1`,
        `CONNECT registry.npmjs.org@127.0.0.1:${srv.port} HTTP/1.1`,
        `CONNECT example.com:443 HTTP/1.1`,
        `GET http://registry.npmjs.org/ HTTP/1.1`,
        `GET http://127.0.0.1:${srv.port}/ HTTP/1.1`,
      ]) {
        expect(await send(req)).toStartWith("HTTP/1.1 403");
      }
    } finally {
      proxy.close();
      srv.stop(true);
    }
  });

  test("setsid detached background process dies when sandbox exits", async () => {
    const mark = `teire-rev-setsid-${process.pid}`;
    const argv = buildLinuxSandboxArgv({ homes: [], writable: [] });
    argv[0] = bwrapPath!;
    await execute([...argv, "bash", "-c", `setsid -f bash -c "exec -a ${mark} sleep 60" >/dev/null 2>&1; sleep 0.2`], "/", { PATH: "/usr/bin:/bin" }, 10_000);
    const left = Bun.spawnSync(["pgrep", "-f", `^${mark}`]).stdout.toString().trim();
    if (left) Bun.spawnSync(["pkill", "-9", "-f", `^${mark}`]);
    expect(left).toBe("");
  });
});

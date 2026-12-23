import { describe, expect, test } from "bun:test";
import { createSandbox, githubAuthEnv, planCommands, prCheck, prSandboxArgv, proves } from "../src/pr";
import { startRegistryProxy } from "../src/proxy";
import { networkInterfaces, tmpdir } from "node:os";

const dir = (files: string[], scripts: Record<string, string> = {}) => ({ has: (f: string) => files.includes(f), scripts });

describe("planCommands", () => {
  test("pnpm: frozen install, then only the scripts the repo defines, in a fixed order", () => {
    expect(planCommands(dir(["pnpm-lock.yaml"], { build: "x", test: "x", dev: "x", lint: "x" })))
      .toEqual(["pnpm install --frozen-lockfile", "pnpm run lint", "pnpm run test", "pnpm run build"]);
  });
  test("bun lockfile uses bun", () => {
    expect(planCommands(dir(["bun.lock"], { typecheck: "tsc" }))).toEqual(["bun install --frozen-lockfile", "bun run typecheck"]);
  });
  test("uv: frozen sync, pytest only when there is a tests folder", () => {
    expect(planCommands(dir(["uv.lock", "tests"]))).toEqual(["uv sync --frozen", "uv run pytest -q"]);
    expect(planCommands(dir(["uv.lock"]))).toEqual(["uv sync --frozen"]);
  });
  test("pip requirements: a uv venv, both requirement files, pytest", () => {
    expect(planCommands(dir(["requirements.txt", "requirements-dev.txt", "pytest.ini"])))
      .toEqual(["uv venv -q .venv", "uv pip install -q -r requirements.txt -r requirements-dev.txt", ".venv/bin/python -m pytest -q"]);
  });
  test("nothing known (Docker or Actions only): nothing to run", () => {
    expect(planCommands(dir(["Dockerfile"]))).toEqual([]);
  });
});

test("only a check that ran something proves a pull request: never the install alone", () => {
  for (const install of ["pnpm install --frozen-lockfile", "npm ci", "bun install --frozen-lockfile", "uv sync --frozen", "uv venv -q .venv", "uv pip install -q -r requirements.txt"]) expect([install, proves(install, {}, "")]).toEqual([install, false]);
  for (const output of ["collected 0 items", "Ran 0 tests in 0.000s", "  0 passing (1ms)", " Tests  0 passed (0)", "no tests ran in 0.01s", "No test files found"]) expect([output, proves("pnpm run test", { test: "x" }, `a\n${output}\nb`)]).toEqual([output, false]);
  expect(proves("pnpm run test", { test: "echo ok" }, "ok")).toBe(false);
  for (const output of ["10 passing (1s)", "Tests  20 passed (20)", "collected 10 items", "Ran 30 tests"]) expect([output, proves("pnpm run test", { test: "vitest" }, output)]).toEqual([output, true]);
  // A repository whose only script is "check" has a check.
  expect(planCommands(dir(["pnpm-lock.yaml"], { check: "x" }))).toEqual(["pnpm install --frozen-lockfile", "pnpm run check"]);
  expect(planCommands(dir(["pnpm-lock.yaml"], { check: "x", test: "x" }))).toEqual(["pnpm install --frozen-lockfile", "pnpm run test"]);
});

describe("githubAuthEnv", () => {
  test("the token goes in a git config variable, never in the URL or arguments", () => {
    const e = githubAuthEnv({ GH_TOKEN: "tok123", PATH: "/bin" });
    expect(e.GIT_CONFIG_KEY_0).toBe("http.https://github.com/.extraheader");
    expect(e.GIT_CONFIG_VALUE_0).toBe(`AUTHORIZATION: basic ${Buffer.from("x-access-token:tok123").toString("base64")}`);
    expect(e.GIT_TERMINAL_PROMPT).toBe("0");
  });
  test("no token, no auth header (public repos only)", () => {
    expect(githubAuthEnv({ PATH: "/bin" }).GIT_CONFIG_COUNT).toBeUndefined();
  });
});

import { buildLinuxSandboxArgv, execute, findBwrap, reducedEnv } from "../src/process";
import { createServer } from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { writeTeireConfig } from "./config-fixture";

test("prCheck returns blocked immediately without running git fetch when bwrap is absent", async () => {
  const parent = mkdtempSync(join(tmpdir(), "teire-pr-nobwrap-"));
  const out = join(parent, "receipt.json");
  try {
    const receipt = await prCheck(
      { repo: "demo", pr: 1, commands: [], out, timeoutMs: 30_000 },
      { PATH: parent, TEIRE_CONFIG: writeTeireConfig(parent) },
    );
    expect(receipt.verdict).toBe("blocked");
    expect(receipt.blocked).toMatch(/bwrap|only implemented on Linux/);
    expect(receipt.head).toBe("");
    expect(JSON.parse(readFileSync(out, "utf8"))).toMatchObject({ verdict: "blocked", repo: "demo", pr: 1 });
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
});
describe("buildLinuxSandboxArgv", () => {
  const argv = buildLinuxSandboxArgv({ homes: ["/srv/example-user"], writable: ["/tmp/x/repo"] });
  test("the real home becomes an empty tmpfs, before anything is bound back", () => {
    const home = argv.indexOf("/srv/example-user");
    expect(argv[home - 1]).toBe("--tmpfs");
    expect(argv.indexOf("/srv/example-user/.local/share/mise")).toBeGreaterThan(home);
    expect(argv.join(" ")).not.toContain("dev/config/credentials");
  });
  test("writes only where asked, never the host network, ends with --", () => {
    expect(argv.join(" ")).toContain("--bind /tmp/x/repo /tmp/x/repo");
    expect(argv).toContain("--unshare-net");
    expect(argv.lastIndexOf("--remount-ro")).toBeGreaterThan(argv.indexOf("--bind"));
    expect(argv.at(-1)).toBe("--");
    for (const flag of ["--disable-userns", "--new-session"]) expect(argv).toContain(flag);
  });
});

describe("reducedEnv", () => {
  test("keeps Windows runtime vars and matches PATH case-insensitively while stripping secrets", () => {
    const win = reducedEnv({ Path: "C:\\Windows\\System32", SystemRoot: "C:\\Windows", ComSpec: "C:\\Windows\\System32\\cmd.exe", USERPROFILE: "C:\\Users\\me", APPDATA: "C:\\Users\\me\\AppData\\Roaming", LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local", GH_TOKEN: "secret" }, "win32");
    expect(win).toEqual({ Path: "C:\\Windows\\System32", SystemRoot: "C:\\Windows", ComSpec: "C:\\Windows\\System32\\cmd.exe", USERPROFILE: "C:\\Users\\me", APPDATA: "C:\\Users\\me\\AppData\\Roaming", LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local" });
    const lin = reducedEnv({ PATH: "/usr/bin", HOME: "/home/me", SystemRoot: "C:\\Windows", GH_TOKEN: "secret" }, "linux");
    expect(lin).toEqual({ PATH: "/usr/bin", HOME: "/home/me" });
  });
});

test.skipIf(process.platform === "linux")("createSandbox refuses clearly outside Linux (skipped on Linux: sandbox exists here)", async () => {
  const parent = mkdtempSync(join(tmpdir(), "teire-nonlinux-"));
  try {
    const s = await createSandbox({ parent, writable: [], env: { PATH: process.env.PATH } });
    expect(s.blocked).toContain("only implemented on Linux");
    s.close();
  } finally {
    rmSync(parent, { recursive: true, force: true });
  }
});

// Real escape attempts, run inside the sandbox; each line printed is a way out that worked.
const bwrapPath = process.platform === "linux" ? findBwrap(process.env) : null;
describe.skipIf(!bwrapPath)("Linux sandbox escapes", () => {
  test("host sockets and processes are out of reach", async () => {
    const home = mkdtempSync("/var/tmp/teire-home-"), sockets = mkdtempSync("/var/tmp/teire-sock-");
    const server = createServer();
    try {
      writeFileSync(join(home, "decoy"), "decoy");
      await new Promise<void>(done => server.listen(join(sockets, "s"), done));
      const uid = process.getuid!();
      const probe = `
        for s in /run/docker.sock /var/run/docker.sock; do curl -s -m 2 --unix-socket $s http://x/_ping >/dev/null && echo docker $s; done
        XDG_RUNTIME_DIR=/run/user/${uid} timeout 10 systemd-run --user --pipe --wait --quiet true >/dev/null 2>&1 && echo systemd-run
        for s in /run/user/${uid}/bus /run/user/${uid}/systemd/private /run/dbus/system_bus_socket /run/systemd/private ${join(sockets, "s")}; do test -e $s && echo socket $s; done
        test -e /proc/${process.pid} && echo host process visible
        test -r /proc/${process.pid}/root${join(home, "decoy")} && echo decoy read through /proc
        test -r ${join(home, "decoy")} && echo decoy read
        true`;
      const argv = buildLinuxSandboxArgv({ homes: [home], writable: [] });
      argv[0] = bwrapPath!;
      const r = await execute([...argv, "/bin/sh", "-c", probe], "/", { PATH: "/usr/bin:/bin" }, 30_000);
      expect({ code: r.code, escapes: r.stdout, stderr: r.stderr }).toEqual({ code: 0, escapes: "", stderr: "" });
    } finally {
      server.close();
      for (const dir of [home, sockets]) rmSync(dir, { recursive: true, force: true });
    }
  }, 40_000);
});

describe.skipIf(!bwrapPath)("pr-check network isolation", () => {
  test("pnpm's lock folders stay writable while the rest of /tmp is read-only", async () => {
    const argv = buildLinuxSandboxArgv({ homes: [], writable: [] });
    argv[0] = bwrapPath!;
    const uid = process.getuid!();
    const r = await execute([...argv, "/bin/sh", "-c", `touch /tmp/pnpm-dir-locks-${uid}/a /tmp/pnpm-store-operation-locks-${uid}/a && ! touch /tmp/a 2>/dev/null`], "/", { PATH: "/usr/bin:/bin" }, 30_000);
    expect({ code: r.code, stderr: r.stderr }).toEqual({ code: 0, stderr: "" });
  });

  test("no localhost, private address or abstract socket, directly or through the registry proxy", async () => {
    const parent = mkdtempSync("/tmp/teire-net-");
    const abstract = `\0teire-test-${process.pid}`;
    const tcp = createServer(s => s.end()), hidden = createServer(s => s.end());
    const socket = join(parent, "proxy.sock");
    let proxy: Awaited<ReturnType<typeof startRegistryProxy>> | undefined;
    try {
      await new Promise<void>(done => tcp.listen(0, "::", done));
      await new Promise<void>(done => hidden.listen(abstract, done));
      proxy = await startRegistryProxy(socket);
      const port = (tcp.address() as { port: number }).port;
      // Loopback, every address this host has (LAN, Tailscale, Docker bridges), and fixed private ones.
      const own = Object.values(networkInterfaces()).flat().filter(i => i && !i.internal && !i.address.startsWith("fe80")).map(i => i!.address);
      const targets = ["127.0.0.1", "::1", "localhost", ...own, ["192", "168", "1", "1"].join("."), "100.100.100.100", "fd7a:115c:a1e0::53"];
      writeFileSync(join(parent, "probe.py"), `
import os, socket, urllib.parse
proxy = urllib.parse.urlsplit(os.environ["HTTPS_PROXY"])
for host in ${JSON.stringify(targets)}:
    for p in (${port}, 22, 443):
        try: socket.create_connection((host, p), 2); print("direct", host, p)
        except OSError: pass
    for name in (host, "[%s]" % host):
        for p in (${port}, 443):
            s = socket.create_connection((proxy.hostname, proxy.port), 2)
            s.sendall(("CONNECT %s:%d HTTP/1.1\\r\\n\\r\\n" % (name, p)).encode())
            answer = s.recv(100)
            if not answer.startswith(b"HTTP/1.1 403"): print("proxy", name, p, answer)
try: socket.socket(socket.AF_UNIX).connect(${JSON.stringify(abstract)}); print("abstract socket")
except OSError: pass
print("done")
`);
      const argv = prSandboxArgv({ bwrap: bwrapPath!, homes: [], writable: [parent], socket });
      const r = await execute([...argv, "/usr/bin/python3", "-I", join(parent, "probe.py")], parent, { PATH: "/usr/bin:/bin", HOME: parent }, 60_000);
      expect({ code: r.code, out: r.stdout, stderr: r.stderr }).toEqual({ code: 0, out: "done\n", stderr: "" });
    } finally {
      proxy?.close(); tcp.close(); hidden.close();
      rmSync(parent, { recursive: true, force: true });
    }
  }, 90_000);
});

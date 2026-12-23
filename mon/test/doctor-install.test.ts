import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { bypasses } from "../src/doctor";
import { formatEnv } from "../src/env";
import { service, settings, withBlock, withoutBlock } from "../src/install";
import { tempDir } from "./helpers";

const GATE = "http://127.0.0.1:4874";

describe("mon env", () => {
  test("one syntax per shell, every tool named", () => {
    expect(formatEnv(4874, "sh")).toContain(`export npm_config_registry='${GATE}/npm/'`);
    expect(formatEnv(4874, "fish")).toContain(`set -gx UV_DEFAULT_INDEX '${GATE}/pypi/simple/'`);
    expect(formatEnv(4874, "powershell")).toContain(`$env:PIP_INDEX_URL = '${GATE}/pypi/simple/'`);
    expect(formatEnv(4874, "cmd")).toContain(`set "BUN_CONFIG_REGISTRY=${GATE}/npm/"`);
  });
});

describe("mon doctor: what goes around the gate", () => {
  test("settings, direct sources and locked URLs", () => {
    const files: Record<string, string> = {
      ".npmrc": "registry=https://npm.example/\n@acme:registry=https://user:pw@acme.example/\n# registry=https://comment.example\n",
      ".yarnrc.yml": 'npmRegistryServer: "https://yarn.example"\n',
      "bunfig.toml": '[install]\nregistry = "https://bun.example"\n',
      "pnpm-workspace.yaml": "registries:\n  '@acme': https://pnpm.example/\n",
      "package.json": JSON.stringify({ dependencies: { a: "^1.0.0", b: "github:x/b", c: "https://x.example/c.tgz", d: "x/d#main", e: "npm:f@1", g: "workspace:*" } }),
      "pyproject.toml": '[project]\ndependencies = ["x @ git+https://git.example/x", "y>=1"]\n[project.urls]\nurl = "https://home.example"\n[[tool.uv.index]]\nurl = "https://idx.example/simple"\n',
      "requirements.txt": "--extra-index-url https://req.example/simple\nidna==3.10\nhttps://z.example/z.whl\n",
      "package-lock.json": '"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",\n"resolved": "https://other.example/b.tgz",\n',
      "bun.lock": '"a": ["a@1.0.0", "", {}, "sha512-x"],\n"b": ["b@1.0.0", "https://registry.npmjs.org/b/-/b-1.0.0.tgz", {}, "sha512-x"],\n',
      "uv.lock": 'sdist = { url = "https://files.pythonhosted.org/packages/a.tar.gz" }\nwheels = [{ url = "https://files.pythonhosted.org/packages/a.whl" }]\n',
      "Cargo.lock": 'source = "registry+https://github.com/rust-lang/crates.io-index"\nsource = "git+https://git.example/c#abc"\n',
    };
    const found = bypasses(files, GATE);
    const of = (file: string) => found.filter((b) => b.file === file).map((b) => b.what);
    expect(of(".npmrc")).toEqual(["registry: https://npm.example/", "registry of the scope @acme: https://***@acme.example/"]);
    expect(of("package.json")).toHaveLength(3);
    expect(of("pyproject.toml")).toHaveLength(2);
    expect(of("requirements.txt")).toHaveLength(2);
    expect(of("package-lock.json")).toEqual(["1 package file(s) locked to a direct URL on other.example"]);
    expect(of("bun.lock")).toHaveLength(1);
    expect(of("uv.lock")).toEqual(["2 package file(s) locked to a direct URL on files.pythonhosted.org"]);
    expect(of("Cargo.lock")).toEqual(["1 package file(s) locked to a direct URL on git.example"]);
    for (const file of [".yarnrc.yml", "bunfig.toml", "pnpm-workspace.yaml"]) expect(of(file)).toHaveLength(1);
  });

  test("a repository that follows the gate has nothing", () => {
    const files = { ".npmrc": `registry=${GATE}/npm/\nsave-exact=true\n`, "uv.lock": `url = "${GATE}/pypi/files/a/packages/a.whl"\n`, "package.json": '{"dependencies":{"a":"1.0.0"}}' };
    expect(bypasses(files, GATE)).toEqual([]);
    expect(bypasses({ ".npmrc": `registry=${GATE}.evil.example/npm/\n` }, GATE)).toHaveLength(1);
  });
});

describe("mon install: definitions for the three systems", () => {
  const paths = { linux: ["/opt/bun", "/srv/my mon%$x"], darwin: ["/opt/bun", "/Users/a&b/mon"], win32: ["C:\\bun\\bun.exe", "C:\\Users\\a b\\mon"] } as const;
  const env = { HOME: "/home/u", USERNAME: "u", USERDOMAIN: "PC" };

  test("systemd: arguments quoted, specifiers escaped, no new privileges", () => {
    const s = service("linux", ...paths.linux, { ...env, XDG_STATE_HOME: "/x/state" }, 1000);
    expect(s.path).toBe("/home/u/.config/systemd/user/mon.service");
    expect(s.content).toContain('ExecStart="/opt/bun" "--config=/srv/my mon%%$$x/bunfig.toml" "--no-env-file" "/srv/my mon%%$$x/src/index.ts" "serve"');
    expect(s.content).toContain('Environment="XDG_STATE_HOME=/x/state"');
    expect(s.content).toContain("NoNewPrivileges=yes");
  });

  test("launchd and Task Scheduler: XML escaped, user level", () => {
    const mac = service("darwin", ...paths.darwin, env, 501);
    expect(mac.path).toBe("/home/u/Library/LaunchAgents/dev.mon.gate.plist");
    expect(mac.content).toContain("<string>/Users/a&#38;b/mon/src/index.ts</string>");
    expect(mac.start[0]).toEqual(["launchctl", "bootstrap", "gui/501", mac.path]);
    const windows = service("win32", ...paths.win32, { USERPROFILE: "C:\\Users\\a b", USERNAME: "a b", USERDOMAIN: "PC" }, 0);
    expect(windows.content).toContain("<Command>C:\\bun\\bun.exe</Command>");
    expect(windows.content).toContain("&#34;C:\\Users\\a b\\mon\\src\\index.ts&#34; &#34;serve&#34;");
    expect(windows.content).toContain("LeastPrivilege");
    expect(settings("win32", 4874, { USERPROFILE: "C:\\Users\\u", APPDATA: "C:\\Users\\u\\AppData\\Roaming" }).map((s) => s.path)).toContain("C:\\Users\\u\\AppData\\Roaming\\uv\\uv.toml");
  });

  test("blocks: added in the right section, refused on a contradiction, removed cleanly", () => {
    const [npmrc, , , pip] = settings("linux", 4874, env);
    for (const [content, setting] of [["", npmrc], ["a=b\n", npmrc], ["a=b", npmrc], ["a=b\r\nc=d\r\n", npmrc], ["[global]\ntimeout = 3\n[install]\nx = 1\n", pip], ["[install]\nx = 1\n", pip]] as const) {
      const next = withBlock(content, setting!)!;
      expect(next).toContain("127.0.0.1:4874");
      expect(withoutBlock(next).trimEnd()).toBe(content.trimEnd());
    }
    expect(withBlock("[global]\ntimeout = 3\n[install]\nx = 1\n", pip!)!.indexOf("index-url")).toBeLessThan(withBlock("[global]\ntimeout = 3\n[install]\nx = 1\n", pip!)!.indexOf("[install]"));
    expect(withBlock("registry = https://npm.example\n", npmrc!)).toBeNull();
  });
});

// The real commands under a throwaway HOME, where systemctl is a script of ours that runs ExecStart.
describe.skipIf(process.platform !== "linux")("mon install and uninstall, for real under a temporary HOME", () => {
  async function machine(systemctl: string) {
    const home = tempDir();
    const bin = join(home, "bin");
    mkdirSync(bin);
    const tool = (name: string, script: string) => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${script}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    for (const name of ["npm", "uv", "pip"]) tool(name, "exit 0");
    tool("systemctl", `echo "$@" >> '${home}/systemctl.log'\n${systemctl}`);
    const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("") });
    const port = probe.port!;
    await probe.stop(true);
    const write = (path: string, content: string, mode = 0o644) => {
      mkdirSync(dirname(join(home, path)), { recursive: true });
      writeFileSync(join(home, path), content, { mode });
    };
    write(".config/mon/policy.json", JSON.stringify({ port }));
    const mon = (...args: string[]) => {
      const env = { HOME: home, PATH: `${bin}:/usr/bin:/bin` };
      const p = Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), ...args], { env, cwd: home });
      return { code: p.exitCode, out: p.stdout.toString() + p.stderr.toString() };
    };
    return { home, port, write, mon, read: (p: string) => readFileSync(join(home, p), "utf8"), has: (p: string) => existsSync(join(home, p)) };
  }
  const RUNS = `case "$2" in
enable) eval "exec $(sed -n 's/^ExecStart=//p' "$HOME/.config/systemd/user/mon.service")" >/dev/null 2>&1 & echo $! > "$HOME/pid" ;;
disable) kill "$(cat "$HOME/pid")" ;;
esac`;

  test("dry run changes nothing; install points the tools at a running gate; uninstall puts every byte back", async () => {
    const m = await machine(RUNS);
    m.write("dotfiles/npmrc", "//npm.example/:_authToken=sekret\nsave-exact=true", 0o600);
    symlinkSync(join(m.home, "dotfiles/npmrc"), join(m.home, ".npmrc"));
    m.write(".config/pip/pip.conf", "[global]\ntimeout = 3\n");
    // Bun itself may keep a cache in HOME (1.5 does): not a change made by mon.
    const tree = () => readdirSync(m.home, { recursive: true }).map(String).filter((f) => !f.startsWith(".bun")).sort();
    const before = tree();

    const dry = m.mon("install", "--dry-run");
    expect(dry.code).toBe(0);
    expect(dry.out).toContain(`registry=http://127.0.0.1:${m.port}/npm/`);
    expect(dry.out).toContain("ExecStart=");
    expect(dry.out).not.toContain("sekret");
    expect(tree()).toEqual(before);

    expect(m.mon("install")).toMatchObject({ code: 0 });
    expect(await (await fetch(`http://127.0.0.1:${m.port}/-/mon`)).json()).toEqual({ mon: true });
    expect(lstatSync(join(m.home, ".npmrc")).isSymbolicLink()).toBe(true);
    expect(m.read(".npmrc")).toContain(`registry=http://127.0.0.1:${m.port}/npm/`);
    expect(statSync(join(m.home, "dotfiles/npmrc")).mode & 0o777).toBe(0o600);
    expect(m.read(".config/pip/pip.conf")).toContain("timeout = 3");
    expect(m.has(".config/uv/uv.toml")).toBe(true);
    expect(m.mon("install").code).toBe(1);

    m.write(".config/uv/uv.toml", `${m.read(".config/uv/uv.toml")}offline = false\n`); // edited since
    expect(m.mon("uninstall").code).toBe(0);
    expect(m.read(".npmrc")).toBe("//npm.example/:_authToken=sekret\nsave-exact=true");
    expect(m.read(".config/pip/pip.conf")).toBe("[global]\ntimeout = 3\n");
    expect(m.read(".config/uv/uv.toml")).toBe("offline = false\n");
    expect(m.has(".config/systemd/user/mon.service")).toBe(false);
    expect(readdirSync(join(m.home, ".local/state/mon/backup"))).toEqual([]);
    await expect(fetch(`http://127.0.0.1:${m.port}/-/mon`)).rejects.toThrow();
    expect(m.read("systemctl.log")).toBe("--user daemon-reload\n--user enable --now mon.service\n--user disable --now mon.service\n--user daemon-reload\n");
  }, 30_000);

  test("a service that does not start: everything is undone, no tool is pointed at a dead gate", async () => {
    const m = await machine("exit 1");
    m.write(".npmrc", "save-exact=true\n");
    expect(m.mon("install").code).toBe(1);
    expect(m.read(".npmrc")).toBe("save-exact=true\n");
    expect(m.has(".config/systemd/user/mon.service")).toBe(false);
    expect(m.has(".local/state/mon/install.json")).toBe(false);
  }, 30_000);

  test("a registry already set is left alone and said", async () => {
    const m = await machine(RUNS);
    m.write(".npmrc", "registry=https://npm.example/\n");
    const r = m.mon("install");
    expect(r.code).toBe(1);
    expect(r.out).toContain("LEFT ALONE");
    expect(m.read(".npmrc")).toBe("registry=https://npm.example/\n");
    expect(m.mon("uninstall").code).toBe(0);
  }, 30_000);
});

import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type WinPath, check, copies, installs, pastEnd, pathEntries, productOf, systemCopy, versionOf, windowsWritable } from "../kata/K006-toolchains/check";
import table from "../kata/K006-toolchains/eol.json";
import { exposed, me } from "../src/trust";
import { realPath } from "../src/kit";
import { tempDir, tree } from "./helpers";

const WINDOWS = process.platform === "win32";
const NOW = new Date("2026-12-23T12:00:00Z");
const rules = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule}${f.path ? ` ${f.path}` : ""}${f.id ? ` ${f.id}` : ""}`) : out);
const NODE_H = (v: string) => v.split(".").map((n, i) => `#define NODE_${["MAJOR", "MINOR", "PATCH"][i]}_VERSION ${n}`).join("\n");

describe("K006 end of life", () => {
  test("a version is matched to its cycle, whatever the product numbers", () => {
    const ended = (product: string, version: string) => pastEnd(product, version, NOW)?.ended;
    expect(pastEnd("node", "18.20.4", NOW)).toEqual({ cycle: "18", ended: true, since: "2025-04-30" });
    expect(ended("node", "22.24.0")).toBe(false);
    expect(ended("python", "3.9.6")).toBe(true);
    expect(ended("python", "3.12")).toBe(false);
    expect(ended("java", "1.8.0")).toBe(false); // Java 8
    expect(ended("java", "16.0.2")).toBe(true);
    expect(ended("ruby", "1.9.3")).toBe(true);
    expect(ended("node", "0.12.18")).toBe(true); // older than the whole table
    expect(ended("node", "99.0.0")).toBe(false); // newer than the table
    expect(ended("bun", "1.3.10")).toBe(false);
    expect(pastEnd("java", "12.0.1", NOW)).toBeUndefined(); // a cycle the table does not have: unknown
  });

  test("rust and deno end a version at each release: reported only long after", () => {
    expect(pastEnd("rust", "1.99.1", NOW)?.ended).toBe(false);
    expect(pastEnd("rust", "1.75.0", NOW)?.ended).toBe(true);
  });

  test("the shipped table names its source, its date, and only valid dates", () => {
    expect(table.source).toBe("https://endoflife.date");
    expect(Number.isNaN(Date.parse(table.fetched))).toBe(false);
    for (const cycles of Object.values(table.products)) for (const end of Object.values(cycles)) expect(typeof end === "boolean" || /^\d{4}-\d{2}-\d{2}$/.test(end)).toBe(true);
  });

  test("a table too old says so instead of passing", () => {
    const at = (date: string) => rules(check(tempDir(), DEFAULTS, { PATH: "" }, "linux", tempDir(), new Date(date)));
    expect(at("2027-06-20")).toEqual([]);
    expect(at("2027-06-23")).toEqual(["EOL-TABLE"]);
  });
});

describe("K006 installs", () => {
  test("tool folders of version managers as products", () => {
    expect(["node@20", "python@3.11", "openjdk@17", "nodejs-lts", "golang", "python311", "eza", "nodemon"].map(productOf)).toEqual(["node", "python", "java", "node", "go", "python", undefined, undefined]);
  });

  test("Linux and macOS: every manager folder is read, links and unrelated tools aside", () => {
    const home = tree(tempDir(), {
      ".local/share/mise/installs/node/18.20.4/bin/node": "",
      ".local/share/mise/installs/eza/0.23.5/eza": "",
      ".nvm/versions/node/v16.1.0/bin/node": "",
      ".local/share/fnm/node-versions/v14.0.0/installation/bin/node": "",
      ".pyenv/versions/3.8.1/bin/python": "",
      ".local/share/uv/python/cpython-3.9.18-linux-x86_64-gnu/bin/python3.9": "",
      ".rbenv/versions/2.7.8/bin/ruby": "",
      ".sdkman/candidates/java/21.0.2-tem/bin/java": "",
      ".rustup/toolchains/1.60-x86_64/lib/rustlib/multirust-channel-manifest.toml": '[pkg.rustc]\nversion = "1.60.0 (7737e0b5c 2022-04-04)"\n',
    });
    const root = tree(tempDir(), {
      "opt/homebrew/Cellar/python@3.10/3.10.14_1/bin/python3.10": "",
      "usr/local/go/VERSION": "go1.21.3\ntime 2023-10-09T17:04:35Z\n",
      "usr/lib/jvm/temurin-16/release": 'IMPLEMENTOR="Eclipse Adoptium"\nJAVA_VERSION="16.0.2"\n',
      "usr/lib/jvm/java-17-openjdk-amd64/release": 'IMPLEMENTOR="Ubuntu"\nJAVA_VERSION="17.0.9"\n',
      "Library/Frameworks/Python.framework/Versions/3.7/bin/python3.7": "",
    });
    if (!WINDOWS) symlinkSync("18.20.4", join(home, ".local/share/mise/installs/node/latest"));
    const found = installs(home, {}, "linux", root).map((i) => `${i.product} ${i.version}`);
    expect(found.sort()).toEqual(["go 1.21.3", "java 16.0.2", "java 21.0.2", "node 14.0.0", "node 16.1.0", "node 18.20.4", "python 3.10.14", "python 3.7", "python 3.8.1", "python 3.9.18", "ruby 2.7.8", "rust 1.60.0"]);
  });

  test("Windows: installers, scoop, nvm-windows", () => {
    const home = tree(tempDir(), {
      "scoop/apps/nodejs-lts/18.19.0/node.exe": "",
      "AppData/Roaming/nvm/v16.20.0/node.exe": "",
      "AppData/Local/Programs/Python/Python38/python.exe": "",
      "AppData/Local/Programs/Python/Python312/python.exe": "",
      "pf/dotnet/shared/Microsoft.NETCore.App/6.0.36/x.dll": "",
      "pf/Go/VERSION": "go1.20\n",
    });
    expect(installs(home, { ProgramFiles: join(home, "pf") }, "win32").map((i) => `${i.product} ${i.version}`).sort()).toEqual(["dotnet 6.0.36", "go 1.20", "node 16.20.0", "node 18.19.0", "python 3.12", "python 3.8"]);
  });

  test("the version of a runtime on the PATH comes from files next to it, never from running it", () => {
    const dir = tree(tempDir(), {
      "include/node/node_version.h": NODE_H("20.1.0"),
      "bin/node": "#!/bin/sh\ntouch ran",
      "lib/node_modules/pnpm/package.json": '{"name":"pnpm","version":"8.6.0"}',
      "lib/node_modules/pnpm/bin/pnpm.cjs": "",
    });
    expect(versionOf("node", join(dir, "bin/node"))).toBe("20.1.0");
    expect(versionOf("pnpm", join(dir, "lib/node_modules/pnpm/bin/pnpm.cjs"))).toBe("8.6.0");
    expect(versionOf("python", "/opt/py/bin/python3.8")).toBe("3.8");
    expect(versionOf("deno", "/opt/deno/bin/deno")).toBeUndefined();
  });
});

describe("K006 PATH", () => {
  test("relative and empty entries, per system", () => {
    expect(pathEntries("/usr/bin::./bin:/usr/bin:node_modules/.bin:", "linux")).toMatchObject({ dirs: ["/usr/bin"], relative: [{ id: "empty" }, { id: "./bin" }, { id: "node_modules/.bin" }] });
    expect(pathEntries('C:\\Windows;;"C:\\Program Files\\Git";bin;%JAVA_HOME%\\bin', "win32")).toMatchObject({ dirs: ["C:\\Windows", "C:\\Program Files\\Git"], relative: [{ id: "bin" }, { id: "%JAVA_HOME%\\bin" }] });
    const winTemp = "C:\\Users\\runneradmin\\AppData\\Local\\Temp\\niwa-test-ZLYsE2";
    expect(pathEntries(winTemp, "win32")).toEqual({ dirs: [winTemp], relative: [] });
    expect(pathEntries(winTemp, "linux").relative.map((f) => f.id)).toEqual(["C", "\\Users\\runneradmin\\AppData\\Local\\Temp\\niwa-test-ZLYsE2"]);
    expect(pathEntries("", "linux")).toEqual({ dirs: [], relative: [] });
  });

  test("Windows: a folder ordinary accounts can write, access rules by SID", () => {
    const mine = "S-1-5-21-1-2-3-1001";
    const status = (sid: string, rights: number): WinPath => ({ me: mine, node: null, dirs: [{ path: "C:\\Tools", rules: [{ sid: "S-1-5-18", rights: 0x1f01ff }, { sid, rights }] }] });
    const severity = (s: WinPath) => windowsWritable(s).map((f) => f.severity);
    expect(severity(status("S-1-5-11", 0x1301bf))).toEqual(["high"]); // Authenticated Users: Modify
    expect(severity(status("S-1-5-32-545", 0x1200a9))).toEqual([]); // Users: read and execute
    expect(severity(status("S-1-5-32-545", 0x4))).toEqual([]); // subfolders only (C:\ by default)
    expect(severity(status(mine, 0x1f01ff))).toEqual([]);
    expect(severity(status("S-1-5-21-1-2-3-1002", 0x1f01ff))).toEqual(["high"]);
    expect(severity(status("S-1-5-21-1-2-3-500", 0x1f01ff))).toEqual([]);
    expect(windowsWritable({ me: mine, node: null, dirs: [{ path: "C:\\X", rules: null }] })).toMatchObject([{ rule: "UNREAD", severity: "low", message: expect.stringContaining("1 of the 1 PATH folders unreadable") }]);
    // Forty folders unreadable for one reason: one line, and the one that could be read is still judged.
    expect(windowsWritable({ me: mine, node: null, dirs: [...Array.from({ length: 40 }, (_, i) => ({ path: `C:\\${i}`, rules: null })), { path: "C:\\X", rules: [{ sid: "S-1-5-11", rights: 0x2 }] }] }).map((f) => [f.rule, f.severity])).toEqual([["UNREAD", "low"], ["WRITABLE", "high"]]);
    expect(check(tempDir(), DEFAULTS, { PATH: tempDir(), SystemRoot: tempDir() }, "win32")).toMatchObject({ skip: expect.stringContaining("PowerShell not found") });
  });
});

describe.skipIf(WINDOWS)("K006 on Linux and macOS", () => {
  const uid = process.getuid?.() ?? 0;
  /** A system root where the group of the user running the tests is private to them. */
  const system = (files: Record<string, string> = {}) =>
    tree(tempDir(), { "etc/passwd": `tester:x:${uid}:${process.getgid?.()}::/home/tester:/bin/sh\n`, "etc/group": `tester:x:${process.getgid?.()}:\n`, ...files });

  test("groups: a private group is not shared, one with another account or unknown is", () => {
    const root = tree(tempDir(), { "etc/passwd": "root:x:0:0::/root:/bin/sh\nme:x:1000:1000::/home/me:/bin/sh\nbob:x:1001:50::/home/bob:/bin/sh\n", "etc/group": "root:x:0:\nme:x:1000:\nusers:x:50:\nteam:x:60:me,bob\n" });
    const who = me("linux", root, 1000);
    expect([0, 1000, 50, 60, 999].map(who.shared)).toEqual([false, false, true, true, true]);
    expect([0, 80, 20].map(me("darwin", root, 501).shared)).toEqual([false, false, true]);
  });

  test("a path another account can replace: itself, a parent, or a missing file it can create", () => {
    const who = { uid, shared: () => true };
    const dir = tree(tempDir(), { "ok/tool": "", "open/bin/tool": "", "sticky/tool": "" });
    for (const p of ["ok", "open/bin", "sticky", "ok/tool", "open/bin/tool", "sticky/tool"]) chmodSync(join(dir, p), 0o755);
    chmodSync(join(dir, "open"), 0o777);
    Bun.spawnSync(["chmod", "1777", join(dir, "sticky")]); // chmodSync of Bun 1.3 drops the sticky bit
    expect(exposed(join(dir, "ok/tool"), who)).toBeUndefined();
    expect(exposed(join(dir, "open/bin/tool"), who)?.at).toBe(join(dir, "open"));
    expect(exposed(join(dir, "sticky/tool"), who)).toBeUndefined(); // others cannot replace it
    expect(exposed(join(dir, "sticky/missing"), who)?.at).toBe(join(dir, "sticky")); // but can create it
    if (uid !== 0) expect(exposed(join(dir, "ok/tool"), { uid: uid + 1, shared: () => false })?.why).toContain("another account");
    chmodSync(join(dir, "ok"), 0o775);
    expect(exposed(join(dir, "ok/tool"), who)?.why).toContain("group");
    expect(exposed(join(dir, "ok/tool"), { uid, shared: () => false })).toBeUndefined();
  });

  test("copies: links to one file count once, non-executable files ignored, the first on the PATH runs", () => {
    const dir = tree(tempDir(), { "a/node": "#!a", "b/node": "#!b", "d/node": "not executable" });
    chmodSync(join(dir, "a/node"), 0o755);
    chmodSync(join(dir, "b/node"), 0o755);
    chmodSync(join(dir, "d/node"), 0o644);
    mkdirSync(join(dir, "c"));
    symlinkSync("../a/node", join(dir, "c/node"));
    symlinkSync("/nonexistent", join(dir, "c/bun"));
    const dirs = ["d", "c", "a", "b"].map((d) => join(dir, d));
    expect(copies("node", dirs, "linux").map(([f]) => f)).toEqual([join(dir, "c/node"), join(dir, "b/node")]);
    expect(copies("bun", dirs, "linux")).toEqual([]);
  });

  test("a machine with an old node, a second copy, a writable folder and a relative entry", () => {
    const root = system();
    const home = tree(join(root, "home/me"), {
      ".local/share/mise/installs/node/22.1.0/bin/node": "#!x",
      ".local/share/mise/shims/node": "#!shim",
      "old/bin/node": "#!x",
      "old/include/node/node_version.h": NODE_H("16.3.0"),
      "drop/deno": "#!x",
    });
    for (const f of [".local/share/mise/installs/node/22.1.0/bin/node", ".local/share/mise/shims/node", "old/bin/node", "drop/deno"]) chmodSync(join(home, f), 0o755);
    chmodSync(join(home, "drop"), 0o777);
    const PATH = [join(home, ".local/share/mise/shims"), join(home, ".local/share/mise/installs/node/22.1.0/bin"), join(home, "old/bin"), join(home, "drop"), "."].join(":");
    expect(rules(check(home, DEFAULTS, { PATH }, "linux", root, NOW))).toEqual([
      "RELATIVE-PATH .",
      "WRITABLE drop",
      "SHADOWED old/bin/node node", // the shim and the version it stands for are one copy
      "EOL old/bin/node node@16",
      "UNREAD deno",
    ]);
  });

  test("copies of the distribution are its own business; NodeSource's node is not; failed dpkg-query is not ok", () => {
    const root = system({ "usr/bin/node": "#!x", "usr/bin/python3": "#!x", "usr/include/node/node_version.h": NODE_H("18.19.1") });
    chmodSync(join(root, "usr/bin/node"), 0o755);
    chmodSync(join(root, "usr/bin/python3"), 0o755);
    const dpkg = (body: string) => tree(tempDir(), { "dpkg-query": `#!/bin/sh\n${body}\n` });
    const run = (body: string) => rules(check(tempDir(), DEFAULTS, { PATH: `${join(root, "usr/bin")}:${dpkg(body)}` }, "linux", root, NOW));
    expect(run("echo '18.19.1+dfsg-6ubuntu5'")).toEqual([]);
    expect(run("echo '18.19.1-1nodesource1'")).toEqual([`EOL ${join(root, "usr/bin/node")} node@18`]);
    expect(run("exit 1")).toEqual([`EOL ${join(root, "usr/bin/node")} node@18`]);
  });

  test("system copies match when root passes through a symbolic link (macOS /var -> /private/var)", () => {
    const realRoot = system({ "usr/bin/node": "#!x", "usr/bin/python3": "#!x", "usr/include/node/node_version.h": NODE_H("18.19.1") });
    chmodSync(join(realRoot, "usr/bin/node"), 0o755);
    chmodSync(join(realRoot, "usr/bin/python3"), 0o755);
    const alias = join(tempDir(), "var-alias");
    symlinkSync(realRoot, alias);
    const dpkg = tree(tempDir(), { "dpkg-query": "#!/bin/sh\necho '18.19.1+dfsg-6ubuntu5'\n" });
    expect(systemCopy("node", realPath(join(alias, "usr/bin/node")), "darwin", alias, {})).toBe(true);
    expect(systemCopy("node", realPath(join(alias, "usr/bin/node")), "linux", alias, { PATH: dpkg })).toBe(true);
    expect(rules(check(tempDir(), DEFAULTS, { PATH: `${join(alias, "usr/bin")}:${dpkg}` }, "linux", alias, NOW))).toEqual([]);
  });

  test("WSL: the PATH of Windows is left out", () => {
    const root = tree(tempDir(), { "proc/version": "Linux version 5.15.167.4-microsoft-standard-WSL2" });
    expect(check(tempDir(), DEFAULTS, { PATH: "/mnt/c/Windows/System32" }, "linux", root, NOW)).toEqual([]);
  });

  test("the real check on this machine: known rules, nothing executed", () => {
    const out = check(tempDir());
    expect(Array.isArray(out)).toBe(true);
    for (const f of out as { rule: string }[]) expect(["RELATIVE-PATH", "WRITABLE", "SHADOWED", "EOL", "UNREAD", "EOL-TABLE"]).toContain(f.rule);
  });
});

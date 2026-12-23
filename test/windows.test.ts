import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { configPath, envValue, findOnPath, launcherCandidates, parseConfig, resolveLauncher, resolveTool } from "../src/config";
import { githubAuthEnv, sandboxBlockReason } from "../src/pr";
import {
  execute,
  killTreeArgv,
  nullDevice,
  parseSuiteCmdLauncher,
  privateMode,
  reducedEnv,
  replaceFileSync,
  resolveSpawn,
  safeGitEnv,
  safeGitFlags,
  sandboxUnavailableMessage,
} from "../src/process";

const ROOT = resolve(import.meta.dir, "..");
const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tempDir = () => { const d = mkdtempSync(join(tmpdir(), "teire-win-")); dirs.push(d); return d; };

describe("Windows launcher and Path resolution (pure, tested for win32 and linux)", () => {
  test("envValue matches any casing on win32 and stays exact on linux", () => {
    const env = { Path: "C:\\tools;C:\\Windows", UserProfile: "C:\\Users\\me", gh_token: "tok" };
    expect(envValue(env, "PATH", "win32")).toBe("C:\\tools;C:\\Windows");
    expect(envValue(env, "USERPROFILE", "win32")).toBe("C:\\Users\\me");
    expect(envValue(env, "GH_TOKEN", "win32")).toBe("tok");
    expect(envValue(env, "PATH", "linux")).toBeUndefined();
    expect(envValue({ PATH: "/a", Path: "/b" }, "PATH", "win32")).toBe("/a");
  });

  test("launcherCandidates prefers .exe/.cmd/.bat on win32 and excludes extensionless sh scripts", () => {
    expect(launcherCandidates("niwa", "win32")).toEqual(["niwa.exe", "niwa.cmd", "niwa.bat"]);
    expect(launcherCandidates("niwa.cmd", "win32")).toEqual(["niwa.cmd"]);
    expect(launcherCandidates("niwa.EXE", "win32")).toEqual(["niwa.EXE"]);
    expect(launcherCandidates("niwa", "linux")).toEqual(["niwa"]);
  });

  test("findOnPath picks .cmd/.exe over extensionless sh launcher and handles Path casing", () => {
    const files = new Set([
      "C:\\tools\\niwa",
      "C:\\tools\\niwa.cmd",
      "C:\\tools\\ido",
      "C:\\tools\\ido.exe",
      "C:\\tools\\ido.cmd",
      "C:\\tools\\onlysh",
      "/usr/local/bin/niwa",
    ]);
    const exists = (p: string) => files.has(p);
    expect(findOnPath("niwa", { Path: "C:\\empty;C:\\tools" }, "win32", exists)).toBe("C:\\tools\\niwa.cmd");
    expect(findOnPath("ido", { path: "C:\\tools" }, "win32", exists)).toBe("C:\\tools\\ido.exe");
    expect(findOnPath("onlysh", { Path: "C:\\tools" }, "win32", exists)).toBeNull();
    expect(findOnPath("niwa", { PATH: "/usr/local/bin" }, "linux", exists)).toBe("/usr/local/bin/niwa");
  });

  test("resolveLauncher and resolveTool upgrade extensionless configured paths when .cmd/.exe exists", () => {
    const files = new Set(["C:\\Users\\me\\niwa\\niwa", "C:\\Users\\me\\niwa\\niwa.cmd", "C:\\Users\\me\\ido\\ido.exe"]);
    const exists = (p: string) => files.has(p);
    expect(resolveLauncher("C:\\Users\\me\\niwa\\niwa", "win32", exists)).toBe("C:\\Users\\me\\niwa\\niwa.cmd");
    expect(resolveLauncher("C:\\Users\\me\\ido\\ido", "win32", exists)).toBe("C:\\Users\\me\\ido\\ido.exe");
    expect(resolveLauncher("C:\\Users\\me\\niwa\\niwa.cmd", "win32", exists)).toBe("C:\\Users\\me\\niwa\\niwa.cmd");
    expect(resolveLauncher("/home/me/niwa/niwa", "linux", exists)).toBe("/home/me/niwa/niwa");
    expect(resolveTool("niwa", "C:\\Users\\me\\niwa\\niwa", {}, "win32", exists)).toBe("C:\\Users\\me\\niwa\\niwa.cmd");
  });

  test("configPath and parseConfig support USERPROFILE and Windows absolute paths", () => {
    const env = { USERPROFILE: "C:\\Users\\me" };
    expect(configPath(env, "win32")).toEqual({ path: "C:\\Users\\me\\.config\\teire\\config.json", explicit: false });
    expect(configPath({ TEIRE_CONFIG: "cfg.json", TEIRE_CWD: "D:\\work" }, "win32")).toEqual({ path: "D:\\work\\cfg.json", explicit: true });
    const cfg = parseConfig({ owner: "octocat", niwa: "C:\\tools\\niwa\\niwa.cmd", ido: "~\\ido\\ido.cmd" }, env, "win32");
    expect(cfg).toEqual({ owner: "octocat", lang: "en", niwa: "C:\\tools\\niwa\\niwa.cmd", ido: "C:\\Users\\me\\ido\\ido.cmd" });
    expect(() => parseConfig({ owner: "octocat", niwa: "C:\\a\\..\\b\\niwa.cmd" }, env, "win32")).toThrow("segment . or .. refused");
  });
});

describe("safe direct .cmd execution (CVE-2024-27980)", () => {
  test("recognizes the real byte-for-byte CRLF launchers for niwa, ido, and teire", () => {
    for (const [name, cwdEnv] of [
      ["niwa", "NIWA_CWD"],
      ["ido", "IDO_CWD"],
      ["teire", "TEIRE_CWD"],
    ] as const) {
      const content = readFileSync(join(ROOT, "test", "fixtures", "launchers", `${name}.cmd`), "utf8");
      expect(content).toContain("\r\n");
      const parsed = parseSuiteCmdLauncher(content, `C:\\apps\\${name}\\${name}.cmd`, "C:\\bun\\bun.exe", "win32");
      expect(parsed).toEqual({
        argv: ["C:\\bun\\bun.exe", `--config=C:\\apps\\${name}\\bunfig.toml`, "--no-env-file", `C:\\apps\\${name}\\src\\index.ts`],
        cwd: `C:\\apps\\${name}`,
        cwdEnv,
        entry: `C:\\apps\\${name}\\src\\index.ts`,
        config: `C:\\apps\\${name}\\bunfig.toml`,
      });
    }
  });

  test("recognizes minimal Bun test shim .cmd launchers without pushd/popd and preserves caller cwd", () => {
    const shim = "@echo off\r\nsetlocal\r\nbun --no-env-file \"%~dp0git.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\nexit /b %code%\r\n";
    expect(parseSuiteCmdLauncher(shim, "C:\\tmp\\bin\\git.cmd", "C:\\bun\\bun.exe", "win32")).toEqual({
      argv: ["C:\\bun\\bun.exe", "--no-env-file", "C:\\tmp\\bin\\git.ts"],
      entry: "C:\\tmp\\bin\\git.ts",
    });
    const files = new Map<string, string>([
      ["C:\\tmp\\bin\\git.cmd", shim],
      ["C:\\tmp\\bin\\git.ts", ""],
    ]);
    const ok = resolveSpawn(["git", "cat-file", "commit", "HEAD"], "D:\\my-repo", { Path: "C:\\tmp\\bin" }, {
      platform: "win32",
      bunExec: "C:\\bun\\bun.exe",
      exists: p => files.has(p),
      readFile: p => files.get(p)!,
    });
    expect("refused" in ok).toBe(false);
    if (!("refused" in ok)) expect(ok.cwd).toBe("D:\\my-repo");
    const withPushd = "@echo off\r\nsetlocal\r\npushd \"%~dp0\" || exit /b 2\r\nbun --no-env-file \"%~dp0gh.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n";
    expect(parseSuiteCmdLauncher(withPushd, "C:\\tmp\\bin\\gh.cmd", "C:\\bun\\bun.exe", "win32")).toEqual({
      argv: ["C:\\bun\\bun.exe", "--no-env-file", "C:\\tmp\\bin\\gh.ts"],
      cwd: "C:\\tmp\\bin",
      entry: "C:\\tmp\\bin\\gh.ts",
    });
  });

  test("rejects arbitrary, mismatched or tampered batch launchers", () => {
    const bads = [
      "@echo off\r\necho pwned\r\n",
      "@echo off\r\nsetlocal\r\npushd \"%~dp0\"\r\ncalc.exe %*\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n",
      "@echo off\r\nsetlocal\r\npushd \"%~dp0\"\r\nbun --no-env-file \"%~dp0..\\evil.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n",
      "@echo off\r\nsetlocal\r\npushd \"%~dp0\"\r\nbun --no-env-file \"%~dp0a.ts\" %* & whoami\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n",
      "@echo off\r\nsetlocal\r\npushd \"%~dp0\"\r\nbun \"--config=%~dp0%EVIL%\" --no-env-file \"%~dp0a.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n",
      "@echo off\r\nsetlocal\r\nset \"NIWA_CWD=%CD%\"\r\nbun --no-env-file \"%~dp0a.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\nexit /b %code%\r\n",
      "@echo off\r\nsetlocal\r\npushd \"%~dp0\"\r\nbun --no-env-file \"%~dp0a.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\nexit /b %code%\r\n",
    ];
    for (const bad of bads) {
      expect(parseSuiteCmdLauncher(bad, "C:\\tools\\niwa.cmd", "C:\\bun\\bun.exe", "win32")).toBeNull();
    }
  });

  test("resolveSpawn rewrites niwa.cmd (and extensionless C:\\...\\niwa) to Bun directly with hostile arguments untouched, and refuses unknown .cmd", () => {
    const niwaCmd = readFileSync(join(ROOT, "test", "fixtures", "launchers", "niwa.cmd"), "utf8");
    const files = new Map<string, string>([
      ["C:\\niwa\\niwa", "#!/bin/sh\n"],
      ["C:\\niwa\\niwa.cmd", niwaCmd],
      ["C:\\niwa\\bunfig.toml", ""],
      ["C:\\niwa\\src\\index.ts", ""],
      ["C:\\evil\\tool.cmd", "@echo off\r\nwhoami %*\r\n"],
    ]);
    const hostile = ["a&calc", "b|dir", "%COMSPEC%", "^caret", '"quoted"', "feat/a&b"];
    for (const target of ["niwa", "C:\\niwa\\niwa"]) {
      const ok = resolveSpawn([target, ...hostile], "D:\\repo & stuff", { Path: "C:\\niwa", niwa_cwd: "stale" }, {
        platform: "win32",
        bunExec: "C:\\bun\\bun.exe",
        exists: p => files.has(p),
        readFile: p => files.get(p)!,
      });
      expect("refused" in ok).toBe(false);
      if (!("refused" in ok)) {
        expect(ok.argv).toEqual(["C:\\bun\\bun.exe", "--config=C:\\niwa\\bunfig.toml", "--no-env-file", "C:\\niwa\\src\\index.ts", ...hostile]);
        expect(ok.cwd).toBe("C:\\niwa");
        expect(ok.env.NIWA_CWD).toBe("D:\\repo & stuff");
        expect(ok.env.niwa_cwd).toBeUndefined();
      }
    }
    const refused = resolveSpawn(["C:\\evil\\tool.cmd", "a&calc"], "D:\\repo", {}, {
      platform: "win32",
      exists: p => files.has(p),
      readFile: p => files.get(p)!,
    });
    expect("refused" in refused).toBe(true);
    if ("refused" in refused) expect(refused.refused).toContain("CVE-2024-27980");
  });

  test("parsed direct launch passes cmd.exe metacharacters literally with Bun", async () => {
    const dir = tempDir();
    const echoScript = join(dir, "echo.ts");
    writeFileSync(echoScript, "console.log(JSON.stringify(process.argv.slice(2)));\n");
    const cmdFile = join(dir, "echo.cmd");
    const content = "@echo off\r\nsetlocal\r\npushd \"%~dp0\" || exit /b 2\r\nbun --no-env-file \"%~dp0echo.ts\" %*\r\nset \"code=%ERRORLEVEL%\"\r\npopd\r\nexit /b %code%\r\n";
    writeFileSync(cmdFile, content);
    const parsed = parseSuiteCmdLauncher(content, cmdFile, process.execPath, process.platform);
    expect(parsed).not.toBeNull();
    const hostile = ["a&whoami", "b|id", "%COMSPEC%", "^caret", '"quoted"', "$(echo nope)"];
    const r = await execute([...parsed!.argv, ...hostile], parsed!.cwd ?? dir, reducedEnv(process.env), 10_000);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual(hostile);
  });
});

describe("Windows runtime helpers", () => {
  test("killTreeArgv uses taskkill /T /F /PID on win32 and null on linux", () => {
    expect(killTreeArgv(4321, { SystemRoot: "D:\\Win" }, "win32")).toEqual(["D:\\Win\\System32\\taskkill.exe", "/T", "/F", "/PID", "4321"]);
    expect(killTreeArgv(4321, {}, "win32")).toEqual(["C:\\Windows\\System32\\taskkill.exe", "/T", "/F", "/PID", "4321"]);
    expect(killTreeArgv(4321, {}, "linux")).toBeNull();
    expect(killTreeArgv(0, {}, "win32")).toBeNull();
  });

  test("nullDevice, safeGitFlags, safeGitEnv and githubAuthEnv use NUL on win32 and /dev/null on linux", () => {
    expect(nullDevice("win32")).toBe("NUL");
    expect(nullDevice("linux")).toBe("/dev/null");
    expect(safeGitFlags("win32")).toContain("core.hooksPath=NUL");
    expect(safeGitFlags("win32")).toContain("core.attributesFile=NUL");
    expect(safeGitFlags("linux")).toContain("core.hooksPath=/dev/null");
    expect(safeGitEnv({ Path: "C:\\Windows", GH_TOKEN: "secret" }, "win32").GIT_CONFIG_GLOBAL).toBe("NUL");
    expect(safeGitEnv({ Path: "C:\\Windows", GH_TOKEN: "secret" }, "win32").GH_TOKEN).toBeUndefined();
    expect(githubAuthEnv({ Path: "C:\\Windows", gh_token: "tok" }, "win32")).toMatchObject({
      GIT_CONFIG_GLOBAL: "NUL",
      Path: "C:\\Windows",
      GIT_CONFIG_COUNT: "1",
    });
  });

  test("reducedEnv keeps APPDATA and LOCALAPPDATA on win32 and strips tokens", () => {
    const out = reducedEnv({
      Path: "C:\\Windows\\System32",
      SystemRoot: "C:\\Windows",
      ComSpec: "C:\\Windows\\System32\\cmd.exe",
      PATHEXT: ".COM;.EXE;.BAT;.CMD",
      TEMP: "C:\\Temp",
      APPDATA: "C:\\Users\\me\\AppData\\Roaming",
      LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local",
      USERPROFILE: "C:\\Users\\me",
      GH_TOKEN: "secret",
      GITHUB_TOKEN: "secret2",
    }, "win32");
    expect(out).toEqual({
      Path: "C:\\Windows\\System32",
      SystemRoot: "C:\\Windows",
      ComSpec: "C:\\Windows\\System32\\cmd.exe",
      PATHEXT: ".COM;.EXE;.BAT;.CMD",
      TEMP: "C:\\Temp",
      APPDATA: "C:\\Users\\me\\AppData\\Roaming",
      LOCALAPPDATA: "C:\\Users\\me\\AppData\\Local",
      USERPROFILE: "C:\\Users\\me",
    });
  });

  test("privateMode avoids DOS read-only 0o400 on win32, and sandbox messages are clear", () => {
    expect(privateMode(true, "win32")).toBe(0o600);
    expect(privateMode(true, "linux")).toBe(0o400);
    expect(privateMode(false, "linux")).toBe(0o600);
    expect(sandboxUnavailableMessage("win32")).toContain("Linux (bwrap) and macOS (sandbox-exec)");
    expect(sandboxUnavailableMessage("linux")).toContain("bubblewrap");
    expect(sandboxBlockReason({}, "win32")).toContain("only implemented on Linux");
    expect(sandboxBlockReason({}, "darwin")).toContain("only implemented on Linux");
    expect(sandboxBlockReason({ PATH: "/nonexistent-dir-teire" }, "linux")).toContain("bwrap");
  });

  test("replaceFileSync atomically replaces an existing file", () => {
    const dir = tempDir();
    const dest = join(dir, "state.json"), tmp = `${dest}.new`;
    writeFileSync(dest, "old");
    writeFileSync(tmp, "new");
    replaceFileSync(tmp, dest);
    expect(readFileSync(dest, "utf8")).toBe("new");
  });
});

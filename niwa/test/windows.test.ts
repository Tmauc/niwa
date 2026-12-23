// Windows paths of niwa: pure functions tested on every OS, real Windows behavior on Windows only.
import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type WinStatus, allows, check, openWinListeners, parseWinStatus, windowsFindings } from "../kata/K005-os-baseline/check";
import { listRuns, loadRun, saveRun } from "../src/history";
import { normalizeRemote, repoIdentity } from "../src/identity";
import { NO_HOOKS, envVar, git as kitGit, powershell, readJson, which, within } from "../src/kit";
import { repo, tempDir, tree } from "./helpers";

const WINDOWS = process.platform === "win32";

describe("environment variables", () => {
  test("on Windows a copy of the environment keeps Path: it is found whatever its case, exact name first", () => {
    expect(envVar({ Path: "C:\\bin" }, "PATH", "win32")).toBe("C:\\bin");
    expect(envVar({ PATH: "a", Path: "b" }, "PATH", "win32")).toBe("a");
    expect(envVar({ systemroot: "C:\\Windows" }, "SystemRoot", "win32")).toBe("C:\\Windows");
    expect(envVar({}, "PATH", "win32")).toBeUndefined();
  });

  test("elsewhere names are case-sensitive", () => {
    expect(envVar({ Path: "/bin" }, "PATH", "linux")).toBeUndefined();
    expect(envVar({ PATH: "/bin" }, "PATH", "darwin")).toBe("/bin");
  });

  test("within compares case-insensitively with / or \\ on Windows, strictly elsewhere", () => {
    expect(within("c:\\users\\runneradmin\\app", "C:\\Users\\runneradmin", "win32")).toBe(true);
    expect(within("C:/Users/runneradmin/app", "C:\\Users\\runneradmin\\", "win32")).toBe(true);
    expect(within("C:\\Users\\runneradmin2", "C:\\Users\\runneradmin", "win32")).toBe(false);
    expect(within("/home/Me/app", "/home/me", "linux")).toBe(false);
    expect(within("/private/var/folders/x", "/private/var", "darwin")).toBe(true);
  });

  test.if(WINDOWS)("which and the hardened git work with the environment as Windows gives it (Path, not PATH)", () => {
    const env = { ...process.env };
    expect(Object.keys(env)).not.toContain("PATH");
    expect(which("git", env)).toBeDefined();
    const dir = repo({ "a.txt": "a" }, "https://github.com/acme/app.git");
    expect(kitGit(dir, ["remote"], env).out).toBe("origin");
    expect(repoIdentity(dir)).toEqual({ id: "github.com/acme/app", label: "github.com/acme/app" });
  });
});

describe("git hardening", () => {
  test("hooks path: NUL on Windows (a reserved name, never a folder), /dev/null elsewhere", () => {
    expect(NO_HOOKS("win32")).toBe("NUL");
    expect(NO_HOOKS("linux")).toBe("/dev/null");
    expect(NO_HOOKS("darwin")).toBe("/dev/null");
  });

  test.if(WINDOWS)("on Windows, /dev/null as hooks path would be a folder of the drive; NUL never is", () => {
    const dir = repo();
    const at = (hooks: string) => kitGit(dir, ["-c", `core.hooksPath=${hooks}`, "rev-parse", "--git-path", "hooks/pre-commit"], process.env).out;
    expect(at("/dev/null")).toBe("/dev/null/pre-commit");
    expect(at(NO_HOOKS())).toBe("NUL/pre-commit");
  });

  test("a local Windows remote is no network identity (falls back to the root commit)", () => {
    for (const url of ["C:/Users/me/repos/app.bundle", "C:\\Users\\me\\app", "d:/x", "\\\\server\\share\\app.git", ".\\app", "..\\app"]) expect(normalizeRemote(url)).toBeUndefined();
    expect(normalizeRemote("git@github.com:acme/app.git")).toBe("github.com/acme/app");
  });
});

describe("JSON files written on Windows", () => {
  test("an empty file is no setting, a byte order mark is not text; invalid JSON is still an error", () => {
    const dir = tempDir();
    writeFileSync(join(dir, "empty.json"), "");
    writeFileSync(join(dir, "blank.json"), " \r\n");
    writeFileSync(join(dir, "bom.json"), '\uFEFF{"mcpServers":{"a":{"command":"x"}}}\r\n');
    writeFileSync(join(dir, "bad.json"), "{");
    expect(readJson(join(dir, "empty.json"), dir)).toEqual({});
    expect(readJson(join(dir, "blank.json"), dir)).toEqual({});
    expect(readJson(join(dir, "bom.json"), dir)).toEqual({ mcpServers: { a: { command: "x" } } });
    expect(() => readJson(join(dir, "bad.json"), dir)).toThrow("bad.json: invalid JSON");
  });
});

describe("K005 on Windows", () => {
  const safe: WinStatus = {
    bitlocker: 1,
    defender: { mode: "Normal", av: true, rtp: true },
    firewall: ["Domain", "Private", "Public"].map((name) => ({ name, enabled: "True" })),
    listeners: [],
  };
  const rules = (fs: { rule: string; id?: string }[]) => fs.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`);

  test("everything on: nothing; BitLocker on and locked is on too", () => {
    expect(windowsFindings(safe)).toEqual([]);
    expect(windowsFindings({ ...safe, bitlocker: 6 })).toEqual([]);
  });

  test("BitLocker off, waiting for activation or unknown; Defender off; a firewall profile off", () => {
    expect(rules(windowsFindings({ ...safe, bitlocker: 2 }))).toEqual(["BITLOCKER"]);
    expect(windowsFindings({ ...safe, bitlocker: 8 })[0]!.message).toContain("state 8: waiting for activation");
    expect(windowsFindings({ ...safe, bitlocker: null })[0]!.message).toContain("unknown");
    expect(rules(windowsFindings({ ...safe, defender: { mode: "Normal", av: true, rtp: false } }))).toEqual(["DEFENDER"]);
    expect(rules(windowsFindings({ ...safe, firewall: [{ name: "Domain", enabled: "True" }, { name: "Public", enabled: "False" }] }))).toEqual(["FIREWALL Public"]);
  });

  test("Defender in passive mode (another antivirus in charge) is no finding; an unknown state is one", () => {
    expect(windowsFindings({ ...safe, defender: { mode: "Passive Mode", av: false, rtp: false } })).toEqual([]);
    expect(windowsFindings({ ...safe, defender: null })[0]).toMatchObject({ rule: "DEFENDER", severity: "medium" });
    expect(rules(windowsFindings({ ...safe, firewall: null }))).toEqual(["FIREWALL"]);
  });

  test("listeners on every interface (0.0.0.0, ::), each once; loopback and one address aside", () => {
    expect(
      openWinListeners([
        { address: "0.0.0.0", port: 3000, process: "node" },
        { address: "::", port: 3000, process: "node" },
        { address: "127.0.0.1", port: 5173, process: "node" },
        { address: "::1", port: 9, process: "x" },
        { address: "100.91.8.58", port: 52217, process: "tailscaled" },
        { address: "::", port: 8080, process: "" },
      ]),
    ).toEqual([
      ["node", "3000"],
      ["unknown process", "8080"],
    ]);
  });

  test("allowedListeners: a process, process:port or process:first-last", () => {
    expect(allows("node", "node", "3000")).toBe(true);
    expect(allows("node:3000", "node", "3000")).toBe(true);
    expect(allows("node:3001", "node", "3000")).toBe(false);
    expect(allows("svchost:49664-65535", "svchost", "49667")).toBe(true);
    expect(allows("svchost:49664-65535", "svchost", "3389")).toBe(false);
    expect(allows("svchost:49664-65535", "lsass", "49667")).toBe(false);
  });

  test("the defaults allow Windows RPC ports only: Remote Desktop (svchost:3389) and SMB (System:445) are reported", () => {
    const listeners = [
      ["svchost", 135],
      ["svchost", 7680],
      ["svchost", 49666],
      ["lsass", 49664],
      ["wininit", 49665],
      ["services", 49680],
      ["spoolsv", 49668],
      ["svchost", 3389],
      ["System", 445],
      ["lsass", 3389],
    ].map(([process, port]) => ({ address: "0.0.0.0", port: port as number, process: process as string }));
    const open = openWinListeners(listeners).filter(([cmd, port]) => !DEFAULTS.allowedListeners.some((e) => allows(e, cmd, port)));
    expect(open).toEqual([
      ["svchost", "3389"],
      ["System", "445"],
      ["lsass", "3389"],
    ]);
    expect(DEFAULTS.allowedListeners).not.toContain("svchost");
    expect(DEFAULTS.allowedListeners).not.toContain("System");
  });

  test("the script output: one object or a list, a failed part null; anything else throws", () => {
    const one = parseWinStatus(JSON.parse('{"bitlocker":8,"defender":null,"firewall":{"name":"Public","enabled":"True"},"listeners":{"address":"::","port":22,"process":"sshd"}}'));
    expect(one).toEqual({ bitlocker: 8, defender: null, firewall: [{ name: "Public", enabled: "True" }], listeners: [{ address: "::", port: 22, process: "sshd" }] });
    expect(parseWinStatus(JSON.parse('{"bitlocker":null,"defender":null,"firewall":null,"listeners":null}')).listeners).toBeNull();
  });

  test.skipIf(WINDOWS)("Windows PowerShell failing or printing anything but JSON is an error, never a silent pass", () => {
    const fake = (body: string) => ({ PATH: tree(tempDir(), { powershell: `#!/bin/sh\n${body}\n` }) });
    expect(powershell("", fake("echo '{\"a\":1}'"))).toEqual({ a: 1 });
    // Started from PowerShell 7, its module path would hide Get-Acl from Windows PowerShell.
    expect(powershell("", { ...fake(`echo "{\\"a\\":\\"$PSModulePath\\"}"`), PSModulePath: "C:/7/Modules" })).toEqual({ a: "" });
    expect(() => powershell("", fake("echo not json"))).toThrow(/unreadable output.*not json/);
    expect(() => powershell("", fake("echo 'token=s3cr3tvalue' >&2; exit 3"))).toThrow(/exit 3.*token=\*\*\*/);
  });

  test("without Windows PowerShell: skipped, never an error", () => {
    expect(check(DEFAULTS, { PATH: tempDir(), SystemRoot: tempDir() }, "win32")).toMatchObject({ skip: expect.stringContaining("PowerShell not found") });
  });

  test.if(WINDOWS)("the real check on this Windows machine: a list of findings with known rules", () => {
    const out = check();
    expect(Array.isArray(out)).toBe(true);
    for (const f of out as { rule: string }[]) expect(["BITLOCKER", "DEFENDER", "FIREWALL", "OPEN-PORT"]).toContain(f.rule);
  }, 60_000);
});

describe.if(WINDOWS)("history on Windows", () => {
  test("a run is saved without chmod (no mode bits on Windows) and read back the same, no temporary file left", () => {
    const dir = join(tempDir(), "state", "niwa", "runs");
    const run = saveRun(dir, [{ kata: "K001", target: null, identity: null, status: "skipped", findings: [], reason: "r" }]);
    expect(existsSync(join(dir, `${run.id}.json`))).toBe(true);
    expect(readdirSync(dir).filter((f) => f.endsWith(".tmp"))).toEqual([]);
    expect(listRuns(dir)).toEqual([run.id]);
    expect(loadRun(dir, run.id)).toEqual(run);
    // The folders exist now: a second save goes through the existing-folder path.
    const second = saveRun(dir, [], 30, new Date(Date.parse(run.date) + 1000));
    expect(listRuns(dir)).toEqual([run.id, second.id]);
  });
});

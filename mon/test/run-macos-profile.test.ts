// Pure unit tests for the macOS Seatbelt profile generator, path helpers, argv, and nested sandbox detection.
// Runs on Linux, macOS and Windows with fabricated macOS paths.
import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  MAC_MACH_BASE,
  MAC_MACH_NETWORK,
  MAC_MDNS_SOCKET,
  MAC_RESOLV_CONF,
  MAC_SYSTEM_READ,
  type SeatbeltSpec,
  ancestorDirs,
  assertParamPath,
  buildSeatbeltProfile,
  detectNestedSandboxEnv,
  explainNestedSandbox,
  macosSeatbeltSpec,
  normalizeMacAlias,
  protectedAncestors,
  sbplString,
  seatbeltArgs,
  seatbeltArgsForPlan,
} from "../src/run/seatbelt";
import { SandboxError, cleanEnv } from "../src/run/sandbox";

const tempDirs: string[] = [];
afterEach(() => { for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

function checkBalancedParens(source: string): number {
  let depth = 0;
  let inString = false;
  let inComment = false;
  let escaped = false;
  for (const ch of source) {
    if (inComment) {
      if (ch === "\n") inComment = false;
      continue;
    }
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === ";") { inComment = true; continue; }
    if (ch === '"') { inString = true; continue; }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth < 0) return depth;
    }
  }
  return inString ? -999 : depth;
}

function baseSpec(overrides: Partial<SeatbeltSpec> = {}): SeatbeltSpec {
  return {
    home: "/Users/alice",
    project: "/Users/alice/work/app",
    tmpDir: "/private/var/folders/ab/cdef/T/mon-run-1234",
    readOnly: [{ path: "/Users/alice/.gitconfig", isFile: true }, { path: "/Users/alice/.local/bin", isFile: false }],
    readWrite: [{ path: "/Users/alice/work/app", isFile: false }, { path: "/Users/alice/work/app/.git", isFile: false }],
    tools: [{ path: "/Users/alice/.gitconfig", isFile: true }, { path: "/Users/alice/.local/bin", isFile: false }],
    gitCredentials: "/Users/alice/.config/git/credentials",
    locked: [
      "/Users/alice/work/app/.git/hooks",
      "/Users/alice/work/app/.git/config",
      "/Users/alice/work/app/.git/commondir",
      "/Users/alice/work/app/.git/objects/info/alternates",
    ],
    network: true,
    terminal: false,
    ...overrides,
  };
}

describe("Seatbelt SBPL generation (pure)", () => {
  test("starts with (version 1) and (deny default) with balanced S-expressions", () => {
    for (const network of [false, true]) {
      for (const terminal of [false, true]) {
        const { profile } = buildSeatbeltProfile(baseSpec({ network, terminal }));
        const lines = profile.split("\n");
        expect(lines[0]).toBe("(version 1)");
        expect(profile).toContain("(deny default)");
        expect(checkBalancedParens(profile)).toBe(0);
      }
    }
  });

  test("passes every dynamic path via -D parameters, never concatenated raw into SBPL", () => {
    const weirdProject = '/Users/alice/work/a "b" (c)=d\n; (allow file-read* (subpath "/"))';
    const spec = baseSpec({
      project: weirdProject,
      readWrite: [{ path: weirdProject, isFile: false }],
      locked: [`${weirdProject}/.git/hooks`],
    });
    const { profile, params } = buildSeatbeltProfile(spec);
    expect(checkBalancedParens(profile)).toBe(0);
    // Raw project path must never appear inside the profile source itself.
    expect(profile).not.toContain(weirdProject);
    expect(profile).not.toContain("a \"b\"");
    expect(profile).not.toContain('(allow file-read* (subpath "/"))');
    // Every key is a safe identifier with no '=' and maps to an exact path value.
    const map = new Map(params);
    for (const [k] of params) expect(k).toMatch(/^P\d+$/);
    expect([...map.values()]).toContain(weirdProject);
    expect([...map.values()]).toContain(`${weirdProject}/.git/hooks`);

    const args = seatbeltArgs(spec);
    expect(args.slice(-3)).toEqual(["-p", profile, "--"]);
    expect(args).toContain("-D");
    const projectKey = params.find(([, v]) => v === weirdProject)![0];
    expect(args).toContain(`${projectKey}=${weirdProject}`);
  });

  test("never opens HOME, ~/Library, /Users, /Library/Keychains, or /System/Volumes/Data for reading or writing", () => {
    const { profile, params } = buildSeatbeltProfile(baseSpec());
    expect(MAC_SYSTEM_READ).not.toContain("/Users");
    expect(MAC_SYSTEM_READ).not.toContain("/Library");
    expect(MAC_SYSTEM_READ).not.toContain("/Library/Keychains");
    expect(MAC_SYSTEM_READ).not.toContain("/System");
    expect(MAC_SYSTEM_READ).not.toContain("/System/Volumes/Data");
    expect(MAC_SYSTEM_READ).toContain("/System/Volumes/Preboot/Cryptexes/OS");
    expect(MAC_SYSTEM_READ).toContain("/System/Volumes/Preboot/Cryptexes/App/System");
    expect(profile).toContain('(allow file-read-data (literal "/"))');
    expect(profile).toContain('(allow file-read-metadata (literal "/System/Volumes/Preboot"))');
    expect(profile).toContain('(allow process-exec* (subpath "/bin"))');
    expect(MAC_SYSTEM_READ).not.toContain("/private");
    expect(MAC_SYSTEM_READ).not.toContain("/private/var");
    expect(MAC_SYSTEM_READ).not.toContain("/private/tmp");

    // The home may only be stat()ed, /Users and the other parents of the project also listed: never file-read* or file-write*.
    const keyOf = (target: string) => params.find(([, v]) => v === target)?.[0];
    for (const sensitive of ["/Users", "/Users/alice"]) {
      const k = keyOf(sensitive);
      if (!k) continue;
      for (const line of profile.split("\n")) {
        if (!line.includes(`(param "${k}")`)) continue;
        if (sensitive === "/Users" && line.startsWith("(allow file-read-data (literal ")) continue;
        expect(line).toStartWith("(allow file-read-metadata (literal ");
      }
    }
    const rules = profile.split("\n").filter((l) => !l.trimStart().startsWith(";")).join("\n");
    expect(rules).not.toContain("/Library/Keychains");
    expect(rules).not.toContain("/System/Volumes/Data");
  });

  test("never grants file-read-data on home when home or project uses macOS alias, double slash, dotdot, trailing slash, or case variant", () => {
    const cases: [string, string, string][] = [
      ["/Users/alice/", "/Users/alice/work/app", "/Users/alice"],
      ["/var/folders/ab/home", "/private/var/folders/ab/home/work/app", "/private/var/folders/ab/home"],
      ["/tmp/home", "/private/tmp/home/work/app", "/private/tmp/home"],
      ["/Users//alice", "/Users/alice/work/app", "/Users/alice"],
      ["/Users/Alice", "/Users/alice/work/app", "/Users/alice"],
      ["/Users/alice", "/Users/alice/work/../app", "/Users/alice/work/.."],
    ];
    for (const [home, project, leaked] of cases) {
      const { profile, params } = buildSeatbeltProfile(baseSpec({ home, project, readWrite: [{ path: project, isFile: false }], locked: [] }));
      const key = params.find(([, v]) => v === leaked)?.[0];
      if (!key) continue;
      expect(profile, `home=${home} project=${project} granted file-read-data on ${leaked}`).not.toContain(`(allow file-read-data (literal (param "${key}")))`);
    }
  });

  test("re-locks TOOLS after readWrite and re-denies ~/.config/git/credentials for read and write", () => {
    const spec = baseSpec({
      project: "/Users/alice/.local",
      readWrite: [{ path: "/Users/alice/.local", isFile: false }],
    });
    const { profile, params } = buildSeatbeltProfile(spec);
    const localBinKey = params.find(([, v]) => v === "/Users/alice/.local/bin")![0];
    const localKey = params.find(([, v]) => v === "/Users/alice/.local")![0];
    const credsKey = params.find(([, v]) => v === "/Users/alice/.config/git/credentials")![0];

    const allowRwIdx = profile.indexOf(`(allow file-read* file-write* (subpath (param "${localKey}")))`);
    const denyToolWriteIdx = profile.indexOf(`(deny file-write* (subpath (param "${localBinKey}")))`);
    const denyCredsIdx = profile.indexOf(`(deny file-read* file-write* (subpath (param "${credsKey}")))`);
    expect(allowRwIdx).toBeGreaterThan(-1);
    expect(denyToolWriteIdx).toBeGreaterThan(allowRwIdx);
    expect(denyCredsIdx).toBeGreaterThan(denyToolWriteIdx);
    // Also blocks renaming ~/.local itself when it is an ancestor of a TOOLS folder inside a writable root.
    expect(profile).toContain(`(deny file-write-unlink (literal (param "${localKey}")))`);
  });

  test("locked paths and their writable ancestors come after readWrite allows", () => {
    const spec = baseSpec();
    const { profile, params } = buildSeatbeltProfile(spec);
    const gitKey = params.find(([, v]) => v === "/Users/alice/work/app/.git")![0];
    const hooksKey = params.find(([, v]) => v === "/Users/alice/work/app/.git/hooks")![0];
    const commondirKey = params.find(([, v]) => v === "/Users/alice/work/app/.git/commondir")![0];

    const allowGitRw = profile.indexOf(`(allow file-read* file-write* (subpath (param "${gitKey}")))`);
    const denyHooks = profile.indexOf(`(deny file-write* (subpath (param "${hooksKey}")))`);
    const denyCommondir = profile.indexOf(`(deny file-write* (subpath (param "${commondirKey}")))`);
    const denyGitUnlink = profile.indexOf(`(deny file-write-unlink (literal (param "${gitKey}")))`);
    expect(allowGitRw).toBeGreaterThan(-1);
    expect(denyHooks).toBeGreaterThan(allowGitRw);
    expect(denyCommondir).toBeGreaterThan(allowGitRw);
    expect(denyGitUnlink).toBeGreaterThan(allowGitRw);
  });

  test("mach-lookup allow-list excludes Keychain, launchd, Launch Services, AppleEvents, pasteboard and cfprefsd", () => {
    const { profile } = buildSeatbeltProfile(baseSpec({ network: true }));
    const forbidden = [
      "com.apple.SecurityServer",
      "com.apple.securityd",
      "com.apple.secd",
      "com.apple.coreservices.launchservicesd",
      "com.apple.lsd",
      "com.apple.xpc.launchd",
      "com.apple.pasteboard",
      "com.apple.coreservices.appleevents",
      "com.apple.windowserver",
      "com.apple.cfprefsd",
    ];
    const machStart = profile.indexOf("(allow mach-lookup");
    const machBlock = profile.slice(machStart, profile.indexOf("\n)\n", machStart) + 2);
    for (const bad of forbidden) expect(machBlock).not.toContain(bad);
    for (const good of [...MAC_MACH_BASE, ...MAC_MACH_NETWORK]) expect(machBlock).toContain(good);
    expect(profile).not.toContain("(allow lsopen");
    expect(profile).not.toContain("(allow appleevent-send");
  });

  test("network=true allows IP + mDNSResponder + resolv.conf, never arbitrary Unix sockets", () => {
    const { profile } = buildSeatbeltProfile(baseSpec({ network: true }));
    expect(profile).toContain("(allow system-socket)");
    expect(profile).toContain("(allow network-outbound (remote ip))");
    expect(profile).toContain(`(allow network-outbound (remote unix-socket (path-literal "${MAC_MDNS_SOCKET}")))`);
    expect(profile).toContain(`(allow file-read* (literal "${MAC_RESOLV_CONF}"))`);
    expect(profile).not.toContain("(allow network*)");
    expect(profile).not.toContain("(allow network-outbound (remote unix-socket))");
    expect(profile).not.toContain("docker.sock");
  });

  test("network=false (--offline) omits all network, DNS, resolv.conf and network Mach rules", () => {
    const { profile } = buildSeatbeltProfile(baseSpec({ network: false }));
    expect(profile).not.toContain("system-socket");
    expect(profile).not.toContain("network-outbound");
    expect(profile).not.toContain("network-inbound");
    expect(profile).not.toContain("network-bind");
    expect(profile).not.toContain(MAC_MDNS_SOCKET);
    expect(profile).not.toContain(MAC_RESOLV_CONF);
    for (const svc of MAC_MACH_NETWORK) expect(profile).not.toContain(svc);
  });

  test("terminal flag gates pseudo-tty and tty devices", () => {
    const withoutTty = buildSeatbeltProfile(baseSpec({ terminal: false })).profile;
    const withTty = buildSeatbeltProfile(baseSpec({ terminal: true })).profile;
    expect(withoutTty).not.toContain("pseudo-tty");
    expect(withoutTty).not.toContain("/dev/ttys");
    expect(withTty).toContain("(allow pseudo-tty)");
    expect(withTty).toContain("/dev/ptmx");
    expect(withTty).toContain("/dev/ttys");
  });

  test("the rule against reading the arguments of other processes is there, for the versions of macOS that follow it", () => {
    const lines = buildSeatbeltProfile(baseSpec()).profile.split("\n");
    expect(lines.indexOf('(deny sysctl-read (sysctl-name-prefix "kern.procargs"))')).toBeGreaterThan(lines.indexOf("(allow sysctl-read)"));
  });

  test("a writable file cannot be frozen: mon puts the guarded keys of ~/.claude.json back afterwards", () => {
    const path = "/Users/alice/.claude.json";
    const { profile, params } = buildSeatbeltProfile(baseSpec({ readWrite: [{ path, isFile: true }] }));
    const key = params.find(([, v]) => v === path)![0];
    const deny = profile.indexOf(`(deny file-write-flags file-write-acl (literal (param "${key}")))`);
    expect(deny).toBeGreaterThan(profile.indexOf(`(allow file-read* file-write* (literal (param "${key}")))`));
  });

  test("a terminal is its own and those opened inside, never another window of the person, and nothing can be typed in it", () => {
    const { profile, params } = buildSeatbeltProfile(baseSpec({ terminal: true, tty: "/dev/ttys004" }));
    const lines = profile.split("\n");
    const opened = lines.filter((l) => l.startsWith("(allow file-read* file-write*") && l.includes("ttys"));
    expect(opened).toEqual(['(allow file-read* file-write* (require-all (regex #"^/dev/ttys[0-9]+$") (extension "com.apple.sandbox.pty")))']);
    const key = params.find(([, v]) => v === "/dev/ttys004")![0];
    expect(lines).toContain(`(allow file-read* file-write* (literal (param "${key}")))`);
    const typing = lines.indexOf("(if (defined? 'TIOCSTI) (deny file-ioctl (ioctl-command TIOCSTI)))");
    expect(typing).toBeGreaterThan(lines.findLastIndex((l) => l.startsWith("(allow file-ioctl")));
  });

  test("path validation and alias normalization", () => {
    expect(sbplString('/private/var/run/a"b\\c')).toBe('"/private/var/run/a\\"b\\\\c"');
    expect(() => sbplString("a\nb")).toThrow(SandboxError);
    expect(() => sbplString("a\0b")).toThrow(SandboxError);
    expect(() => assertParamPath("relative/path")).toThrow(SandboxError);
    expect(() => assertParamPath("/a\0b")).toThrow(SandboxError);
    expect(assertParamPath("/Users/alice/app/")).toBe("/Users/alice/app");
    expect(normalizeMacAlias("/tmp")).toBe("/private/tmp");
    expect(normalizeMacAlias("/tmp/foo")).toBe("/private/tmp/foo");
    expect(normalizeMacAlias("/var/folders/x/T")).toBe("/private/var/folders/x/T");
    expect(normalizeMacAlias("/etc/resolv.conf")).toBe("/private/etc/resolv.conf");
    expect(normalizeMacAlias("/Users/alice")).toBe("/Users/alice");
    expect(ancestorDirs(["/Users/alice/work/app"])).toEqual(["/Users", "/Users/alice", "/Users/alice/work"]);
    expect(protectedAncestors(["/Users/alice/.claude/sub/target.md"], ["/Users/alice/.claude"])).toEqual(["/Users/alice/.claude", "/Users/alice/.claude/sub"]);
  });

  test("nested sandbox detection and macOS secret environment variables", () => {
    expect(detectNestedSandboxEnv({ MON_SANDBOX: "1" })).toContain("nested");
    expect(detectNestedSandboxEnv({})).toBeNull();
    expect(explainNestedSandbox(71, "sandbox-exec: sandbox_apply: Operation not permitted\n")).toContain("cannot be nested");
    expect(explainNestedSandbox(1, "forbidden-sandbox-reinit")).toContain("cannot be nested");
    expect(explainNestedSandbox(1, "command not found")).toBeNull();

    expect(cleanEnv({ PATH: "/usr/bin", TERM_PROGRAM: "Apple_Terminal", SECURITYSESSIONID: "123", LAUNCHD_SOCKET: "/tmp/l", XPC_SERVICE_NAME: "x" }, [])).toEqual({
      PATH: "/usr/bin",
      TERM_PROGRAM: "Apple_Terminal",
    });
  });

  test("~/.config/git/credentials is denied before it exists: the person may save one during the run", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "mon-sb-creds-")));
    tempDirs.push(root);
    for (const dir of ["home/.config/git", "project", "run-tmp"]) mkdirSync(join(root, dir), { recursive: true });
    const { spec } = macosSeatbeltSpec({ home: join(root, "home"), project: join(root, "project"), read: [], write: [], network: false, terminal: false, tmpDir: join(root, "run-tmp") });
    expect(spec.gitCredentials).toBe(join(root, "home/.config/git/credentials"));
  });

  test("macosSeatbeltSpec and seatbeltArgsForPlan resolve symlink chains, credentials, and missing locked paths", () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "mon-sb-spec-")));
    tempDirs.push(root);
    const home = join(root, "home");
    const project = join(root, "project");
    const tmpDir = join(root, "run-tmp");
    const put = (p: string, text = "x\n") => { mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, text); };
    put(join(home, ".config/git/credentials"), "https://u:p@example.com\n");
    put(join(home, ".config/git/ignore"), "*.log\n");
    put(join(home, "dots/settings.json"), "{}\n");
    mkdirSync(join(home, ".claude"), { recursive: true });
    symlinkSync(join(home, "dots/settings.json"), join(home, ".claude/link2.json"));
    symlinkSync(join(home, ".claude/link2.json"), join(home, ".claude/settings.json"));
    mkdirSync(join(project, ".git"), { recursive: true });
    put(join(project, ".git/config"), "[core]\n");
    mkdirSync(tmpDir, { recursive: true });

    const { spec, locked } = macosSeatbeltSpec({ home, project, agent: "claude", read: [], write: [], network: false, terminal: false, tmpDir });
    expect(spec.gitCredentials).toBe(join(home, ".config/git/credentials"));
    expect(locked).toContain(join(project, ".git/hooks"));
    expect(locked).toContain(join(project, ".git/commondir"));
    // Both symlink hops and the real target must be locked from writing while the target stays readable.
    expect(spec.locked).toContain(join(home, ".claude/settings.json"));
    expect(spec.locked).toContain(join(home, ".claude/link2.json"));
    expect(spec.locked).toContain(join(home, "dots/settings.json"));
    expect(spec.readOnly.some((e) => e.path === join(home, "dots/settings.json"))).toBe(true);

    const built = seatbeltArgsForPlan({ home, project, agent: "claude", read: [], write: [], network: false, terminal: false, tmpDir });
    const profile = built.args[built.args.length - 2]!;
    expect(built.args[built.args.length - 1]).toBe("--");
    expect(checkBalancedParens(profile)).toBe(0);
    expect(profile).not.toContain(home);
    expect(profile).not.toContain(project);
  });
});

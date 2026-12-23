// macOS Seatbelt (sandbox-exec) profile builder: pure SBPL generation with all dynamic paths passed as -D parameters.
import { existsSync, lstatSync, realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, posix, relative, resolve } from "node:path";
import { AGENTS, type Env, type Plan, SandboxError, TOOLS, gitPaths, lockedOf, symlinkChain } from "./sandbox";

export const SANDBOX_EXEC = "/usr/bin/sandbox-exec";

/** System paths kept read-only so dyld, shells, git, node and bun work without opening /Users or /System/Volumes/Data. */
export const MAC_SYSTEM_READ = [
  "/System/Library",
  "/System/Applications",
  "/System/Cryptexes",
  // Apple's dyld-support.sb (mirrored in Chromium sandbox/policy/mac/common.sb): macOS 13+ serves the dyld shared cache from Preboot Cryptexes.
  "/System/Volumes/Preboot/Cryptexes/OS",
  "/System/Volumes/Preboot/Cryptexes/App/System",
  "/usr/lib",
  "/usr/share",
  "/usr/bin",
  "/usr/sbin",
  "/usr/libexec",
  "/usr/include",
  "/usr/local",
  "/bin",
  "/sbin",
  "/opt",
  "/Library/Apple",
  "/Library/Developer",
  "/Library/Filesystems",
  "/Library/Frameworks",
  "/Library/Java",
  "/Library/Preferences",
  "/Applications",
  "/private/etc",
  "/private/var/db/dyld",
  "/private/var/db/timezone",
  "/private/var/select",
] as const;

/** Static parent directories whose metadata (stat/lstat) is needed for symlink and firmlink traversal (/tmp -> /private/tmp, Cryptexes, etc.). */
const MAC_STATIC_META = [
  "/",
  "/tmp",
  "/var",
  "/etc",
  "/private",
  "/private/tmp",
  "/private/var",
  "/private/etc",
  "/private/var/run",
  "/private/var/db",
  "/System",
  "/System/Volumes",
  // Parents of readable folders: realpath() asks for each of them (xcrun fails without /Library).
  "/usr",
  "/Library",
  "/System/Volumes/Preboot",
  "/System/Volumes/Preboot/Cryptexes",
  "/System/Volumes/Preboot/Cryptexes/App",
  "/dev",
  "/dev/stdin",
  "/dev/stdout",
  "/dev/stderr",
] as const;

/** Minimal Mach services needed by libSystem, git, node and bun; omits SecurityServer/securityd, launchd, launchservicesd, pasteboard and AppleEvents. */
export const MAC_MACH_BASE = [
  "com.apple.system.logger",
  "com.apple.system.notification_center",
  "com.apple.system.opendirectoryd.libinfo",
  "com.apple.system.opendirectoryd.membership",
  "com.apple.bsd.dirhelper",
] as const;

/** Extra Mach services needed only when network access is allowed (DNS resolution and TLS trust evaluation). */
export const MAC_MACH_NETWORK = [
  "com.apple.trustd.agent",
  "com.apple.ocspd",
  "com.apple.SystemConfiguration.DNSConfiguration",
  "com.apple.SystemConfiguration.configd",
  "com.apple.networkd",
  "com.apple.dnssd.service",
] as const;

export const MAC_MDNS_SOCKET = "/private/var/run/mDNSResponder";
export const MAC_RESOLV_CONF = "/private/var/run/resolv.conf";

/** Strict SBPL string literal helper for static constants; rejects NUL and control newlines. */
export function sbplString(value: string): string {
  if (/[\0\r\n]/.test(value)) throw new SandboxError("mon run: invalid control character in Seatbelt literal");
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** Validate a path before binding it to a sandbox-exec -D parameter. */
export function assertParamPath(path: string): string {
  if (path.includes("\0")) throw new SandboxError(`mon run: path contains a NUL byte: ${JSON.stringify(path)}`);
  if (!isAbsolute(path)) throw new SandboxError(`mon run: Seatbelt path must be absolute: ${path}`);
  return path.length > 1 ? path.replace(/\/+$/, "") : path;
}

/** Normalize known macOS top-level symlinks (/tmp, /var, /etc) for pure-function path math without touching the disk. */
export function normalizeMacAlias(path: string): string {
  const clean = assertParamPath(path);
  for (const [alias, target] of [["/tmp", "/private/tmp"], ["/var", "/private/var"], ["/etc", "/private/etc"]] as const) {
    if (clean === alias) return target;
    if (clean.startsWith(`${alias}/`)) return `${target}${clean.slice(alias.length)}`;
  }
  return clean;
}

/** All strict parent directories of the given paths (excluding "/"), so stat/realpath work without granting readdir. */
export function ancestorDirs(paths: readonly string[]): string[] {
  const out = new Set<string>();
  for (const raw of paths) {
    let cur = dirname(assertParamPath(raw));
    while (cur !== "/" && cur !== ".") {
      out.add(cur);
      const next = dirname(cur);
      if (next === cur) break;
      cur = next;
    }
  }
  return [...out].sort();
}

const isInside = (parent: string, child: string): boolean => {
  const r = relative(parent, child);
  return r === "" || (!r.startsWith("..") && !isAbsolute(r));
};

/** Strict ancestors of locked paths that lie inside a writable root, blocked from unlink/rename so locks cannot be sidestepped by mv. */
export function protectedAncestors(locked: readonly string[], writableRoots: readonly string[]): string[] {
  const out = new Set<string>();
  for (const raw of locked) {
    let cur = dirname(assertParamPath(raw));
    while (cur !== "/" && cur !== ".") {
      if (writableRoots.some((root) => isInside(root, cur))) out.add(cur);
      const next = dirname(cur);
      if (next === cur) break;
      cur = next;
    }
  }
  return [...out].sort();
}

export interface SeatbeltEntry {
  path: string;
  /** True when the entry is known to be a single file (uses literal instead of subpath). */
  isFile?: boolean;
}

export interface SeatbeltSpec {
  home: string;
  project: string;
  tmpDir: string;
  /** Read-only entries (TOOLS, --read, guard files, symlink targets of locked paths). */
  readOnly: SeatbeltEntry[];
  /** Writable roots (agent state, project, --write, git writable dirs, tmpDir). */
  readWrite: SeatbeltEntry[];
  /** TOOLS entries re-locked read-only after readWrite so project/--write cannot reopen them. */
  tools: SeatbeltEntry[];
  /** ~/.config/git/credentials, present or not: re-denied for reads and writes after TOOLS. */
  gitCredentials?: string;
  /** Locked paths (git hooks/config/commondir/alternates/worktree internals, agent locked paths, symlink hops and targets). */
  locked: string[];
  network: boolean;
  terminal: boolean;
  /** The terminal mon was started from (/dev/ttysNNN): the only one opened before the sandbox that the command may reopen. */
  tty?: string;
}

export interface SeatbeltResult {
  profile: string;
  params: [string, string][];
}

const uniqueEntries = (entries: readonly SeatbeltEntry[]): SeatbeltEntry[] => {
  const seen = new Map<string, SeatbeltEntry>();
  for (const entry of entries) {
    const path = assertParamPath(entry.path);
    const prev = seen.get(path);
    // Prefer subpath (isFile: false) if the same path appears as both file and directory.
    if (!prev || (prev.isFile && !entry.isFile)) seen.set(path, { path, isFile: entry.isFile });
  }
  return [...seen.values()];
};

const uniquePaths = (paths: readonly string[]): string[] => [...new Set(paths.map(assertParamPath))];

/** Build an SBPL profile using (version 1)(deny default) and a -D parameter table for every dynamic path. */
export function buildSeatbeltProfile(spec: SeatbeltSpec): SeatbeltResult {
  const params: [string, string][] = [];
  const paramByPath = new Map<string, string>();
  let nextId = 0;
  const bind = (raw: string): string => {
    const p = assertParamPath(raw);
    const existing = paramByPath.get(p);
    if (existing) return existing;
    const key = `P${nextId++}`;
    paramByPath.set(p, key);
    params.push([key, p]);
    return key;
  };
  const expr = (raw: string, isFile = false) => `(${isFile ? "literal" : "subpath"} (param ${sbplString(bind(raw))}))`;

  const tmpDir = assertParamPath(spec.tmpDir);
  const project = assertParamPath(spec.project);
  const home = assertParamPath(spec.home);
  const readOnly = uniqueEntries(spec.readOnly);
  const readWrite = uniqueEntries([...spec.readWrite, { path: tmpDir, isFile: false }]);
  const tools = uniqueEntries(spec.tools);
  const locked = uniquePaths(spec.locked);
  const gitCreds = spec.gitCredentials ? assertParamPath(spec.gitCredentials) : undefined;
  const writableRoots = readWrite.map((e) => e.path);

  const metaAncestors = uniquePaths(
    ancestorDirs([
      home,
      project,
      tmpDir,
      ...readOnly.map((e) => e.path),
      ...readWrite.map((e) => e.path),
      ...tools.map((e) => e.path),
      ...locked,
      ...(gitCreds ? [gitCreds] : []),
    ]),
  ).filter((p) => !MAC_STATIC_META.includes(p as (typeof MAC_STATIC_META)[number]));

  const unlinkAncestors = protectedAncestors([...locked, ...tools.map((t) => t.path)], writableRoots);
  const execPaths = uniqueEntries([
    ...MAC_SYSTEM_READ.map((path) => ({ path, isFile: false })),
    ...readOnly,
    ...readWrite,
    ...tools,
  ]);

  const lines: string[] = [
    "(version 1)",
    // Default-deny: reads of HOME, ~/Library, other users' homes, Keychain, launchd, Launch Services, AppleEvents and pasteboard stay closed.
    "(deny default)",
    "(allow process-fork)",
    "(allow process-info* (target same-sandbox))",
    "(allow signal (target same-sandbox))",
    "(allow sysctl-read)",
    // kern.procargs2 gives the environment of any process of the same person: the tokens cleanEnv drops are in their shells.
    // macOS 27 ignores this rule, and a list of allowed names too (tried on a real Mac): the README says it is readable.
    '(deny sysctl-read (sysctl-name-prefix "kern.procargs"))',
    // Requires file-read-data as well; needed for dyld shared cache, JIT (Node/Bun) and native addons.
    "(allow file-map-executable)",
    '(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))',
    "",
    ";; Minimal Mach services (no SecurityServer/securityd, launchd, launchservicesd, appleevents, pasteboard or cfprefsd).",
    "(allow mach-lookup",
    ...[...MAC_MACH_BASE, ...(spec.network ? MAC_MACH_NETWORK : [])].map((name) => `  (global-name ${sbplString(name)})`),
    ")",
    "",
    ";; Basic device nodes.",
    '(allow file-read* file-write-data (literal "/dev/null") (literal "/dev/zero"))',
    '(allow file-read* (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/autofs_nowait") (subpath "/dev/fd"))',
    '(allow file-write-data (literal "/dev/dtracehelper"))',
    '(allow file-ioctl (literal "/dev/null") (literal "/dev/zero") (literal "/dev/dtracehelper"))',
  ];

  if (spec.terminal) {
    lines.push(
      "(allow pseudo-tty)",
      '(allow file-read* file-write* (literal "/dev/ptmx") (literal "/dev/tty"))',
      // ttyname() looks its device up in this folder: the names, not the devices.
      '(allow file-read-data (literal "/dev"))',
      // The other windows of the person are /dev/ttysNNN too, and theirs to read: only a pty opened inside has this extension (same rule in Codex).
      '(allow file-read* file-write* (require-all (regex #"^/dev/ttys[0-9]+$") (extension "com.apple.sandbox.pty")))',
      ...(spec.tty ? [`(allow file-read* file-write* ${expr(spec.tty, true)})`] : []),
      '(allow file-ioctl (literal "/dev/ptmx") (literal "/dev/tty") (regex #"^/dev/ttys[0-9]+$"))',
      // What is typed there is read by the shell of the person once the command is over (same rule in Claude Code's sandbox-runtime).
      "(if (defined? 'TIOCSTI) (deny file-ioctl (ioctl-command TIOCSTI)))",
    );
  }

  lines.push(
    "",
    ";; System read-only paths (never /System/Volumes/Data, never /Users, never /Library/Keychains).",
    // dyld/libSystem open "/" during startup; literal file-read-data only lists top-level names, never subdirectories.
    '(allow file-read-data (literal "/"))',
    // Apple's git, python3 and make are shims that follow this link to the developer tools.
    '(allow file-read* (literal "/private/var/db/xcode_select_link"))',
    ...MAC_SYSTEM_READ.map((p) => `(allow file-read* (subpath ${sbplString(p)}))`),
    "",
    ";; Literal metadata on ancestor paths only (allows stat/realpath without directory listing).",
    ...MAC_STATIC_META.map((p) => `(allow file-read-metadata (literal ${sbplString(p)}))`),
    ...metaAncestors.map((p) => `(allow file-read-metadata ${expr(p, true)})`),
    "",
    // Bun starts with an empty process.env, and refuses to run a file, when it cannot list all of them but one: that one is the home.
    ";; Parents of the project: the names they hold, never a content. The home folder itself stays unlisted.",
    ...(() => {
      const canonical = (p: string) => normalizeMacAlias(posix.normalize(assertParamPath(p))).toLowerCase();
      const homeKey = canonical(home);
      return ancestorDirs([project]).filter((p) => canonical(p) !== homeKey).map((p) => `(allow file-read-data ${expr(p, true)})`);
    })(),
  );

  if (spec.network) {
    lines.push(
      "",
      ";; Network open (IP + DNS via mDNSResponder + resolv.conf); arbitrary Unix sockets (Docker, SSH agent) stay denied.",
      "(allow system-socket)",
      "(allow network-bind (local ip))",
      "(allow network-inbound (local ip))",
      "(allow network-outbound (remote ip))",
      `(allow network-outbound (remote unix-socket (path-literal ${sbplString(MAC_MDNS_SOCKET)})))`,
      `(allow file-read* (literal ${sbplString(MAC_RESOLV_CONF)}))`,
    );
  }

  lines.push(
    "",
    ";; Allowed reads and executable paths.",
    ...readOnly.map((e) => `(allow file-read* ${expr(e.path, e.isFile)})`),
    ...readWrite.map((e) => `(allow file-read* file-write* ${expr(e.path, e.isFile)})`),
    // chflags uchg or an ACL would keep mon from putting ~/.claude.json back.
    ...readWrite.filter((e) => e.isFile).map((e) => `(deny file-write-flags file-write-acl ${expr(e.path, true)})`),
    "",
    ";; Restrict process-exec* (including script interpreters) to readable locations.",
    ...execPaths.map((e) => {
      if (MAC_SYSTEM_READ.includes(e.path as (typeof MAC_SYSTEM_READ)[number])) return `(allow process-exec* (subpath ${sbplString(e.path)}))`;
      return `(allow process-exec* ${expr(e.path, e.isFile)})`;
    }),
  );

  if (tools.length > 0) {
    lines.push(
      "",
      ";; Re-lock TOOLS read-only in case project or --write is a parent directory.",
      ...tools.map((e) => `(deny file-write* ${expr(e.path, e.isFile)})`),
    );
  }

  if (gitCreds) {
    lines.push(
      "",
      ";; Keep ~/.config/git usable without exposing plaintext git-credentials.",
      `(deny file-read* file-write* ${expr(gitCreds, false)})`,
    );
  }

  if (locked.length > 0 || unlinkAncestors.length > 0) {
    lines.push(
      "",
      ";; Locked git and agent paths stay read-only, including missing paths and symlink targets.",
      ...locked.map((p) => `(deny file-write* ${expr(p, false)})`),
      ...unlinkAncestors.map((p) => `(deny file-write-unlink ${expr(p, true)})`),
    );
  }

  return { profile: lines.join("\n") + "\n", params };
}

/** Build the sandbox-exec argv up to the command (invoked directly via Bun.spawn, never through a shell). */
export function seatbeltArgs(spec: SeatbeltSpec): string[] {
  const { profile, params } = buildSeatbeltProfile(spec);
  const args: string[] = [];
  for (const [key, value] of params) args.push("-D", `${key}=${value}`);
  args.push("-p", profile, "--");
  return args;
}

/** Explain why a nested Seatbelt sandbox cannot be started on macOS. */
export function detectNestedSandboxEnv(env: Env): string | null {
  if (env.MON_SANDBOX === "1") {
    return "mon run: already inside a mon sandbox (MON_SANDBOX=1); macOS Seatbelt cannot be nested, so the command was not run";
  }
  return null;
}

/** Match sandbox-exec stderr / exit code indicating a nested Seatbelt (sandbox_apply) refusal. */
export function explainNestedSandbox(code: number | null, stderr: string): string | null {
  const text = stderr.trim();
  const isNested = /sandbox_apply:\s*Operation not permitted|forbidden-sandbox-reinit|already sandboxed/i.test(text) || (code === 71 && /sandbox-exec/i.test(text));
  if (!isNested) return null;
  const detail = text ? ` (${text.split("\n")[0]})` : "";
  return `mon run: macOS Seatbelt cannot be nested${detail}; run mon run outside any outer sandbox (for example Claude Code, Codex, Bazel, or another sandbox-exec), and disable an agent's own sandbox when running it inside mon run`;
}

/** Canonicalize a path for Seatbelt: follow symlinks when it exists, else resolve its deepest existing parent. */
function canonicalPath(path: string, followFinal = true): string {
  const abs = resolve(path);
  if (followFinal) {
    if (existsSync(abs)) return realpathSync(abs);
  } else {
    const st = lstatSync(abs, { throwIfNoEntry: false });
    if (st) {
      const parent = dirname(abs);
      return join(existsSync(parent) ? realpathSync(parent) : parent, basename(abs));
    }
  }
  const parent = dirname(abs);
  if (parent === abs) return abs;
  return join(canonicalPath(parent, true), basename(abs));
}

/** Inspect the filesystem for a Plan and build the corresponding SeatbeltSpec. */
export function macosSeatbeltSpec(p: Plan & { tmpDir: string; tty?: string }): { spec: SeatbeltSpec; locked: string[] } {
  const h = realpathSync(p.home);
  const project = realpathSync(p.project);
  const tmpDir = realpathSync(p.tmpDir);
  const at = (rel: string) => join(h, rel);
  const entry = (raw: string): SeatbeltEntry => {
    const path = realpathSync(raw);
    return { path, isFile: lstatSync(path).isFile() };
  };
  const tools = TOOLS.map(at).filter((path) => existsSync(path)).map(entry);
  const agent = p.agent ? AGENTS[p.agent] : undefined;
  const state = (agent?.state ?? []).map(at).filter((path) => existsSync(path)).map(entry);
  const read: SeatbeltEntry[] = [...tools, ...p.read.filter((r) => existsSync(r)).map(entry)];
  const readWrite: SeatbeltEntry[] = [
    ...state,
    entry(project),
    ...p.write.filter((w) => existsSync(w)).map(entry),
    ...gitPaths(project).writable.filter((w) => existsSync(w)).map(entry),
  ];

  const baseLocked = lockedOf({ home: h, project, agent: p.agent });
  const locked: string[] = [];
  for (const path of baseLocked) {
    const link = lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink() === true;
    locked.push(canonicalPath(path, false));
    if (link) {
      const chain = symlinkChain(path);
      for (const [hop] of chain.links) locked.push(canonicalPath(hop, false));
      locked.push(canonicalPath(chain.final, false));
      // Keep the symlink's real target readable, matching bwrapArgs.
      if (existsSync(path)) read.push(entry(path));
    }
  }
  const gitCredentials = canonicalPath(at(".config/git/credentials"), false);
  return {
    spec: {
      home: h,
      project,
      tmpDir,
      readOnly: read,
      readWrite,
      tools,
      gitCredentials,
      locked,
      network: p.network,
      terminal: p.terminal,
      tty: p.tty,
    },
    locked: baseLocked,
  };
}

/** Convenience wrapper producing sandbox-exec arguments for a real Plan on macOS. */
export function seatbeltArgsForPlan(p: Plan & { tmpDir: string; tty?: string }): { args: string[]; locked: string[] } {
  const { spec, locked } = macosSeatbeltSpec(p);
  return { args: seatbeltArgs(spec), locked };
}

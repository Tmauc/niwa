import { spawn } from "node:child_process";
import { accessSync, constants, existsSync, readFileSync, realpathSync, renameSync, statSync } from "node:fs";
import path, { dirname, join, posix, win32 } from "node:path";

export type Env = Record<string, string | undefined>;
export interface Execution {
  code: number | null;
  signal: string | null;
  durationMs: number;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  missing: boolean;
  truncated: boolean;
}

/** The real path, as git gives it: on Windows, without a short name (RUNNER~1) nor another case. */
export const realPath = (p: string): string => (process.platform === "win32" ? realpathSync.native(p) : realpathSync(p));

/** Whether `child` is `parent` or under it. On Windows the path to another drive is absolute, and that is outside. */
export function inside(parent: string, child: string, lib: Pick<typeof path, "relative" | "isAbsolute" | "sep"> = path): boolean {
  const p = lib.relative(parent, child);
  return p !== ".." && !p.startsWith(`..${lib.sep}`) && !lib.isAbsolute(p);
}

/** Looks up an env variable, matching any casing on Windows (e.g. `Path` vs `PATH`). */
export function envValue(env: Env, name: string, platform: NodeJS.Platform = process.platform): string | undefined {
  if (env[name] !== undefined || platform !== "win32") return env[name];
  const lower = name.toLowerCase();
  const key = Object.keys(env).find(k => k.toLowerCase() === lower);
  return key === undefined ? undefined : env[key];
}

/** Candidate filenames to probe on PATH: on Windows, prefer native/batch launchers over extensionless sh scripts. */
export function launcherCandidates(name: string, platform: NodeJS.Platform = process.platform): string[] {
  if (platform !== "win32" || /\.(?:exe|cmd|bat)$/i.test(name)) return [name];
  return [`${name}.exe`, `${name}.cmd`, `${name}.bat`];
}

/** Resolves an explicitly configured launcher path, preferring `.exe`/`.cmd`/`.bat` siblings on Windows. */
export function resolveLauncher(
  path: string,
  platform: NodeJS.Platform = process.platform,
  exists: (p: string) => boolean = existsSync,
): string {
  if (platform !== "win32" || /\.(?:exe|cmd|bat)$/i.test(path)) return path;
  for (const ext of [".exe", ".cmd", ".bat"]) {
    if (exists(`${path}${ext}`)) return `${path}${ext}`;
  }
  return path;
}

function executable(file: string): boolean {
  try {
    if (!statSync(file).isFile()) return false;
    accessSync(file, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Finds an executable on `env.PATH` (`Path` on Windows), or null. */
export function findOnPath(
  name: string,
  env: Env = process.env,
  platform: NodeJS.Platform = process.platform,
  exists: (p: string) => boolean = executable,
): string | null {
  const pathVal = envValue(env, "PATH", platform) ?? "";
  const sepChar = platform === "win32" ? ";" : ":";
  const pathJoin = platform === "win32" ? win32.join : posix.join;
  const candidates = launcherCandidates(name, platform);
  for (const item of pathVal.split(sepChar)) {
    const dir = platform === "win32" ? item.replace(/^"([^"]*)"$/, "$1") : item;
    if (!dir) continue;
    for (const candidate of candidates) {
      const full = pathJoin(dir, candidate);
      if (exists(full)) return full;
    }
  }
  return null;
}

export function reducedEnv(env: Env, platform: NodeJS.Platform = process.platform): Env {
  const keys = platform === "win32"
    ? ["PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "SYSTEMDRIVE", "APPDATA", "LOCALAPPDATA"]
    : ["PATH", "HOME", "TMPDIR", "LANG"];
  const out: Env = {};
  for (const key of keys) {
    const found = platform === "win32" ? Object.keys(env).find(k => k.toLowerCase() === key.toLowerCase()) : key;
    if (found && env[found]) out[found] = env[found];
  }
  return out;
}

/** Null device path for git config: Git for Windows treats /dev/null as a folder in core.hooksPath. */
export const nullDevice = (platform: NodeJS.Platform = process.platform): string => (platform === "win32" ? "NUL" : "/dev/null");

/** Private file mode: on Windows 0o400 sets the DOS read-only bit and breaks cleanup/rename. */
export const privateMode = (readonly = false, platform: NodeJS.Platform = process.platform): number =>
  platform === "win32" ? 0o600 : readonly ? 0o400 : 0o600;

/** Atomically replaces `dest` with `tmp`, retrying briefly on Windows transient sharing/AV locks. */
export function replaceFileSync(tmp: string, dest: string, platform: NodeJS.Platform = process.platform): void {
  const delays = platform === "win32" ? [10, 30, 80, 150] : [];
  for (let i = 0; ; i++) {
    try {
      renameSync(tmp, dest);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (i >= delays.length || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw error;
      Bun.sleepSync(delays[i]!);
    }
  }
}

export function sandboxUnavailableMessage(platform: NodeJS.Platform = process.platform): string {
  if (platform === "linux" || platform === "darwin") {
    return "bubblewrap (bwrap) is not installed: commands never run unsandboxed";
  }
  return "sandboxing is only implemented on Linux (bwrap) and macOS (sandbox-exec): commands never run unsandboxed";
}

/** Git options that disable hooks, fsmonitor, attributes files and signing for `platform`. */
export function safeGitFlags(platform: NodeJS.Platform = process.platform): string[] {
  const devNull = nullDevice(platform);
  return ["-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", `core.attributesFile=${devNull}`, "-c", "commit.gpgsign=false"];
}

/** Git options that disable hooks, fsmonitor, attributes files and signing. */
export const SAFE_GIT = safeGitFlags();

export function safeGitEnv(env: Env, platform: NodeJS.Platform = process.platform): Env {
  return { ...reducedEnv(env, platform), GIT_CONFIG_GLOBAL: nullDevice(platform), GIT_CONFIG_NOSYSTEM: "1", GIT_ATTR_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
}

/** Returns SAFE_GIT plus overrides that disable every checkout filter configured in `origin` (including include.path). */
export async function safeGitOptions(origin: string, gitEnv: Env, extra: string[] = []): Promise<string[]> {
  const options = [...SAFE_GIT, ...extra];
  const r = await execute(["git", ...options, "config", "--local", "--includes", "--name-only", "--get-regexp", "^filter\\..*\\.(smudge|clean|process|required)$"], origin, gitEnv, 30_000);
  if (r.code !== 0 && r.code !== 1) throw new Error(`git config failed: ${redact(r.stderr || r.stdout).trim().slice(-300)}`);
  for (const name of r.stdout.trim().split(/\r?\n/).filter(Boolean)) {
    options.push("-c", `${name}=${name.toLowerCase().endsWith(".required") ? "false" : ""}`);
  }
  return options;
}

export interface DirectLaunch {
  argv: string[];
  cwd?: string;
  cwdEnv?: string;
  entry: string;
  config?: string;
}

const isSafeRelativeLauncherPath = (rel: string): boolean => {
  if (!rel || rel.startsWith("/") || rel.startsWith("\\") || rel.includes(":")) return false;
  if (/[\x00-\x1f\x7f%&|^!<>"`]/.test(rel)) return false;
  return !rel.split(/[\\/]/).some(seg => seg === "" || seg === "." || seg === "..");
};

/**
 * Recognizes our own Bun .cmd launchers (niwa.cmd, ido.cmd, teire.cmd, and matching test shims)
 * so teire invokes Bun directly without cmd.exe ever re-parsing arguments (CVE-2024-27980).
 */
export function parseSuiteCmdLauncher(
  content: string,
  launcherPath: string,
  bunExec = process.execPath,
  platform: NodeJS.Platform = process.platform,
): DirectLaunch | null {
  const lines = content
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l !== "" && !/^(?:rem(?:\s|$)|::)/i.test(l));
  if (lines.length < 5 || lines.length > 8) return null;
  let i = 0;
  if (!/^@echo\s+off$/i.test(lines[i++]!)) return null;
  if (!/^setlocal$/i.test(lines[i++]!)) return null;
  let cwdEnv: string | undefined;
  const setCwd = /^set\s+"([A-Z][A-Z0-9_]*)=(%CD%)"$/i.exec(lines[i]!);
  if (setCwd) {
    cwdEnv = setCwd[1]!;
    i++;
  }
  const hasPushd = /^pushd\s+"%~dp0"(?:\s*\|\|\s*exit\s+\/b\s+\d+)?$/i.test(lines[i] ?? "");
  if (hasPushd) i++;
  if (cwdEnv && !hasPushd) return null;
  const bunLine = /^bun(?:\s+(?:"--config=%~dp0([^"]+)"|--config="%~dp0([^"]+)"))?\s+--no-env-file\s+"%~dp0([^"]+)"\s+%\*$/i.exec(lines[i++] ?? "");
  if (!bunLine) return null;
  if (!/^set\s+"code=%ERRORLEVEL%"$/i.test(lines[i++] ?? "")) return null;
  const hasPopd = /^popd$/i.test(lines[i] ?? "");
  if (hasPopd !== hasPushd) return null;
  if (hasPopd) i++;
  if (!/^exit\s+\/b\s+%code%$/i.test(lines[i++] ?? "")) return null;
  if (i !== lines.length) return null;
  const configRel = bunLine[1] ?? bunLine[2];
  const entryRel = bunLine[3]!;
  if (!isSafeRelativeLauncherPath(entryRel)) return null;
  if (configRel !== undefined && !isSafeRelativeLauncherPath(configRel)) return null;
  const pathMod = platform === "win32" ? win32 : posix;
  const dir = pathMod.dirname(launcherPath);
  const entry = pathMod.join(dir, ...entryRel.split(/[\\/]/));
  const config = configRel !== undefined ? pathMod.join(dir, ...configRel.split(/[\\/]/)) : undefined;
  const argv = [bunExec, ...(config ? [`--config=${config}`] : []), "--no-env-file", entry];
  return { argv, ...(hasPushd ? { cwd: dir } : {}), ...(cwdEnv ? { cwdEnv } : {}), entry, ...(config ? { config } : {}) };
}

function withEnvVar(env: Env, name: string, value: string, platform: NodeJS.Platform): Env {
  const out: Env = platform === "win32"
    ? Object.fromEntries(Object.entries(env).filter(([k]) => k.toLowerCase() !== name.toLowerCase()))
    : { ...env };
  out[name] = value;
  return out;
}

export type ResolvedSpawn =
  | { argv: string[]; cwd: string; env: Env; missing?: false }
  | { argv: string[]; cwd: string; env: Env; missing: true; missingPath: string }
  | { refused: string };

/** Resolves an argv for spawn: on Windows, rewrites recognized suite `.cmd` launchers to direct Bun calls and refuses arbitrary `.cmd`/`.bat` files. */
export function resolveSpawn(
  argv: string[],
  cwd: string,
  env: Env,
  opts: {
    platform?: NodeJS.Platform;
    bunExec?: string;
    exists?: (p: string) => boolean;
    readFile?: (p: string) => string;
  } = {},
): ResolvedSpawn {
  const platform = opts.platform ?? process.platform;
  if (platform !== "win32" || !argv[0]) return { argv, cwd, env };
  const exists = opts.exists ?? existsSync;
  const readFile = opts.readFile ?? ((p: string) => readFileSync(p, "utf8"));
  const bunExec = opts.bunExec ?? process.execPath;
  const rawCmd = argv[0];
  const resolved = /[\\/]/.test(rawCmd)
    ? resolveLauncher(win32.resolve(cwd, rawCmd), platform, exists)
    : findOnPath(rawCmd, env, platform, opts.exists);
  if (!resolved) return { argv, cwd, env, missing: true, missingPath: rawCmd };
  if (!/\.(?:cmd|bat)$/i.test(resolved)) return { argv: [resolved, ...argv.slice(1)], cwd, env };
  if (!exists(resolved)) return { argv, cwd, env, missing: true, missingPath: resolved };
  let content: string;
  try {
    content = readFile(resolved);
  } catch (error) {
    return { refused: `Refused to run unreadable batch launcher ${resolved}: ${(error as Error).message}` };
  }
  const direct = parseSuiteCmdLauncher(content, resolved, bunExec, platform);
  if (!direct) {
    return { refused: `Refused to execute unrecognized batch launcher ${resolved} via cmd.exe (CVE-2024-27980): use an .exe or a direct Bun launcher` };
  }
  const childCwd = direct.cwd ?? cwd;
  const missingPath = [direct.entry, direct.config].find(path => path && !exists(path));
  if (missingPath) {
    return { argv: [...direct.argv, ...argv.slice(1)], cwd: childCwd, env, missing: true, missingPath };
  }
  const childEnv = direct.cwdEnv ? withEnvVar(env, direct.cwdEnv, cwd, platform) : env;
  return { argv: [...direct.argv, ...argv.slice(1)], cwd: childCwd, env: childEnv };
}

/** Command to terminate a process tree on Windows; null on POSIX where process groups are used. */
export function killTreeArgv(pid: number, env: Env = {}, platform: NodeJS.Platform = process.platform): string[] | null {
  if (platform !== "win32" || !Number.isInteger(pid) || pid <= 0) return null;
  const systemRoot = envValue(env, "SystemRoot", platform) || "C:\\Windows";
  return [win32.join(systemRoot, "System32", "taskkill.exe"), "/T", "/F", "/PID", String(pid)];
}

/** Bound capture; kill the command's process group (or process tree on Windows), including shell children. */
export function execute(argv: string[], cwd: string, env: Env, timeoutMs: number, limit = 2_000_000): Promise<Execution> {
  const prepared = resolveSpawn(argv, cwd, env);
  if ("refused" in prepared) {
    return Promise.resolve({ code: 126, signal: null, durationMs: 0, stdout: "", stderr: prepared.refused, timedOut: false, missing: false, truncated: false });
  }
  if (prepared.missing) {
    return Promise.resolve({ code: null, signal: null, durationMs: 0, stdout: "", stderr: `ENOENT: ${prepared.missingPath}`, timedOut: false, missing: true, truncated: false });
  }
  return new Promise(resolve => {
    const started = performance.now();
    let stdout = "", stderr = "", timedOut = false, missing = false, truncated = false;
    let escalation: ReturnType<typeof setTimeout> | undefined;
    const isWin = process.platform === "win32";
    const child = spawn(prepared.argv[0]!, prepared.argv.slice(1), {
      cwd: prepared.cwd,
      env: prepared.env,
      stdio: ["ignore", "pipe", "pipe"],
      detached: !isWin,
      windowsHide: true,
    });
    const append = (old: string, chunk: string) => {
      const next = old + chunk;
      if (next.length > limit) truncated = true;
      return next.slice(-limit);
    };
    child.stdout.setEncoding("utf8").on("data", chunk => { stdout = append(stdout, chunk); });
    child.stderr.setEncoding("utf8").on("data", chunk => { stderr = append(stderr, chunk); });
    const kill = (signal: NodeJS.Signals, tree = false) => {
      try {
        if (!child.pid) return;
        if (!isWin) process.kill(-child.pid, signal);
        else if (tree) {
          const cmd = killTreeArgv(child.pid, prepared.env, process.platform);
          if (cmd) {
            const killer = spawn(cmd[0]!, cmd.slice(1), { stdio: "ignore", windowsHide: true });
            killer.on("error", () => { try { child.kill(signal); } catch { /* Already gone. */ } });
          } else child.kill(signal);
        } else child.kill(signal);
      } catch { /* Already gone. */ }
    };
    const timeout = setTimeout(() => {
      timedOut = true;
      kill("SIGTERM", true);
      escalation = setTimeout(() => kill("SIGKILL", true), 200);
    }, timeoutMs);
    let cleanupTimer: ReturnType<typeof setTimeout> | undefined;
    child.on("error", error => { missing = (error as NodeJS.ErrnoException).code === "ENOENT"; stderr = String(error); });
    child.on("exit", () => {
      // Kill any lingering background children in the process group on every exit.
      if (!isWin) {
        kill("SIGTERM");
        cleanupTimer = setTimeout(() => kill("SIGKILL"), 50);
      } else if (timedOut) {
        kill("SIGKILL", true);
      }
    });
    child.on("close", (code, signal) => {
      clearTimeout(timeout);
      if (escalation) clearTimeout(escalation);
      if (cleanupTimer) clearTimeout(cleanupTimer);
      if (!isWin) kill("SIGKILL");
      resolve({ code: timedOut || missing ? null : code, signal: signal ?? null, durationMs: Math.round(performance.now() - started), stdout, stderr, timedOut, missing, truncated });
    });
  });
}

export const SECRET_PATTERNS: RegExp[] = [
  /https?:\/\/[^\s/@]+:[^\s/@]+@/i,
  /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{20,})\b/,
  /\b(?:authorization\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?|(?:[\w-]*(?:token|password|secret|api[_-]?key))\s*[=:]\s*["']?)[^\s"',;]+/i,
  /-----BEGIN [^-]*PRIVATE KEY-----/,
];

export function hasSecretPattern(text: string, secrets: string[] = []): boolean {
  for (const secret of secrets) if (secret && text.includes(secret)) return true;
  return SECRET_PATTERNS.some(pattern => pattern.test(text));
}

function realpathNearest(target: string): string {
  const parts: string[] = [];
  let current = target;
  while (!existsSync(current)) {
    const parent = dirname(current);
    if (parent === current) return target;
    parts.unshift(current.slice(parent.length + (parent.endsWith("/") ? 0 : 1)));
    current = parent;
  }
  return join(realpathSync(current), ...parts);
}

const sbplString = (value: string) => `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

/** macOS Seatbelt profile for --run: no network, no keychain/credential reads, writes confined to candidate + temp HOME/TMPDIR. */
export function buildMacSandboxProfile(params: {
  candidateTree: string;
  runHome: string;
  runTmp: string;
  deniedReadPaths: string[];
}): string {
  const denySubpaths = [...new Set(["/Library/Keychains", ...params.deniedReadPaths.map(realpathNearest)])]
    .map(p => `  (subpath ${sbplString(p)})`)
    .join("\n");
  const allowWriteSubpaths = [...new Set([params.candidateTree, params.runHome, params.runTmp].map(realpathNearest))]
    .map(p => `  (subpath ${sbplString(p)})`)
    .join("\n");
  return [
    "(version 1)",
    "(allow default)",
    "(deny network*)",
    // Apple events and LaunchServices would run code in other apps, outside the sandbox (osascript, open).
    "(deny appleevent-send)",
    '(deny mach-lookup (global-name "com.apple.coreservices.appleevents"))',
    "(deny lsopen)",
    "(deny mach-lookup",
    '  (global-name "com.apple.SecurityServer")',
    '  (global-name "com.apple.securityd")',
    '  (global-name "com.apple.securityd.xpc")',
    '  (global-name "com.apple.secd")',
    '  (global-name "com.apple.security.agent"))',
    "(deny file-read* file-write*",
    denySubpaths + ")",
    "(deny file-write*)",
    "(allow file-write*",
    allowWriteSubpaths,
    // pnpm 12 keeps its locks in fixed folders outside TMPDIR: /tmp/pnpm-<kind>-locks-<uid>.
    '  (regex #"^/private/tmp/pnpm-[a-z-]+-locks-[0-9]+(/.*)?$")',
    '  (literal "/dev/null")',
    '  (literal "/dev/zero")',
    '  (literal "/dev/tty")',
    '  (literal "/dev/dtracehelper"))',
    "",
  ].join("\n");
}

export function redact(text: string, secrets: string[] = []): string {
  let safe = text;
  for (const secret of secrets) if (secret) safe = safe.split(secret).join("[REDACTED]");
  return safe
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .replace(/https?:\/\/[^\s/@]+:[^\s/@]+@/gi, "https://[REDACTED]@")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9_-]{20,})\b/g, "[REDACTED]")
    .replace(/(\b(?:authorization\s*[:=]\s*(?:(?:bearer|basic|token)\s+)?|(?:[\w-]*(?:token|password|secret|api[_-]?key))\s*[=:]\s*["']?))[^\s"',;]+/gi, "$1[REDACTED]")
    .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]");
}

/** Home folders a sandboxed command may read: toolchains only (mise, Bun, pnpm, uv, ~/.local/bin). */
export const TOOLCHAIN_HOME_DIRS = [".local/share/mise", ".config/mise", ".local/bin", ".bun", ".local/share/pnpm", ".local/share/uv", ".cargo/bin"];

/**
 * bubblewrap argv prefix for Linux: the system is read-only, every real home is replaced by an empty
 * tmpfs (credentials, SSH keys, tokens, bot data all vanish) with only the toolchains bound back
 * read-only, host daemon sockets (/run, /var/tmp) and processes are out of reach, and writes are confined to the given folders (anything else fails, it is not silently discarded).
 * The network namespace is always empty; `binds` adds read-only [source, destination] files.
 */
export function buildLinuxSandboxArgv(params: { homes: string[]; writable: string[]; binds?: [string, string][]; writableBinds?: [string, string][] }): string[] {
  const argv = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
    // A read-only bind does not stop connect(): /run holds docker.sock and the systemd and D-Bus sockets (/var/run links to it).
    "--tmpfs", "/run", "--tmpfs", "/var/tmp",
    // Readable by the adm group, the usual first user of a machine: names, addresses, command lines.
    "--tmpfs", "/var/log",
    // Without a PID namespace, /proc/<pid>/root of a host process leads back to the unmasked filesystem.
    "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try",
    // No nested user namespaces (less kernel surface), and no controlling terminal to inject keys into (TIOCSTI).
    "--unshare-user", "--disable-userns", "--new-session"];
  // pnpm 12 locks in fixed folders outside TMPDIR, as in the macOS profile; installs fail on a read-only /tmp.
  for (const kind of ["cargo", "dir", "metadata-mutation", "store-operation", "verify-deps-install"]) argv.push("--tmpfs", `/tmp/pnpm-${kind}-locks-${process.getuid?.() ?? 0}`);
  const maskedHomes = [...new Set(params.homes.flatMap(home => {
    try { const real = realpathSync(home); return real !== home ? [home, real] : [home]; } catch { return [home]; }
  }))];
  // Mount all home tmpfs layers before binding toolchains back so a symlinked home never masks its target's binds.
  for (const home of maskedHomes) argv.push("--tmpfs", home);
  for (const home of maskedHomes) {
    // Always join with POSIX separators: this argv targets Linux bubblewrap even when unit-tested on Windows.
    for (const rel of TOOLCHAIN_HOME_DIRS) argv.push("--ro-bind-try", posix.join(home, rel), posix.join(home, rel));
  }
  for (const dir of [...new Set(params.writable)]) argv.push("--bind", dir, dir);
  for (const [from, to] of params.binds ?? []) argv.push("--ro-bind", from, to);
  for (const [from, to] of params.writableBinds ?? []) argv.push("--bind", from, to);
  // The tmpfs layers stay read-only around the bound folders, so a stray write fails as on macOS.
  for (const dir of ["/tmp", "/run", "/var/tmp", "/var/log", ...maskedHomes]) argv.push("--remount-ro", dir);
  return [...argv, "--"];
}

/** bwrap on PATH, or null. */
export function findBwrap(env: Env): string | null {
  for (const dir of (env.PATH ?? "").split(":")) if (dir && existsSync(join(dir, "bwrap"))) return join(dir, "bwrap");
  return null;
}

/** Credential locations under a home that sandboxed commands must never read (macOS deny list). */
export const CREDENTIAL_HOME_PATHS = ["Library/Keychains", ".config/gh", ".config/niwa", ".config/teire", ".ssh", ".aws", ".gnupg", ".npmrc", ".netrc", ".pypirc", ".git-credentials", ".docker", ".kube", ".claude", ".codex", ".gemini"];

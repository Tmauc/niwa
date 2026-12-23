import { spawn } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { dirname, join, posix } from "node:path";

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

export function reducedEnv(env: Env, platform: NodeJS.Platform = process.platform): Env {
  const keys = platform === "win32"
    ? ["PATH", "HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "LANG", "SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "SYSTEMDRIVE"]
    : ["PATH", "HOME", "TMPDIR", "LANG"];
  const out: Env = {};
  for (const key of keys) {
    const found = platform === "win32" ? Object.keys(env).find(k => k.toLowerCase() === key.toLowerCase()) : key;
    if (found && env[found]) out[found] = env[found];
  }
  return out;
}

/** Git options that disable hooks, fsmonitor, attributes files and signing. */
export const SAFE_GIT = ["-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "core.attributesFile=/dev/null", "-c", "commit.gpgsign=false"];

export function safeGitEnv(env: Env): Env {
  return { ...reducedEnv(env), GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_ATTR_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
}

/** Returns SAFE_GIT plus overrides that disable every checkout filter configured in `origin` (including include.path). */
export async function safeGitOptions(origin: string, gitEnv: Env, extra: string[] = []): Promise<string[]> {
  const options = [...SAFE_GIT, ...extra];
  const r = await execute(["git", ...options, "config", "--local", "--includes", "--name-only", "--get-regexp", "^filter\\..*\\.(smudge|clean|process|required)$"], origin, gitEnv, 30_000);
  if (r.code !== 0 && r.code !== 1) throw new Error(`git config failed: ${redact(r.stderr || r.stdout).trim().slice(-300)}`);
  for (const name of r.stdout.trim().split("\n").filter(Boolean)) {
    options.push("-c", `${name}=${name.toLowerCase().endsWith(".required") ? "false" : ""}`);
  }
  return options;
}

/** Bound capture; kill the command's process group, including shell children. */
export function execute(argv: string[], cwd: string, env: Env, timeoutMs: number, limit = 2_000_000): Promise<Execution> {
  return new Promise(resolve => {
    const started = performance.now();
    let stdout = "", stderr = "", timedOut = false, missing = false, truncated = false;
    let escalation: ReturnType<typeof setTimeout> | undefined;
    const child = spawn(argv[0]!, argv.slice(1), { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" });
    const append = (old: string, chunk: Buffer) => {
      const next = old + chunk.toString();
      if (next.length > limit) truncated = true;
      return next.slice(-limit);
    };
    child.stdout.on("data", chunk => { stdout = append(stdout, chunk); });
    child.stderr.on("data", chunk => { stderr = append(stderr, chunk); });
    const kill = (signal: NodeJS.Signals) => {
      try { if (child.pid && process.platform !== "win32") process.kill(-child.pid, signal); else child.kill(signal); } catch { /* Already gone. */ }
    };
    const timeout = setTimeout(() => {
      timedOut = true;
      kill("SIGTERM");
      escalation = setTimeout(() => kill("SIGKILL"), 200);
    }, timeoutMs);
    let cleanupTimer: ReturnType<typeof setTimeout> | undefined;
    child.on("error", error => { missing = (error as NodeJS.ErrnoException).code === "ENOENT"; stderr = String(error); });
    child.on("exit", () => {
      // Kill any lingering background children in the process group on every exit.
      kill("SIGTERM");
      cleanupTimer = setTimeout(() => kill("SIGKILL"), 50);
    });
    child.on("close", (code, signal) => {
      clearTimeout(timeout);
      if (escalation) clearTimeout(escalation);
      if (cleanupTimer) clearTimeout(cleanupTimer);
      kill("SIGKILL");
      resolve({ code, signal, durationMs: Math.round(performance.now() - started), stdout, stderr, timedOut, missing, truncated });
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

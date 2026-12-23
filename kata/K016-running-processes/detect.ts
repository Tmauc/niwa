// Pure parsers and defensive detection logic for K016 running-processes.
// No filesystem or subprocess calls here: every OS format is tested on fabricated fixtures.
import { basename, dirname, posix, win32 } from "node:path";
import { finding } from "../../src/kit";
import { clean } from "../../src/redact";
import { lostCounts } from "../../src/kit";
import { type Finding, type Severity, fingerprint } from "../../src/run";

export interface ProcessInfo {
  pid: number;
  ppid: number;
  /** Short process name (/proc/<pid>/comm on Linux, basename of comm on macOS, Name on Windows). */
  name: string;
  /** Executable path when readable (without Linux " (deleted)" suffix). */
  exe?: string;
  /** Full command line when readable (untrusted: may hold secrets, never emitted raw). */
  cmdline?: string;
  /** Linux preserves argument boundaries, even for quoted prompts. */
  argv?: string[];
  /** First token of cmdline (argv[0]). */
  argv0?: string;
  /** Real UID of the process (POSIX). */
  uid?: number;
  /** Linux: /proc/<pid>/exe ended with " (deleted)". */
  deleted?: boolean;
  /** Linux: kernel thread (PF_KTHREAD). */
  isKernelThread?: boolean;
  /** Zombie / defunct process (already exited, waiting to be reaped). */
  zombie?: boolean;
  /** Executable file itself is world-writable (mode & 0o002). */
  worldWritable?: boolean;
  /** Parent directory is world-writable without sticky bit. */
  dirWorldWritable?: boolean;
  /** Executable path could not be read due to permissions. */
  exeUnreadable?: boolean;
  /** Command line could not be read due to permissions. */
  cmdlineUnreadable?: boolean;
  cmdlineTruncated?: boolean;
}

export interface ProcessSnapshot {
  platform: NodeJS.Platform | string;
  home?: string;
  currentUid?: number;
  processes: ProcessInfo[];
  /** Processes whose metadata could not be read at all (e.g. hidepid, EACCES). */
  unreadTotal: number;
  /** Processes skipped because the bounded process limit was reached. */
  truncated?: number;
}

export const MAX_PROCS = 10_000;
export const MAX_FINDINGS = 100;
const PF_KTHREAD = 0x00200000;

/** Parses `/proc/<pid>/stat` (handles spaces and parentheses inside comm). */
export function parseProcStat(text: string): { ppid: number; state: string; flags: number } | undefined {
  const rp = text.lastIndexOf(")");
  if (rp < 0) return undefined;
  const fields = text.slice(rp + 2).trim().split(/\s+/);
  if (fields.length < 7) return undefined;
  const state = fields[0] ?? "";
  const ppid = Number(fields[1]);
  const flags = Number(fields[6]);
  if (!Number.isFinite(ppid) || !Number.isFinite(flags)) return undefined;
  return { ppid, state, flags };
}

/** Parses real UID from `/proc/<pid>/status`. */
export function parseProcUid(statusText: string): number | undefined {
  const m = /^Uid:\s+(\d+)/m.exec(statusText);
  if (!m) return undefined;
  const uid = Number(m[1]);
  return Number.isFinite(uid) ? uid : undefined;
}

export interface RawProcEntry {
  pid: number;
  comm?: string;
  stat?: string;
  status?: string;
  exe?: string;
  exeUnreadable?: boolean;
  /** Raw NUL-delimited `/proc/<pid>/cmdline` content. */
  cmdlineRaw?: string;
  cmdlineUnreadable?: boolean;
  worldWritable?: boolean;
  dirWorldWritable?: boolean;
}

/** Turns raw `/proc/<pid>` reads into a normalized ProcessInfo (pure). */
export function parseLinuxProcEntry(raw: RawProcEntry): ProcessInfo | undefined {
  const parsedStat = raw.stat !== undefined ? parseProcStat(raw.stat) : undefined;
  if (!parsedStat) return undefined;
  const state = parsedStat.state;
  const isKernelThread = (parsedStat.flags & PF_KTHREAD) !== 0;
  const deleted = raw.exe !== undefined && raw.exe.endsWith(" (deleted)");
  const exe = raw.exe !== undefined ? (deleted ? raw.exe.slice(0, -" (deleted)".length) : raw.exe) : undefined;
  const tokens = raw.cmdlineRaw !== undefined && raw.cmdlineRaw.length > 0 ? raw.cmdlineRaw.split("\0") : [];
  while (tokens.length > 0 && tokens[tokens.length - 1] === "") tokens.pop();
  const argv0 = tokens.length > 0 ? tokens[0] : undefined;
  const cmdline = tokens.length > 0 ? tokens.join(" ") : undefined;
  const name = raw.comm?.trim() || (exe ? posix.basename(exe) : argv0 ? posix.basename(argv0) : "");
  return {
    pid: raw.pid,
    ppid: parsedStat.ppid,
    name,
    exe,
    cmdline,
    argv: tokens,
    argv0,
    uid: raw.status !== undefined ? parseProcUid(raw.status) : undefined,
    deleted,
    isKernelThread,
    zombie: state === "Z",
    worldWritable: raw.worldWritable,
    dirWorldWritable: raw.dirWorldWritable,
    exeUnreadable: raw.exeUnreadable,
    cmdlineUnreadable: raw.cmdlineUnreadable,
  };
}

/**
 * Parses macOS `ps -axo pid=,ppid=,uid=,stat=,comm=` and `ps -axo pid=,args=`.
 * Keeping comm and args in separate calls avoids ambiguity when executable paths contain spaces.
 */
export function parseMacPs(commOutput: string, argsOutput?: string): { processes: ProcessInfo[]; unread: number } {
  const argsByPid = new Map<number, string>();
  if (argsOutput !== undefined) {
    for (const line of argsOutput.split(/\r?\n/)) {
      const m = /^\s*(\d+)\s+(.*)$/.exec(line);
      if (m) argsByPid.set(Number(m[1]), m[2]!.trimEnd());
    }
  }
  const processes: ProcessInfo[] = [];
  let unread = 0;
  for (const line of commOutput.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$/.exec(line);
    if (!m) {
      unread++;
      continue;
    }
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    const uid = Number(m[3]);
    const stat = m[4]!;
    const rawComm = m[5]!.trim();
    const zombie = stat.startsWith("Z");
    const fallback = /^\((.+)\)$/.exec(rawComm);
    const args = argsByPid.get(pid);
    const cmdline = fallback && args === rawComm ? undefined : args;
    const argv0 = cmdline ? cmdline.split(/\s+/)[0] : undefined;
    const exe = rawComm.startsWith("/") ? rawComm : argv0?.startsWith("/") ? argv0 : undefined;
    const name = fallback?.[1] ?? (rawComm ? posix.basename(rawComm) : exe ? posix.basename(exe) : "");
    const cmdlineUnreadable = !zombie && !cmdline;
    processes.push({
      pid,
      ppid,
      uid,
      name,
      exe,
      cmdline: cmdline || undefined,
      argv0,
      zombie,
      exeUnreadable: !zombie && !exe,
      cmdlineUnreadable,
    });
  }
  return { processes, unread };
}

const WIN_KERNEL_NAMES = new Set(["system idle process", "system", "registry", "memory compression", "secure system"]);

/** Parses JSON output from Windows PowerShell `Get-CimInstance Win32_Process`. */
export function parseWinProcesses(output: unknown): { processes: ProcessInfo[]; unread: number } {
  const wrapped = typeof output === "object" && output !== null && !Array.isArray(output) && ("processes" in output || "lost" in output);
  const rawList = wrapped ? (output as Record<string, unknown>).processes : output;
  const rows = rawList === null || rawList === undefined ? [] : Array.isArray(rawList) ? rawList : [rawList];
  const processes: ProcessInfo[] = [];
  let unread = wrapped ? lostCounts((output as Record<string, unknown>).lost).reduce((sum, [, n]) => sum + n, 0) : 0;
  for (const row of rows) {
    if (typeof row !== "object" || row === null) {
      unread++;
      continue;
    }
    const r = row as Record<string, unknown>;
    const pid = typeof r.pid === "number" ? r.pid : Number(r.ProcessId ?? NaN);
    const ppid = typeof r.ppid === "number" ? r.ppid : Number(r.ParentProcessId ?? 0);
    if (!Number.isInteger(pid) || pid < 0 || pid > 0xffffffff) {
      unread++;
      continue;
    }
    const name = String(r.name ?? r.Name ?? "").trim();
    const rawExe = typeof r.exe === "string" ? r.exe : typeof r.ExecutablePath === "string" ? r.ExecutablePath : "";
    const rawCmd = typeof r.cmd === "string" ? r.cmd : typeof r.CommandLine === "string" ? r.CommandLine : "";
    const exe = rawExe.trim() || undefined;
    const cmdline = rawCmd.trim() || undefined;
    const isKernel = pid === 0 || pid === 4 || WIN_KERNEL_NAMES.has(name.toLowerCase());
    if (isKernel) continue;
    const firstToken = cmdline ? (cmdline.startsWith('"') ? /^"([^"]*)"/.exec(cmdline)?.[1] : cmdline.split(/\s+/)[0]) : undefined;
    processes.push({
      pid,
      ppid: Number.isFinite(ppid) ? ppid : 0,
      name,
      exe,
      cmdline,
      argv0: firstToken,
      exeUnreadable: !exe,
      cmdlineUnreadable: !cmdline,
    });
  }
  return { processes, unread };
}

// --- Redaction & stable path normalization ---

const MINER_SECRET_FLAGS = /((?:^|\s)(?:-p|--pass|-u|--user|-w|--wallet|--rig-id))(=|\s+)(?:"[^"]*(?:"|$)|'[^']*(?:'|$)|\S+)/gi;

/** Masks miner credential/wallet flags on top of niwa's `clean`/`redact` before any excerpt leaves the check. */
export function redactCommandLine(cmd: string, max = 200): string {
  const masked = cmd.replace(MINER_SECRET_FLAGS, "$1$2***");
  return clean(masked, max);
}

/** Strips userinfo/path/query from a stratum URL so secrets and wallets never enter IDs or messages. */
function sanitizePoolUrl(raw: string): string {
  const cleaned = raw.replace(/^["']|["']$/g, "").replace(/[),;]+$/, "");
  const m = /^(stratum(?:\+(?:ssl|tcp|tls|udp|http|https))?:\/\/)(?:[^/\s?#]+@)?([^/\s?#:@]+)(?::(\d{1,5}))?/i.exec(cleaned);
  if (m) return `${m[1]!.toLowerCase()}${m[2]!.toLowerCase()}${m[3] ? `:${m[3]}` : ""}`;
  const hp = /^(?:[^/\s]+@)?([a-z0-9.-]+):(\d{1,5})$/i.exec(cleaned);
  if (hp) return `${hp[1]!.toLowerCase()}${hp[2] ? `:${hp[2]}` : ""}`;
  return "unknown";
}

/** Normalizes ephemeral random temp segments so finding IDs remain stable across restarts. */
export function normalizePath(path: string, platform: string): string {
  if (platform === "win32") {
    return path
      .replaceAll("/", "\\")
      .replace(/^([a-z]:\\Users\\)(?!Public\\)([^\\]+)(?=\\)/i, (_, prefix, account) => `${prefix}<user-${fingerprint({ account })}>`)
      .replace(/\\Temp\\[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "\\Temp\\<uuid>")
      .replace(/\\Temp\\_MEI[A-Za-z0-9]+/gi, "\\Temp\\_MEI*")
      .replace(/\\Temp\\[A-Za-z0-9_-]{12,}(?=\\)/gi, "\\Temp\\<tmp>");
  }
  if (path.startsWith("memfd:") || path.startsWith("/memfd:")) {
    const label = path
      .replace(/^\/?memfd:/, "")
      .replace(/ \(deleted\)$/, "")
      .replace(/(?:(?<=[-_:/])[0-9a-f]{6,}|\d{4,})/gi, "<id>");
    return `memfd:${label || "anon"}`;
  }
  return path
    .replace(/^(\/(?:home|Users)\/)([^/]+)(?=\/)/, (_, prefix, account) => `${prefix}<user-${fingerprint({ account })}>`)
    .replace(/\/tmp\/go-build\d+\/b\d+\//, "/tmp/go-build-*/b*/")
    .replace(/\/var\/folders\/[^/]+\/[^/]+\/T\/go-build\d+\/b\d+\//, "/var/folders/*/*/T/go-build-*/b*/")
    .replace(/(\/(?:private\/)?(?:tmp|var\/tmp|dev\/shm))\/_MEI[A-Za-z0-9]+(?=\/|$)/, "$1/_MEI*")
    .replace(/(\/(?:private\/)?(?:tmp|var\/tmp|dev\/shm))\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, "$1/<uuid>")
    .replace(/(\/(?:private\/)?(?:tmp|var\/tmp|dev\/shm))\/(?!\.mount_)(?=[a-zA-Z0-9._-]*\d)[a-zA-Z0-9._-]{10,}(?=\/)/g, "$1/<tmp>");
}

// --- Rule 1: Miners ---

const STRATUM_RE = /\b(stratum(?:\+(?:ssl|tcp|tls|udp|http|https))?:\/\/[^\s"'<>]+)/i;
const KNOWN_POOL_DOMAINS =
  "(?:supportxmr\\.com|minexmr\\.com|moneroocean\\.stream|hashvault\\.pro|xmrpool\\.eu|xmrig\\.com|c3pool\\.org|nicehash\\.com|2miners\\.com|nanopool\\.org|f2pool\\.com|unmineable\\.com|herominers\\.com|woolypooly\\.com|ethermine\\.org|flypool\\.org|flexpool\\.io|antpool\\.com|viabtc\\.io|slushpool\\.com|braiins\\.com|luxor\\.tech|kryptex\\.network)";
const POOL_OPT_RE = new RegExp(
  `(?:^|\\s)(?:--pool|--url|-o|-P)(?:=|\\s+)["']?((?:[^/\\s"'@]+@)?[a-z0-9.-]{0,253}(?:pool|mine|mining|xmr|monero|eth|rvn|kas|ergo|nicehash|nanopool|f2pool|supportxmr|minexmr|hashvault|moneroocean|c3pool|unmineable|2miners|herominers|woolypooly|ethermine|antpool|viabtc|slushpool|braiins|luxor)[a-z0-9.-]{0,253}:\\d{2,5})\\b`,
  "i",
);
const KNOWN_POOL_PORT_RE = new RegExp(`(?<![a-z0-9.-])((?:[a-z0-9.-]{1,253}\\.)?${KNOWN_POOL_DOMAINS}:\\d{2,5})\\b`, "i");

const MINER_ALGOS =
  "rx\\/0|rx\\/wow|rx\\/arq|rx\\/sfx|rx\\/keva|randomx|cryptonight|cn\\/r|cn\\/half|cn\\/fast|cn\\/rwz|cn-heavy|cn-pico|cn-lite|argon2\\/chukwa|astrobwt|kawpow|ethash|etchash|autolykos2?|kheavyhash|equihash|yescrypt|yespower|ghostrider|verushash|zelhash|nexapow|fishhash|pyrinhash|karlsenhash|dynexsolve";
const MINER_ALGO_OPT_RE = new RegExp(`(?:^|\\s)(?:--algo|--coin|-a)(?:=|\\s+)["']?(${MINER_ALGOS})\\b`, "i");

const STRONG_MINER_FLAGS = [
  /--donate-level(?:=|\s+)\d+/i,
  /--randomx-(?:mode|init|wrmsr|rdmsr|1gb-pages|no-numa)/i,
  /--cpu-max-threads-hint(?:=|\s+)\d+/i,
  /--huge-pages-jit\b/i,
];
const COMBO_MINER_FLAGS = [
  /--nicehash\b/i,
  /--rig-id(?:=|\s+)\S+/i,
  /--tls-fingerprint(?:=|\s+)\S+/i,
  /--keepalive\b/i,
  /--print-time(?:=|\s+)\d+/i,
  /--huge-pages\b/i,
  /--no-cpu\b/i,
  /--cuda\b/i,
  /--opencl\b/i,
];

const KNOWN_MINER_NAMES = new Set([
  "xmrig", "xmr-stak", "xmr-stak-rx", "xmr-stak-cpu", "cpuminer", "cpuminer-multi", "cpuminer-opt",
  "minerd", "ethminer", "t-rex", "nbminer", "lolminer", "gminer", "teamredminer", "phoenixminer",
  "bzminer", "rigel", "srbminer", "srbminer-multi", "claymore", "bminer", "nanominer", "onezerominer",
  "nicehashminer", "excavator", "kinsing", "kdevtmpfsi", "cryptonight", "ccminer", "cgminer",
  "bfgminer", "sgminer", "z-enemy", "wildrig", "wildrig-multi", "trex",
]);
const KNOWN_MINER_PREFIX = /^(?:xmrig|xmr-stak|cpuminer|srbminer|wildrig|minerd|ethminer|ccminer|lolminer|teamredminer|phoenixminer)[-_.\d]/i;

const baseLower = (s: string, platform: string) =>
  (platform === "win32" ? win32.basename(s) : posix.basename(s)).toLowerCase().replace(/\.exe$/, "");

function isKnownMinerName(rawName: string): string | undefined {
  const n = rawName.split(/\s/, 1)[0]!.toLowerCase().replace(/\.exe$/, "");
  if (KNOWN_MINER_NAMES.has(n)) return n;
  if (KNOWN_MINER_PREFIX.test(n)) return n;
  return undefined;
}

const MINER_ADVICE =
  "Do not kill it blindly: first inspect the executable path, owner, parent process, start time, and network connections (Linux: `ps -o pid,ppid,user,lstart,cmd -p <pid>` and `ss -tunp`; macOS: `lsof -i`; Windows: Task Manager/Get-NetTCPConnection), and check persistence entries (K008) before stopping it.";

/** Shells and readers of text, only from folders the user cannot write: a copy elsewhere may be anything. */
const CARRIERS = new Set(["bash", "sh", "dash", "zsh", "fish", "ksh", "busybox", "cmd", "powershell", "pwsh", "grep", "egrep", "fgrep", "rg", "less", "more", "cat", "tail", "head", "sed", "awk", "gawk", "mawk", "vim", "vim.basic", "vi", "nvim", "nano", "man", "git"]);
const SYSTEM_BIN = /^(?:\/(?:usr\/)?s?bin\/|\/usr\/lib\/git-core\/|[a-z]:\\(?:windows|program files)\\)/i;

function detectMiner(p: ProcessInfo, platform: string): { severity: Severity; id: string; reason: string } | undefined {
  // They carry the text of others: a miner they start is a process of its own, judged on its own command line.
  const carrier = p.exe && SYSTEM_BIN.test(p.exe) && CARRIERS.has(baseLower(p.exe, platform));
  // A multi-word argument can quote an entire command, including its options.
  const cmd = carrier ? "" : p.argv?.map((arg) => /\s/.test(arg) ? "" : arg).join(" ") ?? p.cmdline ?? "";
  // Pool URL or pool endpoint with port -> critical (only case granted critical).
  const stratum = cmd ? STRATUM_RE.exec(cmd)?.[1] : undefined;
  const poolOpt = !stratum && cmd ? POOL_OPT_RE.exec(cmd)?.[1] : undefined;
  const poolDom = !stratum && !poolOpt && cmd ? KNOWN_POOL_PORT_RE.exec(cmd)?.[1] : undefined;
  const poolHit = stratum ?? poolOpt ?? poolDom;
  if (poolHit) {
    const safePool = sanitizePoolUrl(poolHit);
    return {
      severity: "critical",
      id: `pool:${safePool}`,
      reason: `command line references mining pool ${safePool}`,
    };
  }

  // Known mining algorithm option -> high.
  const algoHit = cmd ? MINER_ALGO_OPT_RE.exec(cmd)?.[1] : undefined;
  if (algoHit) {
    const algo = algoHit.toLowerCase();
    return {
      severity: "high",
      id: `algo:${algo}`,
      reason: `command line specifies mining algorithm "${algo}"`,
    };
  }

  // Unmistakable miner CLI flags -> high.
  const strongFlag = cmd ? STRONG_MINER_FLAGS.find((re) => re.test(cmd)) : undefined;
  const comboCount = cmd ? COMBO_MINER_FLAGS.filter((re) => re.test(cmd)).length : 0;
  if (strongFlag || comboCount >= 2) {
    const label = baseLower(p.exe ?? p.name, platform) || "unknown";
    return {
      severity: "high",
      id: `flags:${label}`,
      reason: strongFlag ? "command line contains miner-specific options" : `command line combines ${comboCount} miner-style options`,
    };
  }

  // Known miner program name -> high.
  const candidates = [p.name, p.exe ? baseLower(p.exe, platform) : "", p.argv0 ? baseLower(p.argv0, platform) : ""];
  for (const c of candidates) {
    if (!c) continue;
    const hit = isKnownMinerName(c);
    if (hit) {
      return {
        severity: "high",
        id: `name:${hit}`,
        reason: `program name "${hit}" matches a known cryptocurrency miner`,
      };
    }
  }
  return undefined;
}

// --- Rule 2: Deleted binary (Linux) ---

/** Package-managed and auto-updating prefixes where a deleted exe usually means a routine upgrade. */
const DELETED_ALLOWED_PREFIXES = [
  "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
  "/bin/", "/sbin/", "/lib/", "/lib64/",
  "/nix/store/", "/snap/",
  "/opt/google/chrome/", "/opt/brave.com/", "/opt/microsoft/", "/opt/firefox/",
  "/opt/vivaldi/", "/opt/discord/", "/opt/slack/", "/opt/spotify/",
  "/opt/visual-studio-code/", "/opt/cursor/", "/opt/windsurf/",
  "/var/lib/docker/", "/var/lib/containerd/", "/var/lib/containers/",
];

const HOME_RUNTIME_SUBDIRS = [
  ".local/bin/", ".local/lib/", ".local/pipx/",
  ".local/share/claude/versions/", ".local/share/mise/", ".local/share/uv/",
  ".local/share/pipx/", ".local/share/pnpm/", ".local/share/flatpak/",
  ".local/share/JetBrains/", ".local/share/Steam/", ".local/share/containers/",
  ".local/share/podman/", ".local/share/virtualenvs/", ".local/share/virtualenv/",
  ".local/share/fnm/", ".local/share/nvm/", ".local/share/yarn/", ".local/share/go/",
  ".local/share/node/",
  ".npm-global/", ".npm-packages/", ".nvm/", ".bun/", ".cargo/", ".rustup/", ".pyenv/", ".asdf/", ".mise/", ".volta/",
  ".proto/", ".sdkman/", ".conda/", ".miniforge/", ".mamba/", ".fnm/", ".nodenv/", ".rbenv/",
  ".ghcup/", ".opam/", ".nix-profile/", ".nix-defexpr/",
  ".t3/runtime/", ".orca-remote/",
  ".vscode/", ".vscode-server/", ".vscode-insiders/", ".vscode-server-insiders/", ".cursor/", ".cursor-server/", ".windsurf/",
  ".antigravity/", ".antigravity-server/", ".claude/", ".codex/", ".gemini/",
  ".npm/", ".pnpm/", ".yarn/", ".docker/", ".colima/", ".kube/", ".pulumi/", ".terraform.d/",
  ".config/nvm/",
  ".cache/ms-playwright/", ".cache/JetBrains/", ".cache/puppeteer/", ".cache/coursier/",
  ".cache/bazel/", ".cache/node/", ".cache/go-build/",
];

function isUnderHomeToolDir(exe: string, home?: string): boolean {
  if (!home) return false;
  const prefix = home.endsWith("/") ? home : `${home}/`;
  if (!exe.startsWith(prefix)) return false;
  const rel = exe.slice(prefix.length);
  return HOME_RUNTIME_SUBDIRS.some((d) => rel.startsWith(d));
}

function isMemfdExe(exe: string): boolean {
  return exe.startsWith("/memfd:") || exe.startsWith("memfd:");
}

function isTempPath(exe: string, platform: string): boolean {
  if (platform === "win32") {
    const lower = exe.replaceAll("/", "\\").toLowerCase();
    return /\\(?:temp|tmp)\\|\\users\\public\\/.test(lower);
  }
  return /^(?:\/private)?\/(?:tmp|var\/tmp|dev\/shm|var\/folders)\//.test(exe);
}

/** AppImage FUSE mounts live read-only under `/tmp/.mount_<name>/`. */
function isAppImageMount(exe: string): boolean {
  return /^\/tmp\/\.mount_[^/]+\//.test(exe);
}

function isDownloadDir(exe: string, home: string | undefined, platform: string): boolean {
  const norm = platform === "win32" ? exe.replaceAll("/", "\\").toLowerCase() : exe;
  if (platform === "win32") {
    return /\\(?:downloads|desktop)\\/.test(norm);
  }
  if (!home) return false;
  const prefix = home.endsWith("/") ? home : `${home}/`;
  if (!norm.startsWith(prefix)) return false;
  const rest = norm.slice(prefix.length);
  return /^(?:Downloads|Desktop|T[ée]l[ée]chargements|Bureau)\//.test(rest);
}

function hasUnexpectedHiddenSegment(exe: string, home: string | undefined, platform: string): boolean {
  if (platform === "win32") return false;
  if (isUnderHomeToolDir(exe, home)) return false;
  if (isAppImageMount(exe)) return false;
  const parts = exe.split("/").filter(Boolean);
  // Ignore known root dotdirs used by macOS or container runtimes.
  return parts.some((seg) => seg.startsWith(".") && seg !== "." && seg !== "..");
}

function isHiddenBasename(exe: string, platform: string): boolean {
  if (platform === "win32") return false;
  return posix.basename(exe).startsWith(".");
}

function detectDeletedBinary(p: ProcessInfo, snapshot: ProcessSnapshot): { severity: Severity; id: string; reason: string } | undefined {
  if (snapshot.platform !== "linux" || !p.exe) return undefined;
  const norm = normalizePath(p.exe, snapshot.platform);
  if (isMemfdExe(p.exe)) {
    return {
      severity: "high",
      id: `deleted:${norm}`,
      reason: `running from an in-memory anonymous file (${norm}); verify whether a legitimate JIT/sandbox helper or fileless payload launched it`,
    };
  }
  if (!p.deleted) return undefined;
  if (DELETED_ALLOWED_PREFIXES.some((prefix) => p.exe!.startsWith(prefix))) return undefined;
  if (isUnderHomeToolDir(p.exe, snapshot.home)) return undefined;
  const suspiciousPlace = isTempPath(p.exe, snapshot.platform) || isHiddenBasename(p.exe, snapshot.platform) || hasUnexpectedHiddenSegment(p.exe, snapshot.home, snapshot.platform);
  return {
    severity: suspiciousPlace ? "high" : "medium",
    id: `deleted:${norm}`,
    reason: suspiciousPlace
      ? `executable "${norm}" was deleted while running from a temporary or hidden location`
      : `executable "${norm}" was deleted while running (outside standard package-managed paths: check whether it was updated manually)`,
  };
}

// --- Rule 3: Suspicious location ---

function detectSuspiciousLocation(p: ProcessInfo, snapshot: ProcessSnapshot): { severity: Severity; id: string; reason: string } | undefined {
  if (!p.exe) return undefined;
  if (isMemfdExe(p.exe)) return undefined; // handled by DELETED-BINARY
  const platform = snapshot.platform;
  const norm = normalizePath(p.exe, platform);

  if (platform !== "win32" && isAppImageMount(p.exe)) return undefined;
  if (platform !== "win32" && /^\/var\/lib\/(?:docker|containerd|containers)\//.test(p.exe)) return undefined;

  // World-writable binary or non-sticky world-writable parent dir (Linux).
  if (p.worldWritable || p.dirWorldWritable) {
    const why = p.worldWritable ? "is world-writable" : "sits in a world-writable directory without the sticky bit";
    return {
      severity: "high",
      id: `ww:${norm}`,
      reason: `executable "${norm}" ${why}: another account can replace it`,
    };
  }

  // Known self-extracting dev tools in temp directories: downgrade to low instead of hiding them completely.
  if (isTempPath(p.exe, platform) && platform !== "win32" && /\/(?:go-build\d+\/b\d+\/exe|_MEI[A-Za-z0-9]+)\//.test(p.exe)) {
    const hint = p.exe.includes("go-build") ? "go run" : "PyInstaller self-extractor";
    return {
      severity: "low",
      id: `temp:${norm}`,
      reason: `executable "${norm}" runs from a temporary folder (${hint} uses this pattern; verify the parent process if unexpected)`,
    };
  }

  if (isTempPath(p.exe, platform)) {
    return {
      severity: "high",
      id: `temp:${norm}`,
      reason: `executable "${norm}" runs from a temporary or public folder`,
    };
  }

  if (isHiddenBasename(p.exe, platform)) {
    return {
      severity: "high",
      id: `hidden:${norm}`,
      reason: `executable "${norm}" has a hidden filename (starts with ".")`,
    };
  }

  if (hasUnexpectedHiddenSegment(p.exe, snapshot.home, platform)) {
    return {
      severity: "medium",
      id: `hidden:${norm}`,
      reason: `executable "${norm}" runs from a hidden folder outside standard developer tool directories`,
    };
  }

  if (isDownloadDir(p.exe, snapshot.home, platform)) {
    return {
      severity: "medium",
      id: `download:${norm}`,
      reason: `executable "${norm}" runs directly from a Downloads or Desktop folder`,
    };
  }

  return undefined;
}

// --- Rule 4: Masquerading ---

const KTHREAD_NAME_RE = /^(?:kworker\/|ksoftirqd\/|migration\/|rcu_sched$|rcu_bh$|rcu_preempt$|kthreadd$|kswapd\d*$|watchdog\/\d+$|cpuhp\/\d+$|kdevtmpfs$|netns$|khungtaskd$|oom_reaper$|bioset$)/;
const BRACKETED_NAME_RE = /^\[[A-Za-z0-9_./:-]{2,}\]$/;

const LINUX_SYSTEM_PATHS: Record<string, string[]> = {
  systemd: ["/usr/lib/systemd/", "/lib/systemd/"],
  sshd: ["/usr/sbin/", "/sbin/", "/usr/bin/"],
  cron: ["/usr/sbin/", "/sbin/"],
  crond: ["/usr/sbin/", "/sbin/"],
  atd: ["/usr/sbin/", "/sbin/"],
  rsyslogd: ["/usr/sbin/", "/sbin/"],
  udevd: ["/usr/lib/systemd/", "/lib/systemd/", "/usr/sbin/", "/sbin/"],
  "systemd-journald": ["/usr/lib/systemd/", "/lib/systemd/"],
  "systemd-udevd": ["/usr/lib/systemd/", "/lib/systemd/"],
  "systemd-logind": ["/usr/lib/systemd/", "/lib/systemd/"],
  "systemd-resolved": ["/usr/lib/systemd/", "/lib/systemd/"],
  "systemd-timesyncd": ["/usr/lib/systemd/", "/lib/systemd/"],
  "systemd-networkd": ["/usr/lib/systemd/", "/lib/systemd/"],
  "dbus-daemon": ["/usr/bin/", "/bin/", "/usr/libexec/"],
  init: ["/usr/lib/systemd/", "/lib/systemd/", "/usr/sbin/", "/sbin/"],
};

const MAC_SYSTEM_PATHS: Record<string, string[]> = {
  launchd: ["/sbin/launchd"],
  kernel_task: [],
  WindowServer: ["/System/Library/PrivateFrameworks/SkyLight.framework/"],
  loginwindow: ["/System/Library/CoreServices/loginwindow.app/"],
  sshd: ["/usr/sbin/sshd"],
  cfprefsd: ["/usr/sbin/", "/usr/libexec/", "/System/Library/"],
  mds: ["/System/Library/"],
  mdworker: ["/System/Library/"],
  mdworker_shared: ["/System/Library/"],
  trustd: ["/usr/libexec/", "/System/Library/"],
  securityd: ["/usr/sbin/", "/usr/libexec/", "/System/Library/"],
  syslogd: ["/usr/sbin/"],
  notifyd: ["/usr/sbin/"],
  logd: ["/usr/libexec/"],
  opendirectoryd: ["/usr/libexec/"],
  coreaudiod: ["/usr/sbin/"],
};

const WIN_SYSTEM_NAMES = new Set([
  "svchost", "lsass", "lsaiso", "csrss", "wininit", "winlogon", "services", "smss",
  "taskhostw", "conhost", "dwm", "dllhost", "sihost", "spoolsv", "lsm", "fontdrvhost",
  "werfault", "searchindexer",
]);

function detectMasquerade(p: ProcessInfo, snapshot: ProcessSnapshot): { id: string; reason: string } | undefined {
  const platform = snapshot.platform;
  const dir = p.exe ? (platform === "win32" ? win32 : posix).dirname(normalizePath(p.exe, platform)) : "unknown";

  // Kernel thread impersonation (Linux / macOS).
  if (platform !== "win32" && !p.isKernelThread) {
    const bracketed = BRACKETED_NAME_RE.test(p.name) ? p.name : p.argv0 && BRACKETED_NAME_RE.test(p.argv0) ? p.argv0 : undefined;
    if (bracketed) {
      return {
        id: `masquerade:${bracketed}:${dir}`,
        reason: `user-space process presents a bracketed kernel-thread name "${bracketed}"${p.exe ? ` from "${normalizePath(p.exe, platform)}"` : ""}`,
      };
    }
    if (platform === "linux" && KTHREAD_NAME_RE.test(p.name)) {
      return {
        id: `masquerade:${p.name}:${dir}`,
        reason: `user-space process borrows kernel-thread name "${p.name}"${p.exe ? ` from "${normalizePath(p.exe, platform)}"` : ""}`,
      };
    }
  }

  // System binary name running from an unexpected location.
  if (!p.exe) return undefined;
  if (platform === "linux") {
    const allowed = Object.hasOwn(LINUX_SYSTEM_PATHS, p.name) ? LINUX_SYSTEM_PATHS[p.name] : undefined;
    if (allowed && !allowed.some((prefix) => p.exe!.startsWith(prefix))) {
      return {
        id: `masquerade:${p.name}:${dir}`,
        reason: `process named "${p.name}" runs from "${normalizePath(p.exe, platform)}" instead of standard system directories (${allowed.join(", ")})`,
      };
    }
  } else if (platform === "darwin") {
    const allowed = Object.hasOwn(MAC_SYSTEM_PATHS, p.name) ? MAC_SYSTEM_PATHS[p.name] : undefined;
    if (allowed && !allowed.some((prefix) => p.exe!.startsWith(prefix))) {
      return {
        id: `masquerade:${p.name}:${dir}`,
        reason: `process named "${p.name}" runs from "${normalizePath(p.exe, platform)}" instead of expected macOS system location`,
      };
    }
  } else if (platform === "win32") {
    const name = p.name.toLowerCase().replace(/\.exe$/, "");
    const exeNorm = p.exe.replaceAll("/", "\\").replace(/^\\\?\?\\/, "").toLowerCase();
    if (WIN_SYSTEM_NAMES.has(name) && !/^[a-z]:\\windows\\(?:system32|syswow64)\\/.test(exeNorm)) {
      return {
        id: `masquerade:${name}:${dir}`,
        reason: `process named "${p.name}" runs from "${normalizePath(p.exe, platform)}" instead of Windows System32/SysWOW64`,
      };
    }
    if (name === "explorer" && !/^[a-z]:\\windows\\(?:(?:system32|syswow64)\\)?explorer\.exe$/.test(exeNorm)) {
      return {
        id: `masquerade:explorer:${dir}`,
        reason: `process named "${p.name}" runs from "${normalizePath(p.exe, platform)}" instead of C:\\Windows\\explorer.exe`,
      };
    }
  }

  return undefined;
}

// --- Orchestration (dedup + bounded output + UNREAD) ---

interface Aggregated {
  rule: string;
  severity: Severity;
  id: string;
  message: string;
  path?: string;
  count: number;
}

const SEV_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** Pure analysis of a process snapshot across all K016 rules. */
export function analyzeProcesses(snapshot: ProcessSnapshot): Finding[] {
  const map = new Map<string, Aggregated>();
  const add = (rule: string, severity: Severity, id: string, message: string, path?: string) => {
    const key = `${rule}\0${id}`;
    const prev = map.get(key);
    if (prev) {
      prev.count++;
      if (SEV_RANK[severity] < SEV_RANK[prev.severity]) {
        prev.severity = severity;
        prev.message = message;
        prev.path = path;
      }
      return;
    }
    map.set(key, { rule, severity, id, message, path, count: 1 });
  };

  let unreadExeOwn = 0;
  let unreadExeOther = 0;
  let unreadCmd = 0;
  let truncatedCmd = 0;

  for (const p of snapshot.processes) {
    if (p.zombie) continue;
    if (!p.isKernelThread) {
      if (p.exeUnreadable) {
        if (snapshot.currentUid !== undefined && p.uid === snapshot.currentUid) unreadExeOwn++;
        else unreadExeOther++;
      }
      if (p.cmdlineUnreadable) unreadCmd++;
      if (p.cmdlineTruncated) truncatedCmd++;
    }
    const exePath = p.exe ? normalizePath(p.exe, snapshot.platform) : undefined;

    const miner = detectMiner(p, snapshot.platform);
    if (miner) {
      const where = exePath ? ` Executable: ${exePath}.` : "";
      add("MINER", miner.severity, miner.id, `${miner.reason}.${where} ${MINER_ADVICE}`, exePath);
    }

    const deleted = detectDeletedBinary(p, snapshot);
    if (deleted) {
      add(
        "DELETED-BINARY",
        deleted.severity,
        deleted.id,
        `${deleted.reason}. First check whether a tool or package was recently updated, plus the process owner, parent process, and start time before stopping it.`,
        exePath,
      );
    }

    const loc = detectSuspiciousLocation(p, snapshot);
    if (loc) {
      add(
        "SUSPICIOUS-LOCATION",
        loc.severity,
        loc.id,
        `${loc.reason}. First check what launched it, the parent folder's permissions and timestamps, and whether it is a known self-extracting tool before stopping it.`,
        exePath,
      );
    }

    const masq = detectMasquerade(p, snapshot);
    if (masq) {
      add(
        "MASQUERADE",
        "high",
        masq.id,
        `${masq.reason}. First check its parent process and package/code signature (Linux: dpkg -S / rpm -qf; macOS: codesign -dv; Windows: Authenticode) before stopping it.`,
        exePath,
      );
    }
  }

  const all = [...map.values()].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.rule.localeCompare(b.rule) || a.id.localeCompare(b.id));
  const omitted = Math.max(0, all.length - MAX_FINDINGS);
  const kept = all.slice(0, MAX_FINDINGS);

  const out: Finding[] = kept.map((a) => {
    const suffix = a.count > 1 ? ` (${a.count} matching processes)` : "";
    return finding(a.rule, a.severity, `${a.message}${suffix}`, a.path, a.id);
  });

  const parts: string[] = [];
  if (snapshot.unreadTotal > 0) parts.push(`${snapshot.unreadTotal} process(es) unreadable`);
  if (unreadExeOwn > 0) parts.push(`${unreadExeOwn} own-user executable path(s) unreadable (often non-dumpable processes like gpg-agent or systemd --user)`);
  if (unreadExeOther > 0) parts.push(`${unreadExeOther} other-user/system executable path(s) unreadable without root`);
  if (unreadCmd > 0) parts.push(`${unreadCmd} command line(s) unreadable`);
  if (truncatedCmd > 0) parts.push(`${truncatedCmd} command line(s) truncated`);
  if (snapshot.truncated && snapshot.truncated > 0) parts.push(`${snapshot.truncated} process(es) skipped (limit ${MAX_PROCS})`);
  if (omitted > 0) parts.push(`${omitted} additional finding(s) omitted (limit ${MAX_FINDINGS})`);
  if (parts.length > 0) {
    out.push(
      finding(
        "UNREAD",
        "low",
        `incomplete visibility without root: ${parts.join("; ")}. Unreadable processes are not assumed clean.`,
        undefined,
        "processes",
      ),
    );
  }
  return out;
}

// Re-export helpers for direct unit testing.
export { basename, dirname };

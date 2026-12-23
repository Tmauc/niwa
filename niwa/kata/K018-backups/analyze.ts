// Pure analysis logic for K018-backups: recognizes backup tools from scheduled commands and
// safe configuration metadata, evaluates last-success age, failed jobs, same-disk storage, and
// unreadable sources. Never retains raw commands, URLs with credentials, passwords or env vars.
import { basename } from "node:path";
import { finding } from "../../src/kit";
import { clean } from "../../src/redact";
import { type Finding, fingerprint } from "../../src/run";

export interface Params {
  maxAgeDays: number;
  highAgeDays: number;
  backedUpElsewhere: string;
}

export type BackupTool =
  | "backup job"
  | "time-machine"
  | "file-history"
  | "windows-backup"
  | "restic"
  | "borg"
  | "borgmatic"
  | "kopia"
  | "duplicity"
  | "rclone"
  | "timeshift"
  | "deja-dup"
  | "snapper";

export interface BackupRecord {
  tool: BackupTool;
  /** Short stable label for the job/config (never contains dates, secrets, or raw commands). */
  source: string;
  /** Where it was discovered (human-readable kind, e.g. "systemd timer", "config", "cache"). */
  via: string;
  /** Readable proof of last successful backup, when available. */
  lastSuccess?: Date;
  /** Human description of where `lastSuccess` came from. */
  proofSource?: string;
  /** True when the last scheduled run explicitly failed. */
  failed?: boolean;
  /** Short non-sensitive failure reason (e.g. "Result=exit-code", "exit 1", "Event ID 5"). */
  failureDetail?: string;
  /** True when backup data is definitely stored on the same disk as the system/home data. */
  sameDisk?: boolean;
  /** Human explanation of why storage is same-disk. */
  sameDiskReason?: string;
  /** Safe local repository path (only when local and sanitized; never URLs or credentials). */
  localPath?: string;
}

export interface UnreadSource {
  id: string;
  detail: string;
}

export interface BackupSnapshot {
  platform: string;
  records: BackupRecord[];
  unread: UnreadSource[];
  /** Proof dates found in documented caches (keyed by tool), usable when a job lacks its own proof. */
  cacheDates?: Partial<Record<BackupTool, { date: Date; label: string }>>;
}

const DAY = 86_400_000;
const isoDay = (d: Date) => d.toISOString().split("T")[0]!;

const jobLabel = (label: string) => /@[^\s@]+\.[^\s@]+/.test(label) ? `job-${fingerprint({ label })}` : label;

/** Stable slug safe for finding IDs: no dates, no credentials, bounded length. */
export function stableId(raw: string): string {
  const cleaned = clean(raw, 120)
    .replace(/\b\d{4}[-/]\d{2}[-/]\d{2}(?:[T_ ]\d{2}[:.-]\d{2}(?:[:.-]\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b/g, "")
    .replace(/\b\d{8}T\d{6}Z\b/g, "")
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._:@/-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[-./]+|[-./]+$/g, "");
  return cleaned || "job";
}

/**
 * Returns a sanitized local path only when `raw` clearly refers to a local filesystem path.
 * Rejects URLs with schemes (except `file://`), userinfo (`@`), queries (`?`), fragments (`#`),
 * and `host:path` remote specs (while keeping Windows drive paths like `D:\Backups`).
 */
export function sanitizeLocalPath(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  let s = raw.trim().replace(/^(['"])(.*)\1$/, "$2").trim();
  if (!s) return undefined;
  if (/^file:\/\//i.test(s)) s = s.slice("file://".length);
  if (!s || /[\r\n\0?#@]/.test(s) || /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) return undefined;
  // Reject remote `user@host:path` or `host:path` (but allow Windows drive letter `C:\` or `C:/`).
  if (/^[^/\\:]+:/.test(s) && !/^[A-Za-z]:[\\/]/.test(s)) return undefined;
  // Must be absolute (POSIX, Windows drive, or ~/).
  if (!s.startsWith("/") && !s.startsWith("~/") && !/^[A-Za-z]:[\\/]/.test(s)) return undefined;
  return clean(s, 200);
}

/** Whether a string looks like a remote repository/backend URL or scp-style target. */
export function isRemoteTarget(raw: string): boolean {
  const s = raw.trim().replace(/^(['"])(.*)\1$/, "$2");
  if (/^file:\/\//i.test(s)) return false;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) return true;
  if (/^[A-Za-z]:[\\/]/.test(s)) return false;
  if (/^[^/\s]+@[^/\s]+:/.test(s)) return true;
  if (/^(?:s3|b2|gs|azure|swift|rclone|rest|sftp|ssh|ftp|ftps):/i.test(s)) return true;
  // `host:repo` (single colon before any slash)
  const colon = s.indexOf(":");
  const slash = s.search(/[\\/]/);
  return colon > 0 && (slash === -1 || colon < slash);
}

/** Minimal shell tokenizer (no execution): handles single/double quotes and backslash escapes. */
export function tokenize(command: string): string[] {
  const tokens: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  let started = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === "\\" && quote === '"' && i + 1 < command.length) cur += command[++i]!;
      else cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      started = true;
    } else if (ch === "\\" && i + 1 < command.length) {
      cur += command[++i]!;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started) {
        tokens.push(cur);
        cur = "";
        started = false;
      }
    } else {
      cur += ch;
      started = true;
    }
  }
  if (started) tokens.push(cur);
  return tokens;
}

export interface DetectedCommand {
  tool: BackupTool;
  localPath?: string;
}

const KNOWN_WRAPPERS = new Set(["env", "sudo", "nice", "ionice", "timeout", "chronic", "flock", "nohup", "stdbuf", "exec", "command", "systemd-inhibit"]);
const RESTIC_VALUE_OPTIONS = new Set([
  "-r", "--repo", "--repository-file", "-p", "--password-file", "--password-command", "-o", "--option",
  "--cacert", "--cache-dir", "--compression", "--key-hint", "--limit-download", "--limit-upload",
  "--pack-size", "--retry-lock", "--tls-client-cert",
]);
const RCLONE_BACKUP_SUBS = new Set(["sync", "copy", "bisync", "move", "copyto", "moveto"]);
const DUPLICITY_NON_BACKUP = new Set(["list-current-files", "collection-status", "verify", "restore", "remove-older-than", "remove-all-but-n-full", "remove-all-inc-of-but-n-full", "cleanup", "replicate"]);
const BORGMATIC_NON_BACKUP = new Set(["list", "info", "mount", "umount", "extract", "export-tar", "export-key", "rlist", "rinfo", "rcreate", "break-lock", "config", "transfer", "repo-list", "repo-info", "repo-create"]);

function stripWrappers(tokens: string[]): string[] {
  let i = 0;
  while (i < tokens.length) {
    const tok = tokens[i]!;
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      i++;
      continue;
    }
    const base = basename(tok.replaceAll("\\", "/")).toLowerCase().replace(/\.exe$/, "");
    if (KNOWN_WRAPPERS.has(base)) {
      i++;
      // Skip wrapper flags and their simple values (e.g. `nice -n 10`, `timeout 1h`, `flock -n /lock`).
      while (i < tokens.length && tokens[i]!.startsWith("-")) {
        const flag = tokens[i]!;
        i++;
        if (["-n", "-c", "-u", "-g", "-p", "-k", "-s", "-w", "--user", "--group", "--class", "--classdata", "--what", "--who", "--why"].includes(flag) && i < tokens.length) i++;
      }
      if (base === "timeout" && i < tokens.length && /^\d+[smhd]?$/.test(tokens[i]!)) i++;
      if (base === "flock" && i < tokens.length && tokens[i]!.startsWith("/")) i++;
      continue;
    }
    break;
  }
  return tokens.slice(i);
}

function repoFlagValue(args: string[], names: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (names.includes(a) && i + 1 < args.length) return args[i + 1];
    for (const n of names) {
      if (a.startsWith(`${n}=`)) return a.slice(n.length + 1);
    }
  }
  return undefined;
}

function detectFromTokens(rawTokens: string[], depth = 0): DetectedCommand | undefined {
  if (depth > 2 || rawTokens.length === 0) return undefined;
  const tokens = stripWrappers(rawTokens);
  if (tokens.length === 0) return undefined;

  const bin = basename(tokens[0]!.replaceAll("\\", "/")).toLowerCase().replace(/\.exe$/, "");
  const args = tokens.slice(1);

  // Unwrap simple `sh -c "..."` / `bash -lc "..."` wrappers.
  if (["sh", "bash", "zsh", "dash", "ash"].includes(bin)) {
    const cIdx = args.findIndex((a) => /^-[a-z]*c$/.test(a));
    if (cIdx !== -1 && args[cIdx + 1]) return detectFromCommand(args[cIdx + 1]!, depth + 1);
    return undefined;
  }
  if (bin === "powershell" || bin === "pwsh") {
    const cIdx = args.findIndex((a) => /^-c(ommand)?$/i.test(a));
    if (cIdx !== -1 && args[cIdx + 1]) return detectFromCommand(args[cIdx + 1]!, depth + 1);
    return undefined;
  }

  // Skip bare help/version invocations.
  if (args.some((a) => a === "--help" || a === "-h" || a === "--version" || a === "-V")) return undefined;

  const firstPositional = () => args.find((a) => !a.startsWith("-"));
  const positionals = () => args.filter((a) => !a.startsWith("-"));

  if (bin === "restic") {
    let i = 0;
    while (i < args.length && args[i]!.startsWith("-")) i += RESTIC_VALUE_OPTIONS.has(args[i]!) ? 2 : 1;
    if (args[i] !== "backup" || args.some((arg) => /^(?:-n|--dry-run)(?:=true)?$/.test(arg))) return undefined;
    const rawRepo = repoFlagValue(args, ["-r", "--repo"]);
    return { tool: "restic", localPath: rawRepo && !isRemoteTarget(rawRepo) ? sanitizeLocalPath(rawRepo) : undefined };
  }
  if (bin === "borg") {
    if (!args.includes("create")) return undefined;
    const createIdx = args.indexOf("create");
    const archiveArg = args.slice(createIdx + 1).find((a) => !a.startsWith("-"));
    const rawRepo = archiveArg?.includes("::") ? archiveArg.split("::")[0] : undefined;
    return { tool: "borg", localPath: rawRepo && !isRemoteTarget(rawRepo) ? sanitizeLocalPath(rawRepo) : undefined };
  }
  if (bin === "borgmatic") {
    const sub = firstPositional();
    if (sub && BORGMATIC_NON_BACKUP.has(sub)) return undefined;
    return { tool: "borgmatic" };
  }
  if (bin === "kopia") {
    const pos = positionals();
    if (pos[0] !== "snapshot" || pos[1] !== "create") return undefined;
    return { tool: "kopia" };
  }
  if (bin === "duplicity") {
    const pos = positionals();
    if (pos.length === 0) return undefined;
    if (pos[0] && DUPLICITY_NON_BACKUP.has(pos[0])) return undefined;
    const target = pos.at(-1);
    return { tool: "duplicity", localPath: target && !isRemoteTarget(target) ? sanitizeLocalPath(target) : undefined };
  }
  if (bin === "rclone") {
    const pos = positionals();
    if (!pos[0] || !RCLONE_BACKUP_SUBS.has(pos[0])) return undefined;
    const dst = pos[2];
    return { tool: "rclone", localPath: dst && !isRemoteTarget(dst) ? sanitizeLocalPath(dst) : undefined };
  }
  if (bin === "timeshift") {
    if (!args.includes("--create")) return undefined;
    return { tool: "timeshift" };
  }
  if (bin === "deja-dup") {
    if (!args.includes("--backup")) return undefined;
    return { tool: "deja-dup" };
  }
  if (bin === "snapper") {
    if (!args.includes("create")) return undefined;
    return { tool: "snapper" };
  }
  return undefined;
}

/**
 * Splits a shell line on `&&`, `||`, `;`, `|` (outside quotes) and returns the first backup
 * invocation found, without ever returning the raw command line.
 */
export function detectFromCommand(command: string, depth = 0): DetectedCommand | undefined {
  if (depth > 2) return undefined;
  const parts: string[] = [];
  let cur = "";
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else if (ch === "\\" && quote === '"' && i + 1 < command.length) {
        cur += ch + command[++i]!;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      cur += ch;
    } else if (ch === ";" || ch === "\n") {
      if (cur.trim()) parts.push(cur);
      cur = "";
    } else if ((ch === "&" && command[i + 1] === "&") || (ch === "|" && command[i + 1] === "|")) {
      if (cur.trim()) parts.push(cur);
      cur = "";
      i++;
    } else if (ch === "|") {
      if (cur.trim()) parts.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur);
  for (const part of parts) {
    const hit = detectFromTokens(tokenize(part), depth);
    if (hit) return hit;
  }
  return undefined;
}

// --- Date parsers ---

/** Parses a compact UTC timestamp like `20261220T030000Z` (used by duplicity filenames). */
export function parseCompactUtc(s: string): Date | undefined {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) return undefined;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

/** Parses duplicity cache/manifest filename timestamps (no file content read). */
export function parseDuplicityFilenameDate(name: string): Date | undefined {
  const m = /^duplicity-(?:full|inc|full-signatures|new-signatures)\.(?:\d{8}T\d{6}Z\.to\.)?(\d{8}T\d{6}Z)\./.exec(name);
  return m ? parseCompactUtc(m[1]!) : undefined;
}

/** Parses Time Machine snapshot timestamp (`YYYY-MM-DD-HHMMSS`) from a path or `tmutil latestbackup -t`. */
export function parseTimeMachineDate(s: string): Date | undefined {
  const m = /\b(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})(?:\.backup)?\b/.exec(s);
  if (!m) return undefined;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

/** Parses a Timeshift snapshot folder name (`YYYY-MM-DD_HH-MM-SS`). */
export function parseTimeshiftDirDate(name: string): Date | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})_(\d{2})-(\d{2})-(\d{2})$/.exec(name);
  if (!m) return undefined;
  const d = new Date(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

/**
 * Parses a systemd timestamp (`Wed 2026-12-23 03:00:12 UTC` or `Tue 2026-12-22 02:15:00 CET`).
 * Returns undefined for `n/a`, empty strings, or dates before 2000.
 */
export function parseSystemdTimestamp(raw: string | undefined): Date | undefined {
  if (!raw) return undefined;
  const s = raw.trim();
  if (!s || s === "n/a" || s === "0") return undefined;
  const stripped = s.replace(/^[A-Za-z]{3}\s+/, "");
  const iso = /^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(?:\s+(UTC|GMT|Z|[+-]\d{2}:?\d{2}|[A-Za-z]+))?$/.exec(stripped);
  if (!iso) return undefined;
  const tz = iso[3] ?? "UTC";
  let candidate: string;
  const numTz = /^([+-]\d{2})(\d{2})$/.exec(tz);
  if (tz === "UTC" || tz === "GMT" || tz === "Z") {
    candidate = `${iso[1]}T${iso[2]}Z`;
  } else if (numTz) {
    candidate = `${iso[1]}T${iso[2]}${numTz[1]}:${numTz[2]}`;
  } else if (/^[+-]\d{2}:\d{2}$/.test(tz)) {
    candidate = `${iso[1]}T${iso[2]}${tz}`;
  } else {
    // Named timezone (e.g. CET, PST): let Date.parse interpret, falling back to UTC if unknown.
    const parsed = Date.parse(`${iso[1]} ${iso[2]} ${tz}`);
    candidate = Number.isNaN(parsed) ? `${iso[1]}T${iso[2]}Z` : new Date(parsed).toISOString();
  }
  const t = Date.parse(candidate);
  if (Number.isNaN(t) || t < Date.UTC(2000, 0, 1)) return undefined;
  return new Date(t);
}

/** Parses an ISO-like date string, ignoring epoch-zero / Windows 1601 / Task Scheduler 1999 placeholders. */
export function parseIsoDate(raw: string | undefined | null): Date | undefined {
  if (!raw) return undefined;
  const s = raw.trim();
  if (!s || s === "''" || s === '""') return undefined;
  const unquoted = s.replace(/^(['"])(.*)\1$/, "$2");
  // Snapper info.xml uses "YYYY-MM-DD HH:MM:SS"
  const norm = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(unquoted) ? `${unquoted.replace(" ", "T")}Z` : unquoted;
  const t = Date.parse(norm);
  if (Number.isNaN(t) || t < Date.UTC(2000, 0, 1)) return undefined;
  return new Date(t);
}

// --- Safe config parsers (never retain secrets) ---

/**
 * Extracts only repository target classifications from a borgmatic YAML config.
 * Discards all other sections (passphrases, ssh_command, hooks, notifications, etc.).
 */
export function parseBorgmaticConfig(yaml: string): { localPaths: string[]; hasRemote: boolean } {
  const localPaths: string[] = [];
  let hasRemote = false;
  let inRepos = false;
  let repoIndent = -1;

  for (const rawLine of yaml.replace(/\r\n/g, "\n").split("\n")) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = rawLine.search(/\S/);
    if (!inRepos) {
      if (indent === 0 && /^repositories\s*:\s*$/.test(trimmed)) {
        inRepos = true;
        repoIndent = 0;
      }
      continue;
    }
    if (indent <= repoIndent && !trimmed.startsWith("-")) {
      inRepos = false;
      continue;
    }
    let val: string | undefined;
    const listItem = /^-\s+(.+)$/.exec(trimmed);
    if (listItem) {
      const rest = listItem[1]!.trim();
      const pathField = /^path\s*:\s*(.+)$/.exec(rest);
      if (pathField) val = pathField[1]!.trim();
      else if (!/^[A-Za-z_][A-Za-z0-9_]*\s*:/.test(rest)) val = rest;
    } else {
      const pathField = /^path\s*:\s*(.+)$/.exec(trimmed);
      if (pathField) val = pathField[1]!.trim();
    }
    if (!val) continue;
    // Strip inline comments only outside quotes.
    if (!/^(['"])/.test(val)) val = val.replace(/\s+#.*$/, "").trim();
    val = val.replace(/^(['"])(.*)\1$/, "$2").trim();
    if (!val) continue;
    if (isRemoteTarget(val)) {
      hasRemote = true;
    } else {
      const safe = sanitizeLocalPath(val);
      if (safe) localPaths.push(safe);
    }
  }
  return { localPaths, hasRemote };
}

/**
 * Extracts only `storage.type` and (for filesystem repos) `storage.config.path` from Kopia's
 * `repository.config`. Never retains passwords, access keys, tokens, endpoints, or buckets.
 */
export function parseKopiaConfig(jsonText: string): { storageType?: string; localPath?: string } | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText.replace(/^\uFEFF/, ""));
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  const storage = obj.storage;
  if (!storage || typeof storage !== "object" || Array.isArray(storage)) return {};
  const st = storage as Record<string, unknown>;
  const storageType = typeof st.type === "string" ? clean(st.type, 40) : undefined;
  if (storageType !== "filesystem") return { storageType };
  const cfg = st.config && typeof st.config === "object" && !Array.isArray(st.config) ? (st.config as Record<string, unknown>) : undefined;
  const localPath = typeof cfg?.path === "string" ? sanitizeLocalPath(cfg.path) : undefined;
  return { storageType, localPath };
}

/** Extracts only safe metadata from `/etc/timeshift/timeshift.json`. */
export function parseTimeshiftConfig(jsonText: string): {
  btrfsMode: boolean;
  backupDeviceUuid?: string;
  scheduled: boolean;
} | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText.replace(/^\uFEFF/, ""));
  } catch {
    return undefined;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const obj = parsed as Record<string, unknown>;
  const bool = (v: unknown) => v === true || v === "true" || v === 1 || v === "1";
  const btrfsMode = bool(obj.btrfs_mode);
  const uuidRaw = typeof obj.backup_device_uuid === "string" ? obj.backup_device_uuid.trim() : "";
  const backupDeviceUuid = uuidRaw && /^[A-Za-z0-9-]+$/.test(uuidRaw) ? uuidRaw : undefined;
  const scheduled = ["schedule_hourly", "schedule_daily", "schedule_weekly", "schedule_monthly", "schedule_boot"].some((k) => bool(obj[k]));
  return { btrfsMode, backupDeviceUuid, scheduled };
}

/** Extracts only `SUBVOLUME` and `TIMELINE_CREATE` from a snapper config file. */
export function parseSnapperConfig(text: string): { subvolume?: string; timelineCreate: boolean } {
  let subvolume: string | undefined;
  let timelineCreate = false;
  for (const raw of text.replace(/\r\n/g, "\n").split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^([A-Z0-9_]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))$/.exec(line);
    if (!m) continue;
    const key = m[1]!;
    const val = (m[2] ?? m[3] ?? m[4] ?? "").trim();
    if (key === "SUBVOLUME") subvolume = sanitizeLocalPath(val);
    else if (key === "TIMELINE_CREATE") timelineCreate = val.toLowerCase() === "yes" || val === "1" || val.toLowerCase() === "true";
  }
  return { subvolume, timelineCreate };
}

// --- Pure finding generator ---

const newest = (a: Date | undefined, b: Date | undefined): Date | undefined => (!a ? b : !b ? a : b > a ? b : a);

const TOOL_LABELS: Record<BackupTool, string> = {
  "backup job": "Backup job",
  "time-machine": "Time Machine",
  "file-history": "File History",
  "windows-backup": "Windows Backup",
  restic: "restic",
  borg: "borg",
  borgmatic: "borgmatic",
  kopia: "kopia",
  duplicity: "duplicity",
  rclone: "rclone",
  timeshift: "Timeshift",
  "deja-dup": "Deja Dup",
  snapper: "snapper",
};

/** Validates K018 parameters; throws on invalid values. */
export function validateParams(params: Params): void {
  if (!Number.isInteger(params.maxAgeDays) || params.maxAgeDays < 0) {
    throw new Error("maxAgeDays: non-negative integer expected");
  }
  if (!Number.isInteger(params.highAgeDays) || params.highAgeDays < 0) {
    throw new Error("highAgeDays: non-negative integer expected");
  }
  if (params.highAgeDays < params.maxAgeDays) {
    throw new Error("highAgeDays must be greater than or equal to maxAgeDays");
  }
  if (typeof params.backedUpElsewhere !== "string") {
    throw new Error("backedUpElsewhere: string expected");
  }
}

/**
 * Turns collected backup facts into niwa findings with stable IDs (no dates, no secrets).
 */
export function analyzeBackups(snapshot: BackupSnapshot, params: Params, now = new Date()): Finding[] {
  validateParams(params);
  const findings: Finding[] = [];
  const cacheDates = snapshot.cacheDates ?? {};

  // Report unreadable sources first: never treated as clean.
  for (const u of snapshot.unread) {
    findings.push(
      finding(
        "UNREAD",
        "low",
        `backup source not fully read: ${u.detail}. Verify it directly before assuming backups are configured.`,
        undefined,
        stableId(u.id),
      ),
    );
  }

  // Merge records sharing (tool, source) so systemd + config + cache don't duplicate findings.
  const merged = new Map<string, BackupRecord>();
  for (const rec of snapshot.records) {
    const key = `${rec.tool}:${stableId(jobLabel(rec.source))}`;
    const prev = merged.get(key);
    if (!prev) {
      merged.set(key, { ...rec, source: jobLabel(rec.source) });
    } else {
      const newer = newest(prev.lastSuccess, rec.lastSuccess);
      const proofSource = newer && newer === rec.lastSuccess ? rec.proofSource ?? prev.proofSource : prev.proofSource ?? rec.proofSource;
      merged.set(key, {
        ...prev,
        via: prev.via === rec.via ? prev.via : `${prev.via}, ${jobLabel(rec.via)}`,
        lastSuccess: newer,
        proofSource,
        failed: prev.failed || rec.failed,
        failureDetail: rec.failed ? rec.failureDetail ?? prev.failureDetail : prev.failureDetail,
        sameDisk: prev.sameDisk || rec.sameDisk,
        sameDiskReason: rec.sameDisk ? rec.sameDiskReason ?? prev.sameDiskReason : prev.sameDiskReason,
        localPath: prev.localPath ?? rec.localPath,
      });
    }
  }

  // Apply documented cache proof per tool only when the job lacks its own proof.
  const borgmaticPresent = [...merged.values()].some((r) => r.tool === "borgmatic");
  for (const rec of merged.values()) {
    const directCache = cacheDates[rec.tool];
    const borrowedCache =
      !directCache && rec.tool === "borgmatic" ? cacheDates.borg : !directCache && rec.tool === "deja-dup" ? cacheDates.duplicity : undefined;
    const cache = directCache ?? borrowedCache;
    if (cache && !rec.lastSuccess) {
      rec.lastSuccess = cache.date;
      rec.proofSource = cache.label;
    }
  }

  // Deduplicate: if a tool has records with readable proof (e.g. systemd timer or cache) alongside
  // an identical bare config record, avoid reporting "last success unknown" for the same tool.
  const provenTools = new Set<BackupTool>();
  for (const rec of merged.values()) {
    if (rec.lastSuccess) provenTools.add(rec.tool);
  }
  if (borgmaticPresent && cacheDates.borg) provenTools.add("borgmatic");

  const records = [...merged.values()].sort((a, b) => `${a.tool}:${a.source}`.localeCompare(`${b.tool}:${b.source}`));

  if (records.length === 0) {
    if (params.backedUpElsewhere.trim() === "") {
      findings.push(
        finding(
          "NO-BACKUP",
          "medium",
          "no backup tool detected among readable sources (Time Machine, File History, Windows Backup, restic, borg/borgmatic, kopia, duplicity, rclone, Timeshift, Deja Dup, snapper). If this is a virtual machine or server backed up from outside (hypervisor), set kata.K018.backedUpElsewhere in your config; otherwise configure an automated off-disk backup.",
          undefined,
          "none",
        ),
      );
    }
    return findings;
  }

  const emittedUnknown = new Set<BackupTool>();
  for (const rec of records) {
    const toolLabel = TOOL_LABELS[rec.tool];
    const id = rec.source === rec.tool ? rec.tool : `${rec.tool}:${stableId(rec.source)}`;

    if (rec.failed) {
      findings.push(
        finding(
          "BACKUP-FAILED",
          "high",
          `${toolLabel} scheduled backup job "${rec.source}" failed on its last run${rec.failureDetail ? ` (${rec.failureDetail})` : ""}. Inspect the job logs and fix it before relying on backups.`,
          undefined,
          id,
        ),
      );
    }

    if (rec.lastSuccess) {
      const ageMs = now.getTime() - rec.lastSuccess.getTime();
      const ageDays = Math.floor(ageMs / DAY);
      const proof = rec.proofSource ? ` (from ${jobLabel(rec.proofSource)})` : "";
      if (ageMs > params.highAgeDays * DAY) {
        findings.push(
          finding(
            "BACKUP-STALE",
            "high",
            `${toolLabel} (${rec.source}): last successful backup was on ${isoDay(rec.lastSuccess)} (${ageDays} days ago, over ${params.highAgeDays} days)${proof}. Run a backup and check the schedule.`,
            undefined,
            id,
          ),
        );
      } else if (ageMs > params.maxAgeDays * DAY) {
        findings.push(
          finding(
            "BACKUP-STALE",
            "medium",
            `${toolLabel} (${rec.source}): last successful backup was on ${isoDay(rec.lastSuccess)} (${ageDays} days ago, over ${params.maxAgeDays} days)${proof}. Run a backup and check the schedule.`,
            undefined,
            id,
          ),
        );
      }
    } else if (!provenTools.has(rec.tool) && !emittedUnknown.has(rec.tool)) {
      emittedUnknown.add(rec.tool);
      findings.push(
        finding(
          "BACKUP-UNKNOWN",
          "low",
          `${toolLabel} is set up (${jobLabel(rec.via)}), last success unknown: no readable proof of a completed backup was found. Verify when the last backup succeeded and test a restore.`,
          undefined,
          rec.tool,
        ),
      );
    }

    if (rec.sameDisk) {
      findings.push(
        finding(
          "BACKUP-SAME-DISK",
          "medium",
          `${toolLabel} (${rec.source}) keeps backups only on the same disk as the data${rec.sameDiskReason ? ` (${rec.sameDiskReason})` : ""}: this does not protect against a dead disk or theft. Add an external or off-site backup.`,
          undefined,
          id,
        ),
      );
    }
  }

  return findings;
}

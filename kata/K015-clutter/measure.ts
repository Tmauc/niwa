// Bounded, link-safe, same-filesystem, hard-link-deduplicated size measurement and disk usage parsing.
import { type Stats, lstatSync, readdirSync } from "node:fs";
import { join, win32 } from "node:path";
import { type Env, envVar, listOf, powershell, run } from "../../src/kit";

export const KiB = 1024;
export const MiB = 1024 * KiB;
export const GiB = 1024 * MiB;
export const DAY = 86_400_000;

export interface Budget {
  deadline: number;
  maxEntries: number;
}

export interface MeasureResult {
  bytes: number;
  entries: number;
  truncated: boolean;
  /** Latest mtimeMs seen on the root and visited entries (used to judge staleness). */
  maxMtimeMs: number;
  /** Folders or entries that existed but could not be read (EACCES/EPERM/etc.). */
  unreadable: string[];
}

export interface DiskInfo {
  mount: string;
  filesystem: string;
  usedPct: number;
  usedBytes: number;
  availBytes: number;
  totalBytes: number;
}

/** Human-readable size; prefixed with "at least " when a budget was hit. */
export function formatBytes(bytes: number, truncated = false): string {
  const prefix = truncated ? "at least " : "";
  if (bytes >= GiB) {
    const val = bytes / GiB;
    return `${prefix}${val >= 10 ? val.toFixed(0) : val.toFixed(1)} GB`;
  }
  if (bytes >= MiB) {
    const val = bytes / MiB;
    return `${prefix}${val >= 10 ? val.toFixed(0) : val.toFixed(1)} MB`;
  }
  if (bytes >= KiB) {
    return `${prefix}${Math.round(bytes / KiB)} KB`;
  }
  return `${prefix}${bytes} B`;
}

const isMissing = (err: unknown): boolean => {
  const code = (err as { code?: string } | null)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
};

const isPermOrReadError = (err: unknown): boolean => {
  const code = (err as { code?: string } | null)?.code;
  return code === "EACCES" || code === "EPERM" || code === "ELOOP" || code === "EIO";
};

/** Allocated disk bytes on POSIX (matches du, safe for sparse images like Docker.raw); apparent size on Windows. */
const entryBytes = (st: Stats, platform: string): number =>
  platform !== "win32" && typeof st.blocks === "number" ? st.blocks * 512 : st.size;

/**
 * Measures the size of `root` (a file or directory) without following symlinks, without crossing
 * filesystems (dev), counting hard-linked files once per `seenInodes` set, and stopping when `budget`
 * is exceeded. Returns undefined when `root` does not exist.
 */
export function measurePath(
  root: string,
  budget: Budget,
  {
    platform = process.platform,
    seenInodes = new Set<string>(),
    now = Date.now(),
  }: { platform?: string; seenInodes?: Set<string>; now?: number } = {},
): MeasureResult | undefined {
  let rootStat: Stats;
  try {
    rootStat = lstatSync(root);
  } catch (err) {
    if (isMissing(err)) return undefined;
    return {
      bytes: 0,
      entries: 0,
      truncated: false,
      maxMtimeMs: 0,
      unreadable: isPermOrReadError(err) ? [root] : [],
    };
  }

  const out: MeasureResult = {
    bytes: 0,
    entries: 0,
    truncated: false,
    maxMtimeMs: rootStat.mtimeMs,
    unreadable: [],
  };

  if (rootStat.isSymbolicLink()) return out;

  const addFile = (st: Stats) => {
    if (st.nlink > 1 && st.ino !== 0) {
      const key = `${st.dev}:${st.ino}`;
      if (seenInodes.has(key)) return;
      seenInodes.add(key);
    }
    out.bytes += entryBytes(st, platform);
  };

  if (rootStat.isFile()) {
    out.entries = 1;
    addFile(rootStat);
    return out;
  }
  if (!rootStat.isDirectory()) return out;

  const rootDev = rootStat.dev;
  const stack: string[] = [root];

  while (stack.length > 0) {
    if (out.entries >= budget.maxEntries || Date.now() >= budget.deadline) {
      out.truncated = true;
      break;
    }
    const dir = stack.pop()!;
    let names: string[];
    try {
      names = readdirSync(dir);
    } catch (err) {
      if (isPermOrReadError(err)) out.unreadable.push(dir);
      continue;
    }

    for (const name of names) {
      if (out.entries >= budget.maxEntries || (out.entries & 255) === 0 && Date.now() >= budget.deadline) {
        out.truncated = true;
        break;
      }
      out.entries++;
      const full = join(dir, name);
      let st: Stats;
      try {
        st = lstatSync(full);
      } catch (err) {
        if (isPermOrReadError(err)) out.unreadable.push(full);
        continue;
      }
      if (st.mtimeMs > out.maxMtimeMs) out.maxMtimeMs = st.mtimeMs;
      if (st.isSymbolicLink()) continue;
      if (st.dev !== rootDev) continue;
      if (st.isDirectory()) stack.push(full);
      else if (st.isFile()) addFile(st);
    }
    if (out.truncated) break;
  }

  // Clamp future timestamps? No, keep real mtimeMs so a file edited "later" stays non-stale.
  void now;
  return out;
}

/**
 * Parses `df -Pk` output (POSIX format: 1024-byte blocks). Handles long filesystem names wrapped onto
 * their own line and mount points containing spaces.
 */
export function parseDf(stdout: string): DiskInfo[] {
  const lines = stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return [];
  const start = /^Filesystem\b/i.test(lines[0]!) ? 1 : 0;
  const rows: string[] = [];
  for (let i = start; i < lines.length; i++) {
    const line = lines[i]!;
    if (!/\s/.test(line) && i + 1 < lines.length) {
      rows.push(`${line} ${lines[++i]!}`);
    } else {
      rows.push(line);
    }
  }
  const out: DiskInfo[] = [];
  for (const row of rows) {
    const m = /^(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$/.exec(row);
    if (!m) continue;
    const totalKb = Number(m[2]);
    const usedKb = Number(m[3]);
    const availKb = Number(m[4]);
    const capPct = Number(m[5]);
    const mount = m[6]!.trim();
    if (!Number.isFinite(capPct) || totalKb === 0) continue;
    out.push({
      filesystem: m[1]!,
      mount,
      usedPct: capPct,
      usedBytes: usedKb * KiB,
      availBytes: availKb * KiB,
      totalBytes: totalKb * KiB,
    });
  }
  return out;
}

/** Parses Windows PowerShell `Get-PSDrive -PSProvider FileSystem` JSON output. */
export function parseWinDrives(raw: unknown): DiskInfo[] {
  const list = listOf<Record<string, unknown>>(raw);
  if (!list) return [];
  const out: DiskInfo[] = [];
  for (const item of list) {
    const root = typeof item.Root === "string" ? item.Root : typeof item.Name === "string" ? `${item.Name}:\\` : undefined;
    const used = typeof item.Used === "number" ? item.Used : undefined;
    const free = typeof item.Free === "number" ? item.Free : undefined;
    if (!root || used === undefined || free === undefined || !Number.isFinite(used) || !Number.isFinite(free)) continue;
    const total = used + free;
    if (total <= 0) continue;
    out.push({
      filesystem: root,
      mount: root,
      usedPct: Math.round((used / total) * 100),
      usedBytes: used,
      availBytes: free,
      totalBytes: total,
    });
  }
  return out;
}

/** Reads disk usage for the disks holding `home` and the system root, deduplicated by mount point. */
export function readDisks(home: string, env: Env, platform: string): { disks: DiskInfo[]; unread: string[] } {
  if (platform === "win32") {
    try {
      const raw = powershell(
        "Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null -and $_.Free -ne $null } | Select-Object Name,Root,Used,Free | ConvertTo-Json -Compress",
        env,
      );
      if (raw === undefined) return { disks: [], unread: ["Windows PowerShell not found (disk usage)"] };
      const all = parseWinDrives(raw);
      const homeRoot = win32.parse(home.replaceAll("/", "\\")).root;
      const sysRoot = `${(envVar(env, "SystemDrive", "win32") ?? "C:").replace(/\\$/, "")}\\`;
      const wantRoots = new Set([homeRoot, sysRoot].filter(Boolean).map((r) => r.toLowerCase()));
      const picked = all.filter((d) => wantRoots.has(d.mount.toLowerCase()));
      return { disks: picked, unread: [] };
    } catch (err) {
      return { disks: [], unread: [`disk usage: ${(err as Error).message}`] };
    }
  }
  const targets = [home, "/"];
  const r = run("df", ["-Pk", ...targets], env, { timeout: 5_000 });
  if (!r) return { disks: [], unread: ["df not found (disk usage)"] };
  if (r.code !== 0) return { disks: [], unread: [`df failed (exit ${r.code ?? "timeout"})`] };
  const parsed = parseDf(r.out);
  const seen = new Set<string>();
  const disks: DiskInfo[] = [];
  for (const d of parsed) {
    if (seen.has(d.mount)) continue;
    seen.add(d.mount);
    disks.push(d);
  }
  return { disks, unread: [] };
}

/** Combines multiple MeasureResults (e.g. several directories in one cache or repository). */
export function mergeMeasures(results: MeasureResult[]): MeasureResult {
  const out: MeasureResult = { bytes: 0, entries: 0, truncated: false, maxMtimeMs: 0, unreadable: [] };
  for (const r of results) {
    out.bytes += r.bytes;
    out.entries += r.entries;
    if (r.truncated) out.truncated = true;
    if (r.maxMtimeMs > out.maxMtimeMs) out.maxMtimeMs = r.maxMtimeMs;
    out.unreadable.push(...r.unreadable);
  }
  return out;
}

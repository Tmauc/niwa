// K015 clutter. Reports what takes space or lies around unused on the machine, how much, and the
// official command of the tool that owns it. Read-only: never deletes anything, never starts a
// daemon, never needs root, and never suggests `rm -rf` on something a tool cleans itself.
import { homedir } from "node:os";
import { basename, isAbsolute, join, posix, win32 } from "node:path";
import type { Dirent } from "node:fs";
import { kataParams } from "../../src/catalog";
import { findRepos, uniqueRepos } from "../../src/discover";
import { repoIdentity } from "../../src/identity";
import { type Env, UID, changedFiles, envVar, finding, git, list, lstat, main, realPath, rel, run } from "../../src/kit";
import { clean } from "../../src/redact";
import type { Finding } from "../../src/run";
import {
  type Budget,
  DAY,
  type DiskInfo,
  MiB,
  type MeasureResult,
  formatBytes,
  measurePath,
  mergeMeasures,
  readDisks,
} from "./measure";

export interface Params {
  diskMediumPct: number;
  diskHighPct: number;
  minCacheMb: number;
  minRepoMb: number;
  minTempMb: number;
  staleDays: number;
  tempDays: number;
  tempMany: number;
  roots?: string[];
  exclude?: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

export interface Options {
  platform?: NodeJS.Platform;
  now?: number;
  /** Filesystem root for simulating macOS/Linux system paths in tests. */
  root?: string;
  /** Injected disk usage readings for tests (skips df / PowerShell). */
  disks?: DiskInfo[];
  /** Override current user UID for testing temp ownership filtering. */
  uid?: number | undefined;
  /** Overall measurement time budget in ms (keeps the whole kata under ~10 s). */
  budgetMs?: number;
  maxEntriesPerTarget?: number;
  maxGlobalEntries?: number;
}

const DEFAULT_BUDGET_MS = 8_000;
const DEFAULT_MAX_PER_TARGET = 80_000;
const DEFAULT_MAX_GLOBAL = 250_000;
const ARTIFACT_DIRS = new Set(["node_modules", ".venv", "target", ".next", "dist"]);
const ARTIFACT_SEARCH_DEPTH = 4;

interface Tracker {
  globalDeadline: number;
  globalRemaining: number;
  maxPerTarget: number;
  unread: string[];
  platform: string;
  now: number;
}

function makeBudget(tracker: Tracker, capMs = 2_000): Budget {
  return {
    deadline: Math.min(tracker.globalDeadline, Date.now() + capMs),
    maxEntries: Math.max(0, Math.min(tracker.maxPerTarget, tracker.globalRemaining)),
  };
}

function recordMeasure(tracker: Tracker, res: MeasureResult | undefined): MeasureResult | undefined {
  if (!res) return undefined;
  tracker.globalRemaining = Math.max(0, tracker.globalRemaining - res.entries);
  for (const p of res.unreadable) tracker.unread.push(p);
  return res;
}

/** Validates numeric bounds beyond parseConfig's non-negative integer check. */
export function validateParams(params: Params): void {
  const pct = (name: string, v: number) => {
    if (!Number.isFinite(v) || v < 0 || v > 100) throw new Error(`${name}: integer between 0 and 100 expected`);
  };
  pct("diskMediumPct", params.diskMediumPct);
  pct("diskHighPct", params.diskHighPct);
  if (params.diskMediumPct > params.diskHighPct) {
    throw new Error("diskMediumPct must be less than or equal to diskHighPct");
  }
  for (const [k, v] of Object.entries({
    minCacheMb: params.minCacheMb,
    minRepoMb: params.minRepoMb,
    minTempMb: params.minTempMb,
    staleDays: params.staleDays,
    tempDays: params.tempDays,
    tempMany: params.tempMany,
  })) {
    if (!Number.isInteger(v) || v < 0) throw new Error(`${k}: non-negative integer expected`);
  }
}

const head = <T>(items: T[], max: number): T[] => items.filter((_, i) => i < max);

const fromEnv = (env: Env, name: string, fallback: string, platform: NodeJS.Platform): string =>
  envVar(env, name, platform) || fallback;

/** Deduplicates existing candidate paths by realPath so env overrides never double-count. */
function uniquePaths(paths: (string | undefined)[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const p of paths) {
    if (!p) continue;
    const key = realPath(p);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  return out;
}

/** 1. Disk usage for the home and system disks. */
export function checkDisks(disks: DiskInfo[], params: Params): Finding[] {
  const out: Finding[] = [];
  for (const d of disks) {
    const severity = d.usedPct > params.diskHighPct ? "high" : d.usedPct > params.diskMediumPct ? "medium" : undefined;
    if (!severity) continue;
    const threshold = severity === "high" ? params.diskHighPct : params.diskMediumPct;
    out.push(
      finding(
        "DISK",
        severity,
        `disk mounted at "${d.mount}" is ${d.usedPct}% full (above ${threshold}%: ${formatBytes(d.usedBytes)} used, ${formatBytes(d.availBytes)} free of ${formatBytes(d.totalBytes)}). Free space by reviewing the caches, stale build folders, worktrees and temp leftovers listed below.`,
        d.mount,
        d.mount,
      ),
    );
  }
  return out;
}

interface CacheSpec {
  id: string;
  label: string;
  paths: string[];
  command: string;
  doc: string;
  note?: string;
}

/** Known package manager and tool cache paths across Linux, macOS and Windows. */
export function cacheSpecs(home: string, env: Env, platform: NodeJS.Platform): CacheSpec[] {
  const win = platform === "win32";
  const mac = platform === "darwin";
  const p = win ? win32 : posix;
  const xdgCache = fromEnv(env, "XDG_CACHE_HOME", p.join(home, ".cache"), platform);
  const xdgData = fromEnv(env, "XDG_DATA_HOME", p.join(home, ".local", "share"), platform);
  const localAppData = fromEnv(env, "LOCALAPPDATA", p.join(home, "AppData", "Local"), platform);
  const appData = fromEnv(env, "APPDATA", p.join(home, "AppData", "Roaming"), platform);
  const absEnv = (name: string) => {
    const v = envVar(env, name, platform);
    return v && (win ? win32.isAbsolute(v) : posix.isAbsolute(v)) ? v : undefined;
  };

  const pnpmHome = absEnv("PNPM_HOME") ?? (win ? p.join(localAppData, "pnpm") : mac ? p.join(home, "Library", "pnpm") : p.join(xdgData, "pnpm"));
  const pnpmPaths = uniquePaths([
    absEnv("pnpm_config_store_dir"),
    absEnv("NPM_CONFIG_STORE_DIR"),
    p.join(pnpmHome, "store"),
    p.join(home, ".pnpm-store"),
  ]);

  const npmPaths = uniquePaths([
    absEnv("NPM_CONFIG_CACHE"),
    absEnv("npm_config_cache"),
    win ? p.join(localAppData, "npm-cache") : p.join(home, ".npm"),
    ...(win ? [p.join(appData, "npm-cache")] : []),
  ]);

  const yarnClassic = uniquePaths([
    absEnv("YARN_CACHE_FOLDER"),
    win ? p.join(localAppData, "Yarn", "Cache") : mac ? p.join(home, "Library", "Caches", "Yarn") : p.join(xdgCache, "yarn"),
  ]);
  const yarnBerry = uniquePaths([
    absEnv("YARN_GLOBAL_FOLDER") ? p.join(absEnv("YARN_GLOBAL_FOLDER")!, "cache") : undefined,
    win ? p.join(localAppData, "Yarn", "Berry", "cache") : p.join(home, ".yarn", "berry", "cache"),
  ]);

  const bunInstall = absEnv("BUN_INSTALL") ?? p.join(home, ".bun");
  const bunPaths = uniquePaths([absEnv("BUN_INSTALL_CACHE_DIR"), p.join(bunInstall, "install", "cache")]);

  const uvPaths = uniquePaths([
    absEnv("UV_CACHE_DIR"),
    win ? p.join(localAppData, "uv", "cache") : p.join(xdgCache, "uv"),
    ...(mac ? [p.join(home, "Library", "Caches", "uv")] : []),
  ]);

  const pipPaths = uniquePaths([
    absEnv("PIP_CACHE_DIR"),
    win ? p.join(localAppData, "pip", "Cache") : mac ? p.join(home, "Library", "Caches", "pip") : p.join(xdgCache, "pip"),
  ]);

  const cargoHome = absEnv("CARGO_HOME") ?? p.join(home, ".cargo");
  const cargoPaths = uniquePaths([p.join(cargoHome, "registry", "cache"), p.join(cargoHome, "registry", "src")]);

  const goBuildPaths = uniquePaths([
    absEnv("GOCACHE"),
    win ? p.join(localAppData, "go-build") : mac ? p.join(home, "Library", "Caches", "go-build") : p.join(xdgCache, "go-build"),
  ]);

  const goPath = absEnv("GOPATH") ?? p.join(home, "go");
  const goModPaths = uniquePaths([absEnv("GOMODCACHE"), p.join(goPath, "pkg", "mod")]);

  const brewPaths = win
    ? []
    : uniquePaths([
        absEnv("HOMEBREW_CACHE"),
        mac ? p.join(home, "Library", "Caches", "Homebrew") : p.join(xdgCache, "Homebrew"),
      ]);

  const pwEnv = envVar(env, "PLAYWRIGHT_BROWSERS_PATH", platform);
  const pwPaths =
    pwEnv === "0"
      ? []
      : uniquePaths([
          pwEnv && (win ? win32.isAbsolute(pwEnv) : posix.isAbsolute(pwEnv)) ? pwEnv : undefined,
          win ? p.join(localAppData, "ms-playwright") : mac ? p.join(home, "Library", "Caches", "ms-playwright") : p.join(xdgCache, "ms-playwright"),
        ]);

  const specs: CacheSpec[] = [
    {
      id: "pnpm",
      label: "pnpm store",
      paths: pnpmPaths,
      command: "pnpm store prune",
      doc: "https://pnpm.io/cli/store#prune",
      note: "hard links are counted once inside the store; prune only removes unreferenced packages",
    },
    {
      id: "npm",
      label: "npm cache",
      paths: npmPaths,
      command: "npm cache clean --force",
      doc: "https://docs.npmjs.com/cli/v11/commands/npm-cache",
    },
    {
      id: "yarn",
      label: "Yarn classic cache",
      paths: yarnClassic,
      command: "yarn cache clean",
      doc: "https://classic.yarnpkg.com/en/docs/cli/cache",
    },
    {
      id: "yarn-berry",
      label: "Yarn Berry global cache",
      paths: yarnBerry,
      command: "yarn cache clean --all",
      doc: "https://yarnpkg.com/cli/cache/clean",
    },
    {
      id: "bun",
      label: "Bun package cache",
      paths: bunPaths,
      command: "bun pm cache rm",
      doc: "https://bun.com/docs/pm/cli/pm#cache",
      note: "use `bun pm cache prune` to remove only entries older than 30 days",
    },
    {
      id: "uv",
      label: "uv cache",
      paths: uvPaths,
      command: "uv cache prune",
      doc: "https://docs.astral.sh/uv/concepts/cache/",
      note: "use `uv cache clean` to wipe the entire cache",
    },
    {
      id: "pip",
      label: "pip cache",
      paths: pipPaths,
      command: "pip cache purge",
      doc: "https://pip.pypa.io/en/stable/cli/pip_cache/",
    },
    {
      id: "cargo-registry",
      label: "Cargo registry cache",
      paths: cargoPaths,
      command: "cargo +nightly -Zgc clean",
      doc: "https://doc.rust-lang.org/cargo/reference/unstable.html#gc",
      note: "Cargo has no stable built-in global registry cleaner yet; alternatively install and run `cargo-cache` (`cargo cache -a`). `cargo clean` only cleans a project's target/ folder",
    },
    {
      id: "go-build",
      label: "Go build cache",
      paths: goBuildPaths,
      command: "go clean -cache",
      doc: "https://go.dev/doc/cmd/go#hdr-Remove_object_files_and_cached_files",
    },
    {
      id: "go-mod",
      label: "Go module cache",
      paths: goModPaths,
      command: "go clean -modcache",
      doc: "https://go.dev/doc/cmd/go#hdr-Remove_object_files_and_cached_files",
    },
    ...(brewPaths.length > 0
      ? [
          {
            id: "homebrew",
            label: "Homebrew cache",
            paths: brewPaths,
            command: "brew cleanup",
            doc: "https://docs.brew.sh/Manpage#cleanup-options-formulacask-",
            note: "preview first with `brew cleanup -n`",
          },
        ]
      : []),
    ...(pwPaths.length > 0
      ? [
          {
            id: "playwright",
            label: "Playwright browsers",
            paths: pwPaths,
            command: "npx playwright uninstall --all",
            doc: "https://playwright.dev/docs/browsers#uninstall-browsers",
            note: "for Python, run `playwright uninstall --all`",
          },
        ]
      : []),
  ];
  return specs;
}

const versionParts = (name: string): number[] | undefined => {
  const m = /\d+(?:\.\d+)*/.exec(name);
  return m ? m[0]!.split(".").map(Number) : undefined;
};

function compareVersionNames(a: string, b: string): number {
  const pa = versionParts(a);
  const pb = versionParts(b);
  if (!pa || !pb) return a.localeCompare(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return a.localeCompare(b);
}

/**
 * Checks mise and asdf `installs/` directories without executing either manager.
 * When a tool has 2+ real version directories (symlinks like `latest` ignored), the older ones
 * are measured together and reported with the official preview/uninstall command.
 */
function checkVersionManagers(home: string, env: Env, params: Params, tracker: Tracker): Finding[] {
  const win = tracker.platform === "win32";
  const p = win ? win32 : posix;
  const xdgData = fromEnv(env, "XDG_DATA_HOME", p.join(home, ".local", "share"), tracker.platform as NodeJS.Platform);
  const localAppData = fromEnv(env, "LOCALAPPDATA", p.join(home, "AppData", "Local"), tracker.platform as NodeJS.Platform);
  const managers: { id: string; installsDir: string; cmd: string; doc: string }[] = [
    {
      id: "mise",
      installsDir: p.join(fromEnv(env, "MISE_DATA_DIR", win ? p.join(localAppData, "mise") : p.join(xdgData, "mise"), tracker.platform as NodeJS.Platform), "installs"),
      cmd: "preview unused versions with `mise prune --dry-run`, then remove them with `mise prune` (pinned versions are kept)",
      doc: "https://mise.jdx.dev/cli/prune.html",
    },
    {
      id: "asdf",
      installsDir: p.join(fromEnv(env, "ASDF_DATA_DIR", p.join(home, ".asdf"), tracker.platform as NodeJS.Platform), "installs"),
      cmd: "check which versions are still pinned in .tool-versions before removing them with `asdf uninstall <tool> <version>`",
      doc: "https://asdf-vm.com/manage/commands.html#asdf-uninstall",
    },
  ];

  const threshold = params.minCacheMb * MiB;
  const out: Finding[] = [];
  for (const mgr of managers) {
    const toolEntries = list(mgr.installsDir);
    if (!toolEntries) continue;
    const seen = new Set<string>();
    const measures: MeasureResult[] = [];
    const summary: string[] = [];
    let olderCount = 0;

    for (const tool of toolEntries) {
      if (!tool.isDirectory() || tool.isSymbolicLink()) continue;
      const toolDir = p.join(mgr.installsDir, tool.name);
      const versions = (list(toolDir) ?? [])
        .filter((e) => e.isDirectory() && !e.isSymbolicLink())
        .map((e) => e.name)
        .sort(compareVersionNames);
      if (versions.length < 2) continue;
      const older = versions.slice(0, -1);
      olderCount += older.length;
      summary.push(`${tool.name} (${older.length})`);
      for (const v of older) {
        const res = recordMeasure(tracker, measurePath(p.join(toolDir, v), makeBudget(tracker, 1_500), { platform: tracker.platform, seenInodes: seen, now: tracker.now }));
        if (res) measures.push(res);
      }
    }

    if (olderCount === 0) continue;
    const total = mergeMeasures(measures);
    if (total.bytes < threshold && !total.truncated) continue;
    const sample = head(summary, 5).join(", ") + (summary.length > 5 ? ` (+${summary.length - 5} more tools)` : "");
    out.push(
      finding(
        "CACHE",
        "low",
        `${mgr.id}: ${olderCount} older version folder(s) alongside newer ones (${sample}), ${formatBytes(total.bytes, total.truncated)}. To clean: ${mgr.cmd}.`,
        rel(home, mgr.installsDir),
        mgr.id,
      ),
    );
  }
  return out;
}

/** Parses human size strings printed by `docker system df` (e.g. "4.2GB (65%)", "512MB", "1.1GiB"). */
export function parseHumanBytes(text: string): number | undefined {
  const m = /^(\d+(?:\.\d+)?)\s*(B|kB|KB|KiB|MB|MiB|GB|GiB|TB|TiB)\b/.exec(text.trim());
  if (!m) return undefined;
  const n = Number(m[1]);
  const unit = m[2]!;
  const mult: Record<string, number> = {
    B: 1,
    kB: 1_000,
    KB: 1_000,
    KiB: 1024,
    MB: 1_000_000,
    MiB: 1024 ** 2,
    GB: 1_000_000_000,
    GiB: 1024 ** 3,
    TB: 1_000_000_000_000,
    TiB: 1024 ** 4,
  };
  const f = mult[unit];
  return f !== undefined && Number.isFinite(n) ? Math.round(n * f) : undefined;
}

/** Parses JSON-lines output of `docker system df --format "{{json .}}"`. */
export function parseDockerDf(stdout: string): { reclaimableBytes: number; totalBytes: number; parts: string[] } | undefined {
  const lines = stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return undefined;
  let reclaimableBytes = 0;
  let totalBytes = 0;
  const parts: string[] = [];
  for (const line of lines) {
    let row: { Type?: unknown; Size?: unknown; Reclaimable?: unknown };
    try {
      row = JSON.parse(line) as typeof row;
    } catch {
      return undefined;
    }
    const rec = typeof row.Reclaimable === "string" ? parseHumanBytes(row.Reclaimable) : undefined;
    const sz = typeof row.Size === "string" ? parseHumanBytes(row.Size) : undefined;
    if (sz !== undefined) totalBytes += sz;
    if (rec !== undefined) {
      reclaimableBytes += rec;
      if (rec > 0 && typeof row.Type === "string") parts.push(`${row.Type}: ${formatBytes(rec)}`);
    }
  }
  return { reclaimableBytes, totalBytes, parts };
}

/**
 * Docker check without starting any daemon or needing root:
 * 1. If a reachable Docker socket and the `docker` CLI exist, runs `docker system df`.
 * 2. Otherwise measures readable user-owned Docker disk images / rootless data only.
 */
function checkDocker(home: string, env: Env, params: Params, tracker: Tracker): Finding[] {
  const threshold = params.minCacheMb * MiB;
  const win = tracker.platform === "win32";
  const mac = tracker.platform === "darwin";
  const p = win ? win32 : posix;
  const localAppData = fromEnv(env, "LOCALAPPDATA", p.join(home, "AppData", "Local"), tracker.platform as NodeJS.Platform);
  const xdgData = fromEnv(env, "XDG_DATA_HOME", p.join(home, ".local", "share"), tracker.platform as NodeJS.Platform);

  if (!win) {
    const dockerHost = envVar(env, "DOCKER_HOST", tracker.platform as NodeJS.Platform);
    const socketCandidates = [
      dockerHost?.startsWith("unix://") ? dockerHost.slice("unix://".length) : undefined,
      env.XDG_RUNTIME_DIR ? join(env.XDG_RUNTIME_DIR, "docker.sock") : undefined,
      "/var/run/docker.sock",
      join(home, ".docker", "run", "docker.sock"),
      join(home, ".colima", "default", "docker.sock"),
    ].filter((s): s is string => Boolean(s));
    const hasSocket = socketCandidates.some((s) => lstat(s) !== undefined);
    if (hasSocket) {
      const r = run("docker", ["system", "df", "--format", "{{json .}}"], env, { timeout: 2_000 });
      if (r && r.code === 0) {
        const parsed = parseDockerDf(r.out);
        if (parsed && parsed.reclaimableBytes >= threshold) {
          const detail = parsed.parts.length > 0 ? ` (${parsed.parts.join(", ")})` : "";
          return [
            finding(
              "CACHE",
              "low",
              `Docker reclaimable data: ${formatBytes(parsed.reclaimableBytes)}${detail} of ${formatBytes(parsed.totalBytes)} total. Review with \`docker system df\` and clean unused resources with \`docker system prune\` (add \`--all\` or \`--volumes\` only if you no longer need unused images or volumes).`,
              undefined,
              "docker",
            ),
          ];
        }
        if (parsed) return [];
        tracker.unread.push("docker system df (unreadable answer)");
      }
    }
  }

  const diskPaths = uniquePaths(
    mac
      ? [p.join(home, "Library", "Containers", "com.docker.docker", "Data", "vms", "0", "data", "Docker.raw")]
      : win
        ? [p.join(localAppData, "Docker", "wsl", "disk", "docker_data.vhdx"), p.join(localAppData, "Docker", "wsl", "data", "ext4.vhdx")]
        : [p.join(xdgData, "docker")],
  );
  const seen = new Set<string>();
  const measures: MeasureResult[] = [];
  const found: string[] = [];
  for (const path of diskPaths) {
    const res = recordMeasure(tracker, measurePath(path, makeBudget(tracker, 1_500), { platform: tracker.platform, seenInodes: seen, now: tracker.now }));
    if (res && (res.bytes > 0 || res.truncated)) {
      measures.push(res);
      found.push(rel(home, path));
    }
  }
  if (measures.length === 0) return [];
  const total = mergeMeasures(measures);
  if (total.bytes < threshold && !total.truncated) return [];
  return [
    finding(
      "CACHE",
      "low",
      `Docker disk data: ${formatBytes(total.bytes, total.truncated)} allocated on disk (${found.join(", ")}). The Docker daemon was not queried (absent, stopped or inaccessible without root), so this is the total allocated size, not only reclaimable space. When Docker is running, inspect with \`docker system df\` and clean with \`docker system prune\`.`,
      found[0],
      "docker",
    ),
  ];
}

/** 2. Package manager and tool caches. */
function checkCaches(home: string, env: Env, params: Params, tracker: Tracker): Finding[] {
  const threshold = params.minCacheMb * MiB;
  const out: Finding[] = [];
  for (const spec of cacheSpecs(home, env, tracker.platform as NodeJS.Platform)) {
    const seen = new Set<string>();
    const measures: MeasureResult[] = [];
    const existing: string[] = [];
    for (const path of spec.paths) {
      const res = recordMeasure(tracker, measurePath(path, makeBudget(tracker, 2_000), { platform: tracker.platform, seenInodes: seen, now: tracker.now }));
      if (res) {
        measures.push(res);
        existing.push(path);
      }
    }
    if (measures.length === 0) continue;
    const total = mergeMeasures(measures);
    if (total.bytes < threshold && !total.truncated) continue;
    const displayPath = rel(home, existing[0]!);
    const note = spec.note ? ` (${spec.note})` : "";
    out.push(
      finding(
        "CACHE",
        "low",
        `${spec.label}: ${formatBytes(total.bytes, total.truncated)} at ${displayPath}${existing.length > 1 ? ` (+${existing.length - 1} more path(s))` : ""}. Clean with \`${spec.command}\`${note}.`,
        displayPath,
        spec.id,
      ),
    );
  }
  out.push(...checkVersionManagers(home, env, params, tracker));
  out.push(...checkDocker(home, env, params, tracker));
  return out;
}

/** Finds artifact directories (node_modules, .venv, target, .next, dist) inside a repository without descending into them. */
function findArtifactDirs(repo: string, maxDepth = ARTIFACT_SEARCH_DEPTH): string[] {
  const found: string[] = [];
  const walk = (dir: string, depth: number) => {
    const entries = list(dir);
    if (!entries) return;
    for (const e of entries) {
      if (e.isSymbolicLink() || !e.isDirectory()) continue;
      if (e.name === ".git") continue;
      const full = join(dir, e.name);
      if (ARTIFACT_DIRS.has(e.name)) {
        found.push(full);
        continue;
      }
      if (depth < maxDepth) walk(full, depth + 1);
    }
  };
  walk(repo, 0);
  return found;
}

function repoLabelAndId(repo: string, home: string): { id: string; label: string } {
  try {
    return repoIdentity(repo);
  } catch {
    // Fall back to relative path when identity cannot be read.
  }
  const r = rel(home, repo);
  return { id: r, label: r };
}

/** 3. Stale dependency/build folders in repositories under `roots`, grouped per repository. */
function checkRepoArtifacts(home: string, repos: string[], params: Params, tracker: Tracker): Finding[] {
  const staleCutoff = tracker.now - params.staleDays * DAY;
  const threshold = params.minRepoMb * MiB;
  const out: Finding[] = [];

  for (const repo of repos) {
    if (tracker.globalRemaining <= 0 || Date.now() >= tracker.globalDeadline) break;
    const dirs = findArtifactDirs(repo);
    if (dirs.length === 0) continue;

    const seen = new Set<string>();
    const stale: { relPath: string; name: string; measure: MeasureResult }[] = [];
    for (const d of dirs) {
      if (tracker.globalRemaining <= 0 || Date.now() >= tracker.globalDeadline) break;
      const m = recordMeasure(tracker, measurePath(d, makeBudget(tracker, 1_500), { platform: tracker.platform, seenInodes: seen, now: tracker.now }));
      if (!m) continue;
      if (m.maxMtimeMs < staleCutoff) {
        stale.push({ relPath: rel(repo, d), name: basename(d), measure: m });
      }
    }
    if (stale.length === 0) continue;

    const total = mergeMeasures(stale.map((s) => s.measure));
    if (total.bytes < threshold && !total.truncated) continue;

    const { id, label } = repoLabelAndId(repo, home);
    const oldestMs = stale.reduce((a, s) => Math.min(a, s.measure.maxMtimeMs), Infinity);
    const oldestDays = Math.floor((tracker.now - oldestMs) / DAY);
    const listed = head(
      stale.sort((a, b) => b.measure.bytes - a.measure.bytes),
      6,
    )
      .map((s) => `${s.relPath} (${formatBytes(s.measure.bytes, s.measure.truncated)})`)
      .join(", ");
    const extra = stale.length > 6 ? ` (+${stale.length - 6} more)` : "";
    const hasTarget = stale.some((s) => s.name === "target");
    const hasOther = stale.some((s) => s.name !== "target");
    const how = hasTarget && !hasOther
      ? "Run `cargo clean` in the project to remove build artifacts."
      : hasTarget
        ? "Run `cargo clean` for target/ folders; remove the other regenerable folders only if the project is inactive (they can be recreated by reinstalling/rebuilding)."
        : "These are regenerable dependency/build folders; remove them only if the project is inactive (they can be recreated by reinstalling/rebuilding).";
    const truncatedNote = total.truncated ? " (budget exceeded; staleness is based on visited entries)" : "";
    out.push(
      finding(
        "REPO-ARTIFACTS",
        "low",
        `${label}: ${stale.length} folder(s) untouched for over ${params.staleDays} d (oldest ${oldestDays} d), ${formatBytes(total.bytes, total.truncated)}${truncatedNote}: ${listed}${extra}. ${how}`,
        rel(home, repo),
        id,
      ),
    );
  }
  return out;
}

export interface WorktreeEntry {
  path: string;
  head?: string;
  branch?: string;
  bare?: boolean;
  detached?: boolean;
  locked?: boolean;
  prunable?: string;
}

/** Parses `git worktree list --porcelain` output. */
export function parseWorktrees(stdout: string): WorktreeEntry[] {
  const blocks = stdout.trim().split(/\r?\n\r?\n/).filter(Boolean);
  const out: WorktreeEntry[] = [];
  for (const block of blocks) {
    const entry: WorktreeEntry = { path: "" };
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith("worktree ")) entry.path = line.slice("worktree ".length);
      else if (line.startsWith("HEAD ")) entry.head = line.slice("HEAD ".length);
      else if (line.startsWith("branch ")) entry.branch = line.slice("branch ".length);
      else if (line === "bare") entry.bare = true;
      else if (line === "detached") entry.detached = true;
      else if (line === "locked" || line.startsWith("locked ")) entry.locked = true;
      else if (line === "prunable") entry.prunable = "";
      else if (line.startsWith("prunable ")) entry.prunable = line.slice("prunable ".length);
    }
    if (entry.path) out.push(entry);
  }
  return out;
}

function defaultBaseBranch(repo: string, mainBranch: string | undefined, env: Env, hasRemotes: boolean): string | undefined {
  const sym = hasRemotes ? git(repo, ["symbolic-ref", "-q", "refs/remotes/origin/HEAD"], env, [0, 1]) : undefined;
  if (sym?.code === 0 && sym.out) return sym.out;
  const candidates = hasRemotes
    ? ["refs/remotes/origin/main", "refs/remotes/origin/master", mainBranch, "refs/heads/main", "refs/heads/master"]
    : [mainBranch, "refs/heads/main", "refs/heads/master"];
  for (const ref of candidates) {
    if (!ref) continue;
    if (git(repo, ["show-ref", "--verify", "--quiet", ref], env, [0, 1]).code === 0) return ref;
  }
  return undefined;
}

function isAncestor(repo: string, commitRef: string, baseRef: string, env: Env): boolean {
  return git(repo, ["merge-base", "--is-ancestor", "--end-of-options", commitRef, baseRef], env, [0, 1]).code === 0;
}

/** A command to copy. A path chosen by the repository may hold `$(...)` or quotes: then no command at all. */
export function worktreeCommand(mainRepo: string, action: "prune" | "remove", path?: string): string {
  const plain = [mainRepo, ...(path === undefined ? [] : [path])].every((p) => /^[\p{L}\p{N}_@+=:,./\\ ~-]+$/u.test(p) && !p.startsWith("-") && clean(p) === p);
  // Prune is repository-wide, including any detached worktrees excluded from this report.
  return plain ? `\`git -C "${mainRepo}" worktree ${action === "prune" ? "prune --dry-run --verbose" : action}${path === undefined ? "" : ` "${path}"`}\`` : "unusual characters in the path: no command to copy";
}

/** 4. Gone, merged or stale clean git worktrees, never flagging uncommitted or unpushed work. */
function checkWorktrees(home: string, unique: { dir: string }[], env: Env, params: Params, tracker: Tracker): Finding[] {
  const out: Finding[] = [];
  const staleMs = params.staleDays * DAY;

  for (const { dir: repo } of unique) {
    let entries: WorktreeEntry[];
    try {
      entries = parseWorktrees(git(repo, ["worktree", "list", "--porcelain"], env).out);
    } catch {
      tracker.unread.push(`${repo} (git worktree list)`);
      continue;
    }
    if (entries.length <= 1) continue;
    const mainWt = entries[0]!;
    const mainRepo = mainWt.path;
    const candidates: { label: string; command: string }[] = [];

    let hasRemotes = false;
    let base: string | undefined;
    try {
      hasRemotes = git(mainRepo, ["remote"], env).out.trim().length > 0;
      base = defaultBaseBranch(mainRepo, mainWt.branch, env, hasRemotes);
    } catch {
      tracker.unread.push(`${mainRepo} (git remote)`);
      continue;
    }

    for (const wt of entries.slice(1)) {
      if (wt.bare || wt.locked) continue;
      const st = lstat(wt.path);
      if (!st || wt.prunable !== undefined) {
        // A detached one that is gone may be the last link to commits nobody else has: pruning would lose them.
        if (!wt.branch) {
          try {
            if (!wt.head || Number(git(mainRepo, ["rev-list", "--count", "--not", "--branches", "--remotes", "--tags", "--not", "--end-of-options", wt.head], env).out) > 0) continue;
          } catch {
            continue;
          }
        }
        const why = st ? "prunable" : "missing";
        candidates.push({ label: `${rel(home, wt.path)} (${why})`, command: worktreeCommand(mainRepo, "prune") });
        continue;
      }

      try {
        // changedFiles compares existing files to the index. Also check the index against HEAD and missing files.
        if (git(wt.path, ["diff-index", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", "HEAD", "--"], env, [0, 1]).code !== 0) continue;
        // Removal also discards ignored files. Report whole untracked directories without enumerating their contents.
        if (git(wt.path, ["ls-files", "-z", "--deleted", "--others", "--directory", "--no-empty-directory"], env).out) continue;
        if (changedFiles(wt.path, env).length > 0) continue;

        if (hasRemotes) {
          if (wt.branch) {
            const unpushed = Number(git(wt.path, ["rev-list", "--count", "--not", "--remotes", "--not", "--end-of-options", wt.branch], env).out);
            if (unpushed > 0) continue;
          } else {
            const unpushed = Number(git(wt.path, ["rev-list", "--count", "--not", "--branches", "--remotes", "--not", "--end-of-options", "HEAD"], env).out);
            if (unpushed > 0) continue;
          }
        } else {
          if (!wt.branch || !base || wt.branch === base) continue;
          if (!isAncestor(mainRepo, wt.branch, base, env)) continue;
        }

        const merged = Boolean(wt.branch && base && wt.branch !== base && isAncestor(mainRepo, wt.branch, base, env));
        const commitOut = git(wt.path, ["rev-list", "-1", "--timestamp", "--end-of-options", "HEAD"], env, [0, 128]).out;
        const commitMs = commitOut ? Number(commitOut.split(" ")[0]) * 1000 : 0;
        const activityMs = Math.max(st.mtimeMs, Number.isFinite(commitMs) ? commitMs : 0);
        const ageMs = tracker.now - activityMs;
        const stale = ageMs > staleMs;
        if (!merged && !stale) continue;

        const reasons: string[] = [];
        if (merged) reasons.push(`merged into ${base!.replace(/^refs\/(heads|remotes)\//, "")}`);
        if (stale) reasons.push(`untouched for ${Math.floor(ageMs / DAY)} d`);
        const branchName = wt.branch ? wt.branch.replace(/^refs\/heads\//, "") : "detached HEAD";
        candidates.push({
          label: `${rel(home, wt.path)} [${branchName}] (${reasons.join(", ")})`,
          command: worktreeCommand(mainRepo, "remove", wt.path),
        });
      } catch {
        tracker.unread.push(`${wt.path} (git worktree check)`);
      }
    }

    if (candidates.length === 0) continue;
    const { id, label } = repoLabelAndId(mainRepo, home);
    const shown = head(candidates, 5);
    const extra = candidates.length > 5 ? ` (+${candidates.length - 5} more)` : "";
    const message = () => `${label}: ${candidates.length} missing or clean git worktree(s): ${shown.map(c => c.label).join("; ")}${extra}.`;
    // Keep commands whole within the finding's 500-character limit.
    for (const c of shown) {
      if (message().length + 3 + c.command.length <= 500) c.label += ` — ${c.command}`;
    }
    out.push(finding("WORKTREE", "low", message(), rel(home, mainRepo), id));
  }
  return out;
}

/**
 * Derives a stable grouping prefix for a temporary file or folder name, stripping random/numeric/hex
 * suffixes so the finding ID stays the same across runs.
 */
export function tempPrefix(name: string): string {
  const cleaned = name.replace(/^\.+/, "");
  const segments = cleaned.split(/[-_.]+/).filter(Boolean);
  const kept: string[] = [];
  for (const seg of segments) {
    if (/^\d+$/.test(seg)) break; // PID, UID, timestamp
    if (/^[0-9a-f]{6,}$/i.test(seg)) break; // hex id
    if (seg.length >= 5 && /[a-z]/i.test(seg) && /\d/.test(seg)) {
      const head = /^([a-z]{3,})\d+$/i.exec(seg)?.[1];
      if (head && kept.length < 3) kept.push(head.toLowerCase());
      break;
    }
    if (kept.length > 0 && seg.length >= 6 && /[A-Z]/.test(seg) && /[a-z]/.test(seg)) break; // mkdtemp random suffix
    kept.push(seg.toLowerCase());
    if (kept.length >= 3) break;
  }
  const slug = clean(kept.join("-"), 40).replace(/[^a-z0-9-]/g, "").replace(/-+$/, "");
  return slug || "other";
}

function tempDirs(home: string, env: Env, platform: NodeJS.Platform, root: string): string[] {
  if (platform === "win32") {
    const localAppData = fromEnv(env, "LOCALAPPDATA", win32.join(home, "AppData", "Local"), platform);
    return uniquePaths([envVar(env, "TEMP", platform), envVar(env, "TMP", platform), win32.join(localAppData, "Temp")]);
  }
  return uniquePaths([envVar(env, "TMPDIR", platform), root ? join(root, "tmp") : "/tmp"]);
}

/**
 * Entries of the user in a temporary folder, in number: a program that never removes them. Whatever their names, since a
 * random suffix cannot always be told from a word. Counted, not measured, with a time limit of its own.
 */
function crowd(dir: string, entries: Dirent[], params: Params, platform: string, uid: number | undefined): Finding[] {
  if (params.tempMany === 0 || entries.length < params.tempMany) return [];
  const deadline = Date.now() + 2_000;
  const groups = new Map<string, number>();
  let own = 0, cut = false;
  for (const e of entries) {
    if (own % 256 === 0 && Date.now() >= deadline) {
      cut = true;
      break;
    }
    if (!e.isFile() && !e.isDirectory()) continue;
    if (platform !== "win32" && uid !== undefined && lstat(join(dir, e.name))?.uid !== uid) continue;
    own++;
    const prefix = tempPrefix(e.name);
    groups.set(prefix, (groups.get(prefix) ?? 0) + 1);
  }
  if (own < params.tempMany) return [];
  const most = head([...groups].sort((a, b) => b[1] - a[1]), 3).map(([prefix, n]) => `"${prefix}" (${n})`).join(", ");
  return [finding("TEMP-MANY", "medium", `${cut ? "at least " : ""}${own} items of yours in ${dir}, mostly ${most}: a program, often a test suite, leaves them there and can fill the disk. Fix or update it, then remove them when it is not running.`, dir, "many")];
}

/** 5. Old user-owned temp leftovers grouped by prefix. */
function checkTemp(home: string, env: Env, params: Params, tracker: Tracker, root: string, uid: number | undefined): Finding[] {
  const cutoff = tracker.now - params.tempDays * DAY;
  const threshold = params.minTempMb * MiB;
  const groups = new Map<string, { count: number; bytes: number; truncated: boolean; oldestMs: number; dir: string }>();
  const out: Finding[] = [];

  for (const dir of tempDirs(home, env, tracker.platform as NodeJS.Platform, root)) {
    const entries = list(dir);
    if (!entries) {
      const st = lstat(dir);
      if (st) tracker.unread.push(dir);
      continue;
    }
    out.push(...crowd(dir, entries, params, tracker.platform, uid));
    const dirStat = lstat(dir);
    const dirDev = dirStat?.dev;
    for (const e of entries) {
      if (tracker.globalRemaining <= 0 || Date.now() >= tracker.globalDeadline) {
        tracker.unread.push(`${dir} (old leftovers: time limit reached)`);
        break;
      }
      const full = join(dir, e.name);
      const st = lstat(full);
      if (!st || st.isSymbolicLink()) continue;
      if (tracker.platform !== "win32" && uid !== undefined && st.uid !== uid) continue;
      if (!st.isFile() && !st.isDirectory()) continue;
      if (dirDev !== undefined && st.dev !== dirDev) continue;
      if (st.mtimeMs >= cutoff) continue;

      const m = recordMeasure(tracker, measurePath(full, makeBudget(tracker, 500), { platform: tracker.platform, now: tracker.now }));
      if (!m || m.maxMtimeMs >= cutoff) continue;

      const prefix = tempPrefix(e.name);
      const g = groups.get(prefix) ?? { count: 0, bytes: 0, truncated: false, oldestMs: Infinity, dir };
      g.count++;
      g.bytes += m.bytes;
      if (m.truncated) g.truncated = true;
      if (m.maxMtimeMs < g.oldestMs) g.oldestMs = m.maxMtimeMs;
      groups.set(prefix, g);
    }
  }

  for (const [prefix, g] of [...groups.entries()].sort((a, b) => b[1].bytes - a[1].bytes)) {
    if (g.bytes < threshold && !g.truncated) continue;
    const oldestDays = Math.floor((tracker.now - g.oldestMs) / DAY);
    out.push(
      finding(
        "TEMP-LEFTOVERS",
        "low",
        `temp leftovers "${prefix}": ${g.count} item(s) older than ${params.tempDays} d (oldest ${oldestDays} d), ${formatBytes(g.bytes, g.truncated)} in ${g.dir}. Review them before removing (only delete items you are sure no running process uses).`,
        g.dir,
        prefix,
      ),
    );
  }
  return out;
}

/** 6. Single grouped finding reporting folders/checks that existed but could not be read. */
function unreadFinding(unread: string[]): Finding[] {
  const unique = [...new Set(unread)];
  if (unique.length === 0) return [];
  const shown = head(unique, 10).join(", ");
  const extra = unique.length > 10 ? ` (+${unique.length - 10} more)` : "";
  return [
    finding(
      "UNREAD",
      "low",
      `${unique.length} folder(s) or source(s) could not be read: ${shown}${extra}. Sizes and checks may be incomplete.`,
      undefined,
      "unreadable",
    ),
  ];
}

export function check(home: string, params: Params = DEFAULTS, env: Env = process.env, opts: Options = {}): Finding[] {
  validateParams(params);
  const platform = opts.platform ?? process.platform;
  const now = opts.now ?? Date.now();
  const root = opts.root ?? (platform === "win32" ? "" : "/");
  const uid = "uid" in opts ? opts.uid : UID;
  const tracker: Tracker = {
    globalDeadline: Date.now() + (opts.budgetMs ?? DEFAULT_BUDGET_MS),
    globalRemaining: opts.maxGlobalEntries ?? DEFAULT_MAX_GLOBAL,
    maxPerTarget: opts.maxEntriesPerTarget ?? DEFAULT_MAX_PER_TARGET,
    unread: [],
    platform,
    now,
  };

  const out: Finding[] = [];

  // 1. Disk usage (home and system disks).
  const diskRes = opts.disks !== undefined ? { disks: opts.disks, unread: [] } : readDisks(home, env, platform);
  tracker.unread.push(...diskRes.unread);
  out.push(...checkDisks(diskRes.disks, params));

  // 2. Package manager & tool caches (including mise/asdf older versions and Docker).
  out.push(...checkCaches(home, env, params, tracker));

  // 3 & 4. Repository build artifacts and git worktrees under `roots`.
  const roots = (params.roots ?? []).filter((r) => isAbsolute(r));
  const exclude = params.exclude ?? [];
  if (roots.length > 0) {
    for (const r of roots) {
      if (lstat(r) && !list(r)) tracker.unread.push(r);
    }
    const repos = findRepos(roots, exclude);
    out.push(...checkRepoArtifacts(home, repos, params, tracker));
    out.push(...checkWorktrees(home, uniqueRepos(repos), env, params, tracker));
  }

  // 5. Old user-owned temp leftovers grouped by prefix. A share of the budget is theirs: big caches took it all on a busy
  // machine, and the finding came and went from one day to the next.
  tracker.globalDeadline = Math.max(tracker.globalDeadline, Date.now() + (opts.budgetMs ?? DEFAULT_BUDGET_MS) / 4);
  tracker.globalRemaining = Math.max(tracker.globalRemaining, Math.floor((opts.maxGlobalEntries ?? DEFAULT_MAX_GLOBAL) / 4));
  out.push(...checkTemp(home, env, params, tracker, root, uid));

  // 6. Report unreadable folders honestly.
  out.push(...unreadFinding(tracker.unread));

  return out;
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir(), DEFAULTS));

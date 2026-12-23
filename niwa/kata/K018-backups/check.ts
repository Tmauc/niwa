// K018 backups. Read-only, offline audit of backup tools configured on the machine, last proven
// success age, failed scheduled backup jobs, same-disk snapshots/repositories, and unreadable
// sources. Never reads passwords, keys, URLs with credentials, rclone.conf, or environment files.
import { readlinkSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, NO_POWERSHELL, type Outcome, asObject, list, listOf, lostCounts, lstat, main, powershell, read, realPath, run } from "../../src/kit";
import { fingerprint } from "../../src/run";
import { readPlist } from "../../src/plist";
import { launchdEntry, parseCrontab, parseUnit } from "../K008-persistence/check";
import {
  type BackupRecord,
  type BackupSnapshot,
  type BackupTool,
  type Params,
  type UnreadSource,
  analyzeBackups,
  detectFromCommand,
  isRemoteTarget,
  parseBorgmaticConfig,
  parseDuplicityFilenameDate,
  parseIsoDate,
  parseKopiaConfig,
  parseSnapperConfig,
  parseSystemdTimestamp,
  parseTimeMachineDate,
  parseTimeshiftConfig,
  parseTimeshiftDirDate,
  sanitizeLocalPath,
  stableId,
  validateParams,
} from "./analyze";

export const DEFAULTS = kataParams<Params>(import.meta.dir);

// All command timeouts draw from a single budget, leaving time for local parsing.
const remaining = (deadline: number, cap = 3_000) => Math.max(1, Math.min(cap, Math.floor(deadline - performance.now())));

const MAX_COMMAND_OUTPUT = 4 * 1024 * 1024;

const xdgDir = (env: Env, name: string, fallback: string) => {
  const val = env[name];
  return val && isAbsolute(val) ? val : fallback;
};

const safeMtime = (path: string): Date | undefined => {
  try {
    return statSync(path).mtime;
  } catch {
    return undefined;
  }
};

const safeDev = (path: string): number | undefined => {
  try {
    return statSync(path).dev;
  } catch {
    return undefined;
  }
};

const isPermErr = (err: unknown) => {
  const code = (err as NodeJS.ErrnoException)?.code;
  return code === "EACCES" || code === "EPERM";
};

const newestDate = (dates: (Date | undefined)[]): Date | undefined =>
  dates.reduce<Date | undefined>((best, d) => (!d ? best : !best || d > best ? d : best), undefined);

/** Resolves `~/` against home for local path checks. */
const expandHome = (p: string, home: string) => (p.startsWith("~/") ? join(home, p.slice(2)) : p);

/**
 * Checks whether a local backup path sits on the same filesystem device as `home` or `root`.
 * Returns undefined when the path does not exist (e.g., unplugged external drive under /mnt or /Volumes).
 */
export function isSameDiskPath(localPath: string, home: string, root: string): boolean | undefined {
  const full = expandHome(localPath, home);
  let targetDev = safeDev(full);
  if (targetDev === undefined && root !== "/" && full.startsWith("/") && !full.startsWith(root)) {
    targetDev = safeDev(join(root, full));
  }
  if (targetDev === undefined) return undefined;
  const homeDev = safeDev(home);
  const rootDev = safeDev(root);
  if (homeDev !== undefined && targetDev === homeDev) return true;
  if (rootDev !== undefined && targetDev === rootDev) return true;
  return false;
}

/** Reads the device UUID of `/` on Linux from `/proc/mounts` + `/dev/disk/by-uuid` symlinks (no subprocess). */
function rootDeviceUuid(root: string): string | undefined {
  const mounts = read(join(root, "proc/mounts"));
  if (!mounts) return undefined;
  const rootMount = mounts.split("\n").find((l) => {
    const parts = l.split(/\s+/);
    return parts[1] === "/";
  });
  const dev = rootMount?.split(/\s+/)[0];
  if (!dev || !dev.startsWith("/dev/")) return undefined;
  const byUuidDir = join(root, "dev/disk/by-uuid");
  const entries = list(byUuidDir);
  if (!entries) return undefined;
  const devReal = realPath(dev);
  for (const e of entries) {
    try {
      const linkTarget = readlinkSync(join(byUuidDir, e.name));
      const resolved = isAbsolute(linkTarget) ? linkTarget : realPath(join(byUuidDir, linkTarget));
      if (resolved === devReal || basename(resolved) === basename(devReal)) return e.name;
    } catch {
      continue;
    }
  }
  return undefined;
}

// --- Documented cache directories (stat/readdir only; never reads contents) ---

export function scanCaches(
  cacheBase: string,
  configHome: string,
  home: string,
  platform: string,
): Partial<Record<BackupTool, { date: Date; label: string }>> {
  const out: Partial<Record<BackupTool, { date: Date; label: string }>> = {};

  // Restic: <cache>/restic/<64-hex-id>/snapshots/(<2-hex>/)*<snapshot-id> (stat only).
  const resticDir = join(cacheBase, "restic");
  const resticDates: Date[] = [];
  for (const e of list(resticDir) ?? []) {
    if (!/^[0-9a-f]{16,64}$/.test(e.name)) continue;
    const snapDir = join(resticDir, e.name, "snapshots");
    for (const s of list(snapDir) ?? []) {
      const sp = join(snapDir, s.name);
      if (s.isDirectory() && /^[0-9a-f]{2}$/.test(s.name)) {
        for (const inner of list(sp) ?? []) {
          if (!inner.isFile() || !/^[0-9a-f]{64}$/.test(inner.name)) continue;
          const m = safeMtime(join(sp, inner.name));
          if (m) resticDates.push(m);
        }
      } else if (s.isFile() && /^[0-9a-f]{64}$/.test(s.name)) {
        const m = safeMtime(sp);
        if (m) resticDates.push(m);
      }
    }
  }
  const resticLatest = newestDate(resticDates);
  if (resticLatest) out.restic = { date: resticLatest, label: "restic cache" };

  // Borg: <cache>/borg/<64-hex-id>/(files|chunks.archive.d/*) and security/<id>/manifest-timestamp (stat only).
  const borgDirs = [join(cacheBase, "borg")];
  const borgDates: Date[] = [];
  for (const dir of borgDirs) {
    for (const e of list(dir) ?? []) {
      if (!/^[0-9a-f]{16,64}$/.test(e.name)) continue;
      const repoCache = join(dir, e.name);
      const filesMtime = safeMtime(join(repoCache, "files"));
      if (filesMtime) borgDates.push(filesMtime);
      const archiveDir = join(repoCache, "chunks.archive.d");
      for (const a of list(archiveDir) ?? []) {
        const m = safeMtime(join(archiveDir, a.name));
        if (m) borgDates.push(m);
      }
    }
  }
  const borgSecDirs =
    platform === "darwin" ? [join(home, "Library/Application Support/borg/security")] : [join(configHome, "borg/security")];
  for (const dir of borgSecDirs) {
    for (const e of list(dir) ?? []) {
      const m = safeMtime(join(dir, e.name, "manifest-timestamp"));
      if (m) borgDates.push(m);
    }
  }
  const borgLatest = newestDate(borgDates);
  if (borgLatest) out.borg = { date: borgLatest, label: "borg cache" };

  // Duplicity: <cache>/duplicity/<hash>/duplicity-(full|inc|...-signatures).<UTC>.manifest/sigtar (filenames only).
  const dupDir = join(cacheBase, "duplicity");
  const dupDates: Date[] = [];
  for (const e of list(dupDir) ?? []) {
    const sub = join(dupDir, e.name);
    for (const f of list(sub) ?? []) {
      const d = parseDuplicityFilenameDate(f.name);
      if (d) dupDates.push(d);
    }
  }
  const dupLatest = newestDate(dupDates);
  if (dupLatest) out.duplicity = { date: dupLatest, label: "duplicity cache filenames" };

  return out;
}

// --- systemd timer/service parser & query (reuses K008 parseUnit) ---

export interface SystemdUnitState {
  id: string;
  activeState?: string;
  result?: string;
  execMainStatus?: string;
  execMainExitTimestamp?: string;
  lastTriggerUSec?: string;
}

/** Parses `systemctl show` output (one or more units separated by blank lines). */
export function parseSystemdShow(out: string): Map<string, SystemdUnitState> {
  const map = new Map<string, SystemdUnitState>();
  for (const block of out.replace(/\r\n/g, "\n").split(/\n\s*\n/)) {
    const kv = new Map<string, string>();
    for (const line of block.split("\n")) {
      const eq = line.indexOf("=");
      if (eq > 0) kv.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }
    const id = kv.get("Id");
    if (!id) continue;
    map.set(id, {
      id,
      activeState: kv.get("ActiveState"),
      result: kv.get("Result"),
      execMainStatus: kv.get("ExecMainStatus"),
      execMainExitTimestamp: kv.get("ExecMainExitTimestamp"),
      lastTriggerUSec: kv.get("LastTriggerUSec"),
    });
  }
  return map;
}

function collectSystemdScope(
  scope: "user" | "system",
  dirs: string[],
  env: Env,
  home: string,
  root: string,
  deadline: number,
): { records: BackupRecord[]; unread: UnreadSource[] } {
  const records: BackupRecord[] = [];
  const unread: UnreadSource[] = [];
  const files = new Map<string, string>();
  const enabledTimers = new Set<string>();
  const dropIns = new Map<string, string[]>();

  for (const dir of dirs) {
    for (const e of list(dir) ?? []) {
      const full = join(dir, e.name);
      if (/\.(?:wants|requires|upholds)$/.test(e.name)) {
        for (const l of list(full) ?? []) {
          if (!l.name.endsWith(".timer")) continue;
          enabledTimers.add(l.name);
          if (!files.has(l.name)) {
            const target = realPath(join(full, l.name));
            if (target !== "/dev/null" && lstat(target)?.isFile()) files.set(l.name, target);
          }
        }
      } else if (/(?:^|\.)(?:service|timer)\.d$/.test(e.name)) {
        const key = e.name.replace(/\.d$/, "");
        const prev = dropIns.get(key) ?? [];
        for (const f of (list(full) ?? []).filter((x) => x.name.endsWith(".conf"))) prev.push(join(full, f.name));
        dropIns.set(key, prev);
      } else if (/\.(?:service|timer)$/.test(e.name) && !files.has(e.name)) {
        files.set(e.name, full);
      }
    }
  }

  const readUnitText = (name: string): string => {
    const baseFile = files.get(name);
    const tpl = name.replace(/@[^.]+\./, "@.");
    const f = baseFile ?? files.get(tpl);
    const extras = [...(dropIns.get(tpl) ?? []), ...(dropIns.get(name) ?? [])];
    return [f ?? "", ...extras].map((p) => (p ? read(p) ?? "" : "")).join("\n");
  };

  const matched: { timer: string; service: string; tool: BackupTool; localPath?: string; byName?: boolean }[] = [];
  let unreadableUnits = 0;
  for (const timer of [...enabledTimers].sort()) {
    const timerText = readUnitText(timer);
    if (!timerText) {
      if (files.has(timer)) unreadableUnits++;
      continue;
    }
    const tUnit = parseUnit(timerText);
    const service = tUnit.get("Unit")?.at(-1) ?? timer.replace(/\.timer$/, ".service");
    const svcText = readUnitText(service);
    if (!svcText) {
      if (files.has(service)) unreadableUnits++;
      continue;
    }
    const sUnit = parseUnit(svcText);
    // Only inspect ExecStart/ExecStartPre lines in memory — NEVER read EnvironmentFile= targets!
    const execLines = [...(sUnit.get("ExecStartPre") ?? []), ...(sUnit.get("ExecStart") ?? [])].map((c) => c.replace(/^[-@:+!|]+/, ""));
    for (const cmd of execLines) {
      const hit = detectFromCommand(cmd);
      if (hit) {
        matched.push({ timer, service, tool: hit.tool, localPath: hit.localPath });
        break;
      }
    }
    // A script hides the tool. The name is enough to report a failure, never to believe that the data is saved.
    if (matched.at(-1)?.timer !== timer && /(?:^|[-_.])(?:backups?|sauvegardes?)(?=[-_.@])/i.test(service) && !service.startsWith("dpkg-db-backup")) {
      matched.push({ timer, service, tool: "backup job", byName: true });
    }
  }
  if (unreadableUnits > 0) {
    unread.push({ id: `systemd-${scope}-units`, detail: `${unreadableUnits} enabled systemd ${scope} timer/service file(s) could not be read` });
  }

  if (matched.length === 0) return { records, unread };

  const args = [
    ...(scope === "user" ? ["--user"] : []),
    "show",
    "--no-pager",
    "--property=Id,ActiveState,Result,ExecMainStatus,ExecMainExitTimestamp",
    "--",
    ...matched.map((m) => m.service),
  ];
  const res = run("systemctl", args, { ...env, LC_ALL: "C" }, { maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline) });
  const states = res?.code === 0 ? parseSystemdShow(res.out) : undefined;
  if (!states || matched.some((m) => !states.has(m.service))) {
    unread.push({
      id: `systemd-${scope}`,
      detail: `systemctl${scope === "user" ? " --user" : ""} show did not report all backup units`,
    });
  }

  for (const m of matched) {
    const st = states?.get(m.service);
    const exitCode = st?.execMainStatus !== undefined && /^\d+$/.test(st.execMainStatus) ? Number(st.execMainStatus) : undefined;
    const failed =
      st !== undefined &&
      (st.activeState === "failed" ||
        (st.result !== undefined && st.result !== "" && st.result !== "success") ||
        (!st.result && exitCode !== undefined && exitCode !== 0));
    if (m.byName && !failed) continue;
    const exitDate =
      !failed && st && (exitCode === 0 || (exitCode === undefined && st.result === "success")) ? parseSystemdTimestamp(st.execMainExitTimestamp) : undefined;
    const sameDisk = m.localPath ? isSameDiskPath(m.localPath, home, root) === true : false;
    records.push({
      tool: m.tool,
      source: m.service,
      via: `systemd ${scope} timer (${m.timer})`,
      lastSuccess: exitDate,
      proofSource: exitDate ? `systemd ${m.service}` : undefined,
      failed,
      failureDetail: failed ? (st?.result && st.result !== "success" ? `Result=${st.result}` : `exit ${exitCode ?? "error"}`) : undefined,
      sameDisk,
      sameDiskReason: sameDisk ? "local repository on the same filesystem" : undefined,
      localPath: m.localPath,
    });
  }
  return { records, unread };
}

// --- Cron scanner (reuses K008 parseCrontab) ---

function collectCron(env: Env, home: string, root: string, deadline: number): { records: BackupRecord[]; unread: UnreadSource[] } {
  const records: BackupRecord[] = [];
  const unread: UnreadSource[] = [];
  const addJobs = (text: string, system: boolean, via: string, namePrefix: string) => {
    const jobs = parseCrontab(text, system);
    for (const j of jobs) {
      const hit = detectFromCommand(j.command);
      if (!hit) continue;
      const sameDisk = hit.localPath ? isSameDiskPath(hit.localPath, home, root) === true : false;
      records.push({
        tool: hit.tool,
        source: hit.localPath ? `${namePrefix}-${fingerprint({ path: hit.localPath })}` : namePrefix,
        via,
        sameDisk,
        sameDiskReason: sameDisk ? "local repository on the same filesystem" : undefined,
        localPath: hit.localPath,
      });
    }
  };

  const cron = run("crontab", ["-l"], { ...env, LC_ALL: "C" }, { maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline, 2_000) });
  if (cron?.code === 0) addJobs(cron.out, false, "user crontab", "crontab");
  else if (cron && !/no crontab for/i.test(cron.err)) {
    unread.push({ id: "crontab", detail: "user crontab (crontab -l failed)" });
  }

  const cronFile = join(root, "etc/crontab");
  const etcCrontab = read(cronFile);
  if (etcCrontab === undefined && lstat(cronFile)) unread.push({ id: "etc-crontab", detail: "/etc/crontab is unreadable" });
  if (etcCrontab) addJobs(etcCrontab, true, "/etc/crontab", "etc-crontab");
  const cronD = join(root, "etc/cron.d");
  const entries = list(cronD);
  if (!entries && lstat(cronD)) unread.push({ id: "cron-d", detail: "/etc/cron.d is unreadable" });
  for (const e of entries ?? []) {
    if (e.isDirectory() || e.name === ".placeholder") continue;
    const full = join(cronD, e.name);
    const body = read(full);
    if (body === undefined) {
      unread.push({ id: `cron-d-${stableId(e.name)}`, detail: `/etc/cron.d/${e.name} is unreadable` });
      continue;
    }
    addJobs(body, true, `/etc/cron.d/${e.name}`, `cron.d-${e.name}`);
  }
  return { records, unread };
}

// --- Linux config scanners ---

function collectLinuxConfigs(env: Env, home: string, root: string, deadline: number): { records: BackupRecord[]; unread: UnreadSource[] } {
  const records: BackupRecord[] = [];
  const unread: UnreadSource[] = [];
  const configHome = xdgDir(env, "XDG_CONFIG_HOME", join(home, ".config"));
  const cacheBase = xdgDir(env, "XDG_CACHE_HOME", join(home, ".cache"));

  // Borgmatic configs (reads only `repositories:` targets; discards secrets/hooks).
  const borgmaticFiles: string[] = [
    join(configHome, "borgmatic/config.yaml"),
    join(root, "etc/borgmatic/config.yaml"),
  ];
  for (const dir of [join(configHome, "borgmatic.d"), join(root, "etc/borgmatic.d")]) {
    for (const e of list(dir) ?? []) {
      if (/\.ya?ml$/i.test(e.name)) borgmaticFiles.push(join(dir, e.name));
    }
  }
  for (const file of borgmaticFiles) {
    const st = lstat(file);
    if (!st) continue;
    const text = read(file);
    if (text === undefined) {
      unread.push({ id: `borgmatic-${stableId(basename(file))}`, detail: "borgmatic configuration is unreadable" });
      continue;
    }
    const parsed = parseBorgmaticConfig(text);
    if (parsed.localPaths.length === 0 && !parsed.hasRemote) {
      records.push({ tool: "borgmatic", source: basename(file, ".yaml"), via: "borgmatic config" });
    } else if (parsed.hasRemote) {
      records.push({ tool: "borgmatic", source: basename(file, ".yaml"), via: "borgmatic config" });
    }
    for (const lp of parsed.localPaths) {
      const sameDisk = isSameDiskPath(lp, home, root) === true;
      records.push({
        tool: "borgmatic",
        source: `${basename(file, ".yaml")}-local`,
        via: "borgmatic config",
        sameDisk,
        sameDiskReason: sameDisk ? "local repository on the same filesystem" : undefined,
        localPath: lp,
      });
    }
  }

  // Kopia repository.config (reads only storage.type and filesystem storage.config.path).
  const kopiaCfg = env.KOPIA_CONFIG_PATH && isAbsolute(env.KOPIA_CONFIG_PATH) ? env.KOPIA_CONFIG_PATH : join(configHome, "kopia/repository.config");
  if (lstat(kopiaCfg)) {
    const text = read(kopiaCfg);
    if (text === undefined) {
      unread.push({ id: "kopia", detail: "kopia repository.config is unreadable" });
    } else {
      const parsed = parseKopiaConfig(text);
      if (!parsed) {
        unread.push({ id: "kopia", detail: "kopia repository.config is invalid JSON" });
      } else {
        const sameDisk = parsed.localPath ? isSameDiskPath(parsed.localPath, home, root) === true : false;
        records.push({
          tool: "kopia",
          source: "kopia",
          via: "kopia repository.config",
          sameDisk,
          sameDiskReason: sameDisk ? "local filesystem repository on the same disk" : undefined,
          localPath: parsed.localPath,
        });
      }
    }
  }

  // Timeshift (/etc/timeshift/timeshift.json + /timeshift/snapshots directory names).
  const tsFile = join(root, "etc/timeshift/timeshift.json");
  if (lstat(tsFile)) {
    const text = read(tsFile);
    if (text === undefined) {
      unread.push({ id: "timeshift", detail: "/etc/timeshift/timeshift.json is unreadable" });
    } else {
      const cfg = parseTimeshiftConfig(text);
      if (!cfg) {
        unread.push({ id: "timeshift", detail: "/etc/timeshift/timeshift.json is invalid JSON" });
      } else if (cfg.btrfsMode || cfg.backupDeviceUuid || cfg.scheduled) {
        const snapDates: Date[] = [];
        for (const sDir of [join(root, "timeshift/snapshots"), join(root, "timeshift-btrfs/snapshots")]) {
          for (const e of list(sDir) ?? []) {
            const d = parseTimeshiftDirDate(e.name);
            if (d) snapDates.push(d);
          }
        }
        const latest = newestDate(snapDates);
        const rootUuid = cfg.backupDeviceUuid ? rootDeviceUuid(root) : undefined;
        const uuidMatch =
          cfg.backupDeviceUuid !== undefined && rootUuid !== undefined
            ? cfg.backupDeviceUuid.toLowerCase() === rootUuid.toLowerCase()
            : undefined;
        const sameDisk =
          cfg.btrfsMode ||
          uuidMatch === true ||
          (uuidMatch === undefined &&
            latest !== undefined &&
            isSameDiskPath(root === "/" ? "/timeshift/snapshots" : join(root, "timeshift/snapshots"), home, root) === true);
        records.push({
          tool: "timeshift",
          source: "timeshift",
          via: "/etc/timeshift/timeshift.json",
          lastSuccess: latest,
          proofSource: latest ? "Timeshift snapshot directory" : undefined,
          sameDisk,
          sameDiskReason: cfg.btrfsMode
            ? "BTRFS snapshots share the system disk"
            : sameDisk
              ? "Timeshift target is on the root disk"
              : undefined,
        });
      }
    }
  }

  // Snapper (/etc/snapper/configs/*).
  const snapperDir = join(root, "etc/snapper/configs");
  const snapperEntries = list(snapperDir);
  if (lstat(snapperDir) && !snapperEntries) {
    unread.push({ id: "snapper", detail: "/etc/snapper/configs is unreadable" });
  }
  for (const e of snapperEntries ?? []) {
    if (e.name.startsWith(".")) continue;
    const full = join(snapperDir, e.name);
    const text = read(full);
    if (text === undefined) {
      unread.push({ id: `snapper-${stableId(e.name)}`, detail: `/etc/snapper/configs/${e.name} is unreadable` });
      continue;
    }
    const cfg = parseSnapperConfig(text);
    const subvol = cfg.subvolume ?? "/";
    const snapRoot = root === "/" ? join(subvol, ".snapshots") : join(root, subvol, ".snapshots");
    let latest: Date | undefined;
    if (lstat(snapRoot)) {
      const snaps = list(snapRoot);
      if (!snaps) {
        unread.push({ id: `snapper-${stableId(e.name)}-snapshots`, detail: "snapper snapshot directory is unreadable" });
      } else {
        const dates: Date[] = [];
        for (const s of snaps) {
          if (!/^\d+$/.test(s.name)) continue;
          const info = read(join(snapRoot, s.name, "info.xml"));
          const dateTag = info ? /<date>([^<]+)<\/date>/i.exec(info)?.[1] : undefined;
          const parsed = parseIsoDate(dateTag) ?? safeMtime(join(snapRoot, s.name));
          if (parsed) dates.push(parsed);
        }
        latest = newestDate(dates);
      }
    }
    records.push({
      tool: "snapper",
      source: e.name,
      via: `/etc/snapper/configs/${e.name}`,
      lastSuccess: latest,
      proofSource: latest ? "snapper .snapshots" : undefined,
      sameDisk: true,
      sameDiskReason: "snapper snapshots live on the source volume",
    });
  }

  // Deja Dup (gsettings org.gnome.DejaDup; never reads cloud credentials).
  const gs = run("gsettings", ["list-schemas"], { ...env, LC_ALL: "C" }, { maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline, 2_000) });
  let settingsFailed = gs !== undefined && gs.code !== 0;
  if (gs?.code === 0 && gs.out.split("\n").includes("org.gnome.DejaDup")) {
    const get = (schema: string, key: string) => {
      const r = run("gsettings", ["get", schema, key], { ...env, LC_ALL: "C" }, { maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline, 1_500) });
      if (r?.code !== 0) settingsFailed = true;
      return r?.code === 0 ? r.out.trim() : undefined;
    };
    const lastBackupRaw = get("org.gnome.DejaDup", "last-backup");
    const backendRaw = get("org.gnome.DejaDup", "backend")?.replace(/^'|'$/g, "");
    const periodicRaw = get("org.gnome.DejaDup", "periodic");
    const lastBackup = parseIsoDate(lastBackupRaw);
    if (lastBackup || periodicRaw === "true" || (backendRaw && backendRaw !== "auto")) {
      let localPath: string | undefined;
      let sameDisk = false;
      if (backendRaw === "local") {
        const folderRaw = get("org.gnome.DejaDup.Local", "folder")?.replace(/^'|'$/g, "");
        localPath = sanitizeLocalPath(folderRaw);
        if (localPath) sameDisk = isSameDiskPath(localPath, home, root) === true;
      }
      records.push({
        tool: "deja-dup",
        source: "deja-dup",
        via: "Deja Dup (gsettings)",
        lastSuccess: lastBackup,
        proofSource: lastBackup ? "Deja Dup last-backup" : undefined,
        sameDisk,
        sameDiskReason: sameDisk ? "local folder on the same filesystem" : undefined,
        localPath,
      });
    }
  }

  if (settingsFailed) unread.push({ id: "deja-dup", detail: "gsettings could not fully read Deja Dup settings" });

  // Documented cache directories alone (if no config/job was already found for restic/borg/duplicity).
  const cacheDates = scanCaches(cacheBase, configHome, home, "linux");
  for (const [tool, info] of Object.entries(cacheDates) as [BackupTool, { date: Date; label: string }][]) {
    if (info && !records.some((r) => r.tool === tool || (tool === "borg" && r.tool === "borgmatic"))) {
      records.push({
        tool,
        source: tool,
        via: info.label,
        lastSuccess: info.date,
        proofSource: info.label,
      });
    }
  }

  return { records, unread };
}

function collectLinux(env: Env, home: string, root: string, deadline: number): BackupSnapshot {
  const configHome = xdgDir(env, "XDG_CONFIG_HOME", join(home, ".config"));
  const dataHome = xdgDir(env, "XDG_DATA_HOME", join(home, ".local/share"));
  const cacheBase = xdgDir(env, "XDG_CACHE_HOME", join(home, ".cache"));

  const sysUser = collectSystemdScope(
    "user",
    [join(configHome, "systemd/user"), join(root, "etc/systemd/user"), join(dataHome, "systemd/user"), join(root, "usr/lib/systemd/user")],
    env,
    home,
    root,
    deadline,
  );
  const sysSystem = collectSystemdScope(
    "system",
    [join(root, "etc/systemd/system"), join(root, "usr/local/lib/systemd/system"), join(root, "usr/lib/systemd/system"), join(root, "lib/systemd/system")],
    env,
    home,
    root,
    deadline,
  );
  const cron = collectCron(env, home, root, deadline);
  const cfgs = collectLinuxConfigs(env, home, root, deadline);

  return {
    platform: "linux",
    records: [...sysUser.records, ...sysSystem.records, ...cron.records, ...cfgs.records],
    unread: [...sysUser.unread, ...sysSystem.unread, ...cron.unread, ...cfgs.unread],
    cacheDates: scanCaches(cacheBase, configHome, home, "linux"),
  };
}

// --- macOS collector ---

export function parseLaunchctlList(out: string): Map<string, number> {
  const map = new Map<string, number>();
  for (const line of out.replace(/\r\n/g, "\n").split("\n")) {
    const m = /^(\S+)\s+(-?\d+)\s+(\S+)$/.exec(line.trim());
    if (!m) continue;
    map.set(m[3]!, Number(m[2]!));
  }
  return map;
}

export function parseMacTimeMachine(
  plist: unknown,
  latestBackupOut: string | undefined,
  destInfoOut: string | undefined,
  home: string,
  root: string,
): { record?: BackupRecord; unread?: UnreadSource } {
  const obj = asObject(plist);
  const destinations = Array.isArray(obj.Destinations) ? obj.Destinations.map(asObject) : [];
  const hasDest = destinations.length > 0 || (destInfoOut !== undefined && /Name\s*:/i.test(destInfoOut) && !/No destinations configured/i.test(destInfoOut));
  if (!hasDest) {
    if (plist === undefined && destInfoOut === undefined) {
      return { unread: { id: "time-machine", detail: "Time Machine state unreadable (no plist and tmutil unavailable)" } };
    }
    return {};
  }

  const dates: Date[] = [];
  if (latestBackupOut) {
    const d = parseTimeMachineDate(latestBackupOut);
    if (d) dates.push(d);
  }
  for (const dest of destinations) {
    const snapDates = Array.isArray(dest.SnapshotDates) ? dest.SnapshotDates : [];
    for (const s of snapDates) {
      const d = parseIsoDate(String(s));
      if (d) dates.push(d);
    }
  }
  const latest = newestDate(dates);
  // destinationinfo omits Mount Point when the configured disk is unplugged.
  const mounts = destInfoOut === undefined
    ? destinations.map((dest) => typeof dest.MountPoint === "string" ? dest.MountPoint : undefined)
    : Array.from(destInfoOut.matchAll(/^[ \t]*Mount Point[ \t]*:[ \t]*(.+)$/gim), (match) => match[1]);
  const sameDisk = mounts.some((path) => {
    const mount = sanitizeLocalPath(path);
    return mount ? isSameDiskPath(mount, home, root) === true : false;
  });
  const autoOff = obj.AutoBackup === false || obj.AutoBackup === 0;
  return {
    record: {
      tool: "time-machine",
      source: "time-machine",
      via: autoOff ? "Time Machine (automatic backups off)" : "Time Machine",
      lastSuccess: latest,
      proofSource: latest ? (latestBackupOut && parseTimeMachineDate(latestBackupOut) ? "tmutil latestbackup" : "com.apple.TimeMachine.plist SnapshotDates") : undefined,
      sameDisk,
      sameDiskReason: sameDisk ? "Time Machine destination is on the same disk" : undefined,
    },
  };
}

function collectMac(env: Env, home: string, root: string, deadline: number): BackupSnapshot {
  const records: BackupRecord[] = [];
  const unread: UnreadSource[] = [];
  const cEnv: Env = { ...env, LC_ALL: "C" };

  // Time Machine
  const tmPlist = readPlist(join(root, "Library/Preferences/com.apple.TimeMachine.plist"), cEnv, remaining(deadline));
  const destInfo = run("tmutil", ["destinationinfo"], cEnv, { extra: ["/usr/bin"], maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline) });
  const latestRes = run("tmutil", ["latestbackup"], cEnv, { extra: ["/usr/bin"], maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline) });
  const tm = parseMacTimeMachine(
    tmPlist,
    latestRes?.code === 0 ? latestRes.out : undefined,
    destInfo?.code === 0 ? destInfo.out : undefined,
    home,
    root,
  );
  if (tm.record) records.push(tm.record);
  if (tm.unread) unread.push(tm.unread);
  else if (destInfo?.code === null || latestRes?.code === null) unread.push({ id: "time-machine", detail: "Time Machine query timed out" });

  // launchd jobs (reuses K008 launchdEntry; never reads EnvironmentVariables).
  const launchStatus = run("launchctl", ["list"], cEnv, { extra: ["/bin"], maxBuffer: MAX_COMMAND_OUTPUT, timeout: remaining(deadline, 2_000) });
  const exitMap = launchStatus?.code === 0 ? parseLaunchctlList(launchStatus.out) : new Map<string, number>();
  const launchDirs: [string, string][] = [
    [join(home, "Library/LaunchAgents"), "launchd agent"],
    [join(root, "Library/LaunchAgents"), "launchd agent"],
    [join(root, "Library/LaunchDaemons"), "launchd daemon"],
  ];
  let unreadLaunchd = 0;
  let missingStatus = false;
  for (const [dir, kind] of launchDirs) {
    for (const e of list(dir) ?? []) {
      if (!e.name.endsWith(".plist")) continue;
      const full = join(dir, e.name);
      if (performance.now() >= deadline) {
        unreadLaunchd++;
        break;
      }
      const plist = readPlist(full, cEnv, remaining(deadline));
      if (plist === undefined) {
        unreadLaunchd++;
        continue;
      }
      const entry = launchdEntry(plist, full, kind);
      if (!entry) continue;
      const hit = detectFromCommand(entry.command);
      if (!hit) continue;
      const lastExit = exitMap.get(entry.name);
      if (lastExit === undefined) missingStatus = true;
      const failed = lastExit !== undefined && lastExit !== 0;
      const sameDisk = hit.localPath ? isSameDiskPath(hit.localPath, home, root) === true : false;
      records.push({
        tool: hit.tool,
        source: entry.name,
        via: kind,
        failed,
        failureDetail: failed ? `launchd exit ${lastExit}` : undefined,
        sameDisk,
        sameDiskReason: sameDisk ? "local repository on the same disk" : undefined,
        localPath: hit.localPath,
      });
    }
  }

  if (missingStatus) unread.push({ id: "launchctl", detail: "launchctl list did not report all backup jobs" });
  if (unreadLaunchd > 0) {
    unread.push({ id: "launchd", detail: `${unreadLaunchd} launchd plist file(s) could not be read` });
  }

  // Cron
  const cron = collectCron(cEnv, home, root, deadline);
  records.push(...cron.records);
  unread.push(...cron.unread);

  // Kopia / Borgmatic configs & caches on macOS
  const cacheBase = join(home, "Library/Caches");
  const configHome = xdgDir(env, "XDG_CONFIG_HOME", join(home, ".config"));
  const kopiaCfg = env.KOPIA_CONFIG_PATH && isAbsolute(env.KOPIA_CONFIG_PATH) ? env.KOPIA_CONFIG_PATH : join(home, "Library/Application Support/kopia/repository.config");
  if (lstat(kopiaCfg)) {
    const text = read(kopiaCfg);
    if (text === undefined) unread.push({ id: "kopia", detail: "kopia repository.config is unreadable" });
    else {
      const parsed = parseKopiaConfig(text);
      if (!parsed) unread.push({ id: "kopia", detail: "kopia repository.config is invalid JSON" });
      else {
        const sameDisk = parsed.localPath ? isSameDiskPath(parsed.localPath, home, root) === true : false;
        records.push({ tool: "kopia", source: "kopia", via: "kopia repository.config", sameDisk, localPath: parsed.localPath });
      }
    }
  }
  const cacheDates = scanCaches(cacheBase, configHome, home, "darwin");
  for (const [tool, info] of Object.entries(cacheDates) as [BackupTool, { date: Date; label: string }][]) {
    if (info && !records.some((r) => r.tool === tool)) {
      records.push({ tool, source: tool, via: info.label, lastSuccess: info.date, proofSource: info.label });
    }
  }

  return { platform: "darwin", records, unread, cacheDates };
}

// --- Windows collector (PowerShell read-only, no admin) ---

export interface WinBackupStatus {
  fileHistory?: {
    configured: boolean;
    enabled: boolean | null;
    targetPath: string | null;
    lastBackup: string | null;
    lastFailed: boolean | null;
    unread: boolean | null;
  } | null;
  windowsBackup?: {
    configured: boolean;
    targetDrive: string | null;
    lastBackup: string | null;
    lastFailed: boolean | null;
    unread: boolean | null;
  } | null;
  tasks?: { name: string; command: string; lastRunTime: string | null; lastTaskResult: number | null }[] | null;
  systemDrive?: string | null;
  kopiaConfig?: string | null;
  resticCacheDates?: string[] | null;
  lost?: Record<string, number> | null;
}

export const WIN_SCRIPT = `$o = [ordered]@{ fileHistory = $null; windowsBackup = $null; tasks = $null; systemDrive = $env:SystemDrive; kopiaConfig = $null; resticCacheDates = $null; lost = [ordered]@{} }
function miss($k) { $o.lost[$k] = 1 + [int]$o.lost[$k] }
try {
  $fhDir = Join-Path $env:LOCALAPPDATA 'Microsoft\\Windows\\FileHistory\\Configuration'
  $cfg = Join-Path $fhDir 'Config1.xml'
  if (Test-Path -LiteralPath $cfg) {
    $fh = [ordered]@{ configured = $true; enabled = $null; targetPath = $null; lastBackup = $null; lastFailed = $false; unread = $false }
    try {
      [xml]$x = Get-Content -LiteralPath $cfg -Raw
      $fh.enabled = ($x.DataProtectionUserConfig.TargetConfig.TargetStatus -eq '1') -or ($null -ne $x.SelectSingleNode('//Enabled[text()="true" or text()="1"]'))
      $tp = $x.SelectSingleNode('//TargetPath')
      if ($tp -and $tp.InnerText) { $fh.targetPath = [string]$tp.InnerText }
    } catch { $fh.unread = $true }
    $cat = Join-Path $fhDir 'Catalog1.edb'
    try { if (Test-Path -LiteralPath $cat) { $fh.lastBackup = (Get-Item -LiteralPath $cat).LastWriteTimeUtc.ToString('o') } } catch { $fh.unread = $true; miss 'file-history' }
    try {
      $ev = Get-WinEvent -LogName 'Microsoft-Windows-FileHistory-Engine/BackupLog' -MaxEvents 10 -ErrorAction Stop
      $ok = $ev | Where-Object { $_.Id -eq 102 -or $_.Id -eq 101 } | Select-Object -First 1
      $bad = $ev | Where-Object { $_.Id -ge 200 -and $_.Id -le 205 } | Select-Object -First 1
      if ($ok) { $fh.lastBackup = $ok.TimeCreated.ToUniversalTime().ToString('o') }
      if ($bad -and (-not $ok -or $bad.TimeCreated -gt $ok.TimeCreated)) { $fh.lastFailed = $true }
    } catch { miss 'file-history-events' }
    $o.fileHistory = $fh
  } else {
    $o.fileHistory = [ordered]@{ configured = $false; enabled = $null; targetPath = $null; lastBackup = $null; lastFailed = $null; unread = $false }
  }
} catch {}
try {
  $wbKey = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsBackup\\ScheduleParams'
  if (Test-Path -LiteralPath $wbKey) {
    $wb = [ordered]@{ configured = $true; targetDrive = $null; lastBackup = $null; lastFailed = $false; unread = $false }
    try {
      $p = Get-ItemProperty -LiteralPath $wbKey -ErrorAction Stop
      if ($p.Target) { $wb.targetDrive = [string]$p.Target }
    } catch { $wb.unread = $true }
    try {
      $ev = Get-WinEvent -LogName 'Microsoft-Windows-Backup' -MaxEvents 10 -ErrorAction Stop
      $ok = $ev | Where-Object { $_.Id -eq 4 -or $_.Id -eq 14 } | Select-Object -First 1
      $bad = $ev | Where-Object { $_.Id -in 5, 9, 19, 49 } | Select-Object -First 1
      if ($ok) { $wb.lastBackup = $ok.TimeCreated.ToUniversalTime().ToString('o') }
      if ($bad -and (-not $ok -or $bad.TimeCreated -gt $ok.TimeCreated)) { $wb.lastFailed = $true }
    } catch { $wb.unread = $true }
    $o.windowsBackup = $wb
  } else {
    $o.windowsBackup = [ordered]@{ configured = $false; targetDrive = $null; lastBackup = $null; lastFailed = $null; unread = $false }
  }
} catch {}
try {
  $o.tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.Triggers } | ForEach-Object {
    try {
      $t = $_
      $info = $null
      try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { miss 'task-info' }
      $cmd = @($t.Actions | ForEach-Object { try { if ($_.Execute) { ('"' + ([string]$_.Execute).Trim('"') + '" ' + $_.Arguments).Trim() } } catch { miss 'task-actions' } }) -join '; '
      $lastRun = try { if ($info -and $info.LastRunTime) { ([datetime]$info.LastRunTime).ToUniversalTime().ToString('o') } else { $null } } catch { miss 'task-times'; $null }
      $lastRes = try { if ($info -and $null -ne $info.LastTaskResult) { [long]$info.LastTaskResult } else { $null } } catch { miss 'task-results'; $null }
      [ordered]@{ name = [string]$t.TaskPath + [string]$t.TaskName; command = $cmd; lastRunTime = $lastRun; lastTaskResult = $lastRes }
    } catch { miss 'tasks' }
  })
} catch {}
try {
  $kp = Join-Path $env:APPDATA 'kopia\\repository.config'
  if (Test-Path -LiteralPath $kp) { $o.kopiaConfig = [IO.File]::ReadAllText($kp) }
} catch { miss 'kopia' }
try {
  $rc = Join-Path $env:LOCALAPPDATA 'restic'
  if (Test-Path -LiteralPath $rc) {
    $o.resticCacheDates = @(Get-ChildItem -LiteralPath $rc -Directory | ForEach-Object {
      try {
        $sn = Join-Path $_.FullName 'snapshots'
        if (Test-Path -LiteralPath $sn) { Get-ChildItem -LiteralPath $sn -File -Recurse -Depth 2 | Where-Object { $_.Name -cmatch '^[0-9a-f]{64}$' } | ForEach-Object { $_.LastWriteTimeUtc.ToString('o') } }
      } catch { miss 'restic-cache' }
    })
  }
} catch { miss 'restic-cache' }
$o | ConvertTo-Json -Depth 4 -Compress`;

const sameWinDrive = (path: string | undefined | null, sysDrive: string | undefined | null) => {
  if (!path || !sysDrive) return false;
  const pDrive = /^([A-Za-z]:)/.exec(path.trim())?.[1]?.toUpperCase();
  const sDrive = /^([A-Za-z]:)/.exec(sysDrive.trim())?.[1]?.toUpperCase();
  return Boolean(pDrive && sDrive && pDrive === sDrive);
};

export function parseWinBackups(status: WinBackupStatus): BackupSnapshot {
  const records: BackupRecord[] = [];
  const unread: UnreadSource[] = [];
  const cacheDates: Partial<Record<BackupTool, { date: Date; label: string }>> = {};
  const sysDrive = status.systemDrive ?? "C:";

  if (status.fileHistory === undefined || status.fileHistory === null) {
    unread.push({ id: "file-history", detail: "File History status was not reported" });
  } else if (status.fileHistory.configured) {
    const fh = status.fileHistory;
    if (fh.unread) unread.push({ id: "file-history", detail: "File History configuration could not be fully read" });
    const safePath = sanitizeLocalPath(fh.targetPath ?? undefined);
    const sameDisk = sameWinDrive(safePath ?? fh.targetPath, sysDrive);
    const lastSuccess = parseIsoDate(fh.lastBackup);
    records.push({
      tool: "file-history",
      source: "file-history",
      via: fh.enabled === false ? "File History (disabled)" : "File History",
      lastSuccess,
      proofSource: lastSuccess ? "File History catalog/event log" : undefined,
      failed: fh.lastFailed === true,
      failureDetail: fh.lastFailed ? "File History engine reported a failure event" : undefined,
      sameDisk,
      sameDiskReason: sameDisk ? `target is on system drive ${sysDrive}` : undefined,
      localPath: safePath,
    });
  }

  if (status.windowsBackup === undefined || status.windowsBackup === null) {
    unread.push({ id: "windows-backup", detail: "Windows Backup status was not reported" });
  } else if (status.windowsBackup.configured) {
    const wb = status.windowsBackup;
    if (wb.unread) unread.push({ id: "windows-backup", detail: "Windows Backup event log or schedule params are unreadable without admin rights" });
    const safePath = sanitizeLocalPath(wb.targetDrive ?? undefined);
    const sameDisk = sameWinDrive(wb.targetDrive, sysDrive);
    const lastSuccess = parseIsoDate(wb.lastBackup);
    records.push({
      tool: "windows-backup",
      source: "windows-backup",
      via: "Windows Backup",
      lastSuccess,
      proofSource: lastSuccess ? "Windows Backup event log" : undefined,
      failed: wb.lastFailed === true,
      failureDetail: wb.lastFailed ? "Windows Backup event log reported a failure" : undefined,
      sameDisk,
      sameDiskReason: sameDisk ? `target is on system drive ${sysDrive}` : undefined,
      localPath: safePath,
    });
  }

  if (status.tasks === null || status.tasks === undefined) {
    unread.push({ id: "tasks", detail: "Windows scheduled tasks could not be listed" });
  } else {
    for (const t of listOf<NonNullable<WinBackupStatus["tasks"]>[number]>(status.tasks) ?? []) {
      // Backslashes in Task Scheduler paths are separators, not shell escapes.
      const hit = detectFromCommand(t.command.replaceAll("\\", "\\\\"));
      if (!hit) continue;
      const code = t.lastTaskResult;
      if (code == null && !unread.some((u) => u.id === "tasks")) {
        unread.push({ id: "tasks", detail: "Windows backup task status could not be read" });
      }
      // SCHED_S_TASK_READY, SCHED_S_TASK_RUNNING and SCHED_S_TASK_QUEUED.
      const pending = code === 0x00041300 || code === 0x00041301 || code === 0x00041325;
      const neverRun = code === 0x00041303 || code === null || code === undefined;
      const failed = !pending && !neverRun && code !== 0;
      const lastSuccess = code === 0 ? parseIsoDate(t.lastRunTime) : undefined;
      const sameDisk = hit.localPath ? sameWinDrive(hit.localPath, sysDrive) : false;
      records.push({
        tool: hit.tool,
        source: t.name,
        via: "Windows scheduled task",
        lastSuccess,
        proofSource: lastSuccess ? "Task Scheduler LastRunTime" : undefined,
        failed,
        failureDetail: failed ? `LastTaskResult=0x${(code >>> 0).toString(16)}` : undefined,
        sameDisk,
        sameDiskReason: sameDisk ? `local repository is on system drive ${sysDrive}` : undefined,
        localPath: hit.localPath,
      });
    }
  }

  if (status.kopiaConfig) {
    const parsed = parseKopiaConfig(status.kopiaConfig);
    if (!parsed) unread.push({ id: "kopia", detail: "kopia repository.config is invalid JSON" });
    else {
      const sameDisk = parsed.localPath ? sameWinDrive(parsed.localPath, sysDrive) : false;
      records.push({
        tool: "kopia",
        source: "kopia",
        via: "kopia repository.config",
        sameDisk,
        sameDiskReason: sameDisk ? `local filesystem repository is on system drive ${sysDrive}` : undefined,
        localPath: parsed.localPath,
      });
    }
  }

  const resticDates = (listOf<string>(status.resticCacheDates) ?? []).map(parseIsoDate);
  const resticLatest = newestDate(resticDates);
  if (resticLatest) {
    cacheDates.restic = { date: resticLatest, label: "restic cache" };
    if (!records.some((r) => r.tool === "restic")) {
      records.push({ tool: "restic", source: "restic", via: "restic cache", lastSuccess: resticLatest, proofSource: "restic cache" });
    }
  }

  for (const [area, count] of lostCounts(status.lost)) {
    unread.push({ id: `lost-${area}`, detail: `${area} (${count} item(s) could not be read)` });
  }

  return { platform: "win32", records, unread, cacheDates };
}

// --- Entry point ---

export function check(
  target: string = homedir(),
  params: Params = DEFAULTS,
  env: Env = process.env,
  platform: string = process.platform,
  root = "/",
  now = new Date(),
): Outcome {
  validateParams(params);
  const deadline = performance.now() + 2_700;
  let snapshot: BackupSnapshot;
  if (platform === "linux") snapshot = collectLinux(env, target, root, deadline);
  else if (platform === "darwin") snapshot = collectMac(env, target, root, deadline);
  else if (platform === "win32") {
    // Not the budget above: when every kata starts its own PowerShell, a real PC takes over 3 s to answer.
    const raw = powershell(WIN_SCRIPT, env, { sensitive: true, timeout: 20_000 });
    if (raw === undefined) return { skip: NO_POWERSHELL };
    snapshot = parseWinBackups(asObject(raw) as unknown as WinBackupStatus);
  } else {
    return { skip: "neither Linux, macOS nor Windows: nothing to check on this system" };
  }
  return analyzeBackups(snapshot, params, now);
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

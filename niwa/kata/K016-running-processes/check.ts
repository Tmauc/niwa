// K016 running-processes. Defensive, read-only audit of currently running processes without root:
// cryptocurrency miners (pool URLs, algorithms, known names), binaries running from temporary,
// world-writable or hidden folders or deleted while running (Linux), system-name masquerading, and
// a count of every process that could not be read. Linux via /proc, macOS via ps, Windows via CIM.
import { closeSync, constants, lstatSync, openSync, readdirSync, readlinkSync, readSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { type Env, NO_POWERSHELL, type Outcome, main, powershell, run } from "../../src/kit";
import {
  MAX_PROCS,
  type ProcessInfo,
  type ProcessSnapshot,
  analyzeProcesses,
  parseLinuxProcEntry,
  parseMacPs,
  parseWinProcesses,
} from "./detect";

const isPermErr = (error: unknown): boolean => {
  const code = (error as NodeJS.ErrnoException)?.code;
  return code === "EACCES" || code === "EPERM";
};

function readSmall(file: string, max: number): { ok: true; text: string } | { ok: false; perm: boolean } {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (error) {
    return { ok: false, perm: isPermErr(error) };
  }
  try {
    const buf = Buffer.allocUnsafe(Math.min(4096, max));
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < max) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, max - total), null);
      if (n === 0) break;
      chunks.push(Buffer.from(buf.subarray(0, n)));
      total += n;
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch (error) {
    return { ok: false, perm: isPermErr(error) };
  } finally {
    closeSync(fd);
  }
}

/** Collects running processes on Linux directly from `/proc` (no subprocess, no root). */
export function collectLinux(procRoot = "/proc", home = homedir(), currentUid = process.getuid?.()): ProcessSnapshot {
  let entries: string[];
  try {
    entries = readdirSync(procRoot).filter((e) => /^\d+$/.test(e));
  } catch (error) {
    throw new Error(`cannot read ${procRoot}: ${(error as Error).message}`);
  }
  const truncated = Math.max(0, entries.length - MAX_PROCS);
  const kept = entries.slice(0, MAX_PROCS);
  const processes: ProcessInfo[] = [];
  let unreadTotal = 0;
  const wwFileCache = new Map<string, boolean>();
  const wwDirCache = new Map<string, boolean>();

  const isFileWorldWritable = (exe: string): boolean => {
    const cached = wwFileCache.get(exe);
    if (cached !== undefined) return cached;
    let ww = false;
    try {
      ww = (lstatSync(exe).mode & 0o002) !== 0;
    } catch {
      ww = false;
    }
    wwFileCache.set(exe, ww);
    return ww;
  };

  const isDirWorldWritableNoSticky = (dir: string): boolean => {
    const cached = wwDirCache.get(dir);
    if (cached !== undefined) return cached;
    let ww = false;
    try {
      const m = lstatSync(dir).mode;
      ww = (m & 0o002) !== 0 && (m & 0o1000) === 0;
    } catch {
      ww = false;
    }
    wwDirCache.set(dir, ww);
    return ww;
  };

  for (const pidStr of kept) {
    const pid = Number(pidStr);
    const dir = join(procRoot, pidStr);
    const statRes = readSmall(join(dir, "stat"), 4096);
    if (!statRes.ok) {
      if (statRes.perm) unreadTotal++;
      continue;
    }
    const commRes = readSmall(join(dir, "comm"), 256);
    const statusRes = readSmall(join(dir, "status"), 4096);
    const cmdRes = readSmall(join(dir, "cmdline"), 16_384 + 1);
    const cmdlineTruncated = cmdRes.ok && Buffer.byteLength(cmdRes.text) > 16_384;
    const cmdline = cmdRes.ok ? cmdRes.text : undefined;

    let exe: string | undefined;
    let exeUnreadable = false;
    try {
      exe = readlinkSync(join(dir, "exe"));
    } catch (error) {
      if (isPermErr(error)) exeUnreadable = true;
    }

    let worldWritable: boolean | undefined;
    let dirWorldWritable: boolean | undefined;
    if (exe && exe.startsWith("/") && !exe.endsWith(" (deleted)") && !exe.startsWith("/memfd:")) {
      worldWritable = isFileWorldWritable(exe);
      dirWorldWritable = isDirWorldWritableNoSticky(dirname(exe));
    }

    const info = parseLinuxProcEntry({
      pid,
      comm: commRes.ok ? commRes.text : undefined,
      stat: statRes.text,
      status: statusRes.ok ? statusRes.text : undefined,
      exe,
      exeUnreadable,
      cmdlineRaw: cmdlineTruncated && cmdline ? cmdline.slice(0, cmdline.lastIndexOf("\0") + 1) : cmdline,
      cmdlineUnreadable: !cmdRes.ok && cmdRes.perm,
      worldWritable,
      dirWorldWritable,
    });
    if (info) processes.push({ ...info, cmdlineTruncated });
    else unreadTotal++;
  }

  return { platform: "linux", home, currentUid, processes, unreadTotal, truncated };
}

/** Collects running processes on macOS via two read-only `ps` calls (comm and args kept unambiguous). */
function collectMac(env: Env, home: string): ProcessSnapshot {
  const cEnv: Env = { ...env, LC_ALL: "C" };
  const commRes = run("ps", ["-axo", "pid=,ppid=,uid=,stat=,comm="], cEnv, { timeout: 5_000, maxBuffer: 4 * 1024 * 1024 });
  if (!commRes) throw new Error("ps not found: cannot inspect running processes");
  if (commRes.code !== 0) throw new Error(`ps failed${commRes.code === null ? " (timed out)" : ` (exit ${commRes.code})`}`);
  const argsRes = run("ps", ["-axo", "pid=,args="], cEnv, { timeout: 5_000, maxBuffer: 8 * 1024 * 1024 });
  const parsed = parseMacPs(commRes.out, argsRes?.code === 0 ? argsRes.out : undefined);
  const truncated = Math.max(0, parsed.processes.length - MAX_PROCS);
  return {
    platform: "darwin",
    home,
    currentUid: process.getuid?.(),
    processes: parsed.processes.slice(0, MAX_PROCS),
    unreadTotal: parsed.unread,
    truncated,
  };
}

/** Read-only Windows PowerShell CIM query, without administrator rights. */
export const WIN_SCRIPT = `$o = [ordered]@{ processes = $null; lost = [ordered]@{} }
function miss($k) { $o.lost[$k] = 1 + [int]$o.lost[$k] }
$o.processes = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ForEach-Object { try { if ($null -eq $_.ProcessId) { miss 'processes'; return }; [ordered]@{ pid = [long]$_.ProcessId; ppid = [long]$_.ParentProcessId; name = [string]$_.Name; exe = [string]$_.ExecutablePath; cmd = [string]$_.CommandLine } } catch { miss 'processes' } })
$o | ConvertTo-Json -Depth 4 -Compress`;

function collectWindows(env: Env, home: string): ProcessSnapshot | undefined {
  const raw = powershell(WIN_SCRIPT, env, { sensitive: true });
  if (raw === undefined) return undefined;
  const parsed = parseWinProcesses(raw);
  const truncated = Math.max(0, parsed.processes.length - MAX_PROCS);
  return {
    platform: "win32",
    home,
    processes: parsed.processes.slice(0, MAX_PROCS),
    unreadTotal: parsed.unread,
    truncated,
  };
}

export function check(home: string = homedir(), env: Env = process.env, platform: string = process.platform, procRoot = "/proc"): Outcome {
  let snapshot: ProcessSnapshot | undefined;
  if (platform === "linux") snapshot = collectLinux(procRoot, home);
  else if (platform === "darwin") snapshot = collectMac(env, home);
  else if (platform === "win32") {
    snapshot = collectWindows(env, home);
    if (!snapshot) return { skip: NO_POWERSHELL };
  } else {
    return { skip: "neither Linux, macOS nor Windows: nothing to check on this system" };
  }
  return analyzeProcesses(snapshot);
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

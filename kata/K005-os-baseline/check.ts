// K005 os-baseline. macOS: FileVault, System Integrity Protection, Gatekeeper and the application
// firewall are on. Any OS with lsof: no TCP port of the user's processes listens on every interface.
// Native commands only, read-only, no root: lsof lists the processes of the user running niwa. None of
// them reads a configuration that could make it run something (fdesetup, csrutil, spctl and
// socketfilterfw only report a state; lsof reads the kernel tables). Off macOS, the four macOS
// checks do not apply (not a skip: the contract has no partial skip), see KATA.md.
// Windows: one Windows PowerShell call (-NoProfile: no user script runs) reads BitLocker, Defender,
// the firewall profiles and the TCP listeners, without administrator rights, and changes nothing.
import { kataParams } from "../../src/catalog";
import { join } from "node:path";
import { type Env, type Outcome, envVar, finding, main, run } from "../../src/kit";
import type { Finding } from "../../src/run";

export interface Params {
  allowedListeners: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const FIREWALL_DIR = "/usr/libexec/ApplicationFirewall";

/** [rule, command, args, expected output, severity, message]: a missing command or another output is a finding. */
const MAC: [string, string, string[], RegExp, "high" | "medium", string][] = [
  ["FILEVAULT", "fdesetup", ["status"], /FileVault is On/, "high",
    "FileVault is not on: the disk can be read without a password if the machine is lost or stolen. System Settings > Privacy & Security > FileVault > Turn On (or sudo fdesetup enable)."],
  ["SIP", "csrutil", ["status"], /status: enabled/, "high",
    "System Integrity Protection is not active: a root process can modify the system. Re-enable it from recovery mode: csrutil enable, then restart."],
  ["GATEKEEPER", "spctl", ["--status"], /assessments enabled/, "high",
    "Gatekeeper is off: an unsigned or unnotarized application launches without warning. sudo spctl --global-enable (or --master-enable depending on the macOS version)."],
  ["FIREWALL", "socketfilterfw", ["--getglobalstate"], /enabled|State = [12]/, "medium",
    "the application firewall is off: every listening service is reachable from the local network. System Settings > Network > Firewall, or sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on."],
];

function macos(env: Env): Finding[] {
  return MAC.flatMap(([rule, cmd, args, ok, severity, message]) => {
    const r = run(cmd, args, env, { extra: [FIREWALL_DIR] });
    return r && ok.test(r.out) ? [] : [finding(rule, severity, r ? message : `${cmd} not found: unknown state. ${message}`)];
  });
}

/** TCP listeners on every interface (*, 0.0.0.0, [::]) from `lsof -F cn`, as [command, port]. */
export function openListeners(lsofOutput: string): [string, string][] {
  const out: [string, string][] = [];
  let command = "";
  for (const line of lsofOutput.split("\n")) {
    if (line.startsWith("c")) command = line.slice(1).replaceAll("\\x20", " ");
    const any = /^n(?:\*|0\.0\.0\.0|\[::\]):(\d+)$/.exec(line);
    if (any) out.push([command, any[1]!]);
  }
  return [...new Map(out.map((l) => [l.join(":"), l])).values()];
}

function listeners(params: Params, env: Env): Finding[] | undefined {
  const r = run("lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], env);
  if (!r) return undefined;
  return openListeners(r.out).filter(allowed(params)).map(openPort);
}

/** TCP listeners and processes as Windows reports them (Get-NetTCPConnection, Get-Process). */
export interface WinListener {
  address: string;
  port: number;
  process: string;
}

/** What the Windows PowerShell script prints; null where a cmdlet failed (unknown state). */
export interface WinStatus {
  bitlocker: number | null;
  defender: { mode: string; av: boolean; rtp: boolean } | null;
  firewall: { name: string; enabled: string }[] | null;
  listeners: WinListener[] | null;
}

/**
 * Read-only: Shell.Application gives the BitLocker state of the system drive without administrator
 * rights (manage-bde needs them); Get-MpComputerStatus, Get-NetFirewallProfile, Get-NetTCPConnection
 * and Get-Process only report. Each part fails alone (null), JSON on stdout, UTF-8.
 */
export const WIN_SCRIPT = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$o = [ordered]@{ bitlocker = $null; defender = $null; firewall = $null; listeners = $null }
try { $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\\').Self.ExtendedProperty('System.Volume.BitLockerProtection'); if ($null -ne $v) { $o.bitlocker = [int]$v } } catch {}
try { $s = Get-MpComputerStatus; $o.defender = [ordered]@{ mode = [string]$s.AMRunningMode; av = [bool]$s.AntivirusEnabled; rtp = [bool]$s.RealTimeProtectionEnabled } } catch {}
try { $o.firewall = @(Get-NetFirewallProfile | ForEach-Object { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } }) } catch {}
try { $o.listeners = @(Get-NetTCPConnection -State Listen | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; process = if ($p) { [string]$p.ProcessName } else { '' } } }) } catch {}
$o | ConvertTo-Json -Depth 4 -Compress`;

/** System.Volume.BitLockerProtection of the system drive: 1 (on) and 6 (on, locked) protect it. */
const BITLOCKER_ON = [1, 6];
const BITLOCKER_STATES: Record<number, string> = { 0: "not encryptable", 2: "off", 3: "encryption in progress", 4: "decryption in progress", 5: "suspended", 8: "waiting for activation (encrypted with a clear key: not protected)" };
const BITLOCKER_FIX = "Settings > Privacy & security > Device encryption (or Control Panel > BitLocker Drive Encryption) > turn on, then back up the recovery key.";

/** Listeners on every interface (0.0.0.0, ::), as [process, port], each pair once. */
export function openWinListeners(listeners: WinListener[]): [string, string][] {
  const out = listeners.filter((l) => l.address === "0.0.0.0" || l.address === "::").map((l): [string, string] => [l.process || "unknown process", String(l.port)]);
  return [...new Map(out.map((l) => [l.join(":"), l])).values()];
}

/** Findings from the Windows status; a part Windows did not report is a finding (unknown state), never a pass. */
export function windowsFindings(status: WinStatus): Finding[] {
  const out: Finding[] = [];
  const b = status.bitlocker;
  if (b === null) out.push(finding("BITLOCKER", "high", `BitLocker state of the system drive unknown (not reported to this account). ${BITLOCKER_FIX}`));
  else if (!BITLOCKER_ON.includes(b))
    out.push(finding("BITLOCKER", "high", `BitLocker does not protect the system drive (state ${b}: ${BITLOCKER_STATES[b] ?? "unknown"}): the disk can be read without a password if the machine is lost or stolen. ${BITLOCKER_FIX}`));
  const d = status.defender;
  if (d === null) out.push(finding("DEFENDER", "medium", "Microsoft Defender state unknown (Get-MpComputerStatus failed): if another antivirus is installed, check it is on; otherwise Windows Security > Virus & threat protection > turn real-time protection on."));
  // Passive or EDR-only mode: another antivirus is in charge, Defender's own switches do not count.
  else if (d.mode === "Normal" && !(d.av && d.rtp))
    out.push(finding("DEFENDER", "high", "Microsoft Defender real-time protection is off: a downloaded file runs unscanned. Windows Security > Virus & threat protection > Manage settings > Real-time protection on."));
  if (status.firewall === null) out.push(finding("FIREWALL", "medium", "Windows firewall state unknown (Get-NetFirewallProfile failed). Windows Security > Firewall & network protection: every profile on."));
  else
    for (const p of status.firewall.filter((p) => p.enabled !== "True"))
      out.push(finding("FIREWALL", "medium", `the Windows firewall is off for the ${p.name} profile: every listening service is reachable on such networks. Windows Security > Firewall & network protection > ${p.name} network > on.`, undefined, p.name));
  return out;
}

/** Parses the Windows script output; anything else is an error (never a silent pass). */
export function parseWinStatus(stdout: string): WinStatus {
  const raw = JSON.parse(stdout) as Partial<WinStatus>;
  const listOf = <T>(v: unknown): T[] | null => (v === null || v === undefined ? null : Array.isArray(v) ? v : [v as T]);
  return {
    bitlocker: typeof raw.bitlocker === "number" ? raw.bitlocker : null,
    defender: raw.defender && typeof raw.defender === "object" ? raw.defender : null,
    firewall: listOf(raw.firewall),
    listeners: listOf(raw.listeners),
  };
}

/** Whether an allowedListeners entry covers a listener: `process`, `process:port` or `process:first-last`. */
export function allows(entry: string, cmd: string, port: string): boolean {
  if (entry === cmd || entry === `${cmd}:${port}`) return true;
  const range = /^(.*):(\d+)-(\d+)$/.exec(entry);
  return range !== null && range[1] === cmd && Number(range[2]) <= Number(port) && Number(port) <= Number(range[3]);
}

const allowed = (params: Params) => ([cmd, port]: [string, string]) => !params.allowedListeners.some((e) => allows(e, cmd, port));
const openPort = ([cmd, port]: [string, string]) =>
  finding("OPEN-PORT", "medium",
    `"${cmd}" listens on TCP port ${port} on all interfaces: reachable from the local network (cafe, coworking). Run it on 127.0.0.1 (--host option or HOST=127.0.0.1 depending on the tool) or stop it; if it must be reachable, add "${cmd}:${port}" to allowedListeners (kata.K005).`,
    undefined, `${cmd}:${port}`);

function windows(params: Params, env: Env): Outcome {
  const root = envVar(env, "SystemRoot") ?? "C:\\Windows";
  const encoded = Buffer.from(WIN_SCRIPT, "utf16le").toString("base64");
  const r = run("powershell", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded], env, { extra: [join(root, "System32", "WindowsPowerShell", "v1.0")], timeout: 60_000 });
  if (!r) return { skip: "Windows PowerShell not found: nothing to check on this system" };
  if (r.code !== 0) throw new Error(`Windows PowerShell failed${r.code === null ? " (timed out)" : ` (exit ${r.code})`}`);
  let status: WinStatus;
  try {
    status = parseWinStatus(r.out);
  } catch {
    throw new Error("Windows PowerShell: unreadable output (JSON expected)");
  }
  const ports = status.listeners === null ? [finding("OPEN-PORT", "medium", "listening ports unknown (Get-NetTCPConnection failed): check them with netstat -ano | findstr LISTENING.")] : openWinListeners(status.listeners).filter(allowed(params)).map(openPort);
  return [...windowsFindings(status), ...ports];
}

export function check(params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform): Outcome {
  if (!params.allowedListeners.every((l) => typeof l === "string")) throw new Error("allowedListeners: list of strings expected");
  if (platform === "win32") return windows(params, env);
  const mac = platform === "darwin" ? macos(env) : [];
  const ports = listeners(params, env);
  if (platform !== "darwin" && !ports) return { skip: "neither macOS nor lsof: nothing to check on this system" };
  return [...mac, ...(ports ?? [])];
}

if (import.meta.main) main(() => check());

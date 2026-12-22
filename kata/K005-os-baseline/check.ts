// K005 os-baseline. macOS: FileVault, System Integrity Protection, Gatekeeper and the application
// firewall are on. Linux: disk encryption on physical machines (LUKS/dm-crypt), MAC (AppArmor or
// SELinux), host firewall (UFW, firewalld, nftables, iptables), SSH server hardening when sshd is
// active, and open TCP listeners via `ss` (falling back to `lsof`). Windows: one Windows PowerShell
// call (-NoProfile: no user script runs) reads BitLocker, Defender, the firewall profiles and the
// TCP listeners, without administrator rights, and changes nothing. Elsewhere: TCP listeners via
// `lsof`. Native commands and files only, read-only, no root.
import { dirname, join, basename } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, envVar, finding, list, main, read, run } from "../../src/kit";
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

function listeners(params: Params, env: Env, extra: string[] = []): Finding[] | undefined {
  const r = run("lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], env, { extra });
  if (!r || r.code !== 0) return undefined;
  return openListeners(r.out).filter(allowed(params)).map(openPort);
}

/** TCP listeners on every interface (*, 0.0.0.0, [::], ::) from `ss -H -tlnp`, as [command, port]. */
export function openSsListeners(ssOutput: string): [string, string][] {
  const out: [string, string][] = [];
  for (const line of ssOutput.split("\n")) {
    const m = /^(?:tcp\s+)?LISTEN\s+\d+\s+\d+\s+(\S+)\s+\S+(?:\s+(.*))?$/.exec(line.trim());
    if (!m) continue;
    const any = /^(?:\*|0\.0\.0\.0|\[::\]|::):(\d+)$/.exec(m[1]!);
    if (!any) continue;
    const port = any[1]!;
    const procs = [...(m[2] ?? "").matchAll(/\("([^"]+)",pid=\d+/g)].map((p) => p[1]!);
    if (procs.length === 0) out.push(["unknown process", port]);
    else for (const proc of procs) out.push([proc, port]);
  }
  return [...new Map(out.map((l) => [l.join(":"), l])).values()];
}

interface LsblkNode {
  type?: string | null;
  fstype?: string | null;
  mountpoint?: string | null;
  mountpoints?: (string | null)[] | null;
  children?: LsblkNode[];
}

/** Whether `/` sits on an encrypted block device (LUKS/dm-crypt/ZFS) in `lsblk -J` output; undefined if `/` is not found. */
export function isRootEncrypted(lsblkJson: string): boolean | undefined {
  let parsed: { blockdevices?: unknown };
  try {
    parsed = JSON.parse(lsblkJson) as { blockdevices?: unknown };
  } catch {
    return undefined;
  }
  if (!Array.isArray(parsed.blockdevices)) return undefined;
  const walk = (nodes: LsblkNode[], enc: boolean): boolean | undefined => {
    for (const node of nodes) {
      const nextEnc = enc || node.type === "crypt" || node.fstype === "crypto_LUKS" || node.fstype === "zfs_member";
      const mountedRoot = node.mountpoint === "/" || (Array.isArray(node.mountpoints) && node.mountpoints.includes("/"));
      if (mountedRoot) return nextEnc;
      if (Array.isArray(node.children)) {
        const found = walk(node.children, nextEnc);
        if (found !== undefined) return found;
      }
    }
    return undefined;
  };
  return walk(parsed.blockdevices as LsblkNode[], false);
}

/** Simple wildcard match (* and ?) for OpenSSH Include globs. */
const globMatch = (pattern: string, name: string) =>
  new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*").replaceAll("?", ".")}$`).test(name);

/**
 * Effective global directives of `/etc/ssh/sshd_config` (following `Include` in lexical order,
 * stopping at the first `Match` block; first value wins, as in OpenSSH). Undefined if unreadable.
 */
export function parseSshdConfig(root = "/"): Record<string, string> | undefined {
  const sshDir = join(root, "etc", "ssh");
  const mainFile = join(sshDir, "sshd_config");
  if (read(mainFile) === undefined) return undefined;
  const out: Record<string, string> = {};
  const visited = new Set<string>();
  const parseFile = (file: string): void => {
    if (visited.has(file)) return;
    visited.add(file);
    const text = read(file);
    if (text === undefined) return;
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const m = /^([A-Za-z]+)(?:\s*=\s*|\s+)(.+)$/.exec(trimmed);
      if (!m) continue;
      const key = m[1]!.toLowerCase();
      if (key === "match") break;
      const val = m[2]!.trim().replace(/^"(.*)"$/, "$1");
      if (key === "include") {
        for (const pat of val.split(/\s+/).filter(Boolean)) {
          const target = pat.startsWith("/") ? join(root, pat.replace(/^\/+/, "")) : join(sshDir, pat);
          if (target.includes("*") || target.includes("?")) {
            const dir = dirname(target);
            const mask = basename(target);
            for (const entry of list(dir) ?? []) {
              if ((entry.isFile() || entry.isSymbolicLink()) && globMatch(mask, entry.name)) parseFile(join(dir, entry.name));
            }
          } else {
            parseFile(target);
          }
        }
      } else if (!(key in out)) {
        out[key] = val;
      }
    }
  };
  parseFile(mainFile);
  return out;
}

const LINUX_UNITS = ["ufw", "firewalld", "nftables", "netfilter-persistent", "iptables", "ssh", "sshd", "ssh.socket", "sshd.socket"] as const;

function linux(params: Params, env: Env, root = "/"): Outcome {
  // On a real Linux host, /usr/sbin and /sbin may be absent from a non-root PATH (cron, Debian).
  const extra = root === "/" ? ["/usr/sbin", "/sbin"] : [];
  const virtContainer = run("systemd-detect-virt", ["--container"], env, { extra });
  const isContainer = virtContainer?.code === 0 && virtContainer.out.trim() !== "" && virtContainer.out.trim() !== "none";
  const virtAll = run("systemd-detect-virt", [], env, { extra });
  const isPhysical = virtAll !== undefined && virtAll.code !== 0 && virtAll.out.trim() === "none";

  const ssRes = run("ss", ["-H", "-tlnp"], env, { extra });
  let rawListeners: [string, string][] | undefined;
  if (ssRes && ssRes.code === 0) rawListeners = openSsListeners(ssRes.out);
  else {
    const lsofRes = run("lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], env, { extra });
    if (lsofRes && lsofRes.code === 0) rawListeners = openListeners(lsofRes.out);
  }

  const unitState = new Map<string, string>();
  const sys = run("systemctl", ["is-active", ...LINUX_UNITS], env, { extra });
  if (sys && sys.out.trim() !== "") {
    const lines = sys.out.trimEnd().split("\n");
    if (lines.length === LINUX_UNITS.length) {
      LINUX_UNITS.forEach((u, i) => unitState.set(u, lines[i]!.trim()));
    }
  }

  const ufwConf = read(join(root, "etc", "ufw", "ufw.conf"));
  const aaEnabled = read(join(root, "sys", "module", "apparmor", "parameters", "enabled"));
  const seEnforce = read(join(root, "sys", "fs", "selinux", "enforce"));
  const sshdConfig = parseSshdConfig(root);

  const hasSignal =
    rawListeners !== undefined ||
    unitState.size > 0 ||
    ufwConf !== undefined ||
    aaEnabled !== undefined ||
    seEnforce !== undefined ||
    sshdConfig !== undefined;
  if (!hasSignal) return { skip: "no Linux security tools or sysfs available: nothing to check on this system" };

  const out: Finding[] = [];

  // 1. Disk encryption on physical Linux machines (skipped in VMs and containers, where storage is managed by the host).
  if (!isContainer && isPhysical) {
    const lsblk =
      run("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"], env, { extra }) ??
      undefined;
    const lsblkOut =
      lsblk && lsblk.code === 0
        ? lsblk.out
        : run("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"], env, { extra })?.out;
    if (lsblkOut && isRootEncrypted(lsblkOut) === false) {
      out.push(finding("DISK-ENCRYPTION", "high",
        "root filesystem (/) is not on an encrypted volume (LUKS/dm-crypt): the disk can be read without a passphrase if the machine is lost or stolen. Enable full-disk encryption (LUKS) on physical workstations."));
    }
  }

  // 2. Mandatory Access Control: AppArmor or SELinux (skipped inside containers, controlled by the host kernel).
  if (!isContainer) {
    const aaOk = aaEnabled?.trim() === "Y" || (aaEnabled === undefined && run("aa-enabled", ["--quiet"], env, { extra })?.code === 0);
    const seRaw = seEnforce?.trim();
    const seCmd = seRaw === undefined ? run("getenforce", [], env, { extra })?.out.trim().toLowerCase() : undefined;
    const seEnforcing = seRaw === "1" || seCmd === "enforcing";
    const sePermissive = seRaw === "0" || seCmd === "permissive";
    if (!aaOk && !seEnforcing) {
      if (sePermissive) {
        out.push(finding("MAC", "medium",
          "SELinux is in permissive mode (not enforcing): violations are logged but not blocked. Run sudo setenforce 1 and set SELINUX=enforcing in /etc/selinux/config."));
      } else {
        out.push(finding("MAC", "medium",
          "neither AppArmor nor SELinux is enforcing: processes run without mandatory access control. Enable AppArmor (sudo systemctl enable --now apparmor) or set SELinux to enforcing."));
      }
    }
  }

  // 3. Host firewall: UFW (ufw.conf ENABLED=yes; systemd marks ufw.service active even when ENABLED=no),
  // firewalld, nftables, netfilter-persistent or iptables (skipped inside containers).
  if (!isContainer) {
    const ufwOn = ufwConf !== undefined && /^\s*ENABLED\s*=\s*yes\b/im.test(ufwConf) && (!unitState.has("ufw") || unitState.get("ufw") === "active");
    const otherFwOn = ["firewalld", "nftables", "netfilter-persistent", "iptables"].some((u) => unitState.get(u) === "active");
    if (!ufwOn && !otherFwOn) {
      if (ufwConf !== undefined) {
        out.push(finding("FIREWALL", "medium",
          "UFW is installed but disabled (/etc/ufw/ufw.conf: ENABLED=no): every listening service is reachable from the network. Allow SSH first if connecting remotely (sudo ufw allow OpenSSH), then sudo ufw enable."));
      } else {
        out.push(finding("FIREWALL", "medium",
          "no active firewall detected (ufw, firewalld, nftables): every listening service is reachable from the network. Enable a host firewall (for example: sudo ufw allow OpenSSH && sudo ufw enable, or sudo systemctl enable --now firewalld)."));
      }
    }
  }

  // 4. SSH server hardening when sshd is active.
  const sshActive =
    ["ssh", "sshd", "ssh.socket", "sshd.socket"].some((u) => unitState.get(u) === "active") ||
    (rawListeners?.some(([cmd, port]) => cmd === "sshd" || port === "22") ?? false);
  if (sshActive && sshdConfig) {
    const passAuth = sshdConfig.passwordauthentication?.toLowerCase();
    if (passAuth !== "no") {
      out.push(finding("SSH-PASSWORD", "high",
        `SSH server allows password authentication (${passAuth ? `PasswordAuthentication ${passAuth}` : "PasswordAuthentication unset, defaults to yes"}): vulnerable to credential brute-force. Verify key login works, then set "PasswordAuthentication no" in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd (sudo systemctl reload ssh).`));
    }
    if (sshdConfig.permitemptypasswords?.toLowerCase() === "yes") {
      out.push(finding("SSH-PASSWORD", "high",
        'SSH server has PermitEmptyPasswords yes: accounts without a password can log in over SSH. Remove it or set "PermitEmptyPasswords no" and reload sshd.',
        undefined, "PermitEmptyPasswords"));
    }
    if (sshdConfig.permitrootlogin?.toLowerCase() === "yes") {
      out.push(finding("SSH-ROOT", "high",
        'SSH server has PermitRootLogin yes: root can log in with a password over SSH. Set "PermitRootLogin no" (or "prohibit-password") in /etc/ssh/sshd_config.d/99-hardening.conf and reload sshd (sudo systemctl reload ssh).'));
    }
  }

  // 5. Open TCP ports on all interfaces.
  if (rawListeners) out.push(...rawListeners.filter(allowed(params)).map(openPort));

  return out;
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

export function check(params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform, linuxRoot = "/"): Outcome {
  if (!params.allowedListeners.every((l) => typeof l === "string")) throw new Error("allowedListeners: list of strings expected");
  if (platform === "win32") return windows(params, env);
  if (platform === "linux") return linux(params, env, linuxRoot);
  const mac = platform === "darwin" ? macos(env) : [];
  const ports = listeners(params, env);
  if (platform !== "darwin" && !ports) return { skip: "neither macOS nor lsof: nothing to check on this system" };
  return [...mac, ...(ports ?? [])];
}

if (import.meta.main) main(() => check());

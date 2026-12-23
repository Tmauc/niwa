// K005 os-baseline. macOS: FileVault, System Integrity Protection, Gatekeeper and the application
// firewall are on. Linux: disk encryption on physical machines (LUKS/dm-crypt), MAC (AppArmor or
// SELinux), host firewall (UFW, firewalld, nftables, iptables), SSH server hardening when sshd is
// active, and open TCP listeners via `ss` (falling back to `lsof`). Windows: one Windows PowerShell
// call (-NoProfile: no user script runs) reads BitLocker, Defender, the firewall profiles and the
// TCP listeners, without administrator rights, and changes nothing. Elsewhere: TCP listeners via
// `lsof`. Native commands and files only, read-only, no root.
import { dirname, join, basename } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, NO_POWERSHELL, type Outcome, asObject, finding, list, listOf, lostCounts, lstat, main, powershell, read, realPath, run } from "../../src/kit";
import { type Finding, fingerprint } from "../../src/run";
import { vouched } from "../../src/vouch";

export interface Params {
  allowedListeners: string[];
  allowedPrivilegedGroups: string[];
  allowPasswordlessSudo: boolean;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const FIREWALL_DIR = "/usr/libexec/ApplicationFirewall";
const PRIVILEGED_GROUPS: Record<string, string> = {
  docker: "the Docker daemon runs as root: mounting / into a container grants instant root without a password. Use rootless Docker (or remove the user with sudo gpasswd -d $USER docker).",
  lxd: "the LXD daemon runs as root: mounting / or launching a privileged container grants root without a password. Remove the user (sudo gpasswd -d $USER lxd) or restrict access.",
  "incus-admin": "the Incus admin socket grants full host control, equivalent to root without a password. Use the restricted \"incus\" group (per-user project) or remove the user (sudo gpasswd -d $USER incus-admin).",
  disk: "the disk group grants raw read/write access to block devices (including /), bypassing every file permission. Remove the user (sudo gpasswd -d $USER disk).",
  libvirt: "the libvirt group allows attaching host disks or devices to VMs and bypassing file permissions. Remove the user (sudo gpasswd -d $USER libvirt) or use qemu:///session.",
};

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
  const cEnv: Env = { ...env, LC_ALL: "C" };
  return MAC.flatMap(([rule, cmd, args, ok, severity, message]) => {
    const r = run(cmd, args, cEnv, { extra: [FIREWALL_DIR] });
    return r && ok.test(r.out) ? [] : [finding(rule, severity, r ? (r.code === null ? `${cmd} timed out: unknown state. ${message}` : message) : `${cmd} not found: unknown state. ${message}`)];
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
  // lsof exits 1, without a word, when nothing listens.
  const none = r?.code === 1 && r.out === "" && r.err === "";
  if (!r || (r.code !== 0 && !none)) return undefined;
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

/** Whether `/` sits on an encrypted block device (LUKS/dm-crypt) in `lsblk -J` output; undefined if `/` is not found or encryption cannot be proven (ZFS dataset properties are not in lsblk). */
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
      const nextEnc = enc || node.type === "crypt" || node.fstype === "crypto_LUKS";
      const mountedRoot = node.mountpoint === "/" || (Array.isArray(node.mountpoints) && node.mountpoints.includes("/"));
      if (mountedRoot) return !nextEnc && node.fstype === "zfs_member" ? undefined : nextEnc;
      if (Array.isArray(node.children)) {
        const found = walk(node.children, nextEnc);
        if (found !== undefined) return found;
      }
    }
    return undefined;
  };
  return walk(parsed.blockdevices as LsblkNode[], false);
}

/** Simple wildcard match (* and ?) for OpenSSH Include globs, linear time (no regex backtracking). */
const globMatch = (pattern: string, name: string): boolean => {
  let p = 0, n = 0, star = -1, mark = 0;
  while (n < name.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === name[n])) { p++; n++; }
    else if (p < pattern.length && pattern[p] === "*") { star = p++; mark = n; }
    else if (star !== -1) { p = star + 1; n = ++mark; }
    else return false;
  }
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
};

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
    const keyPath = realPath(file);
    if (visited.has(keyPath)) return;
    visited.add(keyPath);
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
            const entries = (list(dir) ?? []).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
            for (const entry of entries) {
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

/** Root-equivalent Linux groups the current user belongs to, unless listed in allowedPrivilegedGroups. */
export function privilegedGroups(root: string, uid: number, gids: number[], params: Params): Finding[] {
  const allowed = new Set(params.allowedPrivilegedGroups);
  const groupText = read(join(root, "etc", "group"));
  if (groupText === undefined) return [];
  const passwdText = read(join(root, "etc", "passwd")) ?? "";
  const usernames = new Set(passwdText.split("\n").map((l) => l.split(":")).filter((u) => Number(u[2]) === uid && u[0]).map((u) => u[0]!));
  const gidSet = new Set(gids);
  const out: Finding[] = [];
  for (const line of groupText.split("\n")) {
    const [name, , gidStr, membersStr] = line.split(":");
    if (!name || !Object.hasOwn(PRIVILEGED_GROUPS, name) || allowed.has(name)) continue;
    const gid = Number(gidStr);
    const members = (membersStr ?? "").split(",").filter(Boolean);
    if ((Number.isFinite(gid) && gidSet.has(gid)) || members.some((m) => usernames.has(m))) {
      out.push(finding("PRIVILEGED-GROUP", "high",
        `current user belongs to root-equivalent group "${name}": ${PRIVILEGED_GROUPS[name]} If intentional, add "${name}" to allowedPrivilegedGroups (kata.K005).`,
        undefined, name));
    }
  }
  return out.sort((a, b) => (a.id ?? "").localeCompare(b.id ?? ""));
}

/**
 * Checks readable /etc/sudoers and /etc/sudoers.d files for NOPASSWD rules applying to the user,
 * their groups or ALL — never invokes `sudo`. Unreadable files yield UNREAD instead of a silent pass.
 */
export function sudoersFindings(root: string, uid: number, gids: number[], params: Params): Finding[] {
  if (params.allowPasswordlessSudo) return [];
  const passwdText = read(join(root, "etc", "passwd")) ?? "";
  const groupText = read(join(root, "etc", "group")) ?? "";
  const usernames = new Set(passwdText.split("\n").map((l) => l.split(":")).filter((u) => Number(u[2]) === uid && u[0]).map((u) => u[0]!));
  const gidSet = new Set(gids);
  const userGroups = new Set(
    groupText.split("\n").map((l) => l.split(":")).filter(([name, , gidStr, membersStr]) => {
      if (!name) return false;
      const gid = Number(gidStr);
      return (Number.isFinite(gid) && gidSet.has(gid)) || (membersStr ?? "").split(",").some((m) => usernames.has(m));
    }).map(([name]) => name!),
  );
  const files: string[] = [];
  let unread = false;
  const mainFile = join(root, "etc", "sudoers");
  if (lstat(mainFile)) {
    if (read(mainFile) !== undefined) files.push(mainFile);
    else unread = true;
  }
  const dropDir = join(root, "etc", "sudoers.d");
  if (lstat(dropDir)) {
    const entries = list(dropDir);
    if (!entries) unread = true;
    else {
      for (const e of entries) {
        // sudo ignores files ending with ~ or containing a dot.
        if (e.name.endsWith("~") || e.name.includes(".")) continue;
        const full = join(dropDir, e.name);
        if (read(full) !== undefined) files.push(full);
        else unread = true;
      }
    }
  }
  const out: Finding[] = [];
  for (const file of files) {
    const text = read(file) ?? "";
    const display = root === "/" ? file : `/${file.slice(root.length).replace(/^\/+/, "")}`;
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith("Defaults") || !/\bNOPASSWD\s*:/i.test(line)) continue;
      const subject = /^\s*([%\w.-]+)/.exec(line)?.[1];
      if (!subject) continue;
      const matches = subject === "ALL" || usernames.has(subject) || (subject.startsWith("%") && userGroups.has(subject.slice(1)));
      if (matches) {
        // Every one: a second rule, wider, must not hide behind the first, nor behind an ignore of the first.
        out.push(vouched(finding("SUDO-NOPASSWD", "high",
          `passwordless sudo rule for "${subject}" in ${display}: any process running as this user can escalate to root without a password. Remove NOPASSWD (use visudo) or enable the allowPasswordlessSudo parameter in kata.K005 if intentional.`,
          display, subject), fingerprint({ line: line.replace(/\s+/g, " ") })));
      }
    }
  }
  if (unread && out.length === 0) {
    out.push(finding("UNREAD", "low",
      "sudoers files (/etc/sudoers, /etc/sudoers.d) are not readable without root, so passwordless sudo rules cannot be checked without running sudo. Check manually with sudo -l (or enable the allowPasswordlessSudo parameter in kata.K005 to silence).",
      undefined, "sudoers"));
  }
  return out;
}

const LINUX_UNITS = ["ufw", "firewalld", "nftables", "netfilter-persistent", "iptables", "ssh", "sshd", "ssh.socket", "sshd.socket"] as const;

function linux(params: Params, givenEnv: Env, root = "/"): Outcome {
  const env: Env = { ...givenEnv, LC_ALL: "C" };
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
  const systemdRunning = lstat(join(root, "run", "systemd", "system")) !== undefined;
  const sys = run("systemctl", ["is-active", ...LINUX_UNITS], env, { extra });
  const sysPartial = sys !== undefined && sys.out.trimEnd().split("\n").length !== LINUX_UNITS.length;
  if (sys && sys.out.trim() !== "" && !sysPartial) {
    const lines = sys.out.trimEnd().split("\n");
    LINUX_UNITS.forEach((u, i) => unitState.set(u, lines[i]!.trim()));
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
    const lsblk = run("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINTS"], env, { extra });
    const lsblkOut =
      lsblk && lsblk.code === 0
        ? lsblk.out
        : run("lsblk", ["-J", "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT"], env, { extra })?.out;
    const enc = lsblkOut ? isRootEncrypted(lsblkOut) : undefined;
    if (enc === false) {
      out.push(finding("DISK-ENCRYPTION", "high",
        "root filesystem (/) is not on an encrypted volume (LUKS/dm-crypt): the disk can be read without a passphrase if the machine is lost or stolen. Enable full-disk encryption (LUKS) on physical workstations."));
    } else if (enc === undefined) {
      out.push(finding("UNREAD", "low",
        "root filesystem encryption state could not be determined (lsblk missing, failed, or ZFS encryption unknown). Verify with lsblk -f.",
        undefined, "disk-encryption"));
    }
  } else if (!isContainer && virtAll === undefined) {
    out.push(finding("UNREAD", "low",
      "root filesystem encryption not checked: without systemd-detect-virt, nothing tells a real machine from a virtual one. Verify with lsblk -f.",
      undefined, "disk-encryption"));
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
    const ufwEnabled = ufwConf !== undefined && /^\s*ENABLED\s*=\s*yes\b/im.test(ufwConf);
    const otherFwOn = ["firewalld", "nftables", "netfilter-persistent", "iptables"].some((u) => unitState.get(u) === "active");
    if (ufwEnabled && systemdRunning && !unitState.has("ufw") && !otherFwOn) {
      out.push(finding("UNREAD", "low",
        "UFW is configured as enabled (/etc/ufw/ufw.conf) but systemctl is-active returned incomplete output: firewall state is unknown. Check with sudo ufw status.",
        undefined, "firewall"));
    } else {
      const ufwOn = ufwEnabled && (!unitState.has("ufw") || unitState.get("ufw") === "active");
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
  }

  // 4. SSH server hardening when sshd is active.
  const sshActive =
    ["ssh", "sshd", "ssh.socket", "sshd.socket"].some((u) => unitState.get(u) === "active") ||
    (rawListeners?.some(([cmd, port]) => cmd === "sshd" || port === "22") ?? false);
  if (sshActive) {
    if (!sshdConfig) {
      out.push(finding("UNREAD", "low",
        "SSH server appears active but /etc/ssh/sshd_config could not be read: SSH hardening settings are unknown. Verify PasswordAuthentication, KbdInteractiveAuthentication and PermitRootLogin with sudo sshd -T.",
        undefined, "sshd_config"));
    } else {
      const passAuth = sshdConfig.passwordauthentication?.toLowerCase();
      if (passAuth !== "no") {
        out.push(finding("SSH-PASSWORD", "high",
          `SSH server allows password authentication (${passAuth ? `PasswordAuthentication ${passAuth}` : "PasswordAuthentication unset, defaults to yes"}): vulnerable to credential brute-force. Verify key login works, then set "PasswordAuthentication no" in /etc/ssh/sshd_config.d/00-niwa.conf and reload sshd (sudo systemctl reload ssh).`));
      }
      const kbdAuth = (sshdConfig.kbdinteractiveauthentication ?? sshdConfig.challengeresponseauthentication)?.toLowerCase();
      if (kbdAuth === "yes") {
        out.push(finding("SSH-PASSWORD", "high",
          'SSH server enables KbdInteractiveAuthentication (or ChallengeResponseAuthentication): PAM can still accept password login even when PasswordAuthentication is no. Set "KbdInteractiveAuthentication no" in /etc/ssh/sshd_config.d/00-niwa.conf and reload sshd.',
          undefined, "KbdInteractiveAuthentication"));
      }
      if (sshdConfig.permitemptypasswords?.toLowerCase() === "yes") {
        out.push(finding("SSH-PASSWORD", "high",
          'SSH server has PermitEmptyPasswords yes: accounts without a password can log in over SSH. Remove it or set "PermitEmptyPasswords no" and reload sshd.',
          undefined, "PermitEmptyPasswords"));
      }
      if (sshdConfig.permitrootlogin?.toLowerCase() === "yes") {
        out.push(finding("SSH-ROOT", "high",
          'SSH server has PermitRootLogin yes: root can log in with a password over SSH. Set "PermitRootLogin no" (or "prohibit-password") in /etc/ssh/sshd_config.d/00-niwa.conf and reload sshd (sudo systemctl reload ssh).'));
      }
    }
  }

  // 5. Root-equivalent groups and readable passwordless sudo rules (never runs sudo).
  if (!isContainer) {
    const uid = process.getuid?.() ?? -1;
    const gids = [...new Set([...(process.getgid ? [process.getgid()] : []), ...(process.getgroups ? process.getgroups() : [])])];
    out.push(...privilegedGroups(root, uid, gids, params));
    out.push(...sudoersFindings(root, uid, gids, params));
  }

  // 6. Open TCP ports on all interfaces.
  if (rawListeners) out.push(...rawListeners.filter(allowed(params)).map(openPort));
  else out.push(finding("UNREAD", "low", "listening ports unknown (ss and lsof missing or failed): check them with ss -tlnp.", undefined, "listeners"));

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
  lost?: Record<string, number> | null;
}

/**
 * Read-only: Shell.Application gives the BitLocker state of the system drive without administrator
 * rights (manage-bde needs them); Get-MpComputerStatus, Get-NetFirewallProfile, Get-NetTCPConnection
 * and Get-Process only report. Each part fails alone (null), JSON on stdout, UTF-8.
 */
export const WIN_SCRIPT = `$o = [ordered]@{ bitlocker = $null; defender = $null; firewall = $null; listeners = $null; lost = [ordered]@{} }
function miss($k) { $o.lost[$k] = 1 + [int]$o.lost[$k] }
try { $v = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\\').Self.ExtendedProperty('System.Volume.BitLockerProtection'); if ($null -ne $v) { $o.bitlocker = [int]$v } } catch {}
try { $s = Get-MpComputerStatus; $o.defender = [ordered]@{ mode = [string]$s.AMRunningMode; av = [bool]$s.AntivirusEnabled; rtp = [bool]$s.RealTimeProtectionEnabled } } catch {}
try { $o.firewall = @(Get-NetFirewallProfile | ForEach-Object { try { [ordered]@{ name = [string]$_.Name; enabled = [string]$_.Enabled } } catch { miss 'firewall' } }) } catch {}
try { $o.listeners = @(Get-NetTCPConnection -State Listen | ForEach-Object { try { $p = try { Get-Process -Id $_.OwningProcess -ErrorAction Stop } catch { miss 'listeners'; $null }; [ordered]@{ address = [string]$_.LocalAddress; port = [int]$_.LocalPort; process = if ($p) { [string]$p.ProcessName } else { '' } } } catch { miss 'listeners' } }) } catch {}
$o | ConvertTo-Json -Depth 4 -Compress`;

/** System.Volume.BitLockerProtection of the system drive: 1 (on) and 6 (on, locked) protect it. */
const BITLOCKER_ON = [1, 6];
const BITLOCKER_STATES: Record<number, string> = { 0: "not encryptable", 2: "off", 3: "encryption in progress", 4: "decryption in progress", 5: "suspended", 8: "waiting for activation (encrypted with a clear key: not protected)" };
const BITLOCKER_FIX = "Settings > Privacy & security > Device encryption (or Control Panel > BitLocker Drive Encryption) > turn on, then back up the recovery key.";

/** Listeners on every interface (0.0.0.0, ::, *), as [process, port], each pair once. */
export function openWinListeners(listeners: WinListener[]): [string, string][] {
  const out = listeners.filter((l) => l.address === "0.0.0.0" || l.address === "::" || l.address === "*").map((l): [string, string] => [l.process || "unknown process", String(l.port)]);
  return [...new Map(out.map((l) => [l.join(":"), l])).values()];
}

const DEFENDER_PASSIVE_MODES = new Set(["Passive", "Passive Mode", "EDR Block Mode", "SxS Passive Mode"]);

/** Findings from the Windows status; a part Windows did not report is a finding (unknown state), never a pass. */
export function windowsFindings(status: WinStatus): Finding[] {
  const out: Finding[] = [];
  const b = status.bitlocker;
  if (b === null) out.push(finding("BITLOCKER", "high", `BitLocker state of the system drive unknown (not reported to this account). ${BITLOCKER_FIX}`));
  else if (!BITLOCKER_ON.includes(b))
    out.push(finding("BITLOCKER", "high", `BitLocker does not protect the system drive (state ${b}: ${BITLOCKER_STATES[b] ?? "unknown"}): the disk can be read without a password if the machine is lost or stolen. ${BITLOCKER_FIX}`));
  const d = status.defender;
  if (d === null) out.push(finding("DEFENDER", "medium", "Microsoft Defender state unknown (Get-MpComputerStatus failed): if another antivirus is installed, check it is on; otherwise Windows Security > Virus & threat protection > turn real-time protection on."));
  // Passive / EDR-only modes mean another antivirus is in charge; "Not running" or blank means no active Defender protection.
  else if (!DEFENDER_PASSIVE_MODES.has(d.mode) && !(d.av && d.rtp))
    out.push(finding("DEFENDER", "high", `Microsoft Defender real-time protection is off${d.mode && d.mode !== "Normal" ? ` (mode: ${d.mode})` : ""}: a downloaded file runs unscanned. Windows Security > Virus & threat protection > Manage settings > Real-time protection on.`));
  if (status.firewall === null || status.firewall.length === 0) out.push(finding("FIREWALL", "medium", "Windows firewall state unknown (Get-NetFirewallProfile failed or returned no profiles). Windows Security > Firewall & network protection: every profile on."));
  else
    for (const p of status.firewall.filter((p) => p.enabled !== "True"))
      out.push(finding("FIREWALL", "medium", `the Windows firewall is off for the ${p.name} profile: every listening service is reachable on such networks. Windows Security > Firewall & network protection > ${p.name} network > on.`, undefined, p.name));
  for (const [area, count] of lostCounts(status.lost))
    out.push(finding("UNREAD", "low", `not fully reported by Windows: ${area} (${count} item(s) could not be read). Check it directly.`, undefined, `lost:${area}`));
  return out;
}

/** The status in the Windows script output: a part it did not report is null (unknown state). */
export function parseWinStatus(output: unknown): WinStatus {
  const raw = asObject(output) as Partial<WinStatus>;
  return {
    bitlocker: typeof raw.bitlocker === "number" ? raw.bitlocker : null,
    defender: raw.defender && typeof raw.defender === "object" ? raw.defender : null,
    firewall: listOf(raw.firewall),
    listeners: listOf(raw.listeners),
    ...(raw.lost && typeof raw.lost === "object" ? { lost: raw.lost } : {}),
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
  const raw = powershell(WIN_SCRIPT, env);
  if (raw === undefined) return { skip: NO_POWERSHELL };
  const status = parseWinStatus(raw);
  const ports = status.listeners === null ? [finding("OPEN-PORT", "medium", "listening ports unknown (Get-NetTCPConnection failed): check them with netstat -ano | findstr LISTENING.")] : openWinListeners(status.listeners).filter(allowed(params)).map(openPort);
  return [...windowsFindings(status), ...ports];
}

export function check(params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform, linuxRoot = "/"): Outcome {
  if (!params.allowedListeners.every((l) => typeof l === "string")) throw new Error("allowedListeners: list of strings expected");
  if (!Array.isArray(params.allowedPrivilegedGroups) || !params.allowedPrivilegedGroups.every((g) => typeof g === "string")) throw new Error("allowedPrivilegedGroups: list of strings expected");
  if (typeof params.allowPasswordlessSudo !== "boolean") throw new Error("allowPasswordlessSudo: boolean expected");
  if (platform === "win32") return windows(params, env);
  if (platform === "linux") return linux(params, env, linuxRoot);
  const mac = platform === "darwin" ? macos(env) : [];
  const ports = listeners(params, env);
  if (platform !== "darwin" && !ports) return { skip: "neither macOS nor lsof: nothing to check on this system" };
  const unread = platform === "darwin" && !ports ? [finding("UNREAD", "low", "listening ports unknown (lsof missing or failed): check them with lsof -nP -iTCP -sTCP:LISTEN.", undefined, "listeners")] : [];
  return [...mac, ...(ports ?? []), ...unread];
}

if (import.meta.main) main(() => check());

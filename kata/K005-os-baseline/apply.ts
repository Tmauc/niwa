// K005 apply: display only. Administrator rights are never used and --write is refused (exit 2).
// Prints exact copy-paste commands per finding and per OS, each with its rollback command, plus
// lockout warnings for firewall and SSH changes (highlighted when SSH_CONNECTION is set).
import { describeFinding, readApplyIgnores } from "../../src/apply";
import { findKata, kataParams, loadCatalog } from "../../src/catalog";
import { applyIgnores } from "../../src/config";
import type { Env } from "../../src/kit";
import { clean, inert } from "../../src/redact";
import { type Finding, plural, runCheck } from "../../src/run";
import type { Params } from "./check";

export interface CommandGuide {
  finding: Finding;
  commands: string[];
  rollback: string[];
  warning?: string;
  note?: string;
}

const KNOWN_GROUPS = new Set(["docker", "lxd", "incus-admin", "disk", "libvirt"]);
const WIN_PROFILES = new Set(["Domain", "Private", "Public"]);
const SUDOERS_PATH = /^\/etc\/sudoers(?:\.d\/[\w.-]+)?$/;
const SSH_DIRECTIVES: Record<string, string> = {
  KbdInteractiveAuthentication: "KbdInteractiveAuthentication",
  PermitEmptyPasswords: "PermitEmptyPasswords",
};

const isRemote = (env: Env) => Boolean(env.SSH_CONNECTION?.trim());

const remoteWarning = (remote: boolean, what: string) =>
  remote
    ? `LOCKOUT RISK (SSH session detected via SSH_CONNECTION): ${what}`
    : `Lockout warning: ${what}`;

const validPort = (s: string | undefined) => (s && /^\d{1,5}$/.test(s) && Number(s) >= 1 && Number(s) <= 65535 ? s : undefined);
const safePort = (f: Finding) => validPort(f.id?.split(":").at(-1));

/** Read first: sshd keeps the first value it obtains, in lexical order (cloud-init writes 50-cloud-init.conf). */
const SSHD_DROP_IN = "/etc/ssh/sshd_config.d/00-niwa.conf";
const RELOAD_SSHD = "sudo sshd -t && sudo systemctl reload ssh   # use `sshd` instead of `ssh` on Fedora/RHEL/Arch";

/** Sets one sshd directive to `no`, proves it is the effective value, and how to undo it. */
const sshdOff = (directive: string) => ({
  commands: [
    `printf '%s\\n' '${directive} no' | sudo tee -a ${SSHD_DROP_IN}`,
    RELOAD_SSHD,
    `sudo sshd -T | grep -i ${directive.toLowerCase()}   # must print: ${directive.toLowerCase()} no`,
  ],
  rollback: [`sudo sed -i '/^${directive} no$/d' ${SSHD_DROP_IN}`, RELOAD_SSHD],
  note: `OpenSSH keeps the first value it reads. If the last command does not print no, /etc/ssh/sshd_config sets ${directive} before its Include line, or has none: change it there.`,
});

function guideForLinux(f: Finding, remote: boolean, sshPort: string): CommandGuide {
  switch (f.rule) {
    case "DISK-ENCRYPTION":
      return {
        finding: f,
        commands: ["# No safe one-line command for an active root volume: back up your data and reinstall with LUKS full-disk encryption."],
        rollback: ["# Restoring unencrypted layout requires restoring from your backup."],
      };
    case "MAC":
      if (f.message.includes("permissive")) {
        return {
          finding: f,
          commands: ["sudo setenforce 1", "sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config"],
          rollback: ["sudo setenforce 0", "sudo sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config"],
          note: "Check recent policy denials first with `sudo ausearch -m avc -ts recent` so enforcing mode does not block required services.",
        };
      }
      return {
        finding: f,
        commands: [
          "# Debian/Ubuntu: AppArmor is off in the kernel, starting its service would do nothing. Then restart:",
          `sudo mkdir -p /etc/default/grub.d && echo 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT apparmor=1 security=apparmor"' | sudo tee /etc/default/grub.d/apparmor.cfg && sudo update-grub`,
          "# Fedora/RHEL: SELinux is off, setenforce would fail. First permissive, then restart (files are relabeled):",
          "# sudo sed -i 's/^SELINUX=.*/SELINUX=permissive/' /etc/selinux/config && sudo reboot",
          "# Then, once `sudo ausearch -m avc -ts boot` shows no denial that matters:",
          "# sudo setenforce 1 && sudo sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
        ],
        rollback: [
          "sudo rm /etc/default/grub.d/apparmor.cfg && sudo update-grub   # Debian/Ubuntu, then restart",
          "# Fedora/RHEL: sudo setenforce 0 && sudo sed -i 's/^SELINUX=.*/SELINUX=disabled/' /etc/selinux/config   # then restart",
        ],
        note: "If SELinux stays disabled after the restart, a boot parameter turns it off: sudo grubby --update-kernel ALL --remove-args selinux",
      };
    case "FIREWALL": {
      // One chain: the firewall must not go up when the SSH rule failed. The service brings it back at boot (Arch does not enable it).
      const ufwOn = `sudo ufw allow ${sshPort}/tcp && sudo ufw enable && sudo systemctl enable --now ufw`;
      if (f.message.includes("UFW")) {
        return {
          finding: f,
          commands: [ufwOn],
          rollback: ["sudo ufw disable"],
          warning: remoteWarning(remote, `the command keeps TCP port ${sshPort} open for SSH: if sshd listens on another one, change it first or you will be locked out.`),
          note: "Check active rules afterwards with `sudo ufw status verbose`.",
        };
      }
      return {
        finding: f,
        commands: [
          `${ufwOn}   # Debian/Ubuntu/Arch (install ufw if absent)`,
          // firewall-cmd needs the daemon this finding says is off.
          `# Fedora/RHEL: sudo firewall-offline-cmd ${sshPort === "22" ? "--add-service=ssh" : `--add-port=${sshPort}/tcp`} && sudo systemctl enable --now firewalld`,
        ],
        rollback: [
          "sudo ufw disable                            # UFW",
          "# Fedora/RHEL: sudo systemctl disable --now firewalld",
        ],
        warning: remoteWarning(remote, `the command keeps TCP port ${sshPort} open for SSH: if sshd listens on another one, change it first or you will be locked out.`),
      };
    }
    case "SSH-PASSWORD": {
      const directive = (f.id && SSH_DIRECTIVES[f.id]) || "PasswordAuthentication";
      return {
        finding: f,
        ...sshdOff(directive),
        warning: remoteWarning(remote, "verify SSH key login works in a second terminal BEFORE closing this session."),
      };
    }
    case "SSH-ROOT":
      return {
        finding: f,
        ...sshdOff("PermitRootLogin"),
        warning: remoteWarning(remote, "confirm a non-root sudo account can log in over SSH in a second terminal BEFORE closing this session."),
      };
    case "PRIVILEGED-GROUP": {
      const group = f.id && KNOWN_GROUPS.has(f.id) ? f.id : "<group>";
      return {
        finding: f,
        commands: [`sudo gpasswd -d "$USER" ${group}`],
        rollback: [`sudo usermod -aG ${group} "$USER"`],
        note: "Group removal takes effect on your next login. Check that no local workflow requires this group first.",
      };
    }
    case "SUDO-NOPASSWD": {
      const file = f.path && SUDOERS_PATH.test(f.path) ? f.path : undefined;
      const cmd = file ? `sudo visudo -f ${file}` : "sudo visudo";
      return {
        finding: f,
        commands: [`${cmd}   # remove the NOPASSWD tag of the matching rule (visudo checks syntax before saving)`],
        rollback: [`${cmd}   # restore the previous line if needed`],
        warning: remote
          ? "LOCKOUT RISK (SSH session detected via SSH_CONNECTION): keep a root shell open or confirm you know your sudo password before removing NOPASSWD."
          : "Verify you know your sudo password (or keep a root shell open) before removing NOPASSWD.",
      };
    }
    case "OPEN-PORT": {
      const port = safePort(f);
      return {
        finding: f,
        commands: [
          port ? `sudo ss -tlnp 'sport = :${port}'` : "sudo ss -tlnp",
          "# Then bind the service to 127.0.0.1 (--host 127.0.0.1 / HOST=127.0.0.1) or stop it, or add it to kata.K005.allowedListeners.",
        ],
        rollback: ["# Restore the service's previous bind address or remove the entry from kata.K005.allowedListeners."],
      };
    }
    case "UNREAD": {
      const inspect: Record<string, string> = {
        "disk-encryption": "lsblk -f",
        firewall: "sudo ufw status verbose",
        sshd_config: "sudo sshd -T",
        sudoers: "sudo -l",
        listeners: "ss -H -tlnp",
      };
      return {
        finding: f,
        commands: [inspect[f.id ?? ""] ?? "# Inspect manually as described above."],
        rollback: ["# Read-only verification command: nothing to roll back."],
      };
    }
    default:
      return { finding: f, commands: ["# Follow the finding message manually."], rollback: [] };
  }
}

function guideForMac(f: Finding, remote: boolean): CommandGuide {
  switch (f.rule) {
    case "FILEVAULT":
      return {
        finding: f,
        commands: ["sudo fdesetup enable   # or System Settings > Privacy & Security > FileVault > Turn On"],
        rollback: ["sudo fdesetup disable"],
        note: "Store the recovery key outside this machine.",
      };
    case "SIP":
      return {
        finding: f,
        commands: ["# Restart into macOS Recovery, open Terminal, run: csrutil enable, then restart."],
        rollback: ["# Restart into macOS Recovery, open Terminal, run: csrutil disable, then restart."],
      };
    case "GATEKEEPER":
      return {
        finding: f,
        commands: ["sudo spctl --global-enable   # macOS 15+; older macOS: sudo spctl --master-enable"],
        rollback: ["sudo spctl --global-disable   # older macOS: sudo spctl --master-disable. Since macOS 15, then System Settings > Privacy & Security > Allow applications from: Anywhere"],
      };
    case "FIREWALL":
      return {
        finding: f,
        commands: ["sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"],
        rollback: ["sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off"],
        warning: remoteWarning(remote, "make sure SSH / remote management is allowed in the application firewall before enabling it."),
      };
    case "OPEN-PORT": {
      const port = safePort(f);
      return {
        finding: f,
        commands: [
          port ? `lsof -nP -iTCP:${port} -sTCP:LISTEN` : "lsof -nP -iTCP -sTCP:LISTEN",
          "# Then bind the service to 127.0.0.1 or stop it, or add it to kata.K005.allowedListeners.",
        ],
        rollback: ["# Restore the service's previous bind address or remove the entry from kata.K005.allowedListeners."],
      };
    }
    case "UNREAD":
      return {
        finding: f,
        commands: ["lsof -nP -iTCP -sTCP:LISTEN"],
        rollback: ["# Read-only verification command: nothing to roll back."],
      };
    default:
      return { finding: f, commands: ["# Follow the finding message manually."], rollback: [] };
  }
}

function guideForWindows(f: Finding, remote: boolean): CommandGuide {
  switch (f.rule) {
    case "BITLOCKER": {
      const state = /\(state (\d+):/.exec(f.message)?.[1];
      if (state === "5") {
        return {
          finding: f,
          commands: ["Resume-BitLocker -MountPoint $env:SystemDrive"],
          rollback: ["Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 0"],
          note: "Run in an elevated PowerShell.",
        };
      }
      if (state === "3" || f.message.includes("unknown")) {
        return {
          finding: f,
          commands: ["Get-BitLockerVolume -MountPoint $env:SystemDrive | Format-List VolumeStatus, ProtectionStatus, EncryptionPercentage, KeyProtector"],
          rollback: ["# Read-only verification command: nothing to roll back."],
          note: "Run in an elevated PowerShell. If the volume is being encrypted, wait; if it is not, turn on Settings > Privacy & security > Device encryption.",
        };
      }
      return {
        finding: f,
        commands: [
          "Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector",
          "(Get-BitLockerVolume -MountPoint $env:SystemDrive).KeyProtector.RecoveryPassword   # save it outside this PC before going on",
          "Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector",
          "# Windows Home: Settings > Privacy & security > Device encryption > On",
        ],
        rollback: ["Disable-BitLocker -MountPoint $env:SystemDrive   # or temporarily: Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1"],
        note: "Run in an elevated PowerShell. Needs a TPM: it unlocks the drive at boot; without one, use a password or a startup key (Enable-BitLocker help).",
      };
    }
    case "DEFENDER":
      return {
        finding: f,
        commands: ["Set-MpPreference -DisableRealtimeMonitoring $false"],
        rollback: ["Set-MpPreference -DisableRealtimeMonitoring $true"],
        note: "Run in an elevated PowerShell. If Tamper Protection blocks the command, toggle it in Windows Security > Virus & threat protection.",
      };
    case "FIREWALL": {
      const profile = f.id && WIN_PROFILES.has(f.id) ? f.id : undefined;
      if (!profile) {
        return {
          finding: f,
          commands: ["Get-NetFirewallProfile | Format-Table Name, Enabled"],
          rollback: ["# Read-only verification command: nothing to roll back."],
        };
      }
      return {
        finding: f,
        commands: [`Set-NetFirewallProfile -Profile ${profile} -Enabled True`],
        rollback: [`Set-NetFirewallProfile -Profile ${profile} -Enabled False`],
        warning: remoteWarning(remote, "verify inbound RDP/SSH rules are allowed before enabling the firewall profile or you may drop your session."),
        note: "Run in an elevated PowerShell.",
      };
    }
    case "OPEN-PORT": {
      const port = safePort(f);
      return {
        finding: f,
        commands: [
          port ? `Get-NetTCPConnection -LocalPort ${port} -State Listen` : "Get-NetTCPConnection -State Listen",
          "# Then bind the service to 127.0.0.1 or stop it, or add it to kata.K005.allowedListeners.",
        ],
        rollback: ["# Restore the service's previous bind address or remove the entry from kata.K005.allowedListeners."],
      };
    }
    default:
      return { finding: f, commands: ["# Follow the finding message manually."], rollback: [] };
  }
}

/** Builds display-only remediation commands and rollback instructions for K005 findings. */
export function commandsFor(findings: Finding[], platform: NodeJS.Platform = process.platform, env: Env = process.env): CommandGuide[] {
  const remote = isRemote(env);
  // SSH_CONNECTION: client address, client port, server address, server port.
  const sshPort = validPort(env.SSH_CONNECTION?.trim().split(/\s+/)[3]) ?? "22";
  return findings.map((f) =>
    platform === "win32"
      ? guideForWindows(f, remote)
      : platform === "darwin"
        ? guideForMac(f, remote)
        : guideForLinux(f, remote, sshPort),
  );
}

/** Formats command guides for terminal display (no secrets, no terminal control sequences). */
export function formatGuides(guides: CommandGuide[]): string {
  return guides
    .map((g) => {
      const lines = [describeFinding(g.finding)];
      if (g.warning) lines.push(`  WARNING: ${clean(g.warning, 400)}`);
      lines.push("  Run:");
      // Commands hold our own text and allow-listed values only: masked or cut, they would no longer be the command.
      for (const cmd of g.commands) lines.push(`    ${inert(cmd)}`);
      if (g.rollback.length > 0) {
        lines.push("  Way back:");
        for (const cmd of g.rollback) lines.push(`    ${inert(cmd)}`);
      }
      if (g.note) lines.push(`  Note: ${clean(g.note, 400)}`);
      return lines.join("\n");
    })
    .join("\n\n");
}

async function main(target: string, write: boolean): Promise<number> {
  if (write) {
    console.error("niwa: K005 apply only prints commands: --write is not accepted (niwa never runs sudo or modifies system settings).");
    return 2;
  }
  const params = kataParams<Params>(import.meta.dir);
  const ignores = readApplyIgnores();
  const kata = findKata(loadCatalog(), "K005")!;
  const result = applyIgnores(await runCheck(kata, target, params as unknown as Record<string, unknown>, { scope: "machine" }), ignores);
  if (result.status === "error") {
    console.error(`niwa: K005 error: ${result.error}`);
    return 3;
  }
  if (result.status === "skipped") {
    console.log(`K005: skipped — ${result.reason}. Nothing to show.`);
    return 0;
  }
  const ignoredCount = result.ignored?.length ?? 0;
  console.log(`K005 ${result.label ?? ""}: ${plural(result.findings.length, "finding")}${ignoredCount ? `, ${ignoredCount} ignored` : ""} (display only: niwa never runs sudo)`);
  if (result.findings.length === 0) {
    console.log("\nNothing to run.");
    return 0;
  }
  if (isRemote(process.env)) {
    console.log("\nRemote session detected (SSH_CONNECTION is set): review firewall and SSH commands carefully before running them.");
  }
  console.log(`\n${formatGuides(commandsFor(result.findings, process.platform, process.env))}`);
  console.log("\nDisplay only: nothing was executed or modified.");
  return 0;
}

if (import.meta.main) {
  try {
    process.exit(await main(process.argv[2]!, process.argv.includes("--write")));
  } catch (error) {
    console.error(`niwa: ${clean((error as Error).message)}`);
    process.exit(3);
  }
}

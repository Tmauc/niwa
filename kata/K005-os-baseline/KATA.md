# K005 · System baseline

**Why:** a system protection turned off one day (troubleshooting, install) often stays off; and a development or MCP server launched by an agent on all interfaces is reachable from the cafe network.

**Target:** the machine. Native commands, read-only, without root or administrator permissions.

**Parameters** (`kata.K005`):

| Parameter | Default | Effect |
|---|---|---|
| `allowedListeners` | `["ControlCenter", "rapportd", "sharingd", "svchost:135", "svchost:7680", "svchost:49664-65535", "lsass:49664-65535", "wininit:49664-65535", "services:49664-65535", "spoolsv:49664-65535"]` | allowed listeners: a process name (all its listeners), `process:port` or `process:first-last` (a port range). The default covers macOS services (AirPlay receiver, Continuity, sharing) and Windows system processes on their RPC ports only: endpoint mapper (135), dynamic RPC (49664-65535), Delivery Optimization (7680). `svchost` and `System` are never allowed as a whole: `svchost` also hosts Remote Desktop (3389), `System` file sharing (445) and every HTTP.sys server, which stay findings. On Windows a process name has no `.exe` |
| `allowedPrivilegedGroups` | `[]` | Linux root-equivalent groups accepted for the current user (`docker`, `lxd`, `incus-admin`, `disk`, `libvirt`). Note: `incus` (without `-admin`) is not listed because it is restricted to a per-user project |
| `allowPasswordlessSudo` | `false` | accept passwordless sudo rules found in readable `/etc/sudoers` or `/etc/sudoers.d` files (and silence `UNREAD sudoers` when those files are unreadable without root) |

**Rules:**

| Rule | System | Severity | Checked by |
|---|---|---|---|
| `FILEVAULT` | macOS | high | `fdesetup status`: `FileVault is On` |
| `SIP` | macOS | high | `csrutil status`: `enabled` |
| `GATEKEEPER` | macOS | high | `spctl --status`: `assessments enabled` |
| `FIREWALL` | macOS | medium | `socketfilterfw --getglobalstate`: enabled |
| `BITLOCKER` | Windows | high | the shell property `System.Volume.BitLockerProtection` of the system drive (no administrator rights needed, unlike `manage-bde`): 1 (on) or 6 (on, locked). Any other state is a finding, its number in the message (8: waiting for activation, encrypted with a clear key, not protected) |
| `DEFENDER` | Windows | high | `Get-MpComputerStatus`: antivirus and real-time protection on unless Defender runs in a passive/EDR-only mode (`Passive`, `Passive Mode`, `EDR Block Mode`, `SxS Passive Mode`); `Not running` or blank is reported; medium when the cmdlet fails (unknown state) |
| `FIREWALL` | Windows | medium | `Get-NetFirewallProfile`: each profile (Domain, Private, Public) enabled (`id` = profile); empty list or failure is reported (unknown state) |
| `DISK-ENCRYPTION` | Linux (bare metal) | high | `lsblk -J`: `/` sits on a `crypt` / `crypto_LUKS` volume; skipped in VMs and containers (`systemd-detect-virt`) where storage is managed by the host. `zfs_member` alone or missing/failed `lsblk` is `UNREAD` |
| `MAC` | Linux | medium | AppArmor (`/sys/module/apparmor/parameters/enabled` = `Y`, or `aa-enabled`) or SELinux (`/sys/fs/selinux/enforce` = `1`, or `getenforce` = `Enforcing`); skipped in containers |
| `FIREWALL` | Linux | medium | UFW (`/etc/ufw/ufw.conf` has `ENABLED=yes`, and `ufw.service` active when systemd is running), `firewalld`, `nftables`, `netfilter-persistent` or `iptables` active; skipped in containers. Partial `systemctl` output when UFW is enabled is `UNREAD` |
| `SSH-PASSWORD` | Linux (when `sshd` active) | high | `/etc/ssh/sshd_config` (following `Include`, before `Match`, first value wins): `PasswordAuthentication no` expected, `KbdInteractiveAuthentication` / `ChallengeResponseAuthentication` must not be `yes`, and `PermitEmptyPasswords` must not be `yes`. Unreadable config when sshd is active is `UNREAD` |
| `SSH-ROOT` | Linux (when `sshd` active) | high | `/etc/ssh/sshd_config`: `PermitRootLogin` must not be `yes` |
| `PRIVILEGED-GROUP` | Linux | high | current user belongs to a root-equivalent group (`docker`, `lxd`, `incus-admin`, `disk`, `libvirt`) not listed in `allowedPrivilegedGroups` (`id` = group name); skipped in containers |
| `SUDO-NOPASSWD` | Linux | high | readable `/etc/sudoers` or `/etc/sudoers.d/*` contains a `NOPASSWD:` rule applying to the user, one of their groups, or `ALL` (never invokes `sudo`). Unreadable sudoers files emit `UNREAD` (`id` = `sudoers`) |
| `OPEN-PORT` | macOS, Linux, Windows, any system with `lsof` | medium | `ss -H -tlnp` (Linux, falling back to `lsof`), `lsof -nP -iTCP -sTCP:LISTEN` (macOS/other Unix; missing `lsof` on macOS is `UNREAD`), or `Get-NetTCPConnection -State Listen` and `Get-Process` (Windows): a listener on `*`, `0.0.0.0`, `[::]` (`::`) outside `allowedListeners` (`id` = `process:port`; processes owned by other accounts appear as `unknown process` without root) |

On macOS, a command not found is a finding (unknown state), not a success. On Linux, all checks are read-only without root (`ss`, `systemctl`, `lsblk`, `systemd-detect-virt`, `/etc/ufw/ufw.conf`, `/etc/ssh/sshd_config`, `/sys/...`); inside VMs `DISK-ENCRYPTION` is skipped, and inside containers host-kernel checks (`DISK-ENCRYPTION`, `MAC`, `FIREWALL`) are skipped. On Windows, a single Windows PowerShell call (`-NoProfile -NonInteractive`) reads the four states, read-only; a part Windows does not report is a finding (unknown state). Elsewhere, only `OPEN-PORT` is checked; without `lsof` either, the kata is `skipped`.

**Check:** `niwa check K005`.

**Apply:** `niwa apply K005` is **display only** (it never runs `sudo` and refuses `--write` with exit code 2). It prints exact copy-paste commands per finding and per OS (Linux, macOS, Windows), each with its way back, OpenSSH syntax checks (`sshd -t`) and config-order notes, `visudo` reminders, and lockout warnings for firewall and SSH changes (highlighted when `SSH_CONNECTION` is set). For a port, restart the service on `127.0.0.1` or add it to `allowedListeners`.

**Limits:** without root on Linux, `ss -H -tlnp` sees all listening TCP sockets (including system services) but only shows process names for the current user's processes (others appear as `unknown process`), and `ufw` state is read from `/etc/ufw/ufw.conf` + `systemctl` rather than `ufw status` (which requires root); custom raw `iptables`/`nft` rules loaded outside a systemd unit are not detected; on Windows only the system drive is checked for BitLocker, and the BitLocker state numbers other than 1, 2 and 6 come from observation, not from a Microsoft reference; some tools change port on every launch: prefer a process name in `allowedListeners` then.

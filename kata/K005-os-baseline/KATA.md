# K005 · System baseline

**Why:** a system protection turned off one day (troubleshooting, install) often stays off; and a development or MCP server launched by an agent on all interfaces is reachable from the cafe network.

**Target:** the machine. Native commands, read-only, without root or administrator permissions.

**Parameters** (`kata.K005`):

| Parameter | Default | Effect |
|---|---|---|
| `allowedListeners` | `["ControlCenter", "rapportd", "sharingd", "svchost:135", "svchost:7680", "svchost:49664-65535", "lsass:49664-65535", "wininit:49664-65535", "services:49664-65535", "spoolsv:49664-65535"]` | allowed listeners: a process name (all its listeners), `process:port` or `process:first-last` (a port range). The default covers macOS services (AirPlay receiver, Continuity, sharing) and Windows system processes on their RPC ports only: endpoint mapper (135), dynamic RPC (49664-65535), Delivery Optimization (7680). `svchost` and `System` are never allowed as a whole: `svchost` also hosts Remote Desktop (3389), `System` file sharing (445) and every HTTP.sys server, which stay findings. On Windows a process name has no `.exe` |

**Rules:**

| Rule | System | Severity | Checked by |
|---|---|---|---|
| `FILEVAULT` | macOS | high | `fdesetup status`: `FileVault is On` |
| `SIP` | macOS | high | `csrutil status`: `enabled` |
| `GATEKEEPER` | macOS | high | `spctl --status`: `assessments enabled` |
| `FIREWALL` | macOS | medium | `socketfilterfw --getglobalstate`: enabled |
| `BITLOCKER` | Windows | high | the shell property `System.Volume.BitLockerProtection` of the system drive (no administrator rights needed, unlike `manage-bde`): 1 (on) or 6 (on, locked). Any other state is a finding, its number in the message (8: waiting for activation, encrypted with a clear key, not protected) |
| `DEFENDER` | Windows | high | `Get-MpComputerStatus`: antivirus and real-time protection on when Defender runs in `Normal` mode (passive mode: another antivirus is in charge, nothing reported); medium when the cmdlet fails (unknown state) |
| `FIREWALL` | Windows | medium | `Get-NetFirewallProfile`: each profile (Domain, Private, Public) enabled (`id` = profile) |
| `OPEN-PORT` | any system with `lsof`, Windows | medium | `lsof -nP -iTCP -sTCP:LISTEN` (Windows: `Get-NetTCPConnection -State Listen` and `Get-Process`): a listener on `*`, `0.0.0.0`, `[::]` (`::`) outside `allowedListeners` (`id` = `process:port`) |

On macOS, a command not found is a finding (unknown state), not a success. On Windows, a single Windows PowerShell call (`-NoProfile -NonInteractive`) reads the four states, read-only; a part Windows does not report is a finding (unknown state). Elsewhere, only `OPEN-PORT` is checked; without `lsof` either, the kata is `skipped`.

**Check:** `niwa check K005`.

**Apply:** by hand, following the message (System Settings, or the given `sudo` command); for a port, restart the service on `127.0.0.1`.

**Limits:** on Linux, only `lsof` is read (not `ss`); without root, `lsof` only sees the processes of the user running niwa; no dedicated Linux check (encryption, firewall); on Windows only the system drive is checked for BitLocker, and the BitLocker state numbers other than 1, 2 and 6 come from observation, not from a Microsoft reference; some tools change port on every launch: prefer a process name in `allowedListeners` then.

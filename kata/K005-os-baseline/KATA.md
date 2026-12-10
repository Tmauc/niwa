# K005 · System baseline

**Why:** a system protection turned off one day (troubleshooting, install) often stays off; and a development or MCP server launched by an agent on all interfaces is reachable from the cafe network.

**Target:** the machine. Native commands, read-only, without root permissions.

**Parameters** (`kata.K005`):

| Parameter | Default | Effect |
|---|---|---|
| `allowedListeners` | `["ControlCenter", "rapportd", "sharingd"]` | allowed listeners: a process name (all its listeners) or `process:port`. The default covers macOS services (AirPlay receiver, Continuity, sharing) |

**Rules:**

| Rule | System | Severity | Checked by |
|---|---|---|---|
| `FILEVAULT` | macOS | high | `fdesetup status`: `FileVault is On` |
| `SIP` | macOS | high | `csrutil status`: `enabled` |
| `GATEKEEPER` | macOS | high | `spctl --status`: `assessments enabled` |
| `FIREWALL` | macOS | medium | `socketfilterfw --getglobalstate`: enabled |
| `OPEN-PORT` | any system with `lsof` | medium | `lsof -nP -iTCP -sTCP:LISTEN`: a listener on `*`, `0.0.0.0` or `[::]` outside `allowedListeners` (`id` = `process:port`) |

On macOS, a command not found is a finding (unknown state), not a success. Elsewhere, only `OPEN-PORT` is checked; without `lsof` either, the kata is `skipped`.

**Check:** `niwa check K005`.

**Apply:** by hand, following the message (System Settings, or the given `sudo` command); for a port, restart the service on `127.0.0.1`.

**Limits:** on Linux, only `lsof` is read (not `ss`); without root, `lsof` only sees the processes of the user running niwa; no dedicated Linux or Windows check (encryption, firewall); some tools change port on every launch: prefer a process name in `allowedListeners` then.

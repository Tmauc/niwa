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

On macOS, a command not found is a finding (unknown state), not a success. Outside macOS, the four macOS checks do not apply: the kata only checks `OPEN-PORT` and says so here, as the contract has no partial `skip`; without `lsof` either, the kata is `skipped`. None of these commands reads a configuration that would make it execute something else: they report a state (`lsof` reads the kernel tables).

**Check:** `niwa check K005`.

**Apply:** by hand, following the message (System Settings, or the given `sudo` command); for a port, restart the service on `127.0.0.1`.

**Limits:** on Linux, only `lsof` is read (not `ss`, often the only one installed: the kata is then `skipped`); without root, `lsof` only sees the processes of the user running niwa; no dedicated Linux or Windows check (encryption, firewall); a port changes on every launch for some tools: prefer a process name in `allowedListeners` then.

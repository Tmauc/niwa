# K007 · Updates

**Why:** most attacks on a workstation use a flaw already fixed. Automatic updates turned off for one evening, a pause, a pending restart or a broken package list stay silent for months.

**Target:** the machine. Local state only, read-only, without root or administrator permissions. **niwa never refreshes anything over the network**: what is pending is what the system knew at its last check, and `STALE` tells when that check is too old to believe.

**Parameters** (`kata.K007`):

| Parameter | Default | Effect |
|---|---|---|
| `maxCheckAgeDays` | `14` | days without a successful look for updates before `STALE`; on Windows, also the age from which a waiting update is reported while automatic updates work |
| `maxUpdateAgeDays` | `45` | days without any installed update before `STALE`, where the system records it (dnf, pacman, Windows) |

**Rules:**

| Rule | Severity | Linux | macOS | Windows |
|---|---|---|---|---|
| `AUTO-UPDATES` | medium | apt: `unattended-upgrades` installed, `APT::Periodic` on, a security origin allowed, `apt-daily*.timer` enabled. dnf: a `dnf-automatic` timer that installs. pacman: not applicable | `com.apple.SoftwareUpdate.plist` (a management profile wins): nothing explicitly off, macOS updates on | service disabled, `NoAutoUpdate` or `AUOptions` 2-3 policy, updates paused |
| `PENDING` | medium or low | apt: `apt-get -s dist-upgrade` (a simulation), packages from a security archive, one finding (`id` = `security`), low while automatic updates work | `RecommendedUpdates`, one finding each | Windows Update's local store (offline search), one finding each (`id` = KB), with the date Microsoft published it; medium for security, low otherwise; optional updates and Defender definitions left out |
| `REBOOT` | medium | `/run/reboot-required`, or a newer kernel of the same flavour installed, or the running one removed | not read | Windows Update or the component store waits for a restart |
| `STALE` | medium | `check`: last successful `apt update`. `update`: last rpm transaction, last `pacman -Syu` | `check`: `LastSuccessfulDate` | `check` and `update`: Windows Update's own dates |
| `UNREAD` | low or medium | the apt simulation failed | the property list is missing or unreadable | what Windows did not report |

**Pending since when:** Windows gives a date. apt and macOS do not record it: the `id` is stable, so `niwa diff` and `niwa report` give it (`since`).

**Check:** `niwa check K007`.

**Apply:** by hand, following the message.

**Limits:** dnf writes a cache even to answer an ordinary user, so niwa does not ask it what is pending. zypper, apk, Nix and image-based systems (ostree) are `skipped`, and so are Docker and Podman containers, updated by rebuilding their image. An LXC container is checked, its kernel aside. Held packages, Ubuntu Pro (ESM) updates, snap, Flatpak, Homebrew, the App Store, winget and firmware are not checked, nor whether the distribution itself still gets updates. On macOS, the legacy `com.apple.SoftwareUpdate` payload keys are deprecated in macOS 26 in favor of Declarative Device Management (`com.apple.configuration.softwareupdate.settings`), and macOS keeps no restart state an ordinary user can read. macOS and Windows: tested on fixtures only, never run on a real machine yet.

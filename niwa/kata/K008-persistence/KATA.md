# K008 · Persistence

**Why:** malware that wants to survive a restart, and an agent that "just sets up a small service", use the same places: a cron job, a user unit, a Run key, a line in `.bashrc`. The list is short on a healthy machine; what matters is that it changes.

**Target:** the machine. Files and listing commands only (`crontab -l`, the package database, one Windows PowerShell call), read-only, offline, without root or administrator permissions. Nothing found is run, enabled or disabled.

**How to use it:** the first run lists what starts by itself. Approve what you know, by id; from then on an entry in the report is new or changed. Without approving anything, `niwa diff` and `niwa report` give the same signal: the id holds a fingerprint of the command, so a changed command is a new finding, and the old one is resolved.

**Parameters** (`kata.K008`):

| Parameter | Default | Effect |
|---|---|---|
| `approved` | `[]` | ids of the findings you know (`"backup.service 36a81e"`: name, then 6-hex scrypt fingerprint). A suspicious entry can be approved too, only by its exact id |

**Rules:**

| Rule | Severity | Checked by |
|---|---|---|
| `AUTOSTART` | low, high when suspicious | one finding per entry that starts by itself (`id` = name and slow salted fingerprint of what it runs). **Linux**: user crontab, `/etc/crontab`, `/etc/cron.d`, executables of `/etc/cron.{hourly,daily,weekly,monthly,yearly}`, `/etc/init.d`, `/etc/rc.local`, `/etc/update-motd.d` and systemd generators (system and user, including `$XDG_CONFIG_HOME/systemd/user-generators`); systemd user and system services enabled directly (including symlinks pointing outside the unit folders) or through a timer, path or socket; drop-ins (`service.d`, `timer.d`, `path.d`, `socket.d`, global type drop-ins, masked by filename across dirs); non-packaged `/etc/udev/rules.d/*.rules` with `RUN=`; desktop autostart (`[Desktop Entry]` only, respecting `$XDG_CONFIG_HOME`); user git config (`core.hooksPath`, `core.fsmonitor`, `core.sshCommand`, `core.pager`, `diff.external`); Python user `site-packages` `.pth` files with `import`/`exec` lines and `usercustomize.py`/`sitecustomize.py`. **macOS**: user crontab, `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`, user git config and Python hooks. **Windows**: `Run`, `RunOnce`, `Policies\Explorer\Run` keys (user, machine, 32-bit), `HKCU:\Environment\UserInitMprLogonScript`, `Command Processor\AutoRun`, both startup folders, enabled scheduled tasks with a trigger; those under `\Microsoft\` only when suspicious |
| `PRELOAD` | medium, high when suspicious | a library or interpreter/shell hook forced into other programs: `/etc/ld.so.preload`; `LD_PRELOAD`, `LD_AUDIT`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `PYTHONPATH`, `PYTHONSTARTUP`, `PERL5OPT` or `RUBYOPT` in a shell profile, `/etc/environment`, `environment.d`, a crontab, a unit, a launchd job or niwa's own environment |
| `PROFILE` | high | a line of a shell profile (bash, zsh, fish, PowerShell, the user's and the system's) that runs a download or encoded text; aliases and comments aside |
| `UNREAD` | low | a source that should be readable and was not: `crontab -l` failed, a launchd job closed to this account, no known package manager, a part Windows did not report |

**Suspicious** means one of: a download or encoded text piped to an interpreter (`curl … | sh`, `bash -c "$(curl …)"`, `irm … | iex`); PowerShell `-EncodedCommand`; `mshta`, `regsvr32` or `rundll32` on a URL; a program in a temporary folder (or `C:\Users\Public`); a hidden file; and, on Linux and macOS, a program another account can replace, or a missing one it can create.

**On Linux, what a package installed is not listed**, compared with the dpkg, rpm or pacman database. With dpkg, a configuration file changed since its installation is no longer its package's: its entries are listed.

**The fingerprint** uses salted `scrypt` truncated to 24 bits (6 hex digits, capped at 100 entries per run, same pattern as K003) so weak secrets on a command line cannot be brute-forced offline while a changed value still produces a new id. It covers the command (for a systemd service every `Exec…` line, drop-ins included), the whole content of a script in a run folder such as `/etc/cron.daily`, and the content of small user-owned text scripts under `home` (<= 256 KB, outside versioned runtime/cache folders such as mise, nvm, pyenv, rustup, node_modules, `.t3/runtime`, `.orca-remote`).

**Check:** `niwa check K008`.

**Apply:** by hand: `crontab -e`, `systemctl --user disable --now <unit>`, `launchctl bootout gui/$UID <plist>`, Task Manager > Startup apps, Task Scheduler; or approve the id.

**Limits:** compiled binaries and scripts inside versioned runtime folders keep their id if rewritten in place (only their path changes on updates). Out of reach without privileges: crontabs of root and other accounts, `at` jobs (`/var/spool/cron/atjobs`), macOS login items and background items (`sfltool dumpbtm`, System Settings > General > Login Items), macOS `launchd` override database (`/var/db/com.apple.xpc.launchd`), scheduled tasks Windows hides from this account. Not read or not checked: `~/.ssh/rc` (kept unread by policy avoiding `~/.ssh` contents), sourced files referenced dynamically from `.bashrc`/`.zshrc`, `~/.local/bin` shims (only toolchains are checked by K006), systemd units generated at boot or started by D-Bus, macOS `LoginHook`/`LogoutHook` and `/etc/periodic`, Windows services, WMI subscriptions, Winlogon, AppInit_DLLs, IFEO and COM hijacking (Sysinternals Autoruns lists them), browser extensions, editor/agent hooks (covered by K012), kernel modules. A package database altered by root is believed; outside dpkg, a changed configuration file other than `/etc/crontab` is not noticed. Commands are read with simple rules, not a full shell parser: a determined author can hide from "suspicious", not from the list. macOS and Windows: tested on fixtures only, never run on a real machine yet.

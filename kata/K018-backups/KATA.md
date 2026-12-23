# K018 · Backups

**Why:** against ransomware, theft or a dead disk, a recent backup is the last barrier. A backup job that silently stopped, fails every night, or writes only snapshots on the same disk leaves a machine unprotected while looking fine.

**Target:** the machine. Read-only, offline, without root or administrator rights, no network, no dependency. Commands share a 2.7-second budget. The target is under 3 seconds overall, but filesystem reads can take longer.

**What it checks:**
- **macOS:** Time Machine (`tmutil destinationinfo`, `tmutil latestbackup`, `/Library/Preferences/com.apple.TimeMachine.plist`), `launchd` jobs (`launchctl list` exit status, reusing K008 `launchdEntry`), user crontab, and standard config/cache folders (`restic`, `borg`, `kopia`, `duplicity`).
- **Windows:** File History (`%LOCALAPPDATA%\Microsoft\Windows\FileHistory\Configuration\Config1.xml`, `Catalog1.edb` date, BackupLog events), Windows Backup (`ScheduleParams` registry key, event log), enabled scheduled tasks (`Get-ScheduledTask` / `Get-ScheduledTaskInfo`), Kopia config, and restic cache dates — through one read-only Windows PowerShell call without admin rights.
- **Linux:** enabled `systemd` user and system timers/services (reusing K008 `parseUnit`, queried with `systemctl show`), user and system cron (reusing K008 `parseCrontab`), `borgmatic` YAML configs (`repositories:` only), `kopia` `repository.config` (`storage.type` and filesystem `path` only), `Timeshift` (`/etc/timeshift/timeshift.json` and snapshot folder names), `snapper` (`/etc/snapper/configs/*` and `.snapshots/`), `Deja Dup` (`gsettings`), and documented cache dates (`restic`, `borg`, `duplicity` via `stat` and filenames only).

**Parameters** (`kata.K018`):

| Parameter | Default | Effect |
|---|---|---|
| `maxAgeDays` | `7` | days since the last proven successful backup before `BACKUP-STALE` (`medium`) |
| `highAgeDays` | `30` | days since the last proven successful backup before `BACKUP-STALE` (`high`); must be `>= maxAgeDays` |
| `backedUpElsewhere` | `""` | text naming an external backup (e.g. hypervisor or server backup); replaces `NO-BACKUP` when no local tool is detected |

**Rules:**

| Rule | Severity | Meaning |
|---|---|---|
| `NO-BACKUP` | `medium` | no backup tool detected among readable sources. Notes that a VM or server may be backed up from outside (hypervisor) and points to `backedUpElsewhere` |
| `BACKUP-STALE` | `medium`, `high` | last proven successful backup is older than `maxAgeDays` (`medium`) or `highAgeDays` (`high`) |
| `BACKUP-UNKNOWN` | `low` | a backup tool is set up, but no readable proof of its last successful backup was found (never reported as fine) |
| `BACKUP-FAILED` | `high` | a scheduled backup job failed on its last run (`systemctl`, `launchctl`, Task Scheduler, File History / Windows Backup event logs) |
| `BACKUP-SAME-DISK` | `medium` | backups or snapshots live on the same disk/volume as the system or home data (Timeshift BTRFS/root UUID, snapper, local repo path, Time Machine/File History on system disk); warns it does not protect against a dead disk or theft |
| `UNREAD` | `low` | a source that could hold backup configuration or status could not be read without root (never taken for clean) |

**Privacy & secrets boundary:**
- Never reads `.env`, `EnvironmentFile=` targets, `rclone.conf`, password files, SSH keys, or arbitrary script/log contents.
- Cache inspection (`restic`, `borg`, `duplicity`) uses directory listings, filenames, and `stat` `mtime` only — file contents are never opened.
- Scheduled command lines are parsed in memory to identify the backup tool and any safe local repository path; raw commands, flags, environment variables, and URLs with credentials are discarded and never printed.
- Config parsers (`borgmatic`, `kopia`, `timeshift`, `snapper`) retain only safe metadata (local paths, booleans, UUID comparison). All emitted text passes through `clean()` (`src/redact.ts`).
- Finding IDs are stable and contain no dates, PIDs, or credentials.

**Check:** `niwa check K018`.

**Apply:** by hand. Set up an automated, encrypted, off-disk backup (for example `restic`, `borg`/`borgmatic`, `kopia`, Time Machine, or File History to an external/remote destination) and periodically test a restore. For a VM backed up by its hypervisor, set `kata.K018.backedUpElsewhere` in `config.json`.

**Limits:**
- Cannot verify from inside a VM or container whether an external hypervisor backup exists or is recent (`backedUpElsewhere` is a documented acknowledgement, not a verified proof).
- Wrapper shell scripts called from cron/systemd (e.g. `/usr/local/bin/my-backup.sh`) are not read, so backup tools hidden inside custom scripts are not detected.
- `restic` and `borg` cache timestamps (`snapshots/*` `mtime`, `files`/`chunks.archive.d`) reflect local cache updates, which can also be touched by listing/checking commands (`restic snapshots`, `borg list`); `duplicity` manifest/signature filenames and `systemd`/`tmutil`/`gsettings`/`Task Scheduler` reflect recorded runs directly.
- `systemd` `ExecMainExitTimestamp` may be empty after a reboot until the timer runs again (falls back to cache proof when available, else `BACKUP-UNKNOWN`).
- `rclone` jobs are detected only through scheduled jobs (never by reading `rclone.conf`).
- Root-only configs (e.g. `/root/.config/*`, root's crontab, `/.snapshots` mode `0750`) cannot be read without root and are reported as `UNREAD` when visible.
- macOS and Windows collectors were verified on fabricated fixtures only; real-machine verification was run on Linux.

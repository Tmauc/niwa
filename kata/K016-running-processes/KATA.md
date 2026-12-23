# K016 · Running processes

**Why:** K008 shows what starts by itself; nothing else in the suite looks at what is **running right now**. A cryptocurrency miner, a renamed binary dropped in `/tmp`, a deleted fileless payload, or a process imitating `svchost`, `launchd` or `[kworker/0:1]` can run without leaving an obvious autostart entry.

**Target:** the machine. Read-only, offline, without root or administrator rights, no network, no dependency, bounded runtime and output (`MAX_PROCS = 10 000`, `MAX_FINDINGS = 100`).

- **Linux:** reads `/proc` directly (no subprocess).
- **macOS:** two read-only `ps` calls (`pid,ppid,uid,stat,comm` and `pid,args`, separate so spaces in paths stay unambiguous).
- **Windows:** one read-only Windows PowerShell CIM call (`Get-CimInstance Win32_Process`).

All three parsers (`parseLinuxProcEntry`, `parseMacPs`, `parseWinProcesses`) and detection rules (`analyzeProcesses`) are pure functions in `detect.ts`, tested with fabricated fixtures for all three systems.

**Parameters:** none (use `ignore` in `config.json` with `rule` and stable `id` for known false positives).

**Rules:**

| Rule | Severity | What is detected |
|---|---|---|
| `MINER` | `critical`, `high` | **`critical`** only when the command line names a mining pool (`stratum://`, `stratum+tcp://`, `stratum+ssl://`, etc., or a pool option / known pool domain with port). **`high`** when the command line specifies a mining algorithm (`--algo rx/0`, `randomx`, `kawpow`, ...), unmistakable miner-only flags (`--donate-level`, `--randomx-*`, `--cpu-max-threads-hint`, `--huge-pages-jit`, or 2+ miner-style flags), or the program name matches a known miner (even renamed args) |
| `DELETED-BINARY` | `high`, `medium` | Linux only: `memfd:` / `/memfd:` anonymous in-memory execution (`high`), or an executable deleted while running (`(deleted)`) outside package-managed and auto-updating prefixes (`high` in temp/hidden folders, `medium` elsewhere) |
| `SUSPICIOUS-LOCATION` | `high`, `medium`, `low` | **`high`**: executable in `/tmp`, `/var/tmp`, `/dev/shm`, `/private/tmp`, `\temp\`, `\users\public\`, hidden filename (`.foo`), world-writable binary, or non-sticky world-writable parent directory. **`medium`**: non-standard hidden folder under home, or `Downloads` / `Desktop`. **`low`**: `/tmp/go-build*/b*/exe/` (`go run`) and `/tmp/_MEI*/` (PyInstaller self-extractor) — downgraded rather than hidden |
| `MASQUERADE` | `high` | non-kernel user-space process with a bracketed kernel-thread name (`[kworker/0:1]`) or Linux kernel-thread name (`kworker/...`, `ksoftirqd/...`, `kswapd0`, ...), or a system process name (`systemd`, `sshd`, `dbus-daemon`, `launchd`, `WindowServer`, `svchost`, `lsass`, `explorer`, ...) running from an unexpected directory |
| `UNREAD` | `low` | count of processes, executable paths (own-user vs other-user/system), or command lines that could not be read without root, plus truncation if limits were hit (`id` = `"processes"`). Unreadable processes are never treated as clean |

**Excluded legitimate cases (and why):**
- **Kernel threads** (Linux `PF_KTHREAD`, independent of the PID namespace; Windows kernel pseudo-processes `System Idle Process`, `System`, `Registry`, `Memory Compression`, `Secure System`): have no user-space executable or command line by design.
- **Routine upgrades leaving deleted binaries (Linux):** `/usr/{bin,sbin,lib,lib64,libexec}/`, `/{bin,sbin,lib,lib64}/`, `/nix/store/`, `/snap/`, `/opt/{google/chrome,brave.com,microsoft,firefox,vivaldi,discord,slack,spotify,visual-studio-code,cursor,windsurf}/`, `/var/lib/{docker,containerd,containers}/`, and known auto-updating user runtime directories under home.
- **AppImage mounts (Linux):** `/tmp/.mount_[^/]+/` (AppImage mounts its squashfs read-only there). *Caveat:* a hostile process could imitate that directory name.
- **Standard developer tool dot-directories under home:** `.local/{bin,lib,pipx}/`, `.npm-global/`, `.npm-packages/`, selected `.local/share/<tool>/` subdirectories (`claude/versions/`, `mise/`, `uv/`, `pipx/`, `pnpm/`, `flatpak/`, `JetBrains/`, `Steam/`, `containers/`, `podman/`, `virtualenvs/`, `fnm/`, `nvm/`, `yarn/`, `go/`, `node/`), `.nvm/`, `.bun/`, `.cargo/`, `.rustup/`, `.pyenv/`, `.asdf/`, `.mise/`, `.volta/`, `.t3/runtime/`, `.orca-remote/`, `.vscode*`, `.cursor*`, `.windsurf/`, `.antigravity*`, `.claude/`, `.codex/`, `.gemini/`, `.npm/`, `.pnpm/`, `.yarn/`, `.docker/`, `.colima/`, `.kube/`, `.cache/{ms-playwright,JetBrains,puppeteer,coursier,bazel,node,go-build}/`. Generic `~/.cache/` is **not** excluded so `~/.cache/.x` or `~/.cache/xmrig` is still flagged.
- **Self-extracting temp folders (`go-build`, `_MEI*`):** kept as `low` instead of excluded, because malware can also use PyInstaller (`_MEI*`).

**Why sustained high CPU is not included:**
A single snapshot of process CPU cannot distinguish a legitimate long build, container/VM, video encode, test suite, or local AI job from an unknown CPU burner without a large, brittle allowlist (and macOS `ps %cpu` is a short-window average, Windows CIM exposes cumulative time without instant %). Relying on pool URLs, algorithms, locations, deleted binaries, and masquerading keeps false alerts near zero.

**Secrets and IDs:**
- Command lines are analyzed in memory. Findings omit argument excerpts, including passwords and wallets that may contain spaces.
- Standard home paths replace the account name with a stable pseudonym in IDs, paths and messages.
- Pool URLs in finding IDs strip userinfo, paths, and query parameters (`pool:stratum+ssl://host:port`).
- Finding IDs never include PIDs, dates, counts (`UNREAD` uses `id: "processes"`), or random temp directory names (`go-build-*/b*/`, `_MEI*`, `<uuid>`, `<tmp>`).

**Check:** `niwa check K016`.

**Apply:** by hand only. Findings never advise killing blindly: inspect executable path, owner, parent process, start time, network connections, code signature / package owner, and persistence entries (K008) before stopping an unauthorized process.

**Limits:**
- Without root, other users' and non-dumpable own-user executables (`gpg-agent`, `systemd --user`, `(sd-pam)`) cannot be read on Linux; Windows hides `ExecutablePath`/`CommandLine` of elevated processes. All of these are counted in `UNREAD`.
- Kernel-level hiding (rootkits), short-lived processes that exit between runs, and miners connecting to a proxy using a custom protocol without stratum/miner flags are out of reach of a user-space snapshot.
- macOS and Windows parsers are tested on fabricated fixtures only; real-machine verification was run on Linux.

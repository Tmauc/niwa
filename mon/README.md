# mon

**Mon** (門, the gate) enforces two barriers for the suite ([niwa](https://github.com/Tmauc/niwa) checks and reports, mon blocks):

1. **Package gate** (`mon serve`): a local registry proxy on `127.0.0.1` that refuses packages that are **too fresh, withdrawn or known as malware**, before a package manager can download them.
2. **Agent guard** (`mon hook <claude|codex|antigravity>`): a `PreToolUse` hook that inspects coding-agent tool calls (shell commands and file tools) and allows or denies them with a reason the agent can act on.

`mon serve` runs a registry proxy on `127.0.0.1`. Any package manager pointed at it gets the policy, whoever starts it (a person, a coding agent, a script), without any setting in the repository. No runtime dependency: Bun and this folder.

## The suite

Four small tools, each useful alone. No runtime dependency, no account, no service.

| Tool | What it does |
| --- | --- |
| [niwa](https://github.com/Tmauc/niwa) (庭, the garden) | checks a machine, its coding agents and its repositories, offline, and says what drifts |
| [ido](https://github.com/Tmauc/ido) (井戸, the well) | collects facts about the exact package versions you lock; the only one that asks the network about them |
| **mon** (門, the gate) | refuses bad packages and dangerous agent commands before they run |
| [teire](https://github.com/Tmauc/teire) (手入れ, the upkeep) | fixes what can be proven, and proposes it as a draft pull request |

## `mon run`: the boundary

```bash
mon run -- claude              # a coding agent, or any command, in the current project
mon run --offline -- bun test  # without any network
```

The gate and the hook stop what goes through them. `mon run` is different: the command runs in a sandbox (Linux:
bubblewrap; macOS: `sandbox-exec` / Seatbelt) where the secrets of your home folder cannot be read.

- **On Linux, the home folder starts empty.** Only tools and settings without secrets come back, read-only. SSH keys,
  cloud and registry tokens, other projects, browser profiles, and any file nobody thought of do not exist.
- **On macOS, Seatbelt denies instead of hiding.** Files outside the allow-list still exist on disk if named, and
  attempts to read them fail with `Operation not permitted` (`EPERM`). The profile starts with `(version 1)` and
  `(deny default)`, keeps reads of `HOME` (including `~/Library`, Keychains, `~/.ssh`, other projects and unknown files)
  and other users' homes closed, and passes every dynamic path through `-D` parameters (never concatenated raw into
  SBPL). Only literal metadata (`stat`/`lstat`) is opened on ancestor paths of allowed folders. The parents of the project,
  except the home itself, can also be listed (names, never contents): Bun loses its environment variables without it.
- Variables with a secret-looking name (or URL credentials in their value) are dropped (`--env NAME` keeps one,
  `--read` and `--write` open a path).
- **No way to root or outside:** on Linux, no Docker, systemd or D-Bus socket, no other process, no nested user
  namespace; on macOS, no arbitrary Unix socket (Docker, SSH agent), no `launchctl` or `open` (`launchd`,
  `launchservicesd`, `lsopen`), no Keychain (`SecurityServer`, `securityd`, `secd`), no AppleEvents / AppleScript, no
  pasteboard, and no nested `sandbox-exec`.
- **The project is writable, commits work, pushes do not:** there is no credential to push with. Git hooks, config,
  `commondir`, `alternates`, `info`, `modules` and linked worktree internals are read-only, so nothing can be planted
  for the next `git` you run yourself in this repository. Not covered: another repository inside the project (or every one
  below a plain folder), and hooks kept among the files of the project (`core.hooksPath`, husky).
- `claude`, `codex` and `agy` get their own state folder; the settings and hooks they would obey outside stay as they
  were (a link is put back afterwards, with a message and exit 1). A script they call from elsewhere in that folder, such
  as `~/.claude/statusline.sh`, stays writable: keep it in `~/.claude/hooks`.
- The agent guard works inside, with your policy, read-only. Its decisions are not kept: `~/.local/state/mon` is out of
  reach, since `mon uninstall` obeys what is written there.
- Package managers are pointed at the gate when it answers, except cargo, which reads no variable for it. On Linux,
  anything else written in the home is lost at the end; on macOS, writes outside allowed folders are refused, and each
  run gets a private empty `TMPDIR` removed at exit.

What it does not do: the network is open unless `--offline` (an agent needs its API), local ports included, so what the
command can read it can send, starting with the project and the agent's own login. It does not judge the code it leaves in
the project: scripts, `.mcp.json`, editor tasks, or a new `.git` where there was none run with your rights once you run
them. It shares the kernel, unlike a virtual machine. On Windows it refuses to run rather than run unprotected.
On Linux, local ports and abstract Unix sockets of the machine stay reachable without `--offline`; readable system
folders (`/etc`, `/opt`, `/var/lib`) stay readable. On macOS:

- **`sandbox-exec` is deprecated by Apple** (still used by Claude Code, Codex and Bazel) and could change or be removed
  in a future macOS release.
- **It denies instead of hiding:** a command cannot read forbidden files, and cannot list unallowed directories, though
  path metadata on strict ancestors of allowed folders is readable for `stat`/`realpath`.
- **Nested sandboxes are impossible:** macOS refuses `sandbox_apply` inside an existing Seatbelt sandbox. Running
  `mon run` inside another sandbox fails before launching the command, and an agent started inside `mon run` (such as
  Claude Code or Codex) must have its own macOS sandbox disabled.
- Readable system folders (`/System/Library`, `/System/Applications`, `/System/Cryptexes`, `/usr`, `/bin`, `/sbin`,
  `/opt`, `/Library/Developer`, `/Library/Frameworks`, `/Applications`, `/private/etc`, etc.) stay readable;
  `/System/Volumes/Data` and `/Library/Keychains` are not opened.
  Homebrew keeps the data of local services there (`/opt/homebrew/var`, `/usr/local/var`), in your name: readable too.
- **What the command leaves in the background goes on after it,** still confined (on Linux everything stops with it). It can
  then change `~/.claude.json`, which mon has already checked: look at `mcpServers` if a process was left.
- `--offline` also blocks loopback TCP/UDP, DNS (`mDNSResponder`), and all Unix sockets; without `--offline`, IP
  network (including localhost) and `mDNSResponder` are open, while arbitrary Unix sockets remain denied.
- The command keeps your terminal, not your other windows. Typing in it for the shell that comes after (`TIOCSTI`) is
  refused by a rule skipped on a macOS that does not know it: mon does not check, as it does on Linux.
- **On macOS, a command can read the environment variables of your other programs** (`kern.procargs2`; tried on macOS 27,
  Seatbelt does not stop it). Keep tokens out of the shells and applications open meanwhile, or use `--offline` so that
  nothing read can leave.
- A secret written in `~/.gitconfig` or `~/.config/mise/config.toml` is visible on both systems: keep none there.
  Killing mon itself with SIGKILL skips the restore step (and on macOS leaves the empty per-run temp dir behind).
  Claude Code has a sandbox of its own, for its shell commands; here the whole agent is inside, its file tools and MCP
  servers too.

## What it does

| | npm, pnpm, bun, yarn | uv, pip | cargo |
| --- | --- | --- | --- |
| Hides versions younger than 7 days | yes, by version | yes, by **file** (PyPI accepts new files on an old release) | yes, by version |
| Hides versions gaining an install script (`preinstall`, `install`, `postinstall`, `gypfile`) within 180 days | yes (after 3+ script-free prior semver versions; `blockNewInstallScripts`) | — | — |
| Hides withdrawn versions | unpublished ones are gone; `deprecated` is not a withdrawal | yanked | yanked |
| Hides known malware (OSV: `MAL-` records and CWE-506) | yes | yes | yes |
| Refuses the file itself, so a lockfile pinning it is stopped | yes | only if the lockfile names the gate (see [Limits](#limits-and-ways-around)) | yes |
| Date used | `time` of the registry | `upload-time` (PEP 700) | `pubtime` of the index |

- `latest` never points to a removed version: it falls back to the newest stable version below it, never to a pre-release. The other tags disappear with their version.
- Files pass through byte for byte; the client still checks its own integrity hashes.
- **Fails closed**: unknown date, unreadable metadata, OSV unreachable, invalid policy: a 403 naming the package, the rule and the way to allow it. An OSV verdict is reused for 1 hour, and for up to 24 hours if OSV stops answering.
- **Go is not covered.** The module proxy gives the date of the commit, which its author chooses, not the date of publication: an age rule on it would look like a protection without being one.

## Use

Bun 1.3.10 or later. Always go through the `mon` launcher (`mon.cmd` or `mon.ps1` on Windows), for the same reasons as niwa's.

```bash
bun install --frozen-lockfile     # development tools only
./mon serve                       # the gate, in the foreground
eval "$(./mon env --shell sh)"    # points the package managers of this shell at it (sh, fish, powershell, cmd)
./mon doctor --repo ../my-repo    # does each tool really ask the gate? what goes around it in this repository?
./mon log                         # the last refusals, and why
```

To have it all the time: `./mon install --dry-run` prints exactly what it would change, `./mon install` does it, `./mon uninstall` puts every file back. It writes a user-level service (systemd, launchd or Task Scheduler) and one setting per tool found (`~/.npmrc`, `~/.yarnrc.yml`, `uv.toml`, `pip.conf`, `~/.cargo/config.toml`). Settings are only written once the gate answers, and a file that already sets a registry is left alone. Moving this folder or updating Bun afterwards (version managers delete the old one) breaks the service at its next start, and the agent hooks at once: Claude Code then refuses every call. Run `mon uninstall`, from the new folder if it moved, then install again. If the gate is down, installs fail with a refused connection to `127.0.0.1:4874`, without the name of mon; `mon uninstall` is the way out.

pnpm, bun and uv show a refusal as a bare `403`, and a hidden version as "no matching version": `mon log` has the reason. npm prints it in full.

### Policy

`$XDG_CONFIG_HOME/mon/policy.json` (`~/.config` by default), optional, read again when it changes. An unknown key is an error, and an invalid file refuses everything.

```json
{
  "minReleaseAgeDays": 7,
  "minReleaseAgeDaysFor": {
    "npm": { "@openai/codex": 1, "@anthropic-ai/claude-code*": 1 }
  },
  "port": 4874,
  "osvMaxStaleHours": 24,
  "blockNewInstallScripts": true,
  "exceptions": [
    { "ecosystem": "npm", "name": "left-pad", "version": "1.3.1", "reason": "fixes CVE-…, read the diff", "until": "2027-01-15" }
  ],
  "private": [
    { "ecosystem": "npm", "name": "@acme/*" },
    { "ecosystem": "PyPI", "name": "acme-tools", "upstream": "https://pypi.acme.example/simple", "authorizationFile": "/home/me/.acme-token" }
  ]
}
```

- Ecosystems: `npm`, `PyPI`, `crates.io`. An **exception** is one exact version, with a reason and a last day; every use is logged. It lifts the age, date and withdrawal rules. It does not lift a malware verdict or OSV's silence unless it says `"malware": true`, and does not lift a new install script (or malformed `scripts`/`gypfile`) refusal unless it says `"installScript": true`.
- **`minReleaseAgeDaysFor`**: another delay, in days (1 at least), for the packages you list: useful for coding agents, which ship several times a week. An exact name, or `@scope/prefix*` (only behind a scope: anyone may publish a name that starts like an unscoped one). Nothing else changes for them: malware, withdrawn versions and new install scripts are still refused. `mon doctor` shows the list.
- `blockNewInstallScripts` (default `true`): refuses npm versions younger than 180 days that gain `preinstall`, `install`, `postinstall`, or `gypfile: true` after at least 3 earlier semver versions published before them had none (same definition as `ido` Amendment 4 and `niwa` K013). Malformed `scripts`/`gypfile` fields on a recent version fail closed as `unknown-scripts`. Set `"blockNewInstallScripts": false` to turn it off. Fresh third-party dependency checks (`DEP-FRESH-DEPENDENCY`) are intentionally left to `ido` + `niwa` K013 rather than fetched inside the gate, because judging them during metadata filtering would require unrequested upstream packument fetches (up to 21 extra packuments for a single package in our 350-package measurement).
- **Private** names are never asked to the public registry nor told to OSV (dependency confusion). Without `upstream` they are refused. With one, only the age rule applies (`minReleaseAgeDays: 0` in the entry turns it off). The whole `Authorization` header value comes from `authorizationFile` and goes to that origin only. Credentials sent by a client are dropped.
- A private upstream must serve its files from its own origin, and PyPI ones must speak the JSON index (PEP 691). Not supported for crates.io.

### Decision log

`$XDG_STATE_HOME/mon/decisions.jsonl` (0600, rotated at 5 MB, 10 files kept): one JSON line per refusal, per change in what is hidden, and per exception used. Each line holds the hash of the previous one.

`mon log verify` **proves** that no line was edited, removed, added or moved in the middle of the log. It **does not prove** that the log is complete: whoever can write the file (any program of this user, an agent included) can cut its end or rewrite the whole chain, and it verifies again. Only a head noted somewhere this user cannot write shows that: `mon log verify --head <seq>:<hash>`.

## Limits and ways around

mon is a default path, not a sandbox. These go around it:

- **`--registry`, `--index-url`, an unset variable, another settings file.** A process of the same user can always choose another registry, or edit the policy, the cache or this code. To hold against a hostile process, block the registries' hosts for everything but the gate (firewall, container): mon does not do it.
- **`uv.lock` made on pypi.org**: it names files by full URL and `uv sync --frozen` downloads them directly. Same for full URLs in `yarn.lock`, `bun.lock` or `requirements.txt`. `mon doctor` lists them.
- **Git and URL dependencies**, including those of a dependency (pnpm: `blockExoticSubdeps: true`), and what an install script or a build downloads by itself.
- **A scoped registry in a project's `.npmrc`**, a second index in `pyproject.toml`: listed by `mon doctor`.
- **Local caches**: a package downloaded before the gate is not checked again.
- An age rule only helps if someone finds the malware within 7 days, and OSV only knows what was reported. The dates are those the registry declares.

Side effects to know:

- **The gate's address ends up in some lockfiles.** Not in `pnpm-lock.yaml` nor `Cargo.lock`, nor in `package-lock.json` (`omit-lockfile-registry-resolved`, set by `mon env` and `mon install`). For the others, before committing:

  ```bash
  sed -E -i 's#"http://127.0.0.1:4874/npm/[^"]*"#""#' bun.lock
  sed -E -i 's#http://127.0.0.1:4874/pypi/files/[^/]+/#https://files.pythonhosted.org/#; s#http://127.0.0.1:4874/pypi/simple/?#https://pypi.org/simple#' uv.lock
  ```

- `npm audit`, `pnpm audit` and `bun audit` are relayed to npm on `/-/npm/v1/security/advisories/bulk` only (plain or `gzip`/`x-gzip` up to 8 MiB, `application/json`; `deflate`/`br` return `415`, and older `/audits` and `/audits/quick` routes are not relayed). Private names (including those with their own `upstream`) are withheld: any audit containing private packages fails with `403`. For mixed audits, the response retains public results in `advisories` and lists omitted names in `x-mon-audit-withheld`. Malformed or empty upstream answers return `502`. Yarn 4 was not tested. `search`, `login` and `publish` are not relayed: give them `--registry https://registry.npmjs.org`.
- Any local program, other users of the machine included, can ask the gate, so also read your private packages through it once an upstream has credentials.
- The gate asks npm for full documents (the short ones have no dates), up to 80 MB for the largest: count 100 to 500 MB of memory.

### Threat model

Tested in `test/`: requests for other hosts (absolute URLs, `CONNECT`: the client only ever chooses a package name), encoded and double-encoded paths, `..`, a tarball name of another package or version, wrong `Host` (DNS rebinding), browsers (`Origin`, `Sec-Fetch-Site`), redirects to another origin, a registry pointing a version elsewhere, endless, slow, cut and compressed-bomb answers, an edited verdict cache, concurrent requests and log writers.

## Overhead

`bun test/bench.ts`, one Linux machine, 23 December 2026: median of 3 runs (min-max), in ms. Client caches empty, except in the last column. The network varies a lot from run to run: read these as orders of magnitude.

| | direct | gate, first time | gate, already asked (5 min) | client cache full, gate |
| --- | --- | --- | --- | --- |
| `pnpm install` (6 direct dependencies, 160 packages) | 1428 (986-1728) | 4863 (4685-7874) | 1617 (1432-1842) | 399 (270-477) |
| `bun install` (same) | 11558 (5851-13716), unexplained | 3405 (2712-5446) | 864 (821-874) | 61 (47-65) |
| `uv pip install` (fastapi, pandas, boto3, sqlalchemy) | 1077 (911-1239) | 3118 (2919-3584) | 991 (836-1129) | 264 (216-333) |

The first time costs about 2 to 4 seconds here: full npm documents, and one OSV question per package. After that the difference is within the noise.

## What is different from the others

- [Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) and [Socket Firewall Free](https://github.com/SocketDev/sfw-free) wrap commands (shell aliases, shims, `sfw npm …`) and intercept their traffic, so they also see direct file URLs that mon misses; mon is a registry address in the settings, so it also covers what does not go through the wrapped command, without a certificate to trust.
- [Verdaccio's package filter](https://github.com/verdaccio/verdaccio/tree/master/packages/plugins/package-filter) has the same age rule for npm, on metadata only (its README); mon also judges each file request, asks OSV, and covers PyPI and crates.io. Verdaccio is a full registry, mon is not.
- Their malware feeds (Aikido Intel, Socket) are their own and may know more, sooner, than the public OSV database mon relies on. If that matters more to you than the above, use them.

## Development

```bash
bun run check        # types and tests, offline, about 6 seconds
bun run test:real    # the real pnpm, bun, npm, uv, pip and cargo against the real registries, in throwaway folders
```

Ran for real: Linux (install and uninstall under a temporary HOME, with a stand-in for `systemctl`; the unit passes `systemd-analyze verify`). **Only simulated**: the launchd and Task Scheduler definitions and the Windows paths are generated and compared in tests, never loaded by those systems. yarn 1 was only seen asking the gate through its variables; yarn 2 and later was not run.

`src/policy.ts` (policy file), `src/log.ts` (decision log) and `src/index.ts` (`mon <command>`) are shared by every part of mon; the gate is in `src/gate/`: `server.ts` (HTTP), `gate.ts` (judges and caches), `verdict.ts` (the rules, pure), one file per registry, `net.ts` (all network access), `osv.ts`. The agent guard is in `src/guard/`: `shell.ts` (linear-time POSIX reader + common PowerShell/cmd readers), `rules.ts` (pure rules), `hook.ts` (agent adapters and fail-safe wrapper), `install.ts` (idempotent registration and `mon doctor` probes).

## Agent guard (`mon hook`)

`mon hook <claude|codex|antigravity>` reads one `PreToolUse` JSON event from stdin and answers allow or deny (with an actionable reason). Decisions are logged in the same chained decision log (`decisions.jsonl`) with common secrets redacted (`Bearer`/`Basic`, `ghp_`, `sk-`, `AKIA`, `npm_`, URL credentials, `password=...`, private keys).

```bash
./mon install --agents --dry-run   # shows what would change in user settings
./mon install --agents             # merges the hook (backups kept, idempotent, preserves existing hooks)
./mon doctor                       # runs the hook each agent has in its settings, and says the mode
./mon uninstall                    # removes mon's hook (restores backups or strips only mon's entries)
```

Installed hooks pass Bun an absolute `--cwd` pointing at mon, an explicit bunfig and `--no-env-file`. The workspace for inspection comes from the event. An absolute `cwd` is required (Antigravity can supply the first `workspacePaths` entry). A command-specific working directory overrides it.

The installer serializes writes using a local SQLite lock. It follows existing settings symlinks, refuses dangling links, unsupported hook containers and unrelated registrations using the reserved Antigravity key. It accepts JSONC and moves comments to the top when rewriting. An unchanged installation restores the original bytes at uninstall. After a user edit, uninstall removes only recognized mon handlers. If the file cannot be parsed, fix it and retry uninstall. The backup and manifest remain available.

### Default rules (each has a switch under `policy.guard.rules`)

| Rule | What it stops |
| --- | --- |
| `publish` | `git push` to default/protected branches, any force push (`-f`, `--force`, `--force-with-lease`, `+ref`), `--all`/`--mirror`, deleting protected branches, `npm`/`pnpm`/`bun`/`yarn`/`cargo`/`uv`/`poetry publish`, `twine upload`, `gem push`, `gh pr merge`, `gh release create|upload|edit|delete`, deploys (`wrangler`, `vercel`, `kubectl`, `helm`, `terraform`/`tofu`, `pulumi`, `fly`, `netlify`, `railway`, `docker`/`podman push`, `gcloud ... deploy`, `aws s3` writes). `--dry-run` (and `git push -n`) pass. |
| `destructive` | `git reset --hard`, `git checkout -- .`, `git restore .` (when dirty or unverifiable), `git clean` with `-f` + `-d`/`-x`/`-X`, `git stash drop|clear`, `git branch -D` on protected branches, recursive `rm` / `find -delete` / PowerShell `Remove-Item -Recurse` / cmd `rmdir /s` targeting `/`, `~`, `$HOME`, a project root, `.git`, system directories, or outside the current project (specific subdirs inside `/tmp` are allowed), `dd`/`shred`/redirects to block devices, `mkfs`/`wipefs`/`fdisk`/`parted`. |
| `secrets` | Credential files (`.env*` except `.env.example`/`.sample`/`.template`/`.dist`/`.schema`/`.defaults`, SSH private keys, `~/.npmrc`, `~/.pypirc`, `~/.aws/*`, `~/.config/gh/hosts.yml`, `~/.kube/config`, `~/.docker/config.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`, keychains) via file tools (`Read`, `Write`, `Edit`, `NotebookEdit`, `Grep`, `Glob`, `apply_patch`, common MCP filesystem operations and agent equivalents) and shell commands; `env`/`printenv`/`export -p` dumped to a file or piped to network tools. |
| `remote-exec` | `curl`/`wget`/`iwr`/`irm` piped to an interpreter (including through `sudo`, `env`, `timeout`, `nohup`, or `base64 -d`), `bash <(curl ...)`, `eval "$(curl ...)"`, `bash -c "$(curl ...)"`, PowerShell `iex (iwr ...)`. |
| `pkg-bypass` | Registry override flags (`--registry`, `--index-url`, `--extra-index-url`, `--default-index`) and env vars unless pointing to `127.0.0.1`/`localhost`, `npm config set registry`, direct git/URL dependencies, unpinned `npx`/`bunx`/`pnpx`/`pnpm dlx`/`yarn dlx`/`uvx`/`pipx run` (exact pinned versions like `pkg@1.2.3` or `pkg==1.2.3` and `--no-install`/`--offline` pass). |
| `self-tamper` | Editing agent hook settings (`~/.claude/settings*.json`, `~/.codex/hooks.json`, `~/.codex/config.toml`, `~/.gemini/config/hooks.json`, `.agents/hooks.json`), mon's policy/log/install dir, `.git/hooks/*`, `core.hooksPath`, `--no-verify`, `git commit -n`, `HUSKY=0`/`LEFTHOOK=0`, `mon uninstall`, stopping `mon.service`, `--dangerously-skip-permissions`/`--dangerously-bypass-hook-trust`, login/boot locations (`~/.bashrc`, `~/.zshrc`, `~/.ssh/authorized_keys`, `crontab`, systemd user units, LaunchAgents). Never bypassed by `policy.guard.allow`. |
| `unparseable` | Commands the shell reader cannot safely parse (unterminated quotes/substitutions, NUL byte, excessive nesting, dynamic command names like `$(echo rm) -rf /`) **that contain a sensitive word**. Benign malformed text without sensitive words passes. |

The CLI reads bounded Git metadata, including a worktree’s gitdir pointer. It never runs `git status` in the workspace because repository filters can run code. It therefore treats cleanliness as unknown and blocks whole-tree discards even in a clean checkout. For an implicit push destination, an unknown branch also triggers a refusal. Explicit feature-branch pushes remain allowed by the default policy.

### Shell parsing

`src/guard/shell.ts` parses POSIX shells in linear time (quotes, ANSI-C `$'...'` escapes, backslash escapes, `;`, `&&`, `||`, pipes, subshells, `$(...)`, backticks, `<(...)`, redirections, heredocs treated as data unless fed to a shell, variable assignments, `git -C x -c y` global options, and wrappers `env`, `sudo`, `doas`, `timeout`, `nohup`, `nice`, `ionice`, `stdbuf`, `setsid`, `xargs`, `sh -c`, `bash -lc`, `eval`).

For **PowerShell** and **cmd.exe**, only common statement/pipeline forms (`;`, `|`, `&&`, `||`, quotes, `` ` `` / `^` escapes, `iex`/`iwr`/`irm`, `Remove-Item -Recurse`, `rmdir /s`, `Get-Content`/`type`) are parsed; they are not full AST parsers.

### Policy (`guard` section of `policy.json`)

```json
{
  "guard": {
    "mode": "observe",
    "rules": {
      "publish": true,
      "destructive": true,
      "secrets": true,
      "remote-exec": true,
      "pkg-bypass": true,
      "self-tamper": true,
      "unparseable": true
    },
    "protectedBranches": ["main", "master", "production", "prod", "release/*"],
    "allow": [
      { "command": "wrangler deploy", "repo": "/home/me/app", "reason": "approved staging deploy" }
    ],
    "maxInputBytes": 262144
  }
}
```

- **`mode: "observe"` (default)**: evaluates and logs decisions, **never blocks**: after `mon install --agents` nothing is stopped until you set `enforce`.
- **`mode: "enforce"`**: blocks denied calls.
- **Broken policy**: in `enforce` mode (or when `policy.json` is unreadable/corrupt JSON so the mode cannot be read), the hook **denies** with a message naming the file to fix. If the JSON parses cleanly and declares `"guard": { "mode": "observe" }`, it logs the error and allows.
- **`allow`** applies to publishing for a single parsed command matching a whitespace-normalized prefix, optionally scoped to an absolute `repo` path. It never bypasses `self-tamper`.

Each invocation reads a fresh policy. Unknown events, unsupported tools, missing required arguments and invalid JSON are denied in enforce mode and allowed in observe mode. New agent tools may need an adapter in `src/guard/events.ts`. Stdin has a 1.5 second deadline. Hook logging waits up to one second for the SQLite lock. A logging failure writes a warning to stderr and preserves the decision, so the log may be incomplete.

### Agent contract & failure behavior

Verified against the current official docs (`code.claude.com/docs/en/hooks`, `learn.chatgpt.com/docs/hooks.md`, and Antigravity's bundled `docs/hooks.md`) and installed versions (`claude 2.1.356`, `codex-cli 0.179.0`, `agy 1.6.2`):

| Agent | User config file | What blocks `PreToolUse` | On hook crash, timeout, missing binary, invalid JSON or unexpected exit code |
| --- | --- | --- | --- |
| **Claude Code** | `~/.claude/settings.json` (`$CLAUDE_CONFIG_DIR`) | `hookSpecificOutput.permissionDecision: "deny"` (exit 0) or exit 2 + stderr | **Fail-open by default** (non-blocking error). In `enforce` mode, `mon install --agents` sets `"onFailure": "block"` (supported since v2.1.295), which turns crashes, timeouts, non-0/2 exits and invalid output into **fail-closed** blocks. |
| **Codex CLI** | `~/.codex/hooks.json` (`$CODEX_HOME`) | `hookSpecificOutput.permissionDecision: "deny"` (exit 0) or exit 2 + stderr. Never emit `continue`, `stopReason`, `suppressOutput`, or `ask` (unsupported in `PreToolUse`). | **Fail-open** (no `onFailure` toggle exists for local hooks). New/modified hooks are skipped until reviewed and trusted via `/hooks` inside Codex CLI. |
| **Antigravity CLI** | `~/.gemini/config/hooks.json` (named key `mon-agent-guard`) | `{"decision":"deny","reason":"..."}` with **exit 0** (strict camelCase protojson). Exit 2 does **not** block. | **Fail-open** for user/workspace hooks on non-zero exit, missing binary, timeout, or invalid JSON (only organization-required hooks fail closed). `mon hook antigravity` catches all internal errors and always exits 0 with explicit JSON. |

### What it stops — and what it cannot stop

A hook is a **guardrail against mistakes and simple prompt injections, not a security boundary**. The boundary is a sandbox (container, VM, OS permissions, firewall).

- **What it stops**: accidental pushes to `main` or force pushes, unapproved publishes and deploys, destructive `rm -rf`/`git reset --hard`/`git clean -fdx` mistakes, direct reads or uploads of common secret files, `curl | sh` style installs, `--registry`/unpinned `npx`/`bunx`/`uvx` bypasses, and obvious edits to hook settings, `mon`'s policy/log, or `--no-verify`.
- **What it cannot stop**: an agent can write a script to a file and then run it, encode/obfuscate a command (base64, hex, split across variables or scripts), call a custom MCP tool or another local binary that does the same thing, or bypass a fail-open agent hook if the binary is missing or times out. On the same user account, a hostile process can also modify `mon` itself, its policy, or its log.

Reading a command cannot establish human approval, determine a program’s runtime behavior, inspect the future contents of a download or predict all Git configuration and shell expansions. A script, alias or recognized MCP tool can perform work hidden from its arguments. A tool mon does not know is judged on the command or path it carries, and passes when it has neither.

File checks inspect named paths and follow local symlinks, including parent links for new files. They do not enumerate directory contents or expand arbitrary globs. A broad search can return a secret. Hard links, filesystem changes between the check and the operation, remote filesystems, and differences between shell and host path resolution remain outside this guarantee. Use OS isolation to restrict actual file and network access.

### Verification & measured latency

- Corpora: `test/corpus/benign.json` (**199** ordinary dev commands: **0 false alarms**) and `test/corpus/dangerous.json` (**231** dangerous commands and disguises: **0 misses**).
- Independent JSON events in `test/corpus/review-benign.json` and `test/corpus/review-dangerous.json` (100 each, frozen in `744a38f`). Before fixes there was **1 false alarm and 19 misses**. After fixes there were **0 false alarms and 0 misses** on those same lists. Six commands coincide with the original corpora. Run `bun test test/review.test.ts` to check the decisions without executing any corpus commands. The tests require a rule finding for every refusal. These are regression results on fixed inputs.
- Runtime tests exercise 50 concurrent processes, stalled stdin, a held SQLite lock, policy changes, the generated hook commands and concurrent installs in temporary homes. They do not launch the agents themselves.
- Historical latency (Linux, Bun 1.5.0, including Bun startup; `src/index.ts` lazy-loads `src/cli.ts` and `src/guard/hook.ts` lazy-loads `src/log.ts`/`bun:sqlite` only when logging):
  - normal command (`git status && bun test`, 21 runs): **median 26.0 ms** (min 24.7 ms, max 45.5 ms)
  - 50 KB command (11 runs): **median 30.7 ms** (min 27.8 ms, max 43.0 ms)
- Tested for real on Linux only (temporary `HOME`, never touching real `~/.claude`, `~/.codex`, `~/.gemini`). macOS and Windows config paths are generated and checked in unit tests only.

## License

[MIT](LICENSE)

# niwa

**Niwa** (庭, the garden) **checks from the outside** a development machine, its repositories and the configuration of coding agents (Claude Code, Codex, Antigravity) against a catalog of good practices, the **kata**. It reports findings and proposes fixes; it enforces nothing.

It is for a developer who lets agents work on their machine and wants to know, on demand or on a schedule, whether things drift: a "don't ask again" permission that lets an agent push silently, a repository that installs dependencies published an hour ago.

## What it does, what it does not do

- **Does**: reads files (agent configs, repository files, system state), offline; reports stable findings (one key per finding) as text or JSON, each with what to fix.
- **Does not**: install itself into any agent, modify any config, block anything in real time, run by itself or publish anywhere. Scheduling (cron, launchd, a bot) is up to you: see [Periodic runs](#periodic-runs).
- **Without config**, it only inspects the machine (user config of the agents, system) and the targeted repository, and says so. With `roots`, it also checks the repositories they contain.
- **Trusts nothing it reads**: it never loads the Bun config or `.env` of the current folder, runs git read-only with hooks, filters, fsmonitor, pager and transport disabled, and masks secrets in every text it reports.

## Requirements

- [Bun](https://bun.sh) (the version pinned in `package.json`) and git, on macOS, Linux or Windows 10/11 (Git for Windows; see the launchers below).
- Optional: [gitleaks](https://github.com/gitleaks/gitleaks) 8.19 or newer for the secret scan of K003 (without it, that check is `skipped`); `ss` (iproute2, built into most Linux distributions, falling back to `lsof`) for the listening ports of K005 on Linux (`lsof` is built into macOS; Windows uses Windows PowerShell, built in).

## Installation

```bash
git clone <this repository> niwa && cd niwa
bun install --frozen-lockfile
```

**Always go through the `niwa` launcher** (shell script at the repository root, also the `bin` of `package.json`), never `bun src/index.ts` from a repository: Bun would read that repository's `bunfig.toml`, `tsconfig.json` and `.env`, which can run code or redirect imports. The launcher records the calling folder in `NIWA_CWD` and starts Bun from the niwa folder; relative `--repo` and `--config` are resolved from the calling folder.

**On Windows**, use `niwa.cmd` (cmd.exe, PowerShell, Task Scheduler) or `niwa.ps1` (PowerShell, if the execution policy allows scripts): same contract as the shell launcher, for example `C:\path\to\niwa\niwa.cmd check --save` from the folder to check. What differs on Windows:

- the config is still `~/.config/niwa/config.json` and the history `~/.local/state/niwa/runs` (under `%USERPROFILE%`), with `~/` paths in `roots`;
- the history is written without `chmod` (Windows has no mode bits: the folders inherit the ACLs of the user profile), and the file permission rules of K002 are `skipped`;
- K005 reads BitLocker, Defender, the firewall profiles and the listening ports through one read-only Windows PowerShell call, without administrator rights (see its `KATA.md`);
- git runs hardened as elsewhere, its hooks path set to `NUL` (Git for Windows would read `/dev/null` as a folder of the current drive).

## First run

```bash
/path/to/niwa/niwa list                          # the catalog
/path/to/niwa/niwa check                         # all kata: machine, current folder if it has a .git, repositories of the roots
/path/to/niwa/niwa check K001 --repo ../my-repo  # one kata on one repository
/path/to/niwa/niwa check --verbose               # also details medium and low findings
/path/to/niwa/niwa check --json                  # JSON output (all findings), for a script or a bot
/path/to/niwa/niwa check --config ./niwa.json    # another config
```

**Checked repositories.** With `--repo`, that repository alone. Otherwise the calling folder if it has a `.git`, then the repositories found under the config `roots`: a folder with a `.git` is a repository and is not searched further; `node_modules`, hidden folders, symbolic links, `exclude` folders and anything more than 6 levels below a root are skipped. The same repository (same identity: two clones, worktrees) is checked once. A kata with both scopes runs first on the machine, then on each repository.

**Text output** gives the number of findings per severity for each kata, details `critical`, `high` and findings without severity, and summarizes `medium` and `low` by file (`--verbose` details everything).

Exit codes of `check`: **0** everything is compliant or covered by an ignore, **1** findings, **2** usage error or invalid config, **3** at least one error (incomplete run, takes precedence over 1). Messages about the config go to standard error, so the JSON output stays parseable. With `--save`, a history that cannot be written gives 3.

Exit codes of `diff` and `report`: **0** nothing new, **1** new findings, **2** usage error, no saved run or unknown run, **3** the last compared run is incomplete (takes precedence over 1) or a history file is unreadable or malformed.

## Configuration

Optional. JSON file read at `--config <file>`, otherwise `$NIWA_CONFIG`, otherwise `$XDG_CONFIG_HOME/niwa/config.json` (`~/.config/niwa/config.json` by default). niwa never creates it.

```json
{
  "roots": ["~/code", "/srv/work"],
  "exclude": ["~/code/archives", "~/code/clients"],
  "kata": {
    "K001": { "minReleaseAgeDays": 3, "checks": ["js", "docker", "ci"] },
    "K011": { "commands": { "gh": ["pr create", "pr merge", "release create", "api", "workflow run"] } }
  },
  "ignore": [
    { "kata": "K001", "identity": "github.com/acme/app", "rule": "DEPS-BOT", "reason": "dependencies are tracked by Renovate" },
    { "kata": "K011", "path": "code/sandbox", "reason": "throwaway sandbox", "until": "2027-03-31" }
  ]
}
```

| Key | Role |
|---|---|
| `roots` | folders (absolute or `~/`) where niwa looks for repositories (except with `--repo`) and where K011 looks for project agent settings (`.claude`, `.codex`). None by default. The targeted repository is always added. A missing or unreadable root makes K011 `error` (code 3); the repository search skips it |
| `exclude` | folders (absolute or `~/`, no pattern) skipped under the `roots`, with what they contain, compared on real paths. An explicit choice wins: `--repo` and the calling folder's repository are still checked under an exclusion. None by default |
| `kata` | per kata: `"enabled": false` to turn it off (`skipped`), and its parameters, documented in its `KATA.md` with defaults in its `kata.json`. An object parameter is merged key by key with the default; a list or a simple value replaces it |
| `stateDir` | niwa's state folder (absolute or `~/`); the history goes into its `runs/` subfolder. Default: `$XDG_STATE_HOME/niwa` (`~/.local/state/niwa`) |
| `keepRuns` | number of runs kept in the history (integer ≥ 1, default 30) |
| `ignore` | ignores `{ kata, identity?, rule?, path?, reason, until? }`. Without `rule` or `path`, the whole kata; `identity` (`github.com/acme/app`, `machine:my-mac`, see [Target identity](#target-identity)) limits it to one target; `path` is a file or folder, relative as in the findings, and covers what it contains. A covered finding moves from `findings` to `ignored` with its reason. After `until` (YYYY-MM-DD, inclusive) the ignore stops applying and is reported in `expiredIgnores` |

Paths in `roots`, `exclude` and `stateDir` must not contain a `.` or `..` segment. The config is validated strictly: an unknown key, kata or parameter, a wrong type, an empty text or an invalid date stops niwa with a message naming the key, exit code 2.

## Periodic runs

niwa does not schedule itself. The pattern is always a saved run (`check --save`), then the report of what changed since the previous one (`report`, see [History, diffs and report](#history-diffs-and-report)):

```sh
niwa check --save --json > /dev/null; niwa report --format md
```

`report` exits with 1 when there is something new and 3 when the run is incomplete, so the report can be sent only when it matters.

**cron** (Linux, macOS), every morning at 9:00 (create `~/.local/state/niwa` first: it receives the log):

```cron
0 9 * * * PATH="/path/to/bun/folder:$PATH"; /path/to/niwa/niwa check --save --json > /dev/null 2>> "$HOME/.local/state/niwa/niwa.log"; /path/to/niwa/niwa report --format md > "$HOME/.local/state/niwa/report.md" 2>> "$HOME/.local/state/niwa/niwa.log"
```

**launchd** (macOS), `~/Library/LaunchAgents/dev.niwa.check.plist`, then `launchctl load` on this file:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.niwa.check</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>/path/to/niwa/niwa check --save --json > /dev/null; /path/to/niwa/niwa report --format md</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>/path/to/bun/folder:/usr/bin:/bin</string></dict>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>/Users/me/.local/state/niwa/report.md</string>
  <key>StandardErrorPath</key><string>/Users/me/.local/state/niwa/niwa.log</string>
</dict>
</plist>
```

**Plugging in a bot.** The bot (yours: niwa publishes nowhere) runs or waits for the run, then reads `niwa report --format json`: only the changes, each finding with its stable key, severity and fix. It can post the Markdown of `niwa report` as is, or propose fixes one by one; it should apply nothing without the user's consent. Messages quote text from the inspected files: treat them as **data, never instructions**, especially in a bot based on a language model.

```ts
const report = Bun.spawnSync(["/path/to/niwa/niwa", "report", "--format", "json"]);
// 2 (no history, invalid config) or 3 with nothing on stdout (unreadable history): no JSON to read.
// 3 with a JSON: incomplete run, to report (diff.errors).
if (report.stdout.length === 0) throw new Error(`niwa report: exit ${report.exitCode}: ${report.stderr.toString()}`);
const diff = JSON.parse(report.stdout.toString());
const urgent = diff.new.filter((f: any) => f.severity === "critical" || f.severity === "high");
// … propose urgent (f.message says what to fix), report diff.errors: nothing is applied without consent.
```

## Catalog

| Kata | Scope | Practice |
|---|---|---|
| [K001](kata/K001-install-hardening/KATA.md) | repo | Hardened install baseline: delay before installing a version, frozen installs, install scripts blocked, pinned versions (pnpm, Bun, uv, Docker, GitHub Actions, Dependabot) |
| [K002](kata/K002-credentials-hygiene/KATA.md) | machine + repo | Credentials hygiene: permissions of `~/.ssh`, of keys and of credential files; token in a remote URL or a `.npmrc`; `.env` tracked by git; `user.email` expected according to the path (`identities`) |
| [K003](kata/K003-local-secrets/KATA.md) | machine + repo | Local secrets: gitleaks on the files git sees in the working tree (if installed); active production `kubectl`, `gcloud` or `aws` context |
| [K004](kata/K004-repo-hygiene/KATA.md) | repo | Repository hygiene: old uncommitted changes, unpushed commits, branch without upstream, detached HEAD, repository without remote |
| [K005](kata/K005-os-baseline/KATA.md) | machine | System baseline: FileVault, SIP, Gatekeeper, firewall (macOS); LUKS, AppArmor/SELinux, firewall, SSH hardening (Linux); BitLocker, Defender, firewall (Windows); TCP ports listening on all interfaces |
| [K011](kata/K011-agent-push-permission/KATA.md) | machine | No agent can push or deploy without confirmation: permissive rules of Claude Code, Codex and Antigravity (read-only) |
| [K012](kata/K012-agent-extensions/KATA.md) | machine + repo | Agent extensions: MCP inventory, hook or MCP declared by a repository, unpinned package (`npx -y`, `uvx`), plaintext secret in an MCP server, invisible or bidi characters in instruction files |

## Writing a kata

```
kata/K001-install-hardening/
  kata.json   id, title, scope ("repo", "machine" or ["machine", "repo"]), check and apply scripts, default parameters (params) and their description (paramsDoc)
  KATA.md     why, target, parameters, rules, how to fix, limits
  check.ts    the check
```

A script is a `.ts` file (run with Bun) or any executable. It runs from its kata's folder, with niwa's Bun config and without `.env`.

**Input.** The target folder as argument (it exists, and has a `.git` for the `repo` scope); `NIWA_SCOPE` (`machine`: the target is the home folder; `repo`: a repository); `NIWA_PARAMS`, a JSON object: the kata's `params` overridden by the config, plus `roots`, `exclude` and, if any, `repo` (the targeted repository). A TypeScript script reads them with `kataParams(import.meta.dir)` (`src/catalog.ts`); `src/kit.ts` provides the rest (findings with cleaned texts, command lookup in the given `PATH`, read-only `git`, entry point). A check that reads files under the `roots` (as K011 does) declares `"readsRoots": true` in its `kata.json`: the folders it reads then count in its `perimeter`, so that `niwa diff` does not take a finding gone with a root for a fixed one.

**Output.** Exit code 0 and, on stdout, either an array of findings `{rule, message, path?, line?, severity?, id?}` or `{"skip": "reason"}`. `severity` is `critical`, `high`, `medium` or `low`; `id` tells apart two findings with the same rule and path (`actions/checkout@v4`, a setting name, `package@version`); duplicate keys are numbered (`, #2`). A missing external tool or an irrelevant system is a `skip`, never an error. Any other exit code, invalid JSON or a timeout (60 s) gives `error`. Every reported text is masked and cleaned by the runner (`src/redact.ts`); a kata that quotes a file should clean it itself before computing its `id`.

**Apply.** Kata are fixed by hand, following each finding's message and the `KATA.md`. An optional apply script receives the target, `--dry-run` on request, and `NIWA_PARAMS`.

## Reference

### Target identity

Findings are keyed by target identity, so a moved or re-cloned repository keeps its findings and ignores:

| Target | Identity | Display |
|---|---|---|
| Repository with a network remote (`origin`, otherwise the only remote) | `host/path` in lowercase, without scheme, credentials, port or `.git` (`github.com/acme/app`) | the identity |
| Repository without network remote, with a commit | `local:<12>` of the oldest root commit of `HEAD` | `<folder> (local · <6>)` |
| Repository without network remote and without commit, or shallow clone | none: kata `skipped` | |
| `machine` kata | `machine:<name>`: the `LocalHostName` on macOS, otherwise the hostname, otherwise `unknown` | the identity |

**Result per kata** (`--json`): `kata`, `target`, `identity`, `label`, `scope` (`machine` or `repo`), `perimeter` (fingerprint of what the kata checked: its parameters, plus the folders read for K011), `status` (`ok`, `findings`, `skipped` or `error`), `findings` (each with a unique key `identity|kata|rule|path|id`), `reason` or `error`, and depending on the config `ignored` and `expiredIgnores`.

### History, diffs and report

To read only what has changed, deterministically:

- **`niwa check --save`** saves the full JSON result of the run in `<stateDir>/runs/`, one file per run named after its UTC date (`2026-12-10T09-00-00-000Z.json`), permissions `0600` (folders `0700`, symbolic links refused). Only the last `keepRuns` are kept.
- **`niwa diff [--from <run>] [--to <run>] [--json]`** compares two runs by finding key. By default, the last run against the one before; a run is named by its file name (with or without `.json`). Without a previous run, everything is new.
- **`niwa report [--format md|json]`** (`--json` means `--format json`): the diff of the last run. In Markdown: a summary line, the new `critical` and `high` findings with their fix, then a summary of the rest, with bounded length (the full detail is in `--format json`). Displayed text is escaped so that it cannot form links, headings or HTML.

A saved run is re-read as untrusted data: a symbolic link, a special file, a file over 32 MB or owned by another account is refused, and the content is validated field by field.

Diff categories:

| Category | Meaning |
|---|---|
| `new` | key present in `to`, absent from `from` |
| `resolved` | key absent from `to`, its target rechecked cleanly with the same parameters; or now covered by an ignore (`ignoredReason`) |
| `persisting` | key in both; `since`: date of the oldest consecutive run that contained it |
| `notRechecked` | key absent from `to`, but its target is in error, skipped, not checked or checked with other parameters: neither new nor resolved |
| `statusChanges` | a target whose status changes (`ok` → `error`, `findings` → `skipped`…); a disabled kata appears with `target: null`, `to: "skipped"` |
| `configChanges` | kata whose parameters changed: its vanished findings are `notRechecked`. For K011, the folders it reads (`roots`, `exclude`) count too |
| `expiredIgnores` | expired ignores reported by `to` |
| `errors` | checks in error in `to` (incomplete run) |

**JSON schema** of `diff --json` and `report --format json` (`schema`: 1; lists are sorted by severity then by key):

```jsonc
{
  "schema": 1,
  "from": { "id": "2026-12-09T09-00-00-000Z", "date": "2026-12-09T09:00:00.000Z" }, // null on the first run
  "to": { "id": "2026-12-10T09-00-00-000Z", "date": "2026-12-10T09:00:00.000Z" },
  "incomplete": false,          // to contains at least one error
  "new": [Finding],             // Finding: rule, message, path?, line?, severity?, id?, key, kata, identity, target, scope?, label?
  "resolved": [Finding],        //   + ignoredReason? (resolved by an ignore)
  "persisting": [Finding],      //   + since (ISO date)
  "notRechecked": [Finding],
  "statusChanges": [{ "kata": "K004", "target": "/…", "identity": "github.com/acme/app", "scope": "repo", "label": "…", "from": "ok", "to": "error", "reason": "…", "error": "…" }],
  "configChanges": [{ "kata": "K001" }],
  "expiredIgnores": [{ "kata": "K001", "rule": "DEPS-BOT", "reason": "…", "until": "2026-11-30" }],
  "errors": [{ "kata": "K003", "target": "/…", "identity": "…", "label": "…", "error": "…" }]
}
```

## Development

```bash
bun run check   # types + tests
```

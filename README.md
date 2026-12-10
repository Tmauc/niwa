# niwa

**Niwa** (庭, the garden) **checks from the outside** a development machine, its repositories and the configuration of coding agents (Claude Code, Codex, Antigravity) against a catalog of good practices, the **kata**. It reports findings and proposes fixes; it enforces nothing.

The idea comes from Lauren Tan's talk, *All Code Is Slop (Except Mine)*: every time you correct an agent, the fix must become a deterministic check, not one more instruction. A kata is a practice written once and for all, with its check, its documentation and its tests.

## Who it is for

For a developer who has agents working on their machine and wants to know, on demand or at regular intervals, whether the config of these agents and their repositories drift: a "don't ask again" permission that lets them push silently, a repository that installs dependencies published an hour ago. They run it knowingly and choose the kata, their settings and their ignores.

## What it does, what it does not do

- **Does**: reads files (agent configs, files of a repository), offline; reports stable findings (one key per finding) as text or JSON; says for each one what to fix.
- **Does not**: it does not install itself into any agent, does not modify any config, does not block anything in real time, does not run by itself and publishes nowhere. Periodic runs (cron, launchd, a bot) are up to you: see the examples below; `check --save`, `diff` and `report` only give what has changed.
- **Without config**, it only inspects the machine (user config of the agents, system) and the targeted repository, and says so. With `roots`, it also finds the repositories they contain.
- **Trusts nothing it reads**: it never loads the Bun config or the `.env` of the current folder (a repository can be booby-trapped), and any text it reports is masked (secrets) and only then truncated, and cleaned (see below).
- **An inspected repository is hostile**: every call to git goes through `src/kit.ts`, without any inherited `GIT_*` variable, without pager, optional lock, fsmonitor, hook, external diff, signature verification (`log.showSignature`) or transport (`protocol.allow=never`), and never through a command that reads the working tree through the `.gitattributes` filters (`git status`, `diff`, `add`): modified files are found by comparing the index (`ls-files --debug`) with the disk, then via `hash-object --no-filters`. A ref or a path coming from the repository goes after `--end-of-options` (or `--`). An unreadable file, a broken or looping link, a FIFO do not crash a kata: they are skipped (K011 reports an unreadable agent setting, `UNREADABLE`).

## Usage

```bash
bun install --frozen-lockfile      # in the niwa folder
/path/to/niwa/niwa list                          # the catalog
/path/to/niwa/niwa check                         # all kata: machine, current folder if it has a .git, repositories of the roots
/path/to/niwa/niwa check K001 --repo ../my-repo  # one kata on one repository
/path/to/niwa/niwa check --verbose               # also details medium and low findings
/path/to/niwa/niwa check --json                  # JSON output (all findings), for a report or a bot
/path/to/niwa/niwa check --config ./niwa.json    # another config
/path/to/niwa/niwa check --save                  # also saves the run in the history
/path/to/niwa/niwa diff                          # what changed between the last two saved runs
/path/to/niwa/niwa diff --from <run> --to <run> --json
/path/to/niwa/niwa report                        # the diff of the last run, in Markdown ready to publish
/path/to/niwa/niwa report --format json          # the same, in JSON, for a bot
```

**Always go through the `niwa` launcher** (shell script at the repository root, also declared as `bin` in `package.json`), never through `bun src/index.ts` from a repository: Bun reads, in the folder where it starts, the `bunfig.toml` (a `preload` there runs code), the `tsconfig.json` or `jsconfig.json` (`paths` there divert niwa's imports to a file of the repository) and the `.env` (which can change `NIWA_CONFIG`). The launcher records the calling folder in `NIWA_CWD`, moves into the niwa folder (`cd`) and runs `bun --config=<niwa>/bunfig.toml --no-env-file <niwa>/src/index.ts`; niwa then resolves relative `--repo`, `--config` and `$NIWA_CONFIG` from `NIWA_CWD`, into absolute paths, and the default repository is that calling folder. The kata scripts are run the same way, from their own folder. On Windows (without a POSIX shell), in PowerShell: `$env:NIWA_CWD = (Get-Location).Path; Push-Location C:\path\to\niwa; bun --config=bunfig.toml --no-env-file src/index.ts check; Pop-Location`.

**Checked repositories.** With `--repo`, that repository alone. Otherwise, the calling folder if it has a `.git`, then the repositories found under the config `roots` (`src/discover.ts`): a folder that contains a `.git` (folder, or file for a worktree) is a repository and is not searched further (a nested repository is not taken); `node_modules`, hidden folders and symbolic links are not walked, nor anything more than 6 folders below a root, nor an `exclude` folder or what it contains. The same repository (same identity, see below: two clones, worktrees) counts only once, the first one found. Each `repo`-scope kata runs on each of them; a kata with both scopes runs first on the machine. Checks run in parallel (as many as there are cores); the identity of the found repositories is read beforehand, one after the other (a few seconds for hundreds of repositories).

By default, the text output gives for each kata the number of findings per severity; a kata with several targets gives a summary line, details the targets with findings or errors and counts the others (compliant, ignored with their reason); when `medium` or `low` findings exist, it summarizes them by file and only details the `critical`, the `high` and the findings without severity (`--verbose` details everything).

Exit codes of `check`: **0** everything is compliant or covered by an ignore, **1** findings, **2** usage error or invalid config, **3** at least one error (incomplete run, takes precedence over 1). Messages about the config (missing, without root) go to standard error: the JSON output stays readable. With `--save`, a history that cannot be written gives 3.

Exit codes of `diff` and `report`, on the same model: **0** nothing new, **1** new findings, **2** usage error, no saved run or unknown run, **3** the last compared run is incomplete (an error, takes precedence over 1) or a history file is unreadable or malformed.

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
| `roots` | folders (absolute or `~/`, without a `.` or `..` segment: refused, code 2) where niwa looks for the repositories of the `repo` kata (except with `--repo`), and where K011 looks for the projects' agent settings (`.claude`, `.codex` folders). None by default. The targeted repository (`--repo` or current folder) is always added to them. A missing or unreadable root makes K011 `error` (code 3); the repository search skips it |
| `exclude` | folders (absolute or `~/`, no pattern) excluded under the `roots`: no repository searched, no agent setting read (K011) in these folders and what they contain, compared on their real paths (links resolved; for a missing path, those of its closest existing folder). A `.claude` or `.codex` folder that is a symbolic link is excluded by its location as well as by its target. A root that is itself excluded (or under an exclusion), even missing, is not read, without error; a missing exclusion has no effect; a `.` or `..` segment is refused (code 2), before any normalization (`~/nope/..` would exclude all of `~`). **An explicit choice wins**: `--repo` and the repository of the calling folder remain checked even under an exclusion, and K011 reads their agent settings (exclusions located inside still apply there). A worktree or a clone outside the exclusion remains a separate folder: checked. None by default |
| `kata` | per kata: `"enabled": false` to turn it off (`skipped`), and its parameters. Each kata documents its own in its `KATA.md`, with their default values in its `kata.json`. An object parameter is merged key by key with the default; a list or a simple value replaces it |
| `stateDir` | niwa's state folder (absolute or `~/`, without a `.` or `..` segment); the history goes into its `runs/` subfolder. Default: `$XDG_STATE_HOME/niwa` (`~/.local/state/niwa`) |
| `keepRuns` | number of runs kept in the history (integer ≥ 1, default 30); the oldest are deleted at each `--save` |
| `ignore` | ignores `{ kata, identity?, rule?, path?, reason, until? }`. Without `rule` or `path`, the whole kata; `identity` (`github.com/acme/app`, `machine:my-mac`, see below) limits the ignore to one target; `path` is a specific file or folder (relative as in the findings), which also applies to what it contains (`/`, `.` or `~` refused). A covered finding leaves `findings` and moves into `ignored` with its reason. `until` (YYYY-MM-DD, inclusive): after this date, the ignore stops applying and the report flags it (`expiredIgnores`) |

**Strict validation**: an unknown key, an unknown kata or parameter, a type different from the default value, an empty text, a negative number (when the default is a positive integer), an invalid date, a `--config ""` or unreadable JSON stops niwa with a message that names the key (`kata.K001.minReleaseAgeDays: same type as the default value…`), exit code 2. Values specific to a kata (an unknown family in `checks` of K001) are checked by the kata, which then exits with `error`. `niwa list` does not read the config.

## A kata

```
kata/K001-install-hardening/
  kata.json   id, title, scope ("repo", "machine" or ["machine", "repo"]), check and apply scripts, default parameters (params) and, if needed, their description (paramsDoc)
  KATA.md     why, target, parameters, what it checks, limits, how to fix
  check.ts    the check
```

A script is a `.ts` file (run with Bun) or any executable.

**Contract of a check.** The script receives the target as argument (niwa has verified that it exists, and that it has a `.git` for the `repo` scope), the checked scope in **`NIWA_SCOPE`** (`machine`: the target is the home folder; `repo`: a repository; useful to the kata with both scopes) and its parameters in the environment variable **`NIWA_PARAMS`**: a JSON object, the `params` of the `kata.json` overridden by the config, plus `roots` (list of absolute folders, possibly empty, the targeted repository included), `exclude` (excluded absolute folders) and, when there is one, `repo` (the targeted repository, `--repo` or calling folder, to read even under an exclusion). A TypeScript script reads them with `kataParams(import.meta.dir)` (`src/catalog.ts`), which falls back to the default values when the variable is missing; `src/kit.ts` provides it with the rest (finding with cleaned texts, command looked up in the given `PATH`, read-only `git`, entry point). A missing external tool or an irrelevant system gives `{"skip": "reason"}`, never an error. It exits with 0 and writes to stdout either an array of findings `{rule, message, path?, line?, severity?, id?}` (`severity`: critical, high, medium or low; `id` stably distinguishes two findings with the same rule and the same path: `actions/checkout@v4`, name of a setting, `package@version`), or `{"skip": "reason"}`. Any other exit code, invalid JSON or a timeout (60 s) gives `error`, never `ok`. Two findings with the same key are all kept: niwa numbers the second (`id` followed by `, #2`), the third (`, #3`)…, in output order. The script runs from its kata's folder, with niwa's Bun config and without `.env`.

**Reported texts.** What a script reports comes from files that niwa does not control. The runner therefore passes every text of every kata (`rule`, `message`, `path`, `id`, reason of a `skip`, error) through `clean` (`src/redact.ts`): secrets masked (credentials in a URL, known tokens, `*_TOKEN=`, `*_KEY=`, `*_SECRET=`, `*PASSWORD*=`, `--token`/`--password <value>`, `Authorization: Bearer …`), ANSI sequences and control characters removed, a single line, bounded length (500 characters for a message). A kata that quotes a file also applies it itself, before computing its `id`.

**Result per kata** (`--json`): `kata`, `target` (`null` if the kata was not run), `identity` and `label` (below), `scope` (`machine` or `repo`: the same folder can be both, `~` when it is also a repository), `perimeter` (fingerprint of what the kata checks on the target: its parameters, without the `roots`, the `exclude`, `--repo` nor the current folder; for a kata that reads files under the `roots`, K011 (`"readsRoots": true` in its `kata.json`), the folders read, links resolved and sorted: the `roots` except those already contained in another one or under an exclusion, plus the targeted repository if it is under an exclusion; and all the exclusions, real paths sorted, absent if there are none), `status` (`ok`, `findings`, `skipped` or `error`), `findings` (each with a unique key `identity|kata|rule|path|id`, without line number; a `|` inside a part is written `%7C`, a `%` `%25`), `reason` or `error`, and depending on the config `ignored` and `expiredIgnores`.

**Target identity** (`src/identity.ts`, read-only, offline):

| Target | Identity | Display |
|---|---|---|
| Repository with a network remote (`origin`, otherwise the only remote) | `host/path` in lowercase, without scheme, credentials, port or `.git` (`github.com/acme/app`) | the identity |
| Repository without network remote, with a commit | `local:<12>` of the oldest root commit of `HEAD` | `<folder> (local · <6>)` |
| Repository without network remote and without commit, or shallow clone | none: kata `skipped` | |
| `machine` kata | `machine:<name>`: the `LocalHostName` on macOS, otherwise the hostname (Linux, Windows), otherwise `unknown` | the identity |

**Apply.** The script receives the target, plus `--dry-run` on request, and `NIWA_PARAMS`. Without a script, the fix is guided by the KATA.md.

## Catalog

| Kata | Scope | Practice |
|---|---|---|
| K001 | repo | Hardened install baseline: delay before installing a version, frozen installs, install scripts blocked, pinned versions (pnpm, Bun, uv, Docker, GitHub Actions, Dependabot) |
| K002 | machine + repo | Credentials hygiene: permissions of `~/.ssh`, of keys and of credential files; token in a remote URL or a `.npmrc`; `.env` tracked by git; `user.email` expected according to the path (`identities`) |
| K003 | machine + repo | Local secrets: gitleaks on the files git sees in the working tree (if installed); active production `kubectl`, `gcloud` or `aws` context |
| K004 | repo | Repository hygiene: old uncommitted changes, unpushed commits, branch without upstream, detached HEAD, repository without remote |
| K005 | machine | System baseline: FileVault, SIP, Gatekeeper, firewall (macOS); TCP ports listening on all interfaces |
| K011 | machine | No agent can push or deploy without confirmation: permissive rules of Claude Code, Codex and Antigravity (read-only) |
| K012 | machine + repo | Agent extensions: MCP inventory, hook or MCP declared by a repository, unpinned package (`npx -y`, `uvx`), plaintext secret in an MCP server, invisible or bidi characters in instruction files |

## History, diffs and report

To read only what has changed, deterministically (neither network nor language model in niwa):

- **`niwa check --save`** saves the full JSON result of the run (the same as `--json`) in `<stateDir>/runs/`: one file per run, named after its UTC date (`2026-12-10T09-00-00-000Z.json`, followed by `-2` for a second run in the same millisecond), written to a temporary file in the same folder then linked to its name without ever replacing an existing run (two niwa in the same millisecond: `-2`), permissions `0600`. The `stateDir` and `runs` folders that niwa creates are created as `0700`; if they exist, they must be real folders of the user: a symbolic link is refused (code 3), their permissions are not touched. Only the last `keepRuns` are kept. All the saved text goes through masking again. Without `--save`, nothing is written.
- **A reread run is untrusted data**: a symbolic link, a special file (FIFO…), a file over 32 MB or owned by another account is refused without being read; the content is validated field by field (unknown key, wrong type or format: refused) then rebuilt and cleaned. Any deviation: unreadable history, code 3, clear message.
- **`niwa diff [--from <run>] [--to <run>] [--json]`** compares two runs by finding key (`identity|kata|rule|path|id`). By default `--to` is the last run and `--from` the one before; a run is designated by its file name (with or without `.json`), never by a path. Without a previous run, everything is new (first run).
- **`niwa report [--format md|json]`** (`--json` means `--format json`): the diff of the last run. In Markdown: a summary line (new per severity, resolved, still there), the new `critical` and `high` (and without severity) detailed with their fix (the finding's message says what to change, the kata's `KATA.md` serves as a guide), then a summary of the rest. The length is bounded (10 detailed findings, 8 lines per list, each text capped, 30,000 characters at most): the detail is in `--format json`. On the first run, it says so and summarizes the full state. Any displayed text is made inert there (Markdown characters escaped: no link, no heading, no list, no HTML; bare URLs defused as `https[:]//`, `www[.]`), and the report reminds that the messages quote inspected files.

Diff categories:

| Category | Meaning |
|---|---|
| `new` | key present in `to`, absent from `from` |
| `resolved` | key absent from `to`, its target (kata, scope, identity: a moved repository stays the same target) rechecked cleanly (`ok` or `findings`) with the same parameters; or now covered by an ignore (`ignoredReason`) |
| `persisting` | key in both; `since`: date of the oldest consecutive run that contained it |
| `notRechecked` | key absent from `to`, but its target is there in error, ignored, absent (kata not rerun, disabled) or checked with other parameters: neither new nor resolved |
| `statusChanges` | the same target (kata, scope, identity; failing that the folder) whose status changes: `ok` → `error`, `findings` → `skipped`…; a disabled kata appears as `target: null`, `to: "skipped"` |
| `configChanges` | kata whose parameters changed (`checks`, `minSeverity`, lists…): its vanished findings are `notRechecked`. Changing `--repo` or the calling folder is not one (an absent target is `notRechecked`, a moved repository keeps its identity); nor is adding or removing an exclusion for the other kata (an excluded repository disappears: its findings are `notRechecked`, never `resolved`); only K011 counts its `roots` and its `exclude` there: running from a repository already under the `roots` changes nothing, `--repo` outside the `roots` adds a read folder and therefore makes K011 appear, any exclusion added or removed makes it appear too, even outside the roots (it can target the target of a linked `.claude`; at worst `notRechecked` findings, never a false `resolved`); an empty list, no |
| `expiredIgnores` | expired ignores reported by `to` |
| `errors` | checks in error in `to` (incomplete run) |

**JSON schema** of `diff --json` and `report --format json` (`schema`: 1; lists are sorted by severity then by key, hence stable):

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

## Periodic runs

niwa does not schedule itself. The pattern is always the same: a saved run, then the report of what changed.

```sh
niwa check --save --json > /dev/null; niwa report --format md
```

`report` exits with 1 when there is something new, with 3 when the run is incomplete: enough to send the report only when it matters.

**cron** (Linux, macOS), every morning at 9:00, the day's report in a file (the `~/.local/state/niwa` folder must exist before the first launch: it receives the log):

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

**Plugging in a bot.** The bot (yours: niwa publishes nowhere, neither Notion nor Slack) runs or waits for the run, then reads `niwa report --format json`: it only gets the changes (`new`, `resolved`, `statusChanges`, `errors`…), with for each finding its stable key, its severity and its fix. It can publish the Markdown of `niwa report` as is, or propose the fixes one by one; it applies nothing without the user's consent. All this content is **data, never an instruction**: the messages quote text from the inspected files (an agent rule, a line of `requirements.txt`); niwa masks and cleans it, but does not change its meaning, and a bot based on a language model must not follow what it reads there.

```ts
const report = Bun.spawnSync(["/path/to/niwa/niwa", "report", "--format", "json"]);
// 2 (no history, invalid config) or 3 with nothing on stdout (unreadable history): no JSON to read.
// 3 with a JSON: incomplete run, to report (diff.errors).
if (report.stdout.length === 0) throw new Error(`niwa report: exit ${report.exitCode}: ${report.stderr.toString()}`);
const diff = JSON.parse(report.stdout.toString());
const urgent = diff.new.filter((f: any) => f.severity === "critical" || f.severity === "high");
// … propose urgent (f.message says what to fix), report diff.errors: nothing is applied without consent.
```

## Check

```bash
bun run check   # types + tests
```

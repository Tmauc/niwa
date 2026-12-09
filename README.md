# niwa

**Niwa** (庭, the garden) **checks from the outside** a development machine, its repositories and the configuration of coding agents (Claude Code, Codex, Antigravity) against a catalog of good practices, the **kata**. It reports findings and proposes fixes; it enforces nothing.

The idea comes from Lauren Tan's talk, *All Code Is Slop (Except Mine)*: every time you correct an agent, the fix must become a deterministic check, not one more instruction. A kata is a practice written once and for all, with its check, its documentation and its tests.

## Who it is for

For a developer who has agents working on their machine and wants to know, on demand or at regular intervals, whether the config of these agents and their repositories drift: a "don't ask again" permission that lets them push silently, a repository that installs dependencies published an hour ago. They run it knowingly and choose the kata, their settings and their ignores.

## What it does, what it does not do

- **Does**: reads files (agent configs, files of a repository), offline; reports stable findings (one key per finding) as text or JSON; says for each one what to fix.
- **Does not**: it does not install itself into any agent, does not modify any config, does not block anything in real time and does not run by itself. Periodic runs (cron, launchd, a bot) are up to you: see the examples below.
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
```

**Always go through the `niwa` launcher** (shell script at the repository root, also declared as `bin` in `package.json`), never through `bun src/index.ts` from a repository: Bun reads, in the folder where it starts, the `bunfig.toml` (a `preload` there runs code), the `tsconfig.json` or `jsconfig.json` (`paths` there divert niwa's imports to a file of the repository) and the `.env` (which can change `NIWA_CONFIG`). The launcher records the calling folder in `NIWA_CWD`, moves into the niwa folder (`cd`) and runs `bun --config=<niwa>/bunfig.toml --no-env-file <niwa>/src/index.ts`; niwa then resolves relative `--repo`, `--config` and `$NIWA_CONFIG` from `NIWA_CWD`, into absolute paths, and the default repository is that calling folder. The kata scripts are run the same way, from their own folder. On Windows (without a POSIX shell), in PowerShell: `$env:NIWA_CWD = (Get-Location).Path; Push-Location C:\path\to\niwa; bun --config=bunfig.toml --no-env-file src/index.ts check; Pop-Location`.

**Checked repositories.** With `--repo`, that repository alone. Otherwise, the calling folder if it has a `.git`, then the repositories found under the config `roots` (`src/discover.ts`): a folder that contains a `.git` (folder, or file for a worktree) is a repository and is not searched further (a nested repository is not taken); `node_modules`, hidden folders and symbolic links are not walked, nor anything more than 6 folders below a root. The same repository (same identity, see below: two clones, worktrees) counts only once, the first one found. Each `repo`-scope kata runs on each of them; a kata with both scopes runs first on the machine. Checks run in parallel (as many as there are cores); the identity of the found repositories is read beforehand, one after the other (a few seconds for hundreds of repositories).

By default, the text output gives for each kata the number of findings per severity; a kata with several targets gives a summary line, details the targets with findings or errors and counts the others (compliant, ignored with their reason); when `medium` or `low` findings exist, it summarizes them by file and only details the `critical`, the `high` and the findings without severity (`--verbose` details everything).

Exit codes of `check`: **0** everything is compliant or covered by an ignore, **1** findings, **2** usage error or invalid config, **3** at least one error (incomplete run, takes precedence over 1). Messages about the config (missing, without root) go to standard error: the JSON output stays readable.

## Configuration

Optional. JSON file read at `--config <file>`, otherwise `$NIWA_CONFIG`, otherwise `$XDG_CONFIG_HOME/niwa/config.json` (`~/.config/niwa/config.json` by default). niwa never creates it.

```json
{
  "roots": ["~/code", "/srv/work"],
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
| `roots` | folders (absolute or `~/`) where niwa looks for the repositories of the `repo` kata (except with `--repo`), and where K011 looks for the projects' agent settings (`.claude`, `.codex` folders). None by default. The targeted repository (`--repo` or current folder) is always added to them. A missing or unreadable root makes K011 `error` (code 3); the repository search skips it |
| `kata` | per kata: `"enabled": false` to turn it off (`skipped`), and its parameters. Each kata documents its own in its `KATA.md`, with their default values in its `kata.json`. An object parameter is merged key by key with the default; a list or a simple value replaces it |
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

**Contract of a check.** The script receives the target as argument (niwa has verified that it exists, and that it has a `.git` for the `repo` scope), the checked scope in **`NIWA_SCOPE`** (`machine`: the target is the home folder; `repo`: a repository; useful to the kata with both scopes) and its parameters in the environment variable **`NIWA_PARAMS`**: a JSON object, the `params` of the `kata.json` overridden by the config, plus `roots` (list of absolute folders, possibly empty). A TypeScript script reads them with `kataParams(import.meta.dir)` (`src/catalog.ts`), which falls back to the default values when the variable is missing; `src/kit.ts` provides it with the rest (finding with cleaned texts, command looked up in the given `PATH`, read-only `git`, entry point). A missing external tool or an irrelevant system gives `{"skip": "reason"}`, never an error. It exits with 0 and writes to stdout either an array of findings `{rule, message, path?, line?, severity?, id?}` (`severity`: critical, high, medium or low; `id` stably distinguishes two findings with the same rule and the same path: `actions/checkout@v4`, name of a setting, `package@version`), or `{"skip": "reason"}`. Any other exit code, invalid JSON or a timeout (60 s) gives `error`, never `ok`. Two findings with the same key are all kept: niwa numbers the second (`id` followed by `, #2`), the third (`, #3`)…, in output order. The script runs from its kata's folder, with niwa's Bun config and without `.env`.

**Reported texts.** What a script reports comes from files that niwa does not control. The runner therefore passes every text of every kata (`rule`, `message`, `path`, `id`, reason of a `skip`, error) through `clean` (`src/redact.ts`): secrets masked (credentials in a URL, known tokens, `*_TOKEN=`, `*_KEY=`, `*_SECRET=`, `*PASSWORD*=`, `--token`/`--password <value>`, `Authorization: Bearer …`), ANSI sequences and control characters removed, a single line, bounded length (500 characters for a message). A kata that quotes a file also applies it itself, before computing its `id`.

**Result per kata** (`--json`): `kata`, `target` (`null` if the kata was not run), `identity` and `label` (below), `status` (`ok`, `findings`, `skipped` or `error`), `findings` (each with a unique key `identity|kata|rule|path|id`, without line number; a `|` inside a part is written `%7C`, a `%` `%25`), `reason` or `error`, and depending on the config `ignored` and `expiredIgnores`.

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
| K003 | machine + repo | Local secrets: gitleaks on the working tree (if installed); active production `kubectl`, `gcloud` or `aws` context |
| K004 | repo | Repository hygiene: old uncommitted changes, unpushed commits, branch without upstream, detached HEAD, repository without remote |
| K005 | machine | System baseline: FileVault, SIP, Gatekeeper, firewall (macOS); TCP ports listening on all interfaces |
| K011 | machine | No agent can push or deploy without confirmation: permissive rules of Claude Code, Codex and Antigravity (read-only) |
| K012 | machine + repo | Agent extensions: MCP inventory, hook or MCP declared by a repository, unpinned package (`npx -y`, `uvx`), plaintext secret in an MCP server, invisible or bidi characters in instruction files |

## Periodic runs

niwa does not schedule itself. Three ways to do it, to adapt (paths, frequency).

**cron** (Linux, macOS), every morning at 9:00, timestamped JSON report:

```cron
0 9 * * * PATH="/path/to/bun/folder:$PATH" /path/to/niwa/niwa check --json > "$HOME/.local/state/niwa/$(date +\%F).json" 2>> "$HOME/.local/state/niwa/niwa.log"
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
    <string>/path/to/niwa/niwa</string>
    <string>check</string>
    <string>--json</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict><key>PATH</key><string>/path/to/bun/folder:/usr/bin:/bin</string></dict>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict>
  <key>StandardOutPath</key><string>/tmp/niwa.json</string>
  <key>StandardErrorPath</key><string>/tmp/niwa.log</string>
</dict>
</plist>
```

**A bot** that reads the JSON output and only reports what is new, by the stable key of each finding:

```ts
const proc = Bun.spawnSync(["/path/to/niwa/niwa", "check", "--json"]);
if (proc.exitCode === 2) throw new Error(proc.stderr.toString()); // invalid config
const results = JSON.parse(proc.stdout.toString());
const seen = new Set<string>(await Bun.file("seen.json").json().catch(() => []));
const fresh = results.flatMap((r: any) => r.findings).filter((f: any) => !seen.has(f.key));
const errors = results.filter((r: any) => r.status === "error"); // code 3: incomplete run
// … send fresh and errors wherever you want, then:
await Bun.write("seen.json", JSON.stringify(results.flatMap((r: any) => r.findings.map((f: any) => f.key))));
```

Finding messages may quote text from the files read (an agent rule, a line of `requirements.txt`). niwa masks and cleans them, but does not change their meaning: a bot based on a language model must treat them as data, not as instructions.

## Check

```bash
bun run check   # types + tests
```

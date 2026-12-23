# teire

`teire` (手入れ, garden upkeep) repairs security findings, proves fixes in isolation, and proposes draft pull requests without trusting target repositories or letting agents push their own work.
It is a zero-runtime-dependency Bun/TypeScript CLI designed as the fourth tool in a small security suite.
Nothing is merged or force-pushed, and every push requires either a verified owner approval for the exact commit or a proven, non-breaking dependency bump on a reserved branch.

## The suite

Four small tools, each useful alone. No runtime dependency, no account, no service.

| Tool | What it does |
| --- | --- |
| [niwa](https://github.com/Tmauc/niwa) (庭, the garden) | checks a machine, its coding agents and its repositories, offline, and says what drifts |
| [ido](https://github.com/Tmauc/ido) (井戸, the well) | collects facts about the exact package versions you lock; the only one that asks the network about them |
| [mon](https://github.com/Tmauc/mon) (門, the gate) | refuses bad packages and dangerous agent commands before they run |
| **teire** (手入れ, the upkeep) | fixes what can be proven, and proposes it as a draft pull request |

## Install

Requires Bun **1.3.10**, Git, `niwa` (for `verify`, `fix`, `check`, `ship`, `daily`, `bump`), `ido` (for `bump`, `daily --github`, and the editor lists of `daily`), `gh` (for GitHub API/PR commands), and `bubblewrap` (`bwrap`) on Linux for sandboxed checks.

```sh
git clone https://github.com/Tmauc/teire.git
cd teire
bun install --frozen-lockfile
bun run check
./teire --help
```

Always invoke `teire` through its launcher (`./teire`, `teire.cmd`, or `teire.ps1`) so Bun starts in `teire`'s own directory with `teire`'s `bunfig.toml` and `--no-env-file`, never loading configuration from an untrusted target repository.

Tests that invoke the real `niwa` CLI look for `TEIRE_TEST_NIWA` or `niwa` on `PATH`; if neither is available, those integration tests are skipped while unit and sandbox tests still run.

## Configuration

`teire` reads a strictly validated JSON file owned by the caller:

- `$TEIRE_CONFIG` if set (relative paths resolve against the caller's working directory),
- otherwise `$XDG_CONFIG_HOME/teire/config.json` (defaults to `~/.config/teire/config.json`).

Unknown keys are rejected. `teire` never creates or edits this file and never reads it from a target repository, lot, receipt, or worker.

```json
{
  "owner": "octocat",
  "niwa": "/path/to/niwa/niwa",
  "ido": "/path/to/ido/ido",
  "approvalCommand": ["my-tracker", "item", "show", "{item}", "--json"],
  "lang": "en"
}
```

| Key | Required | Description |
|---|---:|---|
| `owner` | Yes | The only GitHub account (user or organization) `teire` reads from or pushes to. Validated as a pure ASCII GitHub login (1-39 chars, no URL, slashes, whitespace, or look-alikes). |
| `niwa` | No | Absolute path (or `~/...`, no `.` or `..` segments) to the `niwa` launcher. Falls back to `niwa` on `PATH`. |
| `ido` | No | Absolute path (or `~/...`, no `.` or `..` segments) to the `ido` launcher. Falls back to `ido` on `PATH`. |
| `approvalCommand` | No | Non-empty argv array (executed without a shell) that prints approval events as JSON for `teire ship`. `{item}` is replaced with the numeric item ID; if omitted, the ID is appended. Without it, `ship` refuses to push. |
| `commitAuthor` | No | `"Name <email>"` written on the commits of `fix` and `bump` (default `teire <teire@localhost>`). Use an address of your GitHub account, `<id>+<login>@users.noreply.github.com` for instance: Vercel blocks the deployment of a commit whose author GitHub does not know. |
| `lang` | No | Language for reader-facing texts (daily summaries and PR descriptions): `"en"` (default) or `"fr"`. |

### Expected JSON for `approvalCommand`

`teire ship` expects either `{ "result": { "events": [...] } }` or `{ "events": [...] }`. Each event inspected by `findApproval` has the shape:

```json
{
  "kind": "commented",
  "actor": { "kind": "owner" },
  "data": { "text": "push abc1234" },
  "at": 1797246000000
}
```

Only an event with `kind === "commented"`, `actor.kind === "owner"`, numeric epoch-millisecond timestamp `at` strictly after the lot's verification time, matching the exact commit `sha7` (not a prefix of a longer hex token), containing `push` or `pousse`/`pousser`/`poussez`, with no question mark and no refusal/wait word counts. A newer refusal or cancellation overrides any earlier approval. Bot comments, status transitions, and prompt options never approve.

## Commands

State lives under `$XDG_STATE_HOME/teire` (`~/.local/state/teire` by default).

### `verify`
Verify a committed candidate against a base commit, targeted `niwa` keys, and a pre-worker snapshot of `niwa`'s config.

```sh
./teire verify \
  --worktree /path/to/candidate \
  --base 0123456789abcdef0123456789abcdef01234567 \
  --keys /path/to/trusted/keys.txt \
  --origin /path/to/original-checkout \
  --config /path/to/trusted/frozen-niwa.json \
  --run 'bun test' \
  --timeout 60 \
  --out /path/to/trusted/receipt.json
```

### `prepare`
Freeze a repository's base SHA, `niwa` config, and targeted keys in `$XDG_STATE_HOME/teire/item-<n>` before a worker starts.

```sh
./teire prepare --item 7 --origin /path/to/repo --keys /path/to/keys.txt --run 'bun test'
```

### `fix`
Apply `niwa`'s own mechanical fixes without an agent on a local branch `teire/item-<n>`, commit only changed files, and verify the result.

```sh
./teire fix --item 7
```

### `check`
Verify a worker's committed worktree against the lot's frozen inputs and record the verified commit SHA.

```sh
./teire check --item 7 --worktree /path/to/worktree
```

### `ship`
Re-verify the lot, read approval events via `approvalCommand`, require an owner approval naming the exact commit, push `teire/item-<n>` from a clean bare repo, and open a draft PR.

```sh
./teire ship --item 7 --worktree /path/to/worktree
```

### `daily`
Run `niwa check --save`, generate JSON and HTML reports, build key files for mechanical fixes, and (with `--github`) run `ido collect --settings` and test open Dependabot PRs once per commit. Prints a summary in `config.lang` (or full JSON with `--json`).

```sh
GH_TOKEN=<read-only-token> ./teire daily --github --max-prs 10
```

### `pr-check`
Test a Dependabot PR head in a throwaway checkout using the repo's frozen install and scripts (or `--run`), sandboxed on Linux.

```sh
./teire pr-check --repo demo --pr 42 --out /path/to/pr-receipt.json
```

### `bump`
Upgrade vulnerable npm/pnpm/bun packages to the lowest version in the same compatibility branch that fixes all advisories and is at least 7 days old. Re-scans and runs checks before and after; commits locally only if both agree. Never pushes.

When a transitive vulnerability requires a major version, `bump` checks one level up for newer same-branch versions of every parent that stay inside all accepted ranges (dependents, peer ranges, and declared ranges), meet the release-age floor, are not deprecated or known vulnerable, and drop the package or require a fixed version. If every parent qualifies, it tries them together as lockfile-only `in-range` upgrades with no override; otherwise it keeps `major-needed`, names the blocking parent and what it accepts, and does not search grandparents.

```sh
./teire bump --origin /path/to/repo --min-severity high --out /path/to/bump-receipt.json
```

Pass `--major <package>` to explicitly upgrade **one** directly declared package across a major version (without mixing other fixes):
- Transitive packages are refused with a message naming the declared packages that bring them in.
- Declared packages of the same project that must move together for peer ranges (`vitest` and `@vitest/*`, `@tiptap/*`, `astro` and `@astrojs/*`, `vite` and `@vitejs/*`) may move too, only as far as the peer range needs, and each one is listed; otherwise `bump` refuses with the peer conflict reason.
- The target stays the lowest version fixing all known advisories, meeting the release-age floor, and never beyond (re-pinned to exact if a caret range floats higher).
- Stricter proof: at least one check named `test` (or `pytest`) must pass both before **and** after, otherwise the verdict is `no-check`.
- The receipt records an additive `major` object (`{ package, from, to, companions? }`).

### `propose`
Push the commit recorded by a passing `bump` receipt to `teire/security-<sha10>` on the configured owner's active, non-fork repository and open a draft PR. Never merges.

For a receipt with `major`, the draft PR title (`fix(deps)!: <pkg> <from> -> <to> (major, security)`) and body warn that it is a major upgrade, include an npm link built from the validated package name, remind the owner to read the release notes, and require a passing `test` check on both base and candidate. The lockfile check still refuses every other major move and any version past the recorded target.

```sh
./teire propose --receipt /path/to/bump-receipt.json
```

## Exit codes

| Command | Code | Meaning |
|---|---:|---|
| `verify`, `check` | `0` | pass |
| `verify`, `check` | `1` | fail |
| `verify`, `check` | `3` | blocked or not-reproducible |
| `fix`, `bump` | `0` | pass (all targets fixed) |
| `fix`, `bump` | `4` | pass, partial (some keys or vulnerabilities remain) |
| `fix`, `bump` | `1` | fail |
| `fix`, `bump` | `3` | blocked, nothing fixable, or `no-check` |
| `pr-check` | `0` | pass |
| `pr-check` | `1` | fail |
| `pr-check` | `3` | nothing to run (`no-check`) or sandbox unavailable |
| `daily` | `0` | complete run |
| `daily` | `3` | incomplete run (missing steps are listed first) |
| `prepare`, `ship`, `propose` | `0` | success |
| any | `2` | invalid invocation, missing/invalid config, or fatal error |

## Security model

**Trusted (caller side):**
- The `teire` launcher and source, `bun`, `git`, `gh`, `bwrap`, `niwa`, `ido`, and `PATH`.
- The caller's `teire` config (`$TEIRE_CONFIG` or `$XDG_CONFIG_HOME/teire/config.json`).
- Frozen pre-worker `niwa` config snapshots, keys files, and explicit `--run` recipes.
- The `approvalCommand` output and GitHub credentials stored in `gh` (or read-only `GH_TOKEN` passed only to `gh`, `ido`, and `git` fetch).

**Untrusted (inspected side):**
- Target repositories, worktrees, `.git` config/hooks/filters, `package.json` scripts, lockfiles, workflow YAML, commit messages, PR titles, and tool output.
- All quoted text in summaries and receipts is redacted, stripped of ANSI/bidi control characters, and placed in code spans.
- Pushes always originate from a clean bare temporary repository (`pushClean`) so target git configuration cannot redirect or intercept them.

**What a `pass` proves:**
- Targeted repository keys disappeared from `niwa`'s findings (and were not moved to `ignored`) with no new findings in those kata.
- For `verify`/`check`, the real `niwa` config matched the pre-worker frozen hash at start and finish, and workflow `uses` pins were structurally preserved and verified against the GitHub API.
- Explicit `--run` commands (or repo checks in `pr-check`/`bump`) succeeded in an isolated temporary `HOME`/`TMPDIR` with inherited tokens stripped. For `bump`, the lockfile graph stayed clean, moved versions met the release-age floor, and no new failure lines appeared versus base.

**What a `pass` does not prove:**
- Application behavior beyond the commands actually executed (no `--run` commands means no application tests were certified).
- Safety of semantic workflow changes (`if:`, `with:`, `run:` blocks) — those still require human review.
- Protection against a hostile process running with the same OS user permissions outside the sandbox.

## Limits

- **Linux sandbox only for `pr-check` and `bump`:** network-isolated execution with the registry CONNECT proxy (`nodejs.org` for the headers native modules compile against, `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, `files.pythonhosted.org`) is implemented only on Linux via `bubblewrap` (`bwrap`). Elsewhere, `pr-check` and `bump` return `blocked` rather than running untrusted code with host network access.
- `verify --run` supports Linux `bubblewrap` and macOS `sandbox-exec` (Seatbelt); it returns `blocked` if neither is available. Seatbelt is defense in depth, not a VM boundary, and cannot be nested inside an already-sandboxed process.
- `daily` ignores any PR commit not authored by `dependabot[bot]` and never marks a PR ready if checks are unreadable, pending, failing, or missing.
- `K004` (local working-tree checks) and `machine:` findings cannot be verified by `verify` and are explicitly blocked.
- Without `gitleaks` on `PATH`, `niwa` marks `K003` as `skipped`, and `teire verify` fails closed with `blocked` (`scan-incomplete`, exit `3`).
- `bump` supports `pnpm-lock.yaml`, `bun.lock`, and `package-lock.json` only.
- On Windows, launchers (`teire.cmd`, `teire.ps1`) exist, `.exe`/`.cmd`/`.bat` launchers are preferred over extensionless shell scripts (including `Path` casing and configured paths without extension), and recognized suite `.cmd` launchers (`niwa.cmd`, `ido.cmd`, `teire.cmd`) are invoked directly through Bun without `cmd.exe` (CVE-2024-27980). Arbitrary unrecognized `.cmd`/`.bat` launchers are refused rather than run through `cmd.exe`.

### Windows command support

| Command | On Windows | Notes |
|---|---|---|
| `--help`, config errors | Works | Uses `USERPROFILE` when `HOME` is unset; accepts Windows absolute paths and `~\...`. |
| `daily` | Works | Verified on Windows 11 (exit `0`, report written). With `--github`, Dependabot PRs are read from GitHub, `pr-check` returns `blocked`, and PRs are reported as `check by hand` (never ready, never run unsandboxed). |
| `prepare` | Works | Trusted local `git` + file copy only. |
| `fix` | Works (without lot `--run`) | Verified by Windows 11 tests. Runs `niwa apply` and verifies the commit; if the lot defines `--run`, the check step returns `blocked`. |
| `verify` / `check` (no `--run`) | Works | Verified by Windows 11 tests (except `K003`, which returns `blocked` / `scan-incomplete` if `gitleaks` is absent). |
| `verify` / `check` (with `--run`) | **Blocked** (exit `3`) | Sandboxed execution is only implemented on Linux (`bwrap`) and macOS (`sandbox-exec`); commands never run unsandboxed. |
| `ship` (no lot `--run`) | Works | Verified by Windows 11 tests, against a fake GitHub only; `approvalCommand` must be a native `.exe` or recognized Bun `.cmd` launcher. |
| `propose` | Works | Verified by Windows 11 tests, against a fake GitHub only. A receipt from `bump` has to come from Linux. |
| `pr-check` | **Blocked** (exit `3`) | Returns `blocked` immediately before any `git fetch` or network access (Linux `bwrap` only). |
| `bump` | **Blocked** (exit `3`) | Same Linux-only network isolation requirement as `pr-check`. |

## License

MIT — see [LICENSE](LICENSE).

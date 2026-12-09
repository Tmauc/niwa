# niwa

**Niwa** (庭, the garden) keeps a machine, its Claude Code configuration and its repositories aligned with a catalog of good practices, the **kata**.

The idea comes from Lauren Tan's talk, *All Code Is Slop (Except Mine)*: every time you correct an agent, the fix must become a deterministic check, not one more instruction. A kata is a practice written once and for all, with its check, its setup and its tests.

## Usage

```bash
bun install --frozen-lockfile
bun src/index.ts list                          # the catalog
bun src/index.ts check                         # all kata (repository = current folder if it has a .git)
bun src/index.ts check K001 --repo ../my-repo  # one kata on one repository
bun src/index.ts check --json                  # JSON output, for a report or an agent
bun src/index.ts apply K011 --dry-run          # the commands the setup would run
```

Exit codes of `check`: **0** everything is compliant or ignored, **1** findings, **2** usage error, **3** at least one error (incomplete run, takes precedence over 1).

## A kata

```
kata/K001-install-hardening/
  kata.json   id, title, scope (repo, claude or machine), check and apply scripts (relative paths)
  KATA.md     why, target, what it does, limits, how to apply it
  check.ts    the check
```

A script is a `.ts` file (run with Bun) or any executable.

**Contract of a check.** The script receives the target as argument (niwa has verified that it exists, and that it has a `.git` for a `repo` kata). It exits with 0 and writes to stdout either an array of findings `{rule, message, path?, line?, severity?, id?}` (`severity`: critical, high, medium or low; `id` stably distinguishes two findings with the same rule and the same path: `actions/checkout@v4`, name of a setting, `package@version`), or `{"skip": "reason"}`. Any other exit code, invalid JSON, two findings with the same key or a timeout (60 s) gives `error`, never `ok`.

**Result per kata** (`--json`): `kata`, `target` (`null` if the kata was not run), `identity` and `label` (below), `status` (`ok`, `findings`, `skipped` or `error`), `findings` (each with a unique key `identity|kata|rule|path|id`, without line number), `reason` or `error`.

**Target identity** (`src/identity.ts`, read-only, offline):

| Target | Identity | Display |
|---|---|---|
| Repository with a network remote (`origin`, otherwise the only remote) | `host/path` in lowercase, without scheme, credentials, port or `.git` (`github.com/example/niwa`) | the identity |
| Repository without network remote, with a commit | `local:<12>` of the oldest root commit of `HEAD` | `<folder> (local · <6>)` |
| Repository without network remote and without commit, or shallow clone | none: kata `skipped` | |
| `claude` or `machine` kata | `machine:<LocalHostName>` | the identity |

Not done yet: discovery of the repositories in `~/Repo` and deduplication (submodules, worktrees, duplicate clones).

**Apply.** The script receives the target, plus `--dry-run` on request. Without a script, applying is guided by the KATA.md.

## The Claude Code plugin

The kata with `claude` scope are shipped by the `niwa@niwa` plugin, in `plugin/`: `hooks/hooks.json` and standalone scripts called via `${CLAUDE_PLUGIN_ROOT}`. The repository root is a local marketplace (`.claude-plugin/marketplace.json`). Claude Code copies the plugin into its cache: after changing a hook, you must bump the version in `plugin/.claude-plugin/plugin.json`, then run `niwa apply K010` (update) and restart Claude Code. `niwa check K010 K011` reports an installed copy that lags behind the repository.

## Catalog

| Kata | Scope | Practice |
|---|---|---|
| K001 | repo | Hardened install baseline: pnpm, Bun, uv, Docker, GitHub Actions, Dependabot |
| K010 | claude | ESLint at end of turn on the files edited by the agent (PostToolUse and Stop hooks) |
| K011 | claude | Mandatory go-ahead before push, MR, deployment and publishing (PreToolUse hook) |

## Check

```bash
bun run check   # types + tests
```

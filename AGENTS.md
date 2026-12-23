# niwa — Agent Instructions

## Project Overview

Four zero-runtime-dependency Bun/TypeScript CLIs, one folder each (`src/`, `test/`, launchers, README), that work together:

- **`niwa/`** audits a development machine, coding agent settings and git repositories against a catalog of practices (`niwa/kata/`). Offline. Read-only on inspected targets, except `niwa apply <kata> --write`, asked for explicitly (all writes go through `niwa/src/edit.ts`).
- **`ido/`** collects facts over the network for niwa, and never judges.
- **`mon/`** refuses packages and agent commands before they run (local relay, hooks, sandbox).
- **`teire/`** fixes what can be proven, proposes draft pull requests, writes the daily report.

They stay separate programs: niwa never opens a connection, and no tool imports the code of another (tests may). What ido writes and niwa reads is `ido/src/types.ts`; a change there comes with both sides and `test/together.test.ts` in the same pull request. No tool trusts the files of a target repository.

## Local Development & Verification

- Install dependencies with frozen lockfile: `bun install --frozen-lockfile` (never use `npm` or `yarn`; `bunfig.toml` enforces `minimumReleaseAge = 604800` and `ignoreScripts = true`).
- Run the full local verification suite before committing: `bun run check` (types, then every test). One tool: `bun test --timeout 60000 mon/`.
- The tests of `teire` run the real `niwa` and refuse one with uncommitted changes: commit `niwa/` first.
- **Always invoke a CLI through its launcher** (`./niwa/niwa`, `.cmd` / `.ps1` on Windows), never `bun src/index.ts` from another repository — the launcher isolates Bun's config (`bunfig.toml`, `tsconfig.json`, `--no-env-file`).
- Keep `.bun-version` aligned with `package.json`, and each `<tool>/bunfig.toml` equal to the one of the root (`test/together.test.ts` checks both).
- `niwa` follows its own rules: CI runs the repository kata on this repository (`K001`, `K002`, `K003`, `K012`, `K014`): one finding, or one kata skipped, fails it. Before a pull request: `./niwa/niwa check K001 K002 K003 K004 K012 K014 --repo .`. A version chosen here (Bun, a package, an action) is at least 7 days old, like anywhere else.

## TanStack Source (Forge & CI)

This repository is authoritative on **TanStack Source** (`mauc/niwa`, GitHub Sync ON with `Tmauc/niwa`). Keep these instructions scoped to this repository only — never run `src agent setup` globally nor `src agent listen --install`.

- **CLI**: use `src` from `PATH`, else `~/.source/bin/src` (same command on macOS, Linux and Windows).
- **Remote**: ensure `source` points to `https://source.tanstack.com/@mauc/niwa.git`.
- **Push & PRs**:
  - Push branches with `src repo push source HEAD` (or `git push source HEAD`).
  - **Always open PRs via `src pr create -R mauc/niwa --base main --head <branch>`** — never `gh pr create`.
  - **Always merge PRs on TanStack Source** (`https://source.tanstack.com/@mauc/niwa/pull/<n>` → **Status** → **Squash and merge**).
- **TypeScript CI**:
  - Workflows live in `.source/workflows/*.ts` (ignored by `tsconfig.json`).
  - Required branch check on `main`: `ci/gate` (`hygiene`, `typecheck`, `test`, `self-audit`).
  - Validate workflow changes locally with `src ci plan` and test individual jobs with `src ci run ci <job>` (or `src ci run --repro <run>/<job> --docker`).
  - **Bootstrap PR rule**: any brand-new job or new `egress` host introduced in a PR runs without the new egress until merged to `main`.

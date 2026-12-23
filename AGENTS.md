# niwa — Agent Instructions

## Project Overview

**niwa** is a zero-runtime-dependency Bun/TypeScript CLI that audits a development machine, coding agent settings (Claude Code, Codex, Antigravity), and git repositories against a catalog of security practices (`kata/`). It is read-only on inspected targets, except `niwa apply <kata> --write`, asked for explicitly (all writes go through `src/edit.ts`), and never trusts files in target repositories.

## Local Development & Verification

- Install dependencies with frozen lockfile: `bun install --frozen-lockfile` (never use `npm` or `yarn`; `bunfig.toml` enforces `minimumReleaseAge = 604800` and `ignoreScripts = true`).
- Run the full local verification suite before committing: `bun run check` (`bun x tsc --noEmit && bun test`).
- **Always invoke the CLI through the `./niwa` launcher** (or `niwa.cmd` / `niwa.ps1` on Windows), never `bun src/index.ts` from another repository — the launcher isolates Bun's config (`bunfig.toml`, `tsconfig.json`, `--no-env-file`).
- Keep `.bun-version` aligned with `package.json` (`packageManager`, `engines.bun`, `devEngines.packageManager.version`).
- `niwa` dogfoods itself (`test/k001.test.ts` checks the repo against `K001`): never break `K001`, `K002`, `K003`, or `K012` compliance on this repository.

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

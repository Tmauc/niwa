# K001 · Hardened install baseline

**Why:** a compromised dependency installs silently. The baseline requires a delay (7 days by default) before accepting a new version, frozen installs, install scripts blocked by default, pinned versions (package manager, Node or Bun, images, CI actions) and refusing npm.

**Target:** a JavaScript (pnpm or Bun) or Python (uv) repository, with or without Docker and GitHub Actions. Each rule family can be turned off through the `checks` parameter.

**Parameters** (`kata.K001`):

| Parameter | Default | Effect |
|---|---|---|
| `minReleaseAgeDays` | `7` | minimum age of a version before install: pnpm `minimumReleaseAge` (in minutes), Bun (in seconds), uv's `exclude-newer` (text expected), Dependabot's `cooldown.default-days` |
| `checks` | `["js", "python", "docker", "ci", "dependabot"]` | rule families run: `js` (`JS-*`, `BUN-*`, `SECRET`, and `npm` refused in Docker and CI), `python` (`PY-*`), `docker` (`DOCKER-*`), `ci` (`CI-*`), `dependabot` (`DEPS-*`). A repository on npm, Poetry or Renovate removes the matching family. An unknown family makes the kata `error` |

Example: `"kata": { "K001": { "minReleaseAgeDays": 3, "checks": ["js", "docker", "ci"] } }`.

**Bun rules.** A JS repository gets the pnpm rules, or the Bun rules if it has `bun.lock` (or `bun.lockb`) and no `pnpm-lock.yaml`:

| Rule | Expected |
|---|---|
| `BUN-LOCK` | text `bun.lock`, no foreign lockfile |
| `BUN-PIN` | `devEngines.packageManager` bun at an exact version, or `packageManager: "bun@x.y.z"`, or `.bun-version` |
| `BUN-NPM` | `devEngines.packageManager.name: "bun"` (`npm install` then fails) |
| `BUN-AGE` | `bunfig.toml`: `[install] minimumReleaseAge >= minReleaseAgeDays × 86400` (seconds) |
| `BUN-BUILDS` | `bunfig.toml`: `[install] ignoreScripts = true`, or a non-empty `trustedDependencies` in `package.json` (an empty list still runs Bun's default trusted list) |
| `CI-FROZEN` | `bun install --frozen-lockfile` or `bun ci` |
| `DEPS-BOT` | Dependabot `bun` ecosystem |

The pinned Node (`JS-NODE`) does not apply to a Bun repository. The Python, Docker, CI and Dependabot rules are shared.

**Lockfiles written behind a local proxy.** `BUN-LOCK`, `JS-LOCK` and `PY-LOCK` also report any lockfile that holds an address of the machine itself (`localhost`, `127.0.0.1`, `[::1]`): a registry proxy such as mon left it there, and the install fails everywhere else.

**Severities:**

| Severity | Rules | Why |
|---|---|---|
| high | `SECRET`, `DOCKER-PIPE`, `JS-BUILDS` (`dangerouslyAllowAllBuilds`) | a plaintext secret, a downloaded and executed script, all install scripts allowed |
| medium | `JS-AGE`, `BUN-AGE`, `PY-AGE`, `JS-LOCK`, `BUN-LOCK`, `PY-LOCK`, `JS-PNPM`, `BUN-BUILDS`, `PY-PIN`, `DOCKER-PIP`, `CI-PIN`, `CI-FROZEN` | what lets a fresh or unexpected version in: no delay, no lockfile or frozen install, unpinned action or requirement |
| low | `JS-PIN`, `BUN-PIN`, `JS-NPM`, `BUN-NPM`, `JS-NODE`, `JS-POLICY`, `JS-BUILDS-FORM` (`onlyBuiltDependencies`, pnpm 10 form), `PY-UV`, `DOCKER-PIN`, `DOCKER-UNREAD`, `DOCKER-NPM`, `CI-NPM`, `CI-NODE`, `DEPS-BOT`, `DEPS-COOLDOWN` | hygiene: pinned tool versions, npm refused, Dependabot |

**Check:** `niwa check K001 --repo <dir>`.

**Apply:** `niwa apply K001 --repo <dir>` shows the diff of the mechanical fixes, `--write` writes them (guarantees in the [README](../../README.md#applying-fixes)). The rest is by hand, following each finding's message, on a branch. Then, in both cases: frozen install, tests and build to verify. For a Bun repository, niwa itself is a model: `package.json` (`packageManager`, `devEngines`) and `bunfig.toml` (`minimumReleaseAge`, `ignoreScripts`).

| Fixed by `apply` | Edit | Left by hand when |
|---|---|---|
| `JS-AGE`, `JS-POLICY` | the key in `pnpm-workspace.yaml`; the file is created with the delay and the policies | pnpm is pinned below 10.16, which ignores these settings; to create the file, there is no `pnpm-lock.yaml` or pnpm is not pinned |
| `BUN-AGE` | `[install] minimumReleaseAge` in `bunfig.toml`, created if missing | Bun is pinned below 1.3 |
| `BUN-BUILDS` | `[install] ignoreScripts = true` | the repository has its own `postinstall`, `prepare`...: they would be skipped too |
| `PY-AGE` | `[tool.uv] exclude-newer` in `pyproject.toml`; then run `uv lock`, which records it | `uv.toml` takes precedence, or there is neither `uv.lock` nor `[tool.uv]` |
| `CI-FROZEN` | `--frozen-lockfile` or `--locked` right after the command | there is no lockfile at the root, or the command is not a plain install of the root folder: package name, `-g`, `cd`, `working-directory`, heredoc |
| `DEPS-BOT` | a weekly entry with its cooldown; the file is created if missing | Renovate is there |
| `DEPS-COOLDOWN` | `cooldown.default-days` of the entry | |

Any of them is also by hand when the file is written in a form niwa cannot edit with certainty (flow YAML, quoted key, inline table).

| Never fixed by `apply` | Why |
|---|---|
| `CI-PIN` | the SHA of a tag needs the network, and the action a review |
| `*-LOCK` | resolving a lockfile needs the network and decides versions |
| `*-PIN`, `JS-NODE`, `CI-NODE`, `DOCKER-PIP`, `JS-NPM`, `BUN-NPM` | which version to pin (`devEngines` requires one) is a choice |
| `JS-PNPM`, `CI-NPM`, `DOCKER-NPM` | changing package manager is a migration |
| `JS-BUILDS`, `JS-BUILDS-FORM` | they decide which install scripts run |
| `PY-UV` | it refuses the uv of whoever has an older one |
| `SECRET`, `DOCKER-PIPE` | a token to revoke; a download to replace |

**Working by hand:**

- **Separate hardening from upgrades.** Do not bump dependency versions in the hardening branch. Every tool, action, or image version chosen during hardening should itself be at least `minReleaseAgeDays` (7 days) old.
- **Pinning GitHub Actions (`CI-PIN`).** List recent releases with `gh api repos/<owner>/<action>/releases --jq '.[0:4][]|"\(.tag_name) \(.published_at)"'`, pick the newest release older than 7 days, then resolve its commit SHA with `gh api repos/<owner>/<action>/commits/<tag> --jq .sha` and write `uses: owner/action@<sha> # vX.Y.Z`. With `pnpm/action-setup` (and pnpm >= 11), omit `version` so it reads `devEngines.packageManager` or `packageManager`.
- **pnpm notes.** Put pnpm settings in `pnpm-workspace.yaml`, not `.npmrc` (pnpm 11+ restricts `.npmrc` to registries, auth, TLS and proxies). With `devEngines.packageManager`, `pnpm-lock.yaml` records `packageManagerDependencies`: commit it. If a workspace glob matches a built package with its own `package.json` (e.g. `dist/`), exclude it with `!<pkg>/dist/**`. Optional extra policies in `pnpm-workspace.yaml`: `minimumReleaseAgeIgnoreMissingTime: false` and `trustPolicyIgnoreAfter: 43200` (30 days, in minutes). For an urgent security fix younger than the delay, add `package@version` under `minimumReleaseAgeExclude` (or `minimumReleaseAgeExcludes` in `bunfig.toml`) in the PR that bumps it, with a removal date.
- **Verifying after hardening.**
  1. Check that resolved dependency versions did not change (`pnpm-lock.yaml`: `v(){ grep -oE "^  '?(@?[^@' ]+)@[0-9][^:']*" | sort -u; }; comm -3 <(git show HEAD:pnpm-lock.yaml | v) <(v < pnpm-lock.yaml)` — only pnpm's own entries may appear; `bun.lock` should not change).
  2. For JS repositories with `devEngines.packageManager`, verify `npm install --dry-run` fails with `EBADDEVENGINES`.
  3. Run a cold frozen install (`rm -rf node_modules && CI=1 pnpm install --frozen-lockfile`, `bun install --frozen-lockfile`, or `uv sync --locked`), then the repository's lint, typecheck, tests, and build.
  4. Re-run `niwa check K001 --repo <dir>` and confirm zero findings.
  5. If deployed on a host such as Vercel, check the preview build log to confirm the pinned package manager and frozen lockfile are used (and that the install command does not force `npm`; `engines.node` overrides the project Node major).
- **Updating dependencies once hardened.** Merge the baseline first so release-age and build policies guard every update. On a separate branch, run non-breaking updates first (`pnpm update`, `uv lock --upgrade`), then major upgrades one commit at a time, and inspect `pnpm audit` (`pnpm why <pkg>` for transitives; use `overrides` only as a last resort with an advisory and removal date). Dependabot's `cooldown` never delays security updates; use `groups` to keep PR volume low.

**Limits:** no rules for npm, Yarn, Poetry or Renovate (turn off the relevant family). `PY-AGE` checks that `exclude-newer` is present, not its value. `DOCKER-PIN` covers both Dockerfiles (`FROM`) and Docker Compose files (`compose.yaml`/`.yml`, `docker-compose.yaml`/`.yml`, and variants such as `docker-compose.prod.yml` or `compose.override.yaml`): `${VAR:-image:1.2.3}` is judged on its default, `${VAR}` alone cannot be judged, and services with both `image:` and `build:` can pull the image. Only `pull_policy: build` and `pull_policy: never` exclude a declared image. Dependabot requires `docker` when the `docker` family is active and there is a `Dockerfile`, `Dockerfile.*` or `*.Dockerfile`, and `docker-compose` when a Compose file pulls at least one image (`niwa apply K001` proposes them at the matching directories). Compose files over 1 MiB, symbolic links, and unreadable or malformed YAML produce `DOCKER-UNREAD`. Compose `include` and `extends` are reported as unresolved. Referenced files are never opened through those directives. An identical second occurrence of a finding gets `#2` in its `id`, a number that shifts if an occurrence is added above it.

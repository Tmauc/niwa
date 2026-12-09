# K001 · Hardened install baseline

**Why:** a compromised dependency installs silently. The baseline requires a delay (7 days by default) before accepting a new version, frozen installs, install scripts blocked by default, pinned versions (package manager, Node or Bun, images, CI actions) and refusing npm.

**Target:** a JavaScript (pnpm or Bun) or Python (uv) repository, with or without Docker and GitHub Actions. The tools are not forced on anyone who does not use them: each rule family can be turned off through the `checks` parameter.

**Parameters** (defaults in `kata.json`, to override in the niwa config, `kata.K001`):

| Parameter | Default | Effect |
|---|---|---|
| `minReleaseAgeDays` | `7` | minimum age of a version before install: pnpm `minimumReleaseAge` (in minutes), Bun (in seconds), uv's `exclude-newer` (text expected), Dependabot's `cooldown.default-days` |
| `checks` | `["js", "python", "docker", "ci", "dependabot"]` | rule families run: `js` (`JS-*`, `BUN-*`, `SECRET`, and `npm` refused in Docker and CI), `python` (`PY-*`), `docker` (`DOCKER-*`), `ci` (`CI-*`), `dependabot` (`DEPS-*`). A repository on npm, Poetry or Renovate removes the matching family. An unknown family makes the kata `error` |

Example: `"kata": { "K001": { "minReleaseAgeDays": 3, "checks": ["js", "docker", "ci"] } }`.

**What `check.ts` checks:** a JS repository gets the pnpm rules, or the Bun rules if it has `bun.lock` (or `bun.lockb`) and no `pnpm-lock.yaml`. Bun rules:

| Rule | Expected | Verified on Bun 1.3.10 |
|---|---|---|
| `BUN-LOCK` | text `bun.lock`, no foreign lockfile | |
| `BUN-PIN` | `devEngines.packageManager` bun at an exact version, or `packageManager: "bun@x.y.z"`, or `.bun-version` | Bun does not enforce this version itself: it is used by CI (`setup-bun`) and by npm |
| `BUN-NPM` | `devEngines.packageManager.name: "bun"` | `npm install` fails with `EBADDEVENGINES` |
| `BUN-AGE` | `bunfig.toml`: `[install] minimumReleaseAge >= minReleaseAgeDays × 86400` (seconds; 604800 by default) | enforced by `bun install`; a text value makes the bunfig invalid |
| `BUN-BUILDS` | `bunfig.toml`: `[install] ignoreScripts = true`, or a non-empty `trustedDependencies` in `package.json` | offline test (fake registry `esbuild` in cache): `trustedDependencies: []` is not written to `bun.lock` and lets the default list (`bun pm default-trusted`) run in `install`, `--frozen-lockfile` and `ci`; `ignoreScripts = true` blocks everything; a non-empty list replaces the default list |
| `CI-FROZEN` | `bun install --frozen-lockfile` or `bun ci` | `bun ci` refuses a lockfile that would need changes |
| `DEPS-BOT` | Dependabot `bun` ecosystem | not verified (needs the network) |

The pinned Node (`JS-NODE`) does not apply to a Bun repository. The Python, Docker, CI and Dependabot rules are shared.

**Severities** (`SEVERITY` in `check.ts`); the text output only details `high`, the rest is counted by severity:

| Severity | Rules | Why |
|---|---|---|
| high | `SECRET`, `DOCKER-PIPE`, `JS-BUILDS` (`dangerouslyAllowAllBuilds`) | a plaintext secret, a downloaded and executed script, all install scripts allowed |
| medium | `JS-AGE`, `BUN-AGE`, `PY-AGE`, `JS-LOCK`, `BUN-LOCK`, `PY-LOCK`, `JS-PNPM`, `BUN-BUILDS`, `PY-PIN`, `DOCKER-PIP`, `CI-PIN`, `CI-FROZEN` | what lets a fresh or unexpected version in: no delay, no lockfile or frozen install, unpinned action or requirement |
| low | `JS-PIN`, `BUN-PIN`, `JS-NPM`, `BUN-NPM`, `JS-NODE`, `JS-POLICY`, `JS-BUILDS-FORM` (`onlyBuiltDependencies`, pnpm 10 form), `PY-UV`, `DOCKER-PIN`, `DOCKER-NPM`, `CI-NPM`, `CI-NODE`, `DEPS-BOT`, `DEPS-COOLDOWN` | hygiene: pinned tool versions, npm refused, Dependabot |

**Check:** `niwa check K001 --repo <dir>`.

**Apply:** by hand, following each finding's message, on a branch, then frozen install, tests and build to verify. For a Bun repository, the model is niwa itself: `package.json` (`packageManager`, `devEngines`) and `bunfig.toml` (`minimumReleaseAge`, `ignoreScripts`).

**Texts:** a line quoted from a file (Python requirement, image, action) goes through niwa's shared masking (URL credentials, tokens, `*_TOKEN=`…) and is cleaned (one line, bounded length).

**Keys:** `id` distinguishes findings with the same rule and the same file (CI action, setting, ecosystem, image, Python requirement); an identical 2nd occurrence gets `#2`, a number that shifts if an occurrence is added above.

**Limits:** no rules for npm, Yarn, Poetry or Renovate (turn off the relevant family). `PY-AGE` checks that `exclude-newer` is present, not its value. Without `--repo`, K001 checks the current folder and every repository found under the `roots` (see the README). Dependabot only requires the `docker` ecosystem if the `docker` family is active and there is a `Dockerfile`, `Dockerfile.*` or `*.Dockerfile`.

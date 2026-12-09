# K001 · Hardened install baseline

**Why:** a compromised dependency installs silently. The baseline enforces a 7-day delay before accepting a new version, frozen installs, install scripts blocked by default, pinned versions (package manager, Node or Bun, images, CI actions) and refusing npm.

**Target:** a personal repository.

**What `check.ts` checks:** the TypeScript port of `scripts/check.py` from an existing check script (same rules, same findings), plus a Bun profile. A repository with `bun.lock` (or `bun.lockb`) and no `pnpm-lock.yaml` gets the Bun rules instead of the pnpm rules:

| Rule | Expected | Verified on Bun 1.3.10 |
|---|---|---|
| `BUN-LOCK` | text `bun.lock`, no foreign lockfile | |
| `BUN-PIN` | `devEngines.packageManager` bun at an exact version, or `packageManager: "bun@x.y.z"`, or `.bun-version` | Bun does not enforce this version itself: it is used by CI (`setup-bun`) and by npm |
| `BUN-NPM` | `devEngines.packageManager.name: "bun"` | `npm install` fails with `EBADDEVENGINES` |
| `BUN-AGE` | `bunfig.toml`: `[install] minimumReleaseAge >= 604800` (seconds) | enforced by `bun install`; a text value makes the bunfig invalid |
| `BUN-BUILDS` | `bunfig.toml`: `[install] ignoreScripts = true`, or a non-empty `trustedDependencies` in `package.json` | offline test (fake registry `esbuild` in cache): `trustedDependencies: []` is not written to `bun.lock` and lets the default list (`bun pm default-trusted`) run in `install`, `--frozen-lockfile` and `ci`; `ignoreScripts = true` blocks everything; a non-empty list replaces the default list |
| `CI-FROZEN` | `bun install --frozen-lockfile` or `bun ci` | `bun ci` refuses a lockfile that would need changes |
| `DEPS-BOT` | Dependabot `bun` ecosystem | not verified (needs the network) |

The pinned Node (`JS-NODE`) does not apply to a Bun repository. The Python, Docker, CI and Dependabot rules are shared.

**Check:** `niwa check K001 --repo <dir>`.

**Apply:** guided (triage, local branch `chore/install-hardening`, full verification, stop for review). For a Bun repository, the model is niwa itself: `package.json` (`packageManager`, `devEngines`) and `bunfig.toml` (`minimumReleaseAge`, `ignoreScripts`).

**Keys:** `id` distinguishes findings with the same rule and the same file (CI action, setting, ecosystem, image, Python requirement); an identical 2nd occurrence gets `#2`, a number that shifts if an occurrence is added above.

**Limit:** the skill keeps its `check.py` (another tool still uses it): a rule changed on one side must be changed on the other until niwa replaces it.

# teire design

`teire` closes the loop between security checks and code changes without letting an agent approve or push its own work:

**detect -> fix or implement -> prove -> approve -> push as draft -> re-detect**

## Core decisions

### 1. Deterministic scripts own verification and pushing
An agent that modifies a repository must never decide whether its own fix passed or push it to a remote. `teire verify` produces a JSON receipt tied to the exact commit SHA, and only `teire ship` (after an explicit owner approval for that commit) or `teire propose` (for a proven, non-breaking vulnerability bump) pushes a branch. Neither command ever merges or force-pushes.

### 2. Caller-only configuration as a security boundary
The GitHub `owner`, companion launcher paths (`niwa`, `ido`), `approvalCommand`, and output language (`lang`) live in the caller's strictly validated JSON config (`$TEIRE_CONFIG` or `$XDG_CONFIG_HOME/teire/config.json`). Unknown keys are rejected. Nothing in a target repository, lot file, receipt, or worker environment can choose a different GitHub owner or executable. Remote matching enforces pure ASCII GitHub account names (case-insensitive) and rejects URLs, subdomains, userinfo, local paths, and Unicode look-alikes.

### 3. Frozen pre-worker inputs and detached checkouts
Before any worker starts on a lot, `teire prepare` copies the caller's `niwa` config and the targeted keys into `$XDG_STATE_HOME/teire/item-<n>` with read-only permissions. `teire verify` checks out fresh detached worktrees for both base and candidate commits, scans both before running any verification command, and fails if the real `niwa` config diverges from the frozen hash. Ignored targets never count as resolved, and `K004` / machine-scoped findings are explicitly blocked because a commit verifier cannot fix them.

### 4. Exact-commit exception for mechanical fixes
`teire fix` runs `niwa apply --write` without an agent and commits only the files `niwa` changed. Mechanical fixes can legitimately edit `bunfig.toml` or `pyproject.toml`, which are normally flagged as sensitive verification configs. That exception applies solely to the exact commit SHA recorded by `fix`; any commit built on top of it is flagged again.

### 5. Clean-repository push and isolated execution
Pushing happens from a brand-new bare temporary repository (`pushClean`) that fetches only the verified SHA, with global/system git config disabled and repository hooks, filters (`include.path` included), `pushurl`, `insteadOf`, and `sshCommand` ignored. Untrusted commands run inside an isolated temporary `HOME`/`TMPDIR` with inherited tokens stripped. On Linux, `bubblewrap` masks real homes, `/tmp`, `/var/tmp`, `/var/log`, and `/run`, isolates PID/IPC/network namespaces, and only allows outbound traffic through a Unix-socket CONNECT proxy restricted to `registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, and `files.pythonhosted.org`.

### 6. Structural workflow auditing
Deleting a step, replacing an action with another repository, adding a local composite action, or pinning a null or untagged SHA can make a finding disappear without fixing it. `verify` parses workflows and composite actions with Bun's YAML parser, verifies every remote `uses` stays in the same job with the same repository, requires `uses: owner/action@<40-hex> # <tag>`, and verifies each SHA and tag (including annotated tags) against the GitHub API.

### 7. Generic approval source with strict event rules
Rather than coupling `ship` to one issue tracker or agent manager, `approvalCommand` invokes any caller-configured command (argv array, no shell) that prints JSON events. `findApproval` keeps the strict rule: only a `commented` event with `actor.kind === "owner"`, timestamp strictly after the verification timestamp, naming the commit's `sha7` without surrounding hex characters, asking to push without a question mark or negation, counts. Any newer refusal or cancellation overrides older approvals.

### 8. Proven dependency bumps without an agent
`teire bump` targets vulnerable packages using `niwa` `K013` JSON and `ido` facts, never prose. By default it stays within the same compatibility branch (`major`, or `0.x`), enforces a minimum release age of at least 7 days (stricter repo rules win), refuses known malware and hostile package-manager configs, and compares lockfile graphs (origin, integrity, unrelated moves, downgrades, broken peers, format changes). It commits only when a fresh scan confirms the flaws are gone and at least one real, non-hollow repository check passes without new failure lines compared to base.

An explicit `--major <package>` allows crossing one major boundary for a single directly declared package (transitive packages are refused naming the declared parents that bring them in). It keeps the lowest fixing version that meets the age rule, never mixes in other fixes, never floats beyond the target, may co-move declared same-project peer companions (`@scope/*`, or `pkg` with `@pkg/*`/`@pkgjs/*`) only as far as peer ranges require (refusing on any remaining conflict), and requires at least one check named `test`/`pytest` to pass both before and after. The receipt carries an additive `major` field; `propose` validates it, keeps every existing guarantee, passes the exact allowed target map into `compareLockfiles` so every other major remains refused, and clearly labels the draft PR as a major upgrade with a validated npm link and a release-notes warning.

### 9. Minimal, zero-runtime-dependency codebase
`teire` uses only Bun built-ins and TypeScript dev types (`@types/bun`, `typescript`), matching the rest of the suite. Reader-facing texts (daily summaries and pull request descriptions) live in a single small table in `src/text.ts` supporting `"en"` (default) and `"fr"`.

# K013 · Dependency health

**Why:** a lockfile that was fine last month may hold a package since found malicious, vulnerable or withdrawn. Knowing it takes the network, which niwa never uses: a separate tool, `ido`, queries the registries and the advisory databases and writes **facts**; this kata applies the **rules** to them, offline.

**Target:** machine. One facts file covers every repository ido read, including those not cloned on this machine; `--repo` and `roots` change nothing here.

**Facts file:** `$XDG_STATE_HOME/ido/facts.json` (`~/.local/state/ido/facts.json`), or `factsFile`. Schema 1. It holds text written by registries and repositories: it is read as untrusted data (a regular file owned by the user, no symbolic link, 32 MB at most, every field used validated, every text masked and cut).

| State of the file | Result |
|---|---|
| none, `factsFile` not set | `skipped`: run ido first |
| `factsFile` set but missing; link, special file, other owner, over 32 MB; invalid JSON, malformed, unknown schema; dated in the future; older than `maxAgeHours` | `error` (exit code 3), no finding |
| incomplete: `complete` is false, an error is listed, or a package has no facts | `error` (exit code 3) **with** the findings of what was read: they are real, others may be missing |
| complete | `ok` or `findings` |

**Parameters** (`kata.K013`):

| Parameter | Default | Effect |
|---|---|---|
| `factsFile` | `""` (the default path) | facts file, absolute or starting with `~/` |
| `maxAgeHours` | `48` | older facts are an error |
| `minReleaseAgeDays` | `7` | age, when the facts were generated, below which a version is `DEP-FRESH` and never proposed by `DEP-MAJOR`, and below which an unrelated new dependency is `DEP-FRESH-DEPENDENCY` |

**Rules:** the path is `<repository identity>/<lockfile>`, the `id` is the package key (`npm|lodash|4.17.20`), unless stated otherwise.

| Rule | Severity | Finding |
|---|---|---|
| `DEP-MALWARE` | critical | an advisory marks this version as malware |
| `DEP-NEW-HOOK` | high | adds an install or native build hook (`preinstall`, `install`, `postinstall`, `gypfile`) after at least 3 earlier semver versions had none |
| `DEP-FRESH-DEPENDENCY` | high | adds a new dependency since the previous semver version that is either a direct git/URL dependency or unrelated (different scope, repository, publisher and maintainers) and younger than `minReleaseAgeDays` when the parent was published |
| `DEP-WITHDRAWN` | high | the version was yanked or unpublished |
| `DEP-VULN` | that of the worst advisory (without severity: medium) | one finding per package version and lockfile, with the advisory ids and the lowest version known to fix them all, or the ones no known version fixes |
| `DEP-PROVENANCE-LOST` | medium | lost build provenance (`attestations`) or trusted-publisher metadata that an earlier semver version carried |
| `DEP-FRESH` | medium | published less than `minReleaseAgeDays` before the facts were generated |
| `DEP-FRESH` | low | packages without a known publication date, in one finding per lockfile (`id`: `unknown-date`). Not reported for private packages, nor where the ecosystem gives no date |
| `DEP-TAKEOVER` | low | published 365 days or more after the previous semver version by a publisher never seen before on this package (excluding CI/bot identities) |
| `DEP-DEPRECATED` | low | a deprecated direct dependency; the transitive ones in one finding per lockfile (`id`: `grouped`), all of them when ido does not know which are direct |
| `DEP-MAJOR` | low | a direct dependency has a newer major with a stable version at least `minReleaseAgeDays` old. Pre-releases are never proposed |
| `DEP-UNCHECKED` | low | once per lockfile (`id`: `unchecked`): dependencies no source can check (git, tarball URL, local file outside the workspace), listed as `name (kind)`; if the facts file omits `unchecked`, reported as not told (not an error) |

The four change rules (`DEP-NEW-HOOK`, `DEP-FRESH-DEPENDENCY`, `DEP-PROVENANCE-LOST`, `DEP-TAKEOVER`) speak of versions published less than 180 days ago, and read the optional `changes` field (Amendment 4, computed for npm only today); older facts files without `changes` or packages with `changes: null` stay valid and emit nothing for them. Signal ideas inspired by [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0); no code or rule was copied.

**Reading the result:** findings come in the order to handle them: severity, then malware, withdrawn, vulnerable (those with a fix first), the same package together. The text output shows a package found in several lockfiles once (`+11 more files`); `--verbose` and `--json` give one finding per lockfile.

**Check:** `niwa check K013`, after ido. To accept a finding, an `ignore` on its `path`: a lockfile, or a whole repository (`github.com/acme/app`).

**Apply:** by hand. Malware: remove it, do not install the lockfile, revoke the secrets that every machine or CI that installed it could read. Vulnerable or withdrawn: update a direct dependency; for a transitive one, update the dependency that brings it, or force the version (`overrides`, `resolutions`, `constraints`…).

**History:** the complete repositories read (per-repo `complete: true`, no hole, `source:<host>/<owner>` or other error affecting them; an absent per-repo flag reads as not complete) are saved with the result (`covered`): `niwa diff` counts a vanished finding as resolved only when its repository is in the new `covered`, even if another repository failed and kept the run in error; an incomplete or absent repository stays "not rechecked".

**Limits:** niwa trusts ido for what it collected, and checks nothing again. The facts do not say where a vulnerable branch starts: when several branches were fixed, the version given is the lowest one that is certain, not always the lowest possible. A version niwa cannot order (a git commit, a PyPI epoch) gives no fix and no newer major.

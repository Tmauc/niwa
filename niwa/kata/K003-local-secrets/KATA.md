# K003 · Local secrets and production context

**Why:** a secret forgotten in a file ends up committed or read by an agent; a production cloud context left active turns a `kubectl apply` or a `gcloud … delete` run by an agent into a production operation.

**Target:** both scopes. **Repository**: the files git sees in the working tree (tracked, and untracked non-ignored), through [gitleaks](https://github.com/gitleaks/gitleaks) 8.19 or newer if it is installed (otherwise `skipped`). **Machine**: current `kubectl` context, active `gcloud` configuration and project, `aws` profile.

**Parameters** (`kata.K003`):

| Parameter | Default | Effect |
|---|---|---|
| `productionPatterns` | `["prod", "production"]` | words that designate production, case-insensitive and as a whole word: `prod` matches `eu-prod-1`, `prod01` and `gke_x_prod`, not `preprod` or `products` |

**Rules:**

| Rule | Scope | Severity | Finding |
|---|---|---|---|
| `SECRET` | repository | high | a secret found by gitleaks (`id` = gitleaks rule), kept individual whenever the rule is provider-specific/unknown, the value looks like a real provider token or plausible private key, or the file is not test code; the message gives what to put in `.gitleaksignore` or in the niwa config for a false positive (below) |
| `SECRET-TEST` | repository | low | low-risk matches in test code, grouped once per repository and per group (`id`: `generic-api-key` or `private-key-stub`), with match count, file count, sample file names, how to inspect (`gitleaks dir <file> --redact`), and how to ignore the group; never silent and never counted as clean |
| `KUBE-PROD` | machine | high | `kubectl config current-context` designates production |
| `UNREAD` | machine | low | `kubectl config current-context` fails for another reason than having no context: the active context is unknown (`id` = `kubectl`) |
| `GCLOUD-PROD` | machine | high | the active gcloud configuration or its project designates production (`~/.config/gcloud`, `%APPDATA%\gcloud`, `$CLOUDSDK_CONFIG`, `$CLOUDSDK_ACTIVE_CONFIG_NAME`, `$CLOUDSDK_CORE_PROJECT`) |
| `AWS-PROD` | machine | high | the active profile (`$AWS_PROFILE`, otherwise `$AWS_DEFAULT_PROFILE`, otherwise `default`) designates production by its name, or by the `role_arn`, `source_profile`, `sso_account_name`, `sso_session` or `sso_role_name` of its section in `~/.aws/config` (`$AWS_CONFIG_FILE`) |

Without `kubectl` or a gcloud or aws configuration, the machine scope is `skipped`. gitleaks runs on a private copy (hard links) of the files git lists, with the repository's `.gitleaks.toml` and `.gitleaksignore`; `kubectl` only reads the kubeconfig, without contacting a server; `gcloud` and `aws` are never run, their files are read.

**Classification decision table (repository scope):**

Decisions are fail-closed and driven primarily by the gitleaks **rule** and **content shape**, then by **location**:

| gitleaks rule | Content shape | Location | Finding |
|---|---|---|---|
| Any rule other than `generic-api-key` and `private-key` (provider-specific, checksummed, `jwt`, `pkcs12-file`, `curl-auth-*`, custom, or unknown) | any | any (including test code) | `SECRET` (`high`, individual) |
| `private-key` | plausible base64 key body (>= 48 base64 chars with >= 16 distinct chars after the BEGIN header, or no recognized BEGIN header) | any (including test code) | `SECRET` (`high`, individual) |
| `private-key` | missing `Secret` value | any | `SECRET` (`high`, individual) |
| `private-key` | no plausible key body (header-only literal, BEGIN..BEGIN spanning source code, or tiny stub) | non-test code | `SECRET` (`high`, individual) |
| `private-key` | no plausible key body | test code | `SECRET-TEST` (`low`, grouped, `id: "private-key-stub"`) |
| `generic-api-key` | matches a provider-issued format (`AKIA`/`ASIA`/`ABIA`/`ACCA`, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_`, `glpat-`, `sk_live_`/`rk_live_`, `sk-` OpenAI/Anthropic, `xox[baprs]-`, `AIza`, `npm_`, `pypi-`, `hf_`, `SG.`, JWT `eyJ...eyJ...`, or plausible PEM key block) or missing `Secret` | any (including test code) | `SECRET` (`high`, individual) |
| `generic-api-key` | no provider-issued format | non-test code | `SECRET` (`high`, individual) |
| `generic-api-key` | no provider-issued format | test code | `SECRET-TEST` (`low`, grouped, `id: "generic-api-key"`) |

**What counts as test code:**

- Path conventions (directories matched as full segments, case-insensitive): `test/`, `tests/`, `__tests__/`, `spec/`, `__mocks__/`, `__fixtures__/`, `testdata/`.
- File-name conventions:
  - JS/TS: `*.test.{js,jsx,ts,tsx,mjs,cjs,mts,cts}`, `*.spec.{js,jsx,ts,tsx,mjs,cjs,mts,cts}`
  - Python: `test_*.py`, `*_test.py`, `conftest.py`
  - Go: `*_test.go`
  - Java: `Test[A-Z]*.java`, `*[a-z0-9_]Test.java`, `*[a-z0-9_]Tests.java`
  - PHP: `Test[A-Z]*.php`, `*[a-z0-9_]Test.php`
  - Ruby: `*_spec.rb`, `*_test.rb`, `test_*.rb`
- Rust unit tests: a match in a `.rs` file whose `StartLine` and `EndLine` both fall strictly inside an inline `#[cfg(test)] mod <name> { ... }` block (ignoring comments including nested `/* ... */`, strings, raw strings, and char literals). External `mod tests;`, non-module items (`fn`, `const`, `use`), and unclosed blocks are **not** treated as test code.
- Ambiguous paths such as `scenarios/`, `fixtures/`, `mocks/`, `examples/`, or `docs/` are deliberately **not** treated as test code so real credentials placed there stay `high`.

**Hostile input:** a crafted repository may place a real secret inside `tests/` or wrap it in `#[cfg(test)] mod fake { ... }`. The most that trick can obtain is lowering a non-provider `generic-api-key` or a `private-key` stub to `SECRET-TEST` (`low`, grouped) — **never silence**, and the repository stays in `findings` status. Provider-specific gitleaks rules, provider-shaped values under `generic-api-key`, plausible private keys, and malformed/unclosed `#[cfg(test)]` blocks always stay `SECRET` (`high`). Decoy `#[cfg(test)]` inside comments or strings, secrets after the closing `}`, or matches spanning past the closing `}` stay `high`. The secret value itself never appears in a finding, message, log, or error (grouped messages mask every secret in the group against displayed file paths).

**False positives and ignores.**
- For individual `SECRET` findings: either the gitleaks fingerprint in the repository's `.gitleaksignore` (`file:rule:line`: it moves with the line, and covers whatever secret sits there), or niwa's own `fingerprint` in the config, which names that very secret in that file: `{ "kata": "K003", "path": ".github/workflows/deploy.yml", "fingerprint": "3fa91c", "reason": "…" }`. Existing ignores by `fingerprint`, `path`, or `rule` continue to work unchanged for individual `SECRET` findings. The fingerprint is 24 bits of a scrypt of the secret salted with the rule and the path: slow to guess, and too short to single out a candidate.
- For grouped `SECRET-TEST` findings: a single `SECRET-TEST` finding has no `path`, `line`, or `fingerprint`. An older niwa ignore targeting a match that is now grouped (for example by `rule: "SECRET"`, `path`, or `fingerprint`) no longer matches `SECRET-TEST` and simply sits unused without hiding anything else. To ignore a test group stably, match it by rule and stable group id (optionally scoped by `identity`): `{ "kata": "K003", "identity": "github.com/acme/app", "rule": "SECRET-TEST", "id": "generic-api-key", "reason": "…" }` (or `"id": "private-key-stub"`). Ignoring a group covers all matches in that group for that repository until removed or `until` expires; provider-issued formats and plausible private keys remain `SECRET` (`high`) and are never covered by a `SECRET-TEST` ignore.

**History and `niwa diff`.** Introducing `SECRET-TEST` changes the K003 repository-scope perimeter (`rulesVersion: 2`). When comparing a run saved before this change with a run saved after, any `SECRET` finding that disappeared from the old run (whether reclassified into `SECRET-TEST` or actually removed) is reported under `notRechecked` with `K003` listed in `configChanges`, never as `resolved`. Runs saved after the change share the same perimeter, so future real fixes are marked `resolved` as usual.

niwa reads the JSON report from a private pipe (`--report-path -`). An empty, malformed or oversized report is an error.

**Check:** `niwa check K003`.

**Apply:** by hand: remove and revoke the secret; switch back to a non-production context and target production explicitly (`--context`, `--project`, `--profile`).

**Limits:** a secret in an ignored file (`.env`, `node_modules`, `dist`) or in a submodule is not reported. A `.gitleaks.toml` or `.gitleaksignore` in the repository decides what gitleaks reports. A forced kill can leave the temporary input tree on disk. Beyond 100 distinct individual `SECRET` findings in a repository, the next ones have no fingerprint: they are reported, and can only be ignored by rule or path. Rust files larger than 2 MB are not scanned for `#[cfg(test)]` modules (fail-closed: matches stay `high`). `AWS_PROFILE` is read from niwa's environment: launched by cron or launchd, it does not see the shell's.

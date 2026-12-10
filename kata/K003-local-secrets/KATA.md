# K003 · Local secrets and production context

**Why:** a secret forgotten in a file ends up committed or read by an agent; a production cloud context left active turns a `kubectl apply` or a `gcloud … delete` run by an agent into a production operation.

**Target:** both scopes. **Repository**: the files git sees in the working tree (tracked, and untracked non-ignored), through [gitleaks](https://github.com/gitleaks/gitleaks) if it is installed (otherwise `skipped`, never `error`). **Machine**: current `kubectl` context, active `gcloud` configuration and project, `aws` profile.

**Parameters** (`kata.K003`):

| Parameter | Default | Effect |
|---|---|---|
| `productionPatterns` | `["prod", "production"]` | words that designate production, compared case-insensitively and as a whole word (no letter or digit before, no letter after): `prod` matches `eu-prod-1`, `prod01`, `eu-prod1` and `gke_x_prod`, not `preprod` or `products` |

**Rules:**

| Rule | Scope | Severity | Finding |
|---|---|---|---|
| `SECRET` | repository | high | a secret found by `gitleaks dir --redact` (8.19 or newer) in the files listed by `git ls-files -co --exclude-standard`; `id` = gitleaks rule; the message gives the fingerprint (relative to the repository) to put in `.gitleaksignore` for a false positive |
| `KUBE-PROD` | machine | high | `kubectl config current-context` (offline) designates production |
| `GCLOUD-PROD` | machine | high | the active gcloud configuration or its project (read from `~/.config/gcloud`, `%APPDATA%\gcloud` on Windows, or `$CLOUDSDK_CONFIG`, `$CLOUDSDK_ACTIVE_CONFIG_NAME`, `$CLOUDSDK_CORE_PROJECT`, even without a gcloud folder) designates production |
| `AWS-PROD` | machine | high | the active profile (`$AWS_PROFILE`, otherwise `$AWS_DEFAULT_PROFILE`, otherwise `default`) designates production by its name, or by its section of `~/.aws/config` (`$AWS_CONFIG_FILE`; `[default]` or `[profile <name>]`) whose `role_arn`, `source_profile`, `sso_account_name`, `sso_session` or `sso_role_name` designates it |

Without `kubectl` or a gcloud or aws configuration, the machine scope is `skipped`.

**What the commands can execute:** `git ls-files` goes through niwa's hardened `git()` (no hook, filter, fsmonitor or network). The index comes from the repository, so it can be forged: a listed path that is absolute or contains `..`, a file reached through a symbolic-link folder (real path outside the repository's real path), a link, anything that is not a regular file (FIFO, device, submodule, deleted file), a case collision with an already linked file, a file that can be neither linked nor copied (unreadable) are skipped silently, like an unreadable file everywhere in niwa; the destination is checked to be under the temporary folder before writing. The others are hard-linked (copied if the temporary folder is on another volume) into a private temporary folder (`0700`), and `gitleaks dir .` runs from there: `gitleaks dir` only takes a folder that it reads entirely and `gitleaks stdin` loses file names, whereas a tree of links keeps paths and lines for the price of one link per file. There gitleaks reads the repository's `.gitleaks.toml` and `.gitleaksignore` (if git can see them): regular expressions and exclusion lists, which can hide this repository's findings but execute nothing; it does not follow symbolic links and writes only its report, in that same folder, deleted afterwards (timeout: 50 s, exceeded = explicit `error`). An empty, `null` or missing report means "no leak". `kubectl config current-context` only reads the kubeconfig, without contacting any server: no credential plugin (`users[].exec`) runs. `gcloud` and `aws` are never launched: their files are read.

**Check:** `niwa check K003`.

**Apply:** by hand: remove and revoke the secret; switch back to a non-production context and target production explicitly (`--context`, `--project`, `--profile`).

**Limits:** only what git sees is read: a secret in an ignored file (ignored `.env`, `node_modules`, `.next`, `dist`) is not reported, on purpose (those folders made gitleaks slow, GBs per repository, and over the timeout); a submodule's content is not read (it is its own repository). One link per visible file: a few seconds for tens of thousands of files. If niwa is killed mid-run, the (private) temporary folder can remain in the system folder. A `.gitleaks.toml` or `.gitleaksignore` in the repository sets what gitleaks reports; the gitleaks report goes through a temporary file in the system folder, deleted immediately. `AWS_PROFILE` is read from niwa's environment: launched by cron or launchd, it does not see the shell's.

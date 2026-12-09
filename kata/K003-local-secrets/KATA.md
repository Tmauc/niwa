# K003 · Local secrets and production context

**Why:** a secret forgotten in a file ends up committed or read by an agent; a production cloud context left active turns a `kubectl apply` or a `gcloud … delete` run by an agent into a production operation.

**Target:** both scopes. **Repository**: the working tree, through [gitleaks](https://github.com/gitleaks/gitleaks) if it is installed (otherwise `skipped`, never `error`). **Machine**: current `kubectl` context, active `gcloud` configuration and project, `aws` profile.

**Parameters** (`kata.K003`):

| Parameter | Default | Effect |
|---|---|---|
| `productionPatterns` | `["prod", "production"]` | words that designate production, compared case-insensitively and as a whole word (no letter or digit before, no letter after): `prod` matches `eu-prod-1`, `prod01`, `eu-prod1` and `gke_x_prod`, not `preprod` or `products` |

**Rules:**

| Rule | Scope | Severity | Finding |
|---|---|---|---|
| `SECRET` | repository | high | a secret found by `gitleaks dir <repo> --redact` (8.19 or newer); `id` = gitleaks rule; the message gives the fingerprint to put in `.gitleaksignore` for a false positive |
| `KUBE-PROD` | machine | high | `kubectl config current-context` (offline) designates production |
| `GCLOUD-PROD` | machine | high | the active gcloud configuration or its project (read from `~/.config/gcloud`, `%APPDATA%\gcloud` on Windows, or `$CLOUDSDK_CONFIG`, `$CLOUDSDK_ACTIVE_CONFIG_NAME`, `$CLOUDSDK_CORE_PROJECT`, even without a gcloud folder) designates production |
| `AWS-PROD` | machine | high | the active profile (`$AWS_PROFILE`, otherwise `$AWS_DEFAULT_PROFILE`, otherwise `default`) designates production by its name, or by its section of `~/.aws/config` (`$AWS_CONFIG_FILE`; `[default]` or `[profile <name>]`) whose `role_arn`, `source_profile`, `sso_account_name`, `sso_session` or `sso_role_name` designates it |

Without `kubectl` or a gcloud or aws configuration, the machine scope is `skipped`.

**What the commands can execute:** `gitleaks dir` reads the repository's `.gitleaks.toml` and `.gitleaksignore`: regular expressions and exclusion lists, which can hide this repository's findings but execute nothing; it does not follow symbolic links and writes only its report, in a private temporary folder (timeout: 50 s, exceeded = explicit `error`). An empty, `null` or missing report means "no leak". `kubectl config current-context` only reads the kubeconfig, without contacting any server: no credential plugin (`users[].exec`) runs. `gcloud` and `aws` are never launched: their files are read.

**Check:** `niwa check K003`.

**Apply:** by hand: remove and revoke the secret; switch back to a non-production context and target production explicitly (`--context`, `--project`, `--profile`).

**Limits:** gitleaks scans the whole working tree, `node_modules` included: slow on a large repository; a `.gitleaks.toml` or `.gitleaksignore` in the repository sets what gitleaks reports; the gitleaks report goes through a temporary file in the system folder, deleted immediately. `AWS_PROFILE` is read from niwa's environment: launched by cron or launchd, it does not see the shell's.

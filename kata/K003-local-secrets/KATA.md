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
| `SECRET` | repository | high | a secret found by gitleaks (`id` = gitleaks rule); the message gives the fingerprint to put in `.gitleaksignore` for a false positive |
| `KUBE-PROD` | machine | high | `kubectl config current-context` designates production |
| `GCLOUD-PROD` | machine | high | the active gcloud configuration or its project designates production (`~/.config/gcloud`, `%APPDATA%\gcloud`, `$CLOUDSDK_CONFIG`, `$CLOUDSDK_ACTIVE_CONFIG_NAME`, `$CLOUDSDK_CORE_PROJECT`) |
| `AWS-PROD` | machine | high | the active profile (`$AWS_PROFILE`, otherwise `$AWS_DEFAULT_PROFILE`, otherwise `default`) designates production by its name, or by the `role_arn`, `source_profile`, `sso_account_name`, `sso_session` or `sso_role_name` of its section in `~/.aws/config` (`$AWS_CONFIG_FILE`) |

Without `kubectl` or a gcloud or aws configuration, the machine scope is `skipped`. gitleaks runs on a private copy (hard links) of the files git lists, with the repository's `.gitleaks.toml` and `.gitleaksignore`; `kubectl` only reads the kubeconfig, without contacting a server; `gcloud` and `aws` are never run, their files are read.

**Check:** `niwa check K003`.

**Apply:** by hand: remove and revoke the secret; switch back to a non-production context and target production explicitly (`--context`, `--project`, `--profile`).

**Limits:** a secret in an ignored file (`.env`, `node_modules`, `dist`) or in a submodule is not reported. A `.gitleaks.toml` or `.gitleaksignore` in the repository decides what gitleaks reports. If niwa is killed mid-run, its private temporary folder can remain. `AWS_PROFILE` is read from niwa's environment: launched by cron or launchd, it does not see the shell's.

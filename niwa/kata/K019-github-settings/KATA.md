# K019 · GitHub repository settings

**Why:** weak repository settings let a leaked token or a careless push force-push `main`, approve its own pull request with `GITHUB_TOKEN`, run unpinned third-party Actions, commit secrets unnoticed, or expose write deploy keys, TLS-less webhooks, and outside collaborators. Checking them requires the GitHub API, which niwa never calls: `ido collect --github <owner> --settings` collects the **facts**, and this kata applies the **rules** offline.

**Target:** machine. Reads the `githubSettings` section of ido's facts file (`$XDG_STATE_HOME/ido/facts.json`, or `factsFile`, schema 1, Amendment 6). Archived repositories and forks are skipped.

**Facts file behavior:** treated as hostile input (regular file owned by the user, no symbolic link, 32 MB at most, every field validated, every text masked and cut).

| State of the file | Result |
|---|---|
| missing, `factsFile` not set | `skipped`: run `ido collect --github <owner> --settings` |
| exists, `githubSettings` absent (and no `github-settings` error) | `skipped`: run `ido collect --github <owner> --settings` |
| `factsFile` set but missing; link, special file, wrong owner, >32 MB; invalid JSON, malformed/unknown schema; dated in future; older than `maxAgeHours` | `error` (exit code 3), no finding |
| `githubSettings` absent with a `github-settings` error | `error` (exit code 3), no finding |
| fatal `github-settings` error (network, 5xx, failed repo/listing), or `complete: false` with no unreadable fields | `error` (exit code 3) **with** findings of what was read |
| unreadable fields (missing token permissions) | `findings` (exit code 1) with one `low` `GH-UNREADABLE` finding naming missing token permissions — never a clean result; affected owner/repos excluded from `covered` |
| complete and fresh | `ok` or `findings`, with covered owner and repos saved for `niwa diff` |

**Parameters** (`kata.K019`):

| Parameter | Default | Effect |
|---|---|---|
| `factsFile` | `""` (default path) | facts file, absolute or starting with `~/` |
| `maxAgeHours` | `48` | `githubSettings` older than this is an error |
| `recentPushDays` | `180` | private/internal repo pushed within this window is active (`medium` when unprotected; `low` otherwise) |
| `oldDeployKeyDays` | `365` | write-access deploy key older than this is raised from `medium` to `high` |

**Rules:** findings are grouped per owner (`path`: `github.com/<owner>/settings`) so that forty repositories produce at most a handful of actionable findings.

| Rule | Severity | Finding & Remediation |
|---|---|---|
| `GH-BRANCH-PROTECTION` | `medium` (public or recently pushed) / `low` (stale private) | default branch allows both force push and deletion (`protection` is `null`, or both `forcePushAllowed` and `deletionAllowed` are `true`). Change in `Settings -> Rules -> Rulesets` (or `Settings -> Branches`). Proposes a safe, reversible ruleset command (text only, never run) blocking deletion and force push only |
| `GH-ACTIONS-WRITE` | `medium` | Actions enabled with default `write` token permission or allowed to approve pull requests. Change in `Settings -> Actions -> General -> Workflow permissions`. Proposes exact `gh api` command (text only) |
| `GH-ACTIONS-UNPINNED` | `low` | Actions enabled with `allowed: "all"` and SHA pinning not enforced (`false` or `null`). Change in `Settings -> Actions -> General -> Actions permissions`. Proposes `gh api` command (text only; pin workflow actions to SHAs first, reversible with `sha_pinning_required=false`) |
| `GH-SECRET-SCANNING` | `medium` | public repository with free secret scanning or push protection disabled. Change in `Settings -> Code security`. Proposes exact `gh api` command (text only) |
| `GH-DEPENDABOT-OFF` | `low` | Dependabot alerts disabled. Change in `Settings -> Code security`. Proposes exact `gh api` command (text only, reversible with `-X DELETE`) |
| `GH-DEPENDABOT-AUTO-OFF` | `low` | Dependabot alerts enabled, but automated security fixes disabled or paused (`automatedSecurityFixes: false`). Change in `Settings -> Code security`. Proposes exact `gh api` command (text only, reversible with `-X DELETE`). Absent field in older facts files: not checked (never a finding and never marked clean/covered) |
| `GH-DEPLOY-KEY-WRITE` | `high` (older than `oldDeployKeyDays`) / `medium` (recent or undated) | deploy key with write access. Change in `Settings -> Deploy keys`. No command proposed (removing a key can break deployments) |
| `GH-WEBHOOK-INSECURE` | `high` | webhook with TLS certificate verification disabled (`insecureSsl: true`). Change in `Settings -> Webhooks`. No command proposed (requires hook id and may affect delivery) |
| `GH-OUTSIDE-COLLAB` | `medium` | outside collaborator with write, maintain, or admin role. Change in `Settings -> Collaborators`. No command proposed (removing access requires human confirmation) |
| `GH-UNREADABLE` | `low` | one single finding listing unreadable fields and the exact missing fine-grained token permissions — never treated as clean |

**Solo owner warning:** do **not** enable required approving pull-request reviews on a single-owner repository — GitHub does not let you approve your own pull request, which locks you out of merging. Protecting the default branch against deletion and force pushes (via a ruleset or classic branch protection without required reviews) keeps your workflow unblocked. On GitHub Free, branch protection and rulesets are available on public repositories only; private repositories require GitHub Pro or Team.

**Token permissions for a complete reading** (`ido collect --github <owner> --settings`):

| Endpoint | Fine-grained PAT permission | Documentation |
|---|---|---|
| `GET /repos/{owner}/{repo}` (`security_and_analysis`) | Repository **Metadata** (read) + **Administration** (read) | [Get a repository](https://docs.github.com/en/rest/repos/repos#get-a-repository) |
| `GET /repos/{owner}/{repo}/branches/{branch}/protection` | Repository **Administration** (read) | [Get branch protection](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection) |
| `GET /repos/{owner}/{repo}/rules/branches/{branch}` | Repository **Metadata** (read) | [Get rules for a branch](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) |
| `GET /repos/{owner}/{repo}/actions/permissions` | Repository **Administration** (read) | [Get GitHub Actions permissions](https://docs.github.com/en/rest/actions/permissions#get-github-actions-permissions-for-a-repository) |
| `GET /repos/{owner}/{repo}/actions/permissions/workflow` | Repository **Administration** (read) | [Get default workflow permissions](https://docs.github.com/en/rest/actions/permissions#get-default-workflow-permissions-for-a-repository) |
| `GET /repos/{owner}/{repo}/vulnerability-alerts` | Repository **Administration** (read) | [Check if vulnerability alerts are enabled](https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository) |
| `GET /repos/{owner}/{repo}/automated-security-fixes` | Repository **Administration** (read) | [Check if Dependabot security updates are enabled](https://docs.github.com/en/rest/repos/repos#check-if-dependabot-security-updates-are-enabled-for-a-repository) |
| `GET /repos/{owner}/{repo}/private-vulnerability-reporting` | Repository **Administration** (read) | [Check private vulnerability reporting](https://docs.github.com/en/rest/repos/repos#check-if-private-vulnerability-reporting-is-enabled-for-a-repository) |
| `GET /repos/{owner}/{repo}/keys` | Repository **Administration** (read) | [List deploy keys](https://docs.github.com/en/rest/deploy-keys/deploy-keys#list-deploy-keys) |
| `GET /repos/{owner}/{repo}/hooks` | Repository **Webhooks** (read) | [List repository webhooks](https://docs.github.com/en/rest/repos/webhooks#list-repository-webhooks) |
| `GET /repos/{owner}/{repo}/collaborators` | Repository **Metadata** (read) + write/maintain/admin repo role | [List repository collaborators](https://docs.github.com/en/rest/collaborators/collaborators#list-repository-collaborators) |

With a **classic PAT**, the `repo` scope covers all of the above (plus `admin:org` / org membership if querying outside collaborators on an organization).

**Ignores.** A `medium` or `high` finding groups what it is about (repositories, keys, webhooks, collaborators) and has a `fingerprint` of that list, given by `--json`: an `ignore` by `id` must give it too, and stops applying when something is added or removed, so a new outside collaborator never hides behind the ones you accepted.

**Check:** `niwa check K019`, after `ido collect --github <owner> --settings`.

**Apply:** by hand. Proposed `gh api` commands are printed as text only and never executed by niwa.

**Limits:** niwa trusts ido's facts file offline and makes no network request. Ruleset bypass actors are not exposed by `GET /repos/{owner}/{repo}/rules/branches/{branch}`, so `adminsBound` reflects classic branch protection only. Does not check organization-level defaults or Environments.

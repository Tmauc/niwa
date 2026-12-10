# K002 · Credentials hygiene

**Why:** a private key readable by another account, a token in a remote URL or in a `.npmrc`, a committed `.env`: so many secrets that leak silently. And a commit sent under the wrong address (work, personal) cannot be taken back.

**Target:** both scopes. **Machine**: permissions of `~/.ssh`, of its private keys and of the listed credential files. **Repository**: remotes, root `.npmrc`, files tracked by git, effective `user.email`.

**Parameters** (`kata.K002`):

| Parameter | Default | Effect |
|---|---|---|
| `credentialFiles` | `.netrc`, `.git-credentials`, `.aws/credentials`, `.config/gh/hosts.yml`, `.kube/config`, `.npmrc`, `.pypirc`, `.config/gcloud/application_default_credentials.json`, `.config/gcloud/credentials.db` | files relative to the home folder, expected at 600 (or stricter) |
| `envTemplateSuffixes` | `example`, `sample`, `template`, `dist`, `defaults` | a tracked `.env*` whose name ends in `.<suffix>` is a template, not a finding |
| `identities` | `[]` | rules `{ "path": "~/work", "email": "me@example.org" }`: a repository under `path` must have this effective `user.email` (case ignored); the rule with the longest path wins. A malformed rule makes the kata `error` |

**Rules:**

| Rule | Scope | Severity | Finding and fix |
|---|---|---|---|
| `SSH-PERMS` | machine | high | `~/.ssh` or a private key accessible to the group or to others: `chmod 700 ~/.ssh`, `chmod 600 ~/.ssh/<key>` |
| `CRED-PERMS` | machine | high | a `credentialFiles` file accessible to the group or to others: `chmod 600 ~/<file>` |
| `GIT-URL-TOKEN` | repository | high | a plaintext credential in `.git/config`: a URL (remote, `pushurl`, submodule, `insteadOf`) with a password, known token or long opaque word, or an `http.extraHeader: Authorization` header. The credential is never quoted |
| `NPMRC-TOKEN` | repository | high | plaintext `_authToken`, `_auth` or `_password` in `.npmrc` (anything but exactly `${NPM_TOKEN}`), or a URL with a password |
| `ENV-TRACKED` | repository | high | a `.env`, `.env.*`, `.env-*`, `.env_*` or `.envrc` (case ignored) tracked by git: `git rm --cached`, `.gitignore`, revocation |
| `IDENTITY` | repository | medium | effective `user.email` different from the path's `identities` rule, or missing; fix per repository or through `includeIf` |

**Check:** `niwa check K002`.

**Apply:** by hand, following each finding's message. A secret that may have leaked must be revoked; removing it is not enough.

**Limits:** POSIX permissions only (machine scope `skipped` on Windows); root `.npmrc` only; the git history is not searched (a `.env` removed but committed in the past is not seen); `~` in an `identities` path is the home folder of the user running niwa; `GIT-URL-TOKEN` does not follow an `[include]` of `.git/config`. Unreadable files and links are skipped; a git failure makes the kata `error`.

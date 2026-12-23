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
| `SSH-ROOT-KEY` | machine | high | a `Host` of `~/.ssh/config` logs in as `root` with a private key that has no passphrase (`id` = the host): any program running as this user controls that machine. Protect the key with a passphrase, log in with fewer rights, or restrict the key on the other side |
| `CRED-PERMS` | machine | high | a `credentialFiles` file accessible to the group or to others: `chmod 600 ~/<file>` |
| `GIT-URL-TOKEN` | repository | high | a plaintext credential in `.git/config`: a URL (remote, `pushurl`, submodule, `insteadOf`) with a password, known token or long opaque word, or an `http.extraHeader: Authorization` header. The credential is never quoted |
| `NPMRC-TOKEN` | repository | high | plaintext `_authToken`, `_auth` or `_password` in `.npmrc` (anything but exactly `${NPM_TOKEN}`), or a URL with a password |
| `ENV-TRACKED` | repository | high | a `.env`, `.env.*`, `.env-*`, `.env_*` or `.envrc` (case ignored) tracked by git: `git rm --cached`, `.gitignore`, revocation |
| `IDENTITY` | repository | medium | effective `user.email` different from the path's `identities` rule, or missing; fix per repository or through `includeIf` |

**Check:** `niwa check K002`.

**Apply:** `niwa apply K002` shows the permission changes (`path: 0644 -> 0600`) for `SSH-PERMS` and `CRED-PERMS` on Linux and macOS without reading or printing file contents; `--write` applies them via `fchmod` on descriptors opened without following links (only removing bits, never adding one), refuses symbolic links, hard links, files owned by another user, special mode bits, non-regular files and paths outside the home folder, then checks again and restores modes on failure or interruption. Pass `--repo <dir>` (or run inside a repository) to list `GIT-URL-TOKEN`, `NPMRC-TOKEN`, `ENV-TRACKED` and `IDENTITY` as by hand with their reason (a secret that may have leaked must be revoked; removing it is not enough). On Windows, nothing is written and `niwa apply K002` reports that POSIX permissions do not apply.

**Limits:** POSIX permissions only (machine scope `skipped` on Windows); `SSH-ROOT-KEY` reads `~/.ssh/config` alone, without `Match`, `Include`, `ProxyJump` nor the `%` tokens other than `%d`, and does not know what the key may do on the other side; root `.npmrc` only; the git history is not searched (a `.env` removed but committed in the past is not seen); `~` in an `identities` path is the home folder of the user running niwa; `GIT-URL-TOKEN` does not follow an `[include]` of `.git/config`. Unreadable files and links are skipped; a git failure makes the kata `error`.

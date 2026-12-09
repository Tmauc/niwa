# K002 · Credentials hygiene

**Why:** a private key readable by another account, a token in a remote URL or in a `.npmrc`, a committed `.env`: so many secrets that leak silently. And a commit sent under the wrong address (work, personal) cannot be taken back.

**Target:** both scopes. **Machine**: permissions of `~/.ssh`, of its private keys (recognized by their header, never read beyond it) and of the listed credential files. **Repository**: remotes, root `.npmrc`, files tracked by git, effective `user.email`.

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
| `GIT-URL-TOKEN` | repository | high | a plaintext credential in `.git/config`: URL (any scheme: remote, `pushurl`, submodule, `url.<base>.insteadOf` key) with a password (even with `/` or `@`), known token or long opaque word; or an `http.extraHeader: Authorization` header. The fix command is given without the credential, which is never quoted. The user's global config is not the repository's and is not read |
| `NPMRC-TOKEN` | repository | high | plaintext `_authToken`, `_auth` or `_password` in `.npmrc` (the value is not exactly `${NPM_TOKEN}`), or a URL with a password (`registry=https://user:pass@…`) |
| `ENV-TRACKED` | repository | high | a `.env`, `.env.*`, `.env-*`, `.env_*` or `.envrc` (case ignored) tracked by git: `git rm --cached`, `.gitignore`, revocation |
| `IDENTITY` | repository | medium | effective `user.email` different from the path's `identities` rule, or missing; fix per repository or through `includeIf` |

**Check:** `niwa check K002`.

**Apply:** by hand, following each finding's message. A secret that may have leaked must be revoked; removing it is not enough.

**Files:** a broken or looping link, a FIFO, an unreadable folder in `~/.ssh` are skipped, the kata continues. A git failure (unreadable repository, timeout) makes the kata `error`, never a silent `ok`.

**Limits:** POSIX permissions only (machine scope `skipped` on Windows); root `.npmrc` only; the git history is not searched (a `.env` removed but committed in the past is not seen: see K003 and gitleaks); `~` in an `identities` path is the home folder of the user running niwa; `GIT-URL-TOKEN` reads `git config --local`, which does not follow an `[include]` in `.git/config`: a credential placed in an included file is not seen (following includes would mean reading `~/.gitconfig` and its own includes).

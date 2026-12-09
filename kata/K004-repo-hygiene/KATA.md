# K004 · Repository hygiene

**Why:** work that only exists on this machine is lost with it: changes never committed, commits never pushed, branch without upstream, commit made on a detached HEAD, repository without remote.

**Target:** every repository (`--repo`, current folder, repositories under the `roots`). Read-only and offline, the repository treated as hostile: git goes through the hardened access of `src/kit.ts` (see the README: no filter, hook, fsmonitor, signature or transport), a remote is never contacted, only compared with what git knows about it (last `fetch`). No `git status` (it would pass files through the repository's `clean`/`process` filters): a tracked file is modified if its size or date differs from the index and its content, hashed without filters (`hash-object --no-filters`), differs from the blob; untracked files come from `ls-files --others --exclude-standard` (each file, not its folder). Branches are read by their full name (`refs/heads/…`, a branch named `--output=…` is never taken for an option) with `rev-list`, which verifies no signature.

**Parameters** (`kata.K004`):

| Parameter | Default | Effect |
|---|---|---|
| `staleDays` | `7` | age (file modification date) beyond which an uncommitted change is reported |
| `unpushedDays` | `7` | age (commit date) beyond which a commit missing from every remote is reported |

**Rules:**

| Rule | Severity | Finding |
|---|---|---|
| `STALE-CHANGES` | medium | modified or new (non-ignored) files older than `staleDays`; one finding per repository, with the oldest |
| `UNPUSHED` | medium | branch ahead of its upstream, oldest commit older than `unpushedDays` (`id` = branch) |
| `NO-UPSTREAM` | medium | branch without a remote upstream (none, deleted, or a local branch) with commits on no remote, older than `unpushedDays` |
| `DETACHED` | low, medium | detached HEAD (also during a rebase); medium if it carries commits on no branch and no remote, older than `unpushedDays` |
| `NO-REMOTE` | medium | no remote; the branch rules do not apply then |

**Check:** `niwa check K004`.

**Apply:** by hand, following the message: commit on a branch and push, `git push -u`, `git switch`, `git remote add`. An intentionally local repository (sandbox) gets an ignore (`ignore` with `identity`).

**Errors:** a git failure (unreadable repository, timeout exceeded) makes the kata `error`, never a silent `ok`.

**Limits:** a file under a filter (Git LFS, line-ending conversion) touched since its checkout counts as modified, as does a tracked file unreadable by niwa (permissions `000`) whose size or date differs from the index (its content cannot be compared); no "unreachable remote" (it would need the network); the age of a change is that of the file, not of the first change; a stash is not counted.

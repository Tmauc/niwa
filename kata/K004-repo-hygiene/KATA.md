# K004 · Repository hygiene

**Why:** work that only exists on this machine is lost with it: changes never committed, commits never pushed, branch without upstream, commit made on a detached HEAD, repository without remote.

**Target:** every checked repository (`--repo`, current folder, repositories under the `roots`), read-only and offline: a remote is never contacted, only compared with what git knows about it (last `fetch`).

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

**Apply:** by hand, following the message: commit on a branch and push, `git push -u`, `git switch`, `git remote add`. An intentionally local repository (sandbox) gets an `ignore` with its `identity`.

**Limits:** a file under a filter (Git LFS, line-ending conversion) touched since its checkout counts as modified, as does a tracked file niwa cannot read whose size or date differs from the index; the age of a change is that of the file, not of the first change; a stash is not counted; a git failure makes the kata `error`.

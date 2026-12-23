# K015 · Disk clutter

**Why:** disks fill up quietly with package manager caches, old runtime versions, abandoned `node_modules` / `.venv` / `target` / `.next` / `dist` folders, leftover git worktrees, and old files in the temporary folder. This kata shows what takes space or lies around unused, how much, and the official command of the tool that owns it, so a person can decide. **It never deletes anything and never suggests `rm -rf` on something a tool cleans itself.**

**Target:** the machine, plus the repositories under `roots` (for stale artifact folders and git worktrees). Read-only, offline, without root or administrator rights, never starting any daemon, and never following symbolic links or crossing filesystems.

**Parameters** (`kata.K015`):

| Parameter | Default | Effect |
|---|---|---|
| `diskMediumPct` | `90` | disk usage percentage above which `DISK` is `medium` |
| `diskHighPct` | `95` | disk usage percentage above which `DISK` is `high` |
| `minCacheMb` | `256` | minimum size (MB) for a tool cache or older version-manager directories to be reported |
| `minRepoMb` | `100` | minimum total size (MB) of stale artifact folders in a repository to be reported |
| `minTempMb` | `50` | minimum size (MB) for a prefix group of old temp leftovers to be reported |
| `staleDays` | `30` | days without modification after which repo artifact folders and clean merged/inactive worktrees are reported |
| `tempDays` | `7` | days without modification after which user-owned temp entries are counted as leftovers |
| `tempMany` | `5000` | number of your entries in the temporary folder, whatever their age and name, from which they are reported (`0`: never) |

**Rules:**

| Rule | Severity | Finding |
|---|---|---|
| `DISK` | medium, high | disk holding the home folder or system root is above `diskMediumPct` (`medium`) or `diskHighPct` (`high`); deduplicated when both share a mount point (`id` = mount point) |
| `CACHE` | low | package manager / tool cache, older mise/asdf version directories, or Docker data at or above `minCacheMb` (`id` = tool name: `pnpm`, `npm`, `yarn`, `yarn-berry`, `bun`, `uv`, `pip`, `cargo-registry`, `go-build`, `go-mod`, `homebrew`, `playwright`, `mise`, `asdf`, `docker`) |
| `REPO-ARTIFACTS` | low | `node_modules`, `.venv`, `target`, `.next` and `dist` untouched for over `staleDays`, grouped per repository, when total size is at or above `minRepoMb` (`id` = repository identity or relative path) |
| `WORKTREE` | low | missing/prunable git worktrees, or clean worktrees whose branch is merged or untouched for over `staleDays`, grouped per repository (`id` = repository identity or relative path). **Never reports a worktree that holds uncommitted/untracked changes or unpushed/unique commits, nor locked or bare worktrees** |
| `TEMP-LEFTOVERS` | low | user-owned entries in the temporary folder older than `tempDays`, grouped by prefix, when total size is at or above `minTempMb` (`id` = prefix) |
| `TEMP-MANY` | medium | at least `tempMany` of your entries in the temporary folder, even recent: a program, often a test suite, never removes what it makes, and can fill the disk in a day (`id` = `many`). Counted, not measured |
| `UNREAD` | low | folders or git checks that existed but could not be read (`id` = `unreadable`) |

**Official cleaning commands and references:**

| Tool | Command | Official documentation |
|---|---|---|
| pnpm | `pnpm store prune` | https://pnpm.io/cli/store#prune |
| npm | `npm cache clean --force` | https://docs.npmjs.com/cli/v11/commands/npm-cache |
| Yarn 1 (Classic) | `yarn cache clean` | https://classic.yarnpkg.com/en/docs/cli/cache |
| Yarn 2+ (Berry) | `yarn cache clean --all` | https://yarnpkg.com/cli/cache/clean |
| Bun | `bun pm cache rm` (or `bun pm cache prune`) | https://bun.com/docs/pm/cli/pm#cache |
| uv | `uv cache prune` (or `uv cache clean`) | https://docs.astral.sh/uv/concepts/cache/ |
| pip | `pip cache purge` | https://pip.pypa.io/en/stable/cli/pip_cache/ |
| Cargo registry | `cargo +nightly -Zgc clean` (unstable; or third-party `cargo-cache`) | https://doc.rust-lang.org/cargo/reference/unstable.html#gc |
| Go build cache | `go clean -cache` | https://go.dev/doc/cmd/go#hdr-Remove_object_files_and_cached_files |
| Go module cache | `go clean -modcache` | https://go.dev/doc/cmd/go#hdr-Remove_object_files_and_cached_files |
| Homebrew | `brew cleanup -n`, then `brew cleanup` | https://docs.brew.sh/Manpage#cleanup-options-formulacask- |
| Playwright | `npx playwright uninstall --all` (`playwright uninstall --all` for Python) | https://playwright.dev/docs/browsers#uninstall-browsers |
| mise | `mise prune --dry-run`, then `mise prune` | https://mise.jdx.dev/cli/prune.html |
| asdf | `asdf uninstall <tool> <version>` | https://asdf-vm.com/manage/commands.html#asdf-uninstall |
| Docker | `docker system df`, then `docker system prune` | https://docs.docker.com/reference/cli/docker/system/prune/ |
| git worktrees | `git worktree prune` / `git worktree remove <path>` | https://git-scm.com/docs/git-worktree |
| Rust `target/` | `cargo clean` | https://doc.rust-lang.org/cargo/commands/cargo-clean.html |

**Check:** `niwa check K015`.

**Apply:** by hand only, using the command printed in each finding.

**Stability & budgets:**
- Finding IDs never include sizes, percentages or dates, so ignores stay valid and `niwa diff` does not treat a growing cache as a new finding every day.
- Hard links are counted once per measured scope (`dev:ino` when `nlink > 1`), which avoids over-counting pnpm stores.
- Measurements stay bounded by time (8 s global, 2 s per target, and 2 s more for the temporary folder when the rest took it all) and entry count (250 000 global, 80 000 per target). When a budget is hit, the size is prefixed with `"at least "` and never presented as exact.
- On POSIX, sizes are allocated disk bytes (`st.blocks * 512`, matching `du` and safe for sparse disk images such as `Docker.raw`); on Windows, apparent file size (`st.size`).

**Limits:**
- Cargo has no stable built-in command to clean the global registry cache (`~/.cargo/registry`); `cargo clean` only cleans a project's `target/`.
- `mise` and `asdf` are never executed: older version folders alongside newer ones are flagged so you can verify with `mise prune --dry-run` or `.tool-versions` before removing anything.
- Docker is queried via `docker system df` only when a local socket exists and `docker` is accessible without root; otherwise only user-readable disk images (`Docker.raw`, `docker_data.vhdx`, `ext4.vhdx`, rootless `${XDG_DATA_HOME}/docker`) are measured (total allocated size, not reclaimable-only). `/var/lib/docker` is not inspected when unreadable without root.
- macOS and Windows paths and parsers are tested on fabricated fixtures only; real-machine verification was performed on Linux.

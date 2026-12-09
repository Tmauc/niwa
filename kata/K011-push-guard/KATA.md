# K011 · Go-ahead required before push, MR, deployment and publication

**Why:** "never push or deploy without a go-ahead" is written in the global CLAUDE.md. An instruction gets forgotten; a hook does not.

**Target:** the Claude Code config, through the `niwa@niwa` plugin installed at user scope (every session, work projects and bots included).

**What the hook does:** before each Bash command, it answers `ask` (confirmation request, everywhere, bots included) if one of the commands on the line publishes something:
- `git push` (including `git -C x push`);
- `gh pr create|merge|close|comment|review`, `gh repo archive|delete`, `gh release create`, `gh issue comment|close`, `gh api` in write mode (`-X`/`--method` other than GET, or `-f`/`-F`/`--field`/`--raw-field`/`--input` without a method), with `-R` wherever it is;
- `glab mr create|merge|close|note|approve` (with `-R`), `glab api` in write mode (same rule as `gh api`);
- `docker push`, `vercel` and `vc` (any command), `npm|pnpm|bun|yarn|uv publish`;
- `kubectl apply|create|replace|delete|patch|edit|scale|rollout`, `helm install|upgrade|uninstall|delete|rollback`.

The line is split into commands (`;`, `&&`, `||`, `|`, `&`, subshells); quoted text (with `\"`), heredocs and redirections (`2>/dev/null`, `</dev/null`) are ignored; keywords (`then`, `do`, `else`…), `VAR=x` and launchers with their options, called by name or by full path (`env -i/-u`, `sudo -u`, `xargs`, `exec -a`, `time -p`, `timeout 30`, `command`, `npx -y`, `bunx --bun`, `npm exec`, `pnpm [-C dir] dlx|exec`), are skipped; `command -v`/`-V` runs nothing and passes; `sh|bash|zsh -c` (including `-lc`, `-ec`, `-e -c`), `<<<` (even attached: `bash<<<"…"`), a heredoc sent to a shell (`sh <<EOF`, `bash -o pipefail <<EOF`, `cat <<EOF | sh`) and `eval` (with `--`) are analyzed. `gh api` keeps the last `-X`. Other commands pass unchanged.

**Fail closed:** an unreadable input gives `ask`; if the script is missing or crashes, the `hooks.json` command still returns `ask`. `bun` is looked up in `~/.bun/bin` then in the `PATH` (bots, launchd); if not found, the answer is `ask`.

**Check:** `niwa check K011`: plugin installed and enabled, installed version equal to the repository's, and canary (the installed hook must ask for `git push` and stay silent for `git status`).

**Apply:** `niwa apply K011 --dry-run`, then `niwa apply K011`. Restart Claude Code afterwards.

**Limits:** a guard that reads the text only sees what is written on the line: a command built at runtime (`$CMD push`, alias, function), hidden in a script (`pnpm run deploy`, Makefile, `bash deploy.sh`), inside a quoted `"$(…)"` or sent to a shell through a pipe (`echo … | sh`) gets through. Options that take a value are listed tool by tool: an unknown option that takes a value can hide the subcommand. Conversely, `vercel --version`, `kubectl rollout status` or `cat <<EOF | grep sh` ask (deliberately broad guard). A hook that exceeds its timeout (10 s) lets the command through.

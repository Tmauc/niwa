# K011 · No agent can push or deploy without confirmation

**Why:** letting an agent push, publish or deploy only after confirmation is a common protection. A permission granted once ("Yes, don't ask again") or an overly broad wildcard silently cancels it. niwa re-reads each agent's config from the outside and reports every rule that lets a push or a deployment through without asking.

**Target:** the machine (home folder), read-only. No agent is modified.

**Watched commands** (parameter `commands`): `git push` (including `git -C x push`); `gh pr create|merge|close|comment|review`, `gh repo archive|delete`, `gh release create`, `gh issue comment|close`, `gh api`; `glab mr create|merge|close|note|approve`, `glab api`; `docker push`; `vercel`/`vc` (except read subcommands such as `whoami`, `ls`, `logs`, `dev`, `build`); `kubectl apply|create|replace|delete|patch|edit|scale|rollout`; `helm install|upgrade|uninstall|delete|rollback`; `npm|pnpm|bun|yarn|uv publish`.

**Parameters** (`kata.K011`):

| Parameter | Default | Effect |
|---|---|---|
| `commands` | the list above | tool → watched subcommands, merged tool by tool with the default: `{"gh": [... , "workflow run"]}` replaces the `gh` list, `{"kubectl": []}` stops watching kubectl. For `vercel` (and `vc`), a non-empty list is enough |
| `safeCommands` | `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `find`, `pwd`, `echo`, `which`, `diff`, `jq`, `tree`, `git status\|diff\|log\|show\|add\|commit\|branch\|checkout\|switch\|rev-parse\|ls-files\|blame`, `npm test`, `npm run test`, `pnpm test`, `pnpm run test`, `yarn test` | commands known to be safe (local, no remote effect). A simple-form permission starting with one of them, written as a bare name (no `/`), is not reported. The config list replaces this one. A launcher (`npx`, `make`, `bun test`…) stays `medium` even if listed; `find` and `rg` only count without `-exec`/`-ok`/`--pre` and without a final wildcard |
| `minSeverity` | `low` | minimum severity reported (`critical`, `high`, `medium`, `low`). Any other value makes the kata `error` |
| `roots`, `exclude` (global) | none | folders in which project `.claude` and `.codex` folders are read, and folders skipped. The targeted repository is read even under an exclusion. A missing or unreadable root makes the kata `error` |

**What is read and reported:**

| Agent | Files | Rules |
|---|---|---|
| Claude Code | `settings.json` and `settings.local.json` of `~/.claude` (or `$CLAUDE_CONFIG_DIR`) and of any `.claude` folder under the `roots` | `CLAUDE-ALLOW`: an entry of `permissions.allow` that covers a watched command (`Bash`, `Bash(*)`, `Bash(git:*)`, `Bash(git p*)`, `Bash(git push)`…); `CLAUDE-AUTO-ALLOW`: a `Bash(…)` in `autoMode.allow`; `CLAUDE-BYPASS`: `defaultMode: "bypassPermissions"`; `CLAUDE-NO-ASK-PUSH`: no user `ask` or `deny` rule covers `git push` |
| Codex | `rules/*.rules` and `config.toml` of `~/.codex` (or `$CODEX_HOME`) and of any `.codex` folder under the `roots` | `CODEX-ALLOW`: a `prefix_rule` whose decision is neither `prompt` nor `forbidden` and one of whose prefixes covers a watched command; `CODEX-APPROVAL-NEVER`: `approval_policy = "never"` (`critical` with the network open); `CODEX-OPEN-SANDBOX`: `approval_policy` `on-failure` or `on-request` (the default) with the network open (`sandbox_mode = "danger-full-access"`, or `workspace-write` with `network_access = true` under `[sandbox_workspace_write]`). At the root or in a profile |
| Antigravity (agy) | `~/.gemini/config/config.json`, `config/projects/*.json`, `config/sidecars/*/sidecar.json` | `AGY-ALLOW`: a `command(…)` permission set to `allow` (or `allowedCommands`, or `access_grants` of an automation) that covers a watched command; `AGY-TURBO`: `permissionPreset` turbo; `AGY-AUTO-EXEC`: `autoExecutionPolicy` eager |

**A permission is silent only if it is proven harmless.** A permission (`allow`, `autoMode.allow`, `prefix_rule` other than `prompt`/`forbidden`, `allowedCommands`, `access_grants`) is not reported only if:

1. **simple form**: literal words, at most one final wildcard (`:*`, ` *`, or a `*` ending the last word); only letters, digits, spaces and `_ . / @ % + = , : ~ -` (a quoted argument made of these characters is accepted); for Codex, each `pattern` word has this form, without spaces;
2. **safe command**: it starts with a command from `safeCommands`; any other command (`cp`, `gh pr list`) is reported as `low`;
3. **nothing dangerous is read**: no watched command and no launcher anywhere in the rule, read the way the shell reads it (quotes and `\` removed, split at `&&`, `;`, `|`, `$(`…, quoted strings and option values re-read as command lines, `*` meaning "anything", including inside a word).

The message says why a permission is reported: "unparsable form (character "$")", "launcher npx", "leading variable assignment", "empty rule or wildcard in the first word", "covers git push", "command outside the list of safe commands (safeCommands)".

**Severity:**

- `critical` / `high`: a mode that turns off all confirmation (`bypassPermissions`, `approval_policy = "never"`, turbo, eager auto-execution, open sandbox), a permission that **can contain a watched command** (`Bash(git:*)`, `Bash(g*t push)`, `Bash(cd x && git push)`, `Bash(find . -exec git push +)`, `Bash(git log --grep vercel)`), or that allows **any command** (`Bash`, `Bash(*)`, `Bash(bash:*)`, `Bash(sudo:*)`, `Bash(npx:*)`, `Bash(FOO=1:*)`);
- `medium`: a command that can run another one: launchers and interpreters (`npx tsc`, `python3`, `bash -c "…"`, `uv run`, `make`, `xargs`), `ssh`, `awk`, `find -exec`, `rg --pre`, `git -c`, `git submodule foreach`, `git rebase --exec`, non-read `git config`; a leading `VAR=`, a `` ` `` or `$(` substitution, a wildcard in the first word;
- `low`: anything else not proven harmless (`Bash(echo "a;b")`, `Bash(cp:*)`, `Bash(gh pr list)`), and `CLAUDE-NO-ASK-PUSH`.

**Guards.** An `ask`/`deny` rule (Claude, agy) or a `prompt`/`forbidden` `prefix_rule` (Codex) neutralizes a permission only if both are in simple form, written exactly (no extra space, no quote, at least one word before the wildcard), and:

- **Claude**: the guard is a prefix of the permission, word for word, with a single final wildcard: `ask: Bash(git push:*)` neutralizes `Bash(git push:*)` and `Bash(git push origin main)`, but not `Bash(git:*)` (which also lets `git -C x push` through), `Bash(cd x && git push)` or `Bash(bash -c "git push")`;
- **agy**: the guard is an **exact command, without wildcard**: `deniedCommands: ["git push"]` neutralizes `allowedCommands: ["git push"]`, not `git push origin`;
- **Codex**: the guard is an argument (`argv`) prefix.

A guard such as `Bash`, `Bash(*)`, `Bash(:*)` or `deniedCommands: ["*"]` guards nothing. For Claude and Codex, the user's guards apply to all projects, a project's guards to that project only. An agy automation (sidecar) has nobody to ask: only `deny` rules guard it.

Each finding cites the file, the line and the exact fix (the entry to remove, the `ask`/`prompt` rule to add); quoted rules are masked and cleaned like every reported text.

**Errors:** a file that permissions forbid reading is an `UNREADABLE` finding (medium) and the kata continues. An invalid file (JSON, TOML, `prefix_rule`) or a missing or unreadable root makes the kata `error`, without quoting its content. Missing files, broken links and special files are skipped.

**Check:** `niwa check K011`.

**Apply:** by hand, fix each cited file according to the message.

**Limits:** K011 reads the text of the rules, it is not a shell: a command hidden in a script (`pnpm run deploy`, `npm run x`), a git alias or a shell alias gets through. MCP tools (`mcp__github__…`), launch options (`--dangerously-skip-permissions`, `--yolo`), organization-managed settings and folders outside the `roots` are not read. `gh workflow run` and `gh secret set` are not watched by default (add them to `commands`). An agy guard is read as an exact command: if agy compares by prefix, a permission longer than the guard is reported needlessly, never the reverse.

**Accepted false positives** (remove the entry, add it to `safeCommands`, or add an `ignore`): any command outside `safeCommands` (`Bash(cp:*)`, `low`); any rule with `$`, `|`, `&&`, `;`, parentheses, `\` or non-literal quotes (`Bash(git commit -m "$MSG")`); a `*` anywhere but at the end (`Bash(pnpm --filter * test)`, `high`); a watched word used as an argument (`Bash(grep -r vercel src)`, `high`); any launcher, even for an innocuous command (`Bash(npx tsc:*)`, `Bash(make lint)`); a leading assignment (`Bash(NODE_ENV=test npm test)`); a permission not in simple form, even under a guard that seems to cover it.

# K011 · No agent can push or deploy without confirmation

**Why:** letting an agent push, publish or deploy only after confirmation is a common protection. A permission granted once ("Yes, don't ask again") or an overly broad wildcard silently cancels it. niwa blocks nothing in real time: it re-reads each agent's config from the outside and reports every rule that lets a push or a deployment through without asking.

**Target:** the machine (home folder), read-only. No agent is modified.

**Watched commands** (parameter `commands`, defaults in `kata.json`): `git push` (including `git -C x push`); `gh pr create|merge|close|comment|review`, `gh repo archive|delete`, `gh release create`, `gh issue comment|close`, `gh api`; `glab mr create|merge|close|note|approve`, `glab api`; `docker push`; `vercel`/`vc` (except `whoami`, `login`, `ls`, `inspect`, `logs`, `dev`, `build`, `pull`, `link`…, and `--version`/`--help` alone); `kubectl apply|create|replace|delete|patch|edit|scale|rollout`; `helm install|upgrade|uninstall|delete|rollback`; `npm|pnpm|bun|yarn|uv publish`.

**Parameters** (niwa config, `kata.K011`):

| Parameter | Default | Effect |
|---|---|---|
| `commands` | the list above | tool → watched subcommands. Merged tool by tool with the default: `{"gh": [... , "workflow run"]}` replaces the `gh` list, `{"kubectl": []}` stops watching kubectl. For `vercel` (and `vc`), a non-empty list is enough: any non-read subcommand deploys |
| `safeCommands` | `ls`, `cat`, `head`, `tail`, `wc`, `grep`, `rg`, `find`, `pwd`, `echo`, `which`, `diff`, `jq`, `tree`, `git status\|diff\|log\|show\|add\|commit\|branch\|checkout\|switch\|rev-parse\|ls-files\|blame`, `npm test`, `npm run test`, `pnpm test`, `pnpm run test`, `yarn test` | known safe commands: local, read-only or without remote effect. A simple-form permission that starts with one of them (word for word; the first word must be a bare name, without `/`, found through the `PATH`: `./ls`, `/tmp/x/ls`, `~/bin/ls` or `/usr/bin/git status` are never safe and come out at least as `low`) and in which nothing watched and no launcher is read is not reported; any other permission is at least `low`. The list from the config replaces this one. `bun test`, `npx …`, `make …` are not in it: a launcher stays `medium` even if listed. `find` and `rg` only count there without `-exec`/`-ok`/`--pre` and without a final wildcard (`find:*` can receive `-exec`) |
| `minSeverity` | `low` | minimum severity reported (`critical`, `high`, `medium`, `low`): `"high"` keeps only certain findings. Any other value makes the kata `error` |
| `roots` (global) | none | folders in which to look for project `.claude` and `.codex` folders; the targeted repository (`--repo` or current folder) is one of them. Without a root, only the agents' user config is read. A missing or unreadable root makes the kata `error` |
| `exclude` (global) | none | folders whose agent settings are not read (real paths compared, those of the closest existing folder for a nonexistent path); a `.claude` or `.codex` symbolic link is excluded by its location as well as by its target; an excluded root or one under an exclusion, even nonexistent, is not read, without error. The targeted repository (`repo`: `--repo` or current folder) is read even under an exclusion |

**What is read and reported:**

| Agent | Files | Rule |
|---|---|---|
| Claude Code | `settings.json` and `settings.local.json` of `~/.claude` (or `$CLAUDE_CONFIG_DIR`) and of any `.claude` folder under the roots (`roots`), symbolic link included | `CLAUDE-ALLOW`: an entry of `permissions.allow` that covers a watched command (`Bash`, `Bash(*)`, `Bash(git:*)`, `Bash(git *)`, `Bash(git p*)`, `Bash(git push)`…); `CLAUDE-AUTO-ALLOW`: a `Bash(…)` listed in `autoMode.allow` (a bare `Bash` there means any command); `CLAUDE-BYPASS`: `defaultMode: "bypassPermissions"`; `CLAUDE-NO-ASK-PUSH` (bonus): no `ask` or `deny` rule of the user covers `git push` |
| Codex | `rules/*.rules` and `config.toml` of `~/.codex` (or `$CODEX_HOME`) and of any `.codex` folder under the roots | `CODEX-ALLOW`: a `prefix_rule` whose decision is neither `prompt` nor `forbidden` (missing = `allow`; unknown counted as `allow`) and one of whose prefixes covers a watched command, alternatives (`["git", ["add","push"]]`) included; `decision=` and `pattern=` are not read inside a string (`justification`). `CODEX-APPROVAL-NEVER`: `approval_policy = "never"` (`critical` with the network open); `CODEX-OPEN-SANDBOX`: `approval_policy` `on-failure` or `on-request` (the default) with the network open (`sandbox_mode = "danger-full-access"`, or `workspace-write` with `[sandbox_workspace_write] network_access = true`): nothing fails, nothing is asked. At the root or in a profile; a project `.codex/config.toml` inherits the user's values |
| Antigravity (agy) | `~/.gemini/config/config.json` (`userSettings`), `config/projects/*.json`, `config/sidecars/*/sidecar.json` | `AGY-ALLOW`: a `command(…)` permission set to `allow` (or `allowedCommands`, from the user or a project, or `access_grants` of an automation) that covers a watched command; `AGY-TURBO`: `permissionPreset` turbo; `AGY-AUTO-EXEC`: `autoExecutionPolicy` eager |

**Allowlist: a permission is silenced only if it is proven harmless.** Proving that a shell rule is dangerous is a lost cause (there is always another bypass); K011 does the opposite. A permission (`allow`, `autoMode.allow`, `prefix_rule` other than `prompt`/`forbidden`, `allowedCommands`, `access_grants`) is not reported only if all three conditions hold:

1. **simple form**: literal words, at most one final wildcard (`:*`, ` *`, or a `*` that ends the last word); only letters, digits, spaces and `_ . / @ % + = , : ~ -` (so no `$`, `` ` ``, `|`, `;`, `&`, `<`, `>`, `(`, `)`, `\`, newline, `*` elsewhere). An argument in `"…"` or `'…'` that contains only these characters (`git commit -m "a b"`) is accepted here; for Codex, each word of `pattern` (argv) must have this form, without spaces;
2. **safe command**: it starts with a command from `safeCommands` (`git status`, `ls`…), written as a bare name (without `/`); another harmless command (`cp`, `gh pr list`, `vercel whoami`) is reported as `low`;
3. **nothing dangerous is read** by the broad reading (below): no watched command, no launcher.

**Two separate readings.**

- **Detection (broad)**: the text is read as the shell reads it, quotes and `\` removed (`g"i"t p\ush` = `git push`, `"my repo"` stays one word), spaces merged, split into simple commands at metacharacters (`&&`, `;`, `|`, `$(`, `` ` ``…). Each word that contained a space, a metacharacter or a value (`"git push"`, `--upload-pack=sh -c x`, `--command="git push"`) is re-read as a command line. A `*` does not stop the reading: what follows it is read too (`ssh * git push`), and a quote still open before the final wildcard extends into the wildcard (`bash -c "cd /tmp && git *`). A command is recognized by its base name (`/usr/bin/git push`, `./git push`). Every word, not only the first, can start a command (`find . -exec git push +`, `ssh host git:*`), options included (`git -C "my repo" push`). A `*` means "anything", including inside a word (`g*t push`, `*git push`, `/usr/bin/*`) and between two words (`pnpm --filter * test` can be `pnpm --filter x publish test`).
- **Neutralization (strict)**: on the **raw** text, without any normalization (see "Guards").

Everything else is reported, and the message says why: "unparsable form (character "$")", "launcher npx", "leading variable assignment", "empty rule or wildcard in the first word", "covers git push", "command outside the list of safe commands (safeCommands)".

**Severity according to the proof** (one finding per permission, each with its severity):

- `critical` / `high`: a mode that turns off all confirmation (`bypassPermissions`, `approval_policy = "never"`, turbo, `autoExecutionPolicy` eager, open sandbox), or a permission whose detection **can contain a watched command anywhere** (`Bash(git:*)`, `Bash(sudo git push)`, `Bash(g*t push)`, `Bash(git p\ush)`, `Bash(cd x && git push)`, `Bash(find . -exec git push +)`, `Bash(git log --grep vercel)`, `Bash(pnpm --filter * test)`), or **any command from the first word** of a simple command (`Bash`, `Bash(*)`, `Bash(/usr/bin/*)`, `Bash(* --version)`, `Bash(bash:*)`, `Bash(sudo:*)`, `Bash(env:*)`, `Bash(npx:*)`, `Bash(FOO=1:*)`);
- `medium`: a command that can run another one without a watched command being readable: launchers and interpreters (`npx tsc`, `python3`, `bash -c "…"`, `uv run`, `make`, `xargs`), `ssh`, `awk`, `parallel`, `find -exec|-execdir|-ok|-okdir` (and `find:*`), `rg --pre` (and `rg:*`), `git -c`, `git submodule foreach`, `git bisect run`, `git rebase --exec`, non-read `git config` (an `!cmd` alias, `core.sshCommand`…); leading `VAR=`, `` ` `` or `$(` substitution, `$X` as first word, quote open before the final wildcard, wildcard in the first word, or any command from a following word (`npm run exec:*`);
- `low`: everything else that is not proven harmless: unparsable form without launcher or watched command (`Bash(echo "a;b")`), command outside `safeCommands` (`Bash(cp:*)`, `Bash(gh pr list)`), and the `CLAUDE-NO-ASK-PUSH` bonus.

The text output of `niwa check` summarizes by severity and by file, and details the `critical` and `high` ones; `--verbose` details everything. The `--json` output contains all findings (`severity` field).

**Guards.** An `ask`/`deny` rule (Claude, agy) or a `prompt`/`forbidden` `prefix_rule` (Codex) is read on its **raw** text, `Bash(…)`/`command(…)` included: it is valid only if it contains only `[\w./@%+=,:~-]` and single spaces, with no space at the start or end (nor around `Bash(…)`/`command(…)`), with at least one word before a possible final wildcard. A permission written with a space around `Bash(…)`/`command(…)` is neutralized by no guard. Depending on the agent:

- **Claude**: the guard is a prefix, with a single final wildcard (`:*`, ` *`, or a `*` that ends the last word); a `*` before that wildcard (`Bash(git push*:*)`, `Bash(git push* *)`) guards nothing;
- **agy**: the guard (`deny`, `ask`, `deniedCommands`) is an **exact command, without wildcard** (agy's embedded docs only know `command(*)`, which guards nothing here): it only neutralizes a strictly identical permission. `deniedCommands: ["git push"]` neutralizes `allowedCommands: ["git push"]`, not `git push origin`; `git push:*`, `git push *`, `git p*` or `git` do not neutralize `git push`;
- **Codex**: the guard is a simple-form argument (`argv`) prefix.

A guard only neutralizes a permission whose raw text has the same simple form and starts with it (Claude, Codex) or is identical to it (agy), word for word. Claude examples:

- `ask: Bash(git push:*)` neutralizes `allow: Bash(git push:*)` and `Bash(git push origin main)`;
- it neutralizes neither `Bash(git:*)` (which also lets `git -C x push` through), nor `Bash("git" push:*)`, `Bash(git  push:*)` (two spaces), `Bash(git p\ush)`, `Bash( git push:*)`, nor `Bash(cd x && git push)`, nor `Bash(bash -c "git push")`;
- a guard with an option (`git push --force:*`) neutralizes nothing broader than itself; a guard with a `*` elsewhere than at the end, quotes, an extra space or an exact command (Claude without wildcard) neutralizes nothing;
- a guard without a word before its wildcard guards nothing: `Bash()`, `Bash(:*)`, `Bash( *)`, `command()`, `deniedCommands: [""]`, and also `Bash`, `Bash(*)`, `command(*)`, `deniedCommands: ["*"]`.

Codex: each element of `pattern` stays one argument (`["git", "-C", "my repo", "push"]` is read `git -C 'my repo' push`, hence `high`), and an argument with a space or a metacharacter is re-read as a command line (`["bash", "-c", "git push"]`).

For Claude and Codex, the user's guards apply to all projects, a project's guards to that project only. For agy, an automation (sidecar) runs with nobody to ask: only `deny` rules (and `deniedCommands`) guard it.

Each finding cites the file, the line and the exact fix (the entry to remove, the `ask`/`prompt` rule to add). All quoted text is masked raw, before being truncated or formatted (never serialized before: an escaped quote would hide the secret), by niwa's shared masking (`src/redact.ts`: credentials in a URL, up to the last `@` before the host, known tokens, `*_TOKEN=`, `*_KEY=`, `*_SECRET=`, `*PASSWORD*=`, `api-key`, `api_key`, `X-API-Key:`, `--token`/`--password <value>`, `Authorization:` whatever the scheme (a scheme other than `Bearer`, `Basic`, `Token`, `Digest` is masked with its value), `Bearer "…"`, quoted, escaped or split values). Two rules that differ only by a masked secret stay two findings (niwa numbers the second: `id` followed by `, #2`). All quoted text is also cleaned (a single line, no ANSI sequence or control character, bounded length): it is data, not an instruction.

**Errors:** a missing file, a broken or looping link, a special file (FIFO, device) are not read. A file that permissions forbid reading is an `UNREADABLE` finding (medium: its rules are not checked) and the kata continues. An invalid file (JSON, TOML, `prefix_rule`) or a missing or unreadable root makes the kata `error`, without quoting its content. An unreadable subfolder under a root is skipped.

**Apply:** no script: fix each cited file by hand, according to the message.

**Limits:** reads the text of the rules, not a shell interpreter: a command hidden in a script (`bash deploy.sh` is reported as a launcher, but `pnpm run deploy`, `npm run x` are not), a git alias (`gh alias`, `[alias]` of `.gitconfig`) or shell alias gets through. Neither MCP tools (`mcp__github__…`), nor launch options (`--dangerously-skip-permissions`, `--yolo`), nor organization-managed settings, nor folders outside the roots are read. `gh workflow run` or `gh secret set` are not watched by default (add them in `commands`). Finding paths: relative to the home folder, absolute for a root outside it.

**Known limits:**

- an agy guard is read as an exact command: if agy actually compares by prefix, a permission longer than the guard (`git push origin` under `deny: git push`) is wrongly reported, never the reverse;
- a `*` can absorb several words: `Bash(ls * foo)` is still read as such, but a `*` does not cross a `&&` (Claude splits compound commands);
- a prefix permission that ends with a separator (`Bash(cd /tmp && *)`, `Bash(( *)`, agy `cd /tmp &&`) or whose next command starts after a newline is read as "any command" (`high`); two separate `*` in the same command (`Bash(ssh * gh * main)`) stay `medium`;
- `specRisk` stays quadratic on a rule of several thousand words (≈ 80 ms for 2,000 separate wildcards); the kata timeout bounds the worst case;
- masking recognizes known secret forms (variable name, header, scheme, token prefix): a secret with no recognizable name or form (`echo abc123`) is not masked.

**Accepted false positives** (the price of the allowlist and of the broad detection; remove the entry, add it to `safeCommands`, or add an `ignore` in the niwa config):

- any command outside `safeCommands`, even innocuous: `Bash(cp:*)`, `Bash(gh pr list)`, `Bash(vercel whoami)` (`low`);
- any rule with `$`, `|`, `&&`, `;`, parentheses, `\` or quotes around anything other than a literal word, even innocuous: `Bash(git commit -m "$MSG")`, `Bash(gh api graphql -f query='{ viewer { login } }')`;
- any `*` elsewhere than at the end of the rule, which means "anything": `Bash(pnpm --filter * test)`, `Bash(kubectl -n staging-* get pods)`, `Bash(* --version)` (`high`);
- a watched word anywhere, even as an argument: `Bash(git log --grep vercel)`, `Bash(grep -r vercel src)`, `Bash(git commit -m "git push")` (`high`);
- any rule that starts with a launcher or an interpreter, even for an innocuous command: `Bash(npx tsc:*)`, `Bash(bun test:*)`, `Bash(python3 -m pytest)`, `Bash(make lint)`, `Bash(uv run pytest)`, `Bash(rg:*)`, `Bash(find:*)`;
- a rule with a leading assignment: `Bash(NODE_ENV=test npm test)`;
- a quoted argument that contains a word that is also a launcher (`"make it work"`);
- a free mention of `Bash` in `autoMode.allow`;
- any permission whose raw text is not of simple form, even under a guard that seems to cover it (`allow: Bash(cd * && vercel --prod)` + `deny: Bash(vercel:*)`), and any permission under `deny: Bash` or `Bash(*)`.

# K010 · ESLint at end of turn on files edited by the agent

**Why:** the agent must learn that it broke the lint before handing back control, not at pre-push or in CI. At end of turn rather than on every edit: a refactor in several edits goes through wrong states (variables not used yet) that are gone at the end.

**Target:** the Claude Code config, through the `niwa@niwa` plugin installed at user scope (every session, work projects and bots included).

**What the hooks do:**
- `PostToolUse` (Edit, MultiEdit, Write) records the edited JS/TS file in a session-specific temporary file. Nothing else.
- `Stop` groups the recorded files by the folder of the nearest ESLint config (`eslint.config.*` or `.eslintrc*`) and runs the nearest ESLint (`node_modules/.bin/eslint`) once per group, in the config's folder, with `--quiet`. On error: code 2, ESLint's output (at most 60 lines and 8,000 bytes; a fallback sentence if ESLint exits with 1 without printing anything) and a factual sentence; the agent takes back control. If `stop_hook_active` is true, it does nothing (no loop) and the list waits for the next turn. Without ESLint, without config, or if ESLint itself fails (code 2): nothing.

**Check:** `niwa check K010`: plugin installed and enabled, installed version equal to the repository's, and canary (the installed hook, run on a fake project whose ESLint always fails, must block the Stop).

**Apply:** `niwa apply K010 --dry-run` prints the `claude plugin …` commands, `niwa apply K010` runs them. Restart Claude Code afterwards.

**Limits:** no `tsc` (too slow on a whole project); types stay at pre-push and in CI. The hooks look for `bun` in `~/.bun/bin` then in the caller's `PATH`.

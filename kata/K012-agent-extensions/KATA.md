# K012 · Agent extensions

**Why:** an MCP server, a hook or a skill runs code or gives instructions to the agent. A cloned repository can declare them (launched as soon as the folder is approved), an unversioned `npx -y` downloads the latest published version at every startup, a token written in an MCP `env` lies around in plain text, and invisible characters hide instructions in a `SKILL.md`.

**Target:** both scopes. **Machine** (home folder): `~/.claude.json` (user and per-project MCP servers; `$CLAUDE_CONFIG_DIR/.claude.json` if the variable is set), `~/.claude/settings*.json` (hooks), `~/.codex/config.toml` (`$CODEX_HOME`), `~/.gemini/settings.json`, Antigravity (`~/.gemini/config/mcp_config.json`, `plugins/*/mcp_config.json`, `hooks.json`), and the instruction files of `~/.claude` (`CLAUDE.md`, `skills`, `plugins`), `~/.codex` (`AGENTS.md`, `skills`), `~/.gemini` (`GEMINI.md`, `config/skills`, `config/plugins`), `~/.agents/skills`. **Repository**: `.mcp.json`, `.claude/settings.json` and `.claude/settings.local.json` (not meant to be committed, but Claude Code runs its hooks), `.codex/config.toml`, `.gemini/settings.json`, and any `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` of the repository (excluding `node_modules`, `.git`, build folders).

**Parameters** (`kata.K012`):

| Parameter | Default | Effect |
|---|---|---|
| `knownMcpServers` | `[]` | user MCP servers already checked, by name: they leave the inventory. A server declared per project in `~/.claude.json` is written `<project path> > <name>` |

**Rules:**

| Rule | Scope | Severity | Finding |
|---|---|---|---|
| `REPO-HOOK` | repository | high | a hook declared by the repository (Claude, Gemini): the command runs on every agent event |
| `REPO-MCP` | repository | medium | an MCP server declared by the repository (after an approval that is quickly granted) |
| `UNPINNED` | both | medium | `npx`, `bunx`, `pnpx`, `uvx`, `pnpm dlx`, `npm exec`, `uv tool run` on a package without an exact version (`pkg@1.2.3`, `pkg==1.2.3`), in an MCP server or a hook; each `-p`/`--package`, `--from` and `--with` counts, and the line is read broadly (`sh -c "npx -y x"`, attached quotes) |
| `MCP-SECRET` | both | high | a plaintext secret in an MCP server (`env`, `headers`, URL, `args`, other field), each value separately (an argument with the option preceding it, `id` = `args[i]`); a reference (`${VAR}`, `$VAR`, `{env:VAR}`) is not one when it forms the whole masked value (`Bearer ${TOKEN}`, `?key=${KEY}`), not when it is attached to a word (`my$password`). The value is never quoted |
| `HIDDEN-CHARS` | both | high | invisible or bidi characters (U+061C, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF outside the start of a file, tags U+E0000 to U+E007F, variation selectors U+E0100 to U+E01EF) in an instruction file; the joiner of composed emoji is allowed. On the machine side, a skill installed through a symbolic link is read (each real folder once, no loop); in a repository, a link is never followed |
| `MCP-INVENTORY` | machine | low | inventory: each user MCP server absent from `knownMcpServers` |

**Check:** `niwa check K012` (machine, current repository and repositories of `roots`).

**Apply:** by hand, according to each finding's message: remove the hook or the server from the repository (or add a niwa ignore if it is intended), pin the version, move the secret into an environment variable and revoke it if it may have leaked, review then clean the instruction file.

**Texts:** the quoted command line or URL is masked then truncated (never the reverse: a cut would expose half of a token), the `?…` part of a URL is removed.

**Inventory:** only MCP servers are inventoried (`MCP-INVENTORY`); the user's hooks and skills are not (noise: dozens of plugin skills), they only come out through `UNPINNED` and `HIDDEN-CHARS`.

**Limits:** no analysis of what a server or a hook does; Codex hooks and Gemini CLI extensions are not read; a secret is recognized by niwa's shared masking (names `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*_KEY`, known tokens, URL credentials), not by entropy; a value shorter than 8 characters is ignored.

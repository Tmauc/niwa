# K012 · Agent extensions

**Why:** an MCP server, a hook or a skill runs code or gives instructions to the agent. A cloned repository can declare them (launched as soon as the folder is approved), an unversioned `npx -y` downloads the latest published version at every startup, a token written in an MCP `env` lies around in plain text, and invisible characters hide instructions in a `SKILL.md`.

**Target:** both scopes. **Machine** (home folder): `~/.claude.json` (user and per-project MCP servers; `$CLAUDE_CONFIG_DIR/.claude.json` if set), `~/.claude/settings*.json` (hooks), `~/.codex/config.toml` (`$CODEX_HOME`), `~/.gemini/settings.json`, Antigravity (`~/.gemini/config/mcp_config.json`, `plugins/*/mcp_config.json`, `hooks.json`), and the instruction files of `~/.claude` (`CLAUDE.md`, `skills`, `plugins`), `~/.codex` (`AGENTS.md`, `skills`), `~/.gemini` (`GEMINI.md`, `config/skills`, `config/plugins`), `~/.agents/skills`. **Repository**: `.mcp.json`, `.claude/settings.json` and `.claude/settings.local.json`, `.codex/config.toml`, `.gemini/settings.json`, and any `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` of the repository (excluding `node_modules`, `.git`, build folders).

**Parameters** (`kata.K012`):

| Parameter | Default | Effect |
|---|---|---|
| `knownMcpServers` | `[]` | user MCP servers already reviewed, by name: they leave the inventory. A server declared per project in `~/.claude.json` is written `<project path> > <name>` |

**Rules:**

| Rule | Scope | Severity | Finding |
|---|---|---|---|
| `REPO-HOOK` | repository | high | a hook declared by the repository (Claude, Gemini): the command runs on every agent event |
| `REPO-MCP` | repository | medium | an MCP server declared by the repository |
| `UNPINNED` | both | medium | `npx`, `bunx`, `pnpx`, `uvx`, `pnpm dlx`, `npm exec`, `uv tool run` on a package without an exact version (`pkg@1.2.3`, `pkg==1.2.3`), in an MCP server or a hook (including `-p`/`--package`, `--from`, `--with` and `sh -c "npx -y x"`) |
| `MCP-SECRET` | both | high | a plaintext secret in an MCP server (`env`, `headers`, URL, `args`, other field; `id` = `<server>: <field>`, such as `github: env.GITHUB_TOKEN` or `api: args[2]`). A whole-value reference (`${VAR}`, `$VAR`, `{env:VAR}`, `Bearer ${TOKEN}`) or an environment variable name in `*_env_var` / `env_http_headers` (Codex `bearer_token_env_var`) is not one. The value is never quoted |
| `HIDDEN-CHARS` | both | high | invisible or bidi characters (U+061C, U+200B to U+200F, U+202A to U+202E, U+2060 to U+2069, U+FEFF outside the start of a file, tags U+E0000 to U+E007F, variation selectors U+E0100 to U+E01EF) in an instruction file; the emoji joiner is allowed |
| `MCP-INVENTORY` | machine | low | inventory: each user MCP server absent from `knownMcpServers` |

**Check:** `niwa check K012`.

**A hook or a server that is yours.** The finding gives a `fingerprint` of what the repository declares (the command, the event, the matcher, the settings) and of the repository files its command names, however it writes them. An `ignore` by `id` must give it too: it stops applying when one of them changes, so a script modified later is reported again. The scripts of the root `package.json` it runs are followed (`npm run x`). Not followed: what a script calls in turn, `python -m x`, a folder run as a program, a path put together from several variables. Beyond 200 files, 16 MB for one of them or 200,000 characters, there is no fingerprint, so no ignore by `id`.

**Apply:** by hand, according to each finding's message: remove the hook or the server from the repository (or add an `ignore` if it is intended), pin the version, move the secret into an environment variable and revoke it if it may have leaked, review then clean the instruction file.

**Limits:** no analysis of what a server or a hook does; only MCP servers are inventoried, not hooks or skills; Codex hooks and Gemini CLI extensions are not read; a secret is recognized by niwa's shared masking (names like `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*_KEY`, known tokens, URL credentials), not by entropy; a value shorter than 8 characters is ignored.

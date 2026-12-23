# K014 · Editor extensions and settings

**Why:** VS Code-family editors run code and weaken safeguards silently: malicious extensions, `.vscode/tasks.json` tasks with `runOptions.runOn: "folderOpen"`, devcontainer `initializeCommand` hooks (which execute **on the host**, outside the container), and settings that turn off Workspace Trust or auto-approve AI agent tools and terminal commands.

**Target:** both scopes.

- **Machine** (home folder): checks user `settings.json` and `extensions/` for **VS Code**, **VS Code Insiders**, **VSCodium**, **Cursor**, **Windsurf**, and **Antigravity** across Linux (`$XDG_CONFIG_HOME` / `~/.config`), macOS (`~/Library/Application Support`), and Windows (`%APPDATA%` / `~/AppData/Roaming`), plus their remote `*-server` folders (`~/.vscode-server`, `~/.vscode-server-insiders`, `~/.vscodium-server`, `~/.vscodium-server-insiders`, `~/.cursor-server`, `~/.windsurf-server`, `~/.antigravity-server`, `~/.antigravity-ide-server`, including `extensions/`, `data/Machine/settings.json`, and `data/User/settings.json`).
  - Inventory is read from `<editor>/extensions/extensions.json`, falling back to extension folder names when `extensions.json` is absent.
  - **Unlisted folders on disk:** when `extensions.json` exists, folders inside `extensions/` that are not listed in `extensions.json` are **not** reported, because VS Code relies on `extensions.json` to load extensions (re-indexing only happens if `extensions.json` is deleted and rebuilt).
- **Repository:** reads `.vscode/tasks.json`, `*.code-workspace` (excluding `.git`, `node_modules`, and build folders), `.vscode/settings.json`, `.devcontainer.json`, `.devcontainer/devcontainer.json`, `.devcontainer/*/devcontainer.json`, and `.vscode/extensions.json`. All repository files are treated as hostile input (JSONC parsed with `Bun.JSONC`, symbolic links refused, bounded size).

**Parameters** (`kata.K014`):

| Parameter | Default | Effect |
|---|---|---|
| `factsFile` | `""` (`$XDG_STATE_HOME/ido/facts.json`) | facts file written by `ido collect --editors` (schema 1, Amendment 5). When unset, a missing file reports `EXT-LIST-UNCHECKED` (`low`); when set, a missing file is an `error` |
| `maxAgeHours` | `48` | an `editorExtensions` list older than this is an `error` |

**`editorExtensions` facts file behavior:** when no extension is installed (machine) or recommended (repo), the facts file is not read and never reported. Otherwise:

| State of the file | Result |
|---|---|
| missing, `factsFile` not set | `EXT-LIST-UNCHECKED` (`low`, `id: missing`) — not an error; other rules still run |
| exists, `editorExtensions` field absent | `EXT-LIST-UNCHECKED` (`low`, `id: absent`) — not an error; other rules still run |
| `factsFile` set but missing; link, non-regular file, wrong owner, >32 MB; invalid JSON, malformed/unknown schema; dated in future; older than `maxAgeHours` | `error` (exit code 3), keeping all other findings |
| `editorExtensions.complete` is `false` or an `editor-extensions` error is listed | `error` (exit code 3) **with** matches from whatever partial list was read |
| complete and fresh | compares installed/recommended extensions offline |

**Rules:**

| Rule | Scope | Severity | Rationale & Finding |
|---|---|---|---|
| `EXT-MALICIOUS` | both | `critical` (or `high` if version unknown / repo recommendation for version-scoped entry) | extension listed in `editorExtensions.malicious`. Arbitrary code execution in the editor process |
| `TASK-FOLDER-OPEN` | repo | `high` | task in `.vscode/tasks.json` or `*.code-workspace` with `runOptions.runOn: "folderOpen"`. Runs the command automatically when the folder is opened and trusted |
| `DEVCONTAINER-INIT` | repo | `high` | `initializeCommand` in a devcontainer config (string, array, or object entry). Per the [dev container specification](https://containers.dev/implementors/json_reference/), it runs **on the host machine** before container build/start |
| `EDITOR-SETTING` | both | `high` | setting that removes a core protection (see documented list below) |
| `EXT-VSIX` | machine | `low` | extension installed from a local `.vsix` file (`metadata.source: "vsix"`). Low severity to avoid noise on legitimate internal/offline extensions, while flagging bypass of marketplace review and auto-updates |
| `EXT-DEPRECATED` | machine | `low` | extension listed in `editorExtensions.deprecated`. Low severity because deprecation signals lack of maintenance/security fixes rather than active compromise |
| `EXT-LIST-UNCHECKED` | both | `low` | extensions were found, but no `editorExtensions` list was available (missing default facts file or absent section). Never silently treated as "clean" |

**A task or an `initializeCommand` that is yours.** The finding gives a `fingerprint` of what the repository declares and of the repository files its command names, as in [K012](../K012-agent-extensions/KATA.md). An `ignore` by `id` must give it too, and stops applying when one of them changes: its `id` is only a name.

**Documented dangerous settings (`EDITOR-SETTING`):**

| Setting | Value flagged | Official documentation |
|---|---|---|
| `security.workspace.trust.enabled` | `false` | [VS Code Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) |
| `task.allowAutomaticTasks` | `"on"` | [VS Code Tasks](https://code.visualstudio.com/docs/debugtest/tasks) / [Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) |
| `chat.tools.global.autoApprove` | `true` | [VS Code AI Security](https://code.visualstudio.com/docs/agents/run/security) / [AI Settings Reference](https://code.visualstudio.com/docs/agents/reference/ai-settings) |
| `chat.tools.autoApprove` | `true` | Legacy alias renamed to `chat.tools.global.autoApprove` in [microsoft/vscode](https://github.com/microsoft/vscode) |
| `chat.tools.terminal.autoApprove` | `true` or catch-all key (`*`, `.*`, `/.*/`, `/^.*$/`, …) approved | [VS Code Terminal Auto-Approve](https://code.visualstudio.com/docs/agents/run/security) |

Cursor and Windsurf UI-only or undocumented `settings.json` keys (e.g. `windsurf.autoExecutionPolicy`) are intentionally **not** flagged because no stable official JSON reference proves their schema and defaults.

**Malformed or unreadable files:** any unreadable, oversized (>2 MB), symlinked (repo scope), or invalid JSONC file produces an `error` (exit code 3) while keeping findings from every other readable file.

**Check:** `niwa check K014`.

**Apply:** by hand. Uninstall malicious extensions and revoke credentials exposed to the editor; remove `runOn: "folderOpen"`, `initializeCommand`, or dangerous settings unless reviewed and intended (or add a narrow `niwa` ignore by `rule`, `path`, and `id`).

**Limits:** does not inspect extension source code or permissions; does not read VS Code user profiles (`User/profiles/*/settings.json`), `settings` inside `*.code-workspace`, Cursor `.cursor/permissions.json`, or Windsurf/Cursor undocumented settings; repo `.vscode/*` and `.devcontainer*` are checked at the repository root (not nested packages).

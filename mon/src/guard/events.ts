import { isAbsolute, resolve } from "node:path";
import type { AgentName, NormalizedEvent } from "./hook";

const object = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): v is string => typeof v === "string" && !!v.trim() && !v.includes("\0");
const readers = new Set([
  "read", "view", "grep", "glob", "read_file", "read_text_file", "read_media_file", "read_multiple_files",
  "view_file", "view_file_outline", "view_code_item", "list_dir", "list_directory", "list_directory_with_sizes",
  "directory_tree", "grep_search", "find_by_name", "search_files", "get_file_info",
]);
const writers = new Set([
  "write", "edit", "multiedit", "notebookedit", "delete", "write_file", "edit_file", "delete_file", "move_file",
  "write_to_file", "replace_file_content", "multi_replace_file_content", "create_directory",
]);
const shellTools = new Set(["bash", "shell", "shell_command", "exec_command", "run_command", "powershell"]);
const pathFields = [
  "file_path", "notebook_path", "path", "filePath", "source", "destination", "absolute_path",
  "Path", "AbsolutePath", "TargetFile", "DirectoryPath", "SearchPath", "SearchDirectory",
];

/** Extract paths from Codex patch headers, including the destination of a rename. */
export function extractPatchPaths(patch: string): string[] {
  const out: string[] = [];
  for (const line of patch.split(/\r?\n/)) {
    const m = /^\*\*\*\s+(?:(?:Add|Update|Delete)\s+File|Move\s+to):\s*(.+)$/.exec(line.trim());
    if (m?.[1]) out.push(m[1]);
  }
  return out;
}

function shellCommand(value: unknown): string | undefined {
  if (text(value)) return value;
  if (!Array.isArray(value) || !value.length || !value.every((arg) => typeof arg === "string" && !arg.includes("\0"))) return;
  if (!text(value[0])) return;
  // Preserve argv boundaries, especially the single script argument after bash -lc.
  return value.map((arg: string) => "'" + arg.replaceAll("'", "'\\''") + "'").join(" ");
}

export function normalizeEvent(agent: AgentName, raw: unknown): NormalizedEvent | { error: string } {
  if (!object(raw)) return { error: "hook input is not a JSON object" };
  const agy = agent === "antigravity";
  const eventName = agy ? raw.hookEventName : raw.hook_event_name;
  if (eventName !== "PreToolUse") return { error: "expected a PreToolUse event" };
  const call = agy && object(raw.toolCall) ? raw.toolCall : {};
  const toolName = agy ? call.name : raw.tool_name;
  const args = agy ? call.args : raw.tool_input;
  if (!text(toolName) || toolName.length > 256 || !object(args)) return { error: "missing tool name or arguments" };
  const cwd = raw.cwd ?? (agy && Array.isArray(raw.workspacePaths) ? raw.workspacePaths[0] : undefined);
  if (!text(cwd) || !isAbsolute(cwd)) return { error: "missing absolute working directory" };
  const base: NormalizedEvent = { agent, eventName, toolName, cwd };
  const name = toolName.toLowerCase().replace(/^mcp__[^/]+__/, "");
  if (shellTools.has(name)) {
    const command = shellCommand(args.CommandLine ?? args.command ?? args.cmd);
    const dir = args.workdir ?? args.cwd ?? args.Cwd;
    if (dir !== undefined && !text(dir)) return { error: "invalid command directory" };
    if (!command) return { error: "missing shell command" };
    return { ...base, command, cwd: dir ? resolve(cwd, dir) : cwd, ...(name === "powershell" ? { shellHint: "powershell" } : {}) };
  }
  const paths: string[] = [];
  if (name === "apply_patch") {
    const patch = args.patch ?? args.input ?? args.command;
    if (text(patch)) {
      for (const path of extractPatchPaths(patch)) paths.push(path);
    }
  } else if (readers.has(name) || writers.has(name)) {
    for (const key of pathFields) {
      const value = args[key];
      if (value === undefined) continue;
      if (!text(value)) return { error: "invalid file path" };
      paths.push(value);
    }
    if (args.paths !== undefined) {
      if (!Array.isArray(args.paths) || args.paths.length > 1024 || !args.paths.every(text)) return { error: "invalid file list" };
      paths.push(...args.paths);
    }
    if (name === "grep" || name === "glob" || name === "find_by_name" || name === "grep_search") {
      const pattern = name === "grep" || name === "grep_search" ? args.glob : args.pattern ?? args.Pattern;
      if (text(pattern)) {
        const root = paths[0];
        paths.push(root && !isAbsolute(pattern) ? root + "/" + pattern : pattern);
      }
      if (!paths.length && name === "grep" && text(args.pattern)) paths.push(".");
    }
  } else if (["todowrite", "askuserquestion", "exitplanmode", "enterplanmode", "update_plan"].includes(name) && !toolName.startsWith("mcp__")) {
    return base;
  } else {
    // Agents and MCP servers bring new tools every week: refusing a name nobody taught mon would block ordinary
    // work, and the guard would be switched off. What such a call carries is judged instead: a command as a
    // command, a path as if it were written to. A call with neither (search, sub-agent, issue tracker) passes.
    const program = args.command ?? args.cmd ?? args.CommandLine;
    // { command: "bash", args: ["-c", …] }: the usual shape of a tool that starts a program.
    const command = shellCommand(typeof program === "string" && Array.isArray(args.args) && args.args.length > 0 ? [program, ...args.args] : program);
    // Arguments it cannot read make a command it cannot judge: said, never passed as a call without any.
    if (typeof program === "string" && program !== "" && !command) return { error: "invalid command arguments" };
    const found = pathFields.map((key) => args[key]).filter(text);
    return { ...base, ...(command ? { command } : {}), ...(found.length ? { fileOp: { kind: "write", paths: found } } : {}) };
  }
  if (!paths.length || paths.length > 1024 || paths.some((p) => !text(p))) return { error: "missing or excessive file paths" };
  return { ...base, fileOp: { kind: readers.has(name) ? "read" : "write", paths } };
}

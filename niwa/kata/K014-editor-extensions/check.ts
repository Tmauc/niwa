// K014 editor-extensions. Covers what editors of the VS Code family run without being asked:
// - Machine scope: installed extensions (from extensions.json, else folder names) checked against
//   ido's editorExtensions facts (Amendment 5: malicious, deprecated), VSIX sideloads, and user
//   settings that disable workspace trust, enable automatic tasks, or auto-approve AI tools/commands.
// - Repo scope: .vscode/tasks.json and *.code-workspace tasks with runOn: "folderOpen",
//   .vscode/settings.json dangerous settings, devcontainer initializeCommand (runs on the host),
//   and .vscode/extensions.json recommending malicious extensions.
// Read-only, offline, bounded reads, JSONC parsed with Bun.JSONC. Malformed or unreadable files
// are reported as errors while keeping findings from everything else that was read.
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { type Scope, kataParams } from "../../src/catalog";
import { type Env, type Json, type Outcome, asObject, envVar, finding, list, lstat, main, noLink, realPath, rel, scopeOf } from "../../src/kit";
import { clean } from "../../src/redact";
import type { Finding } from "../../src/run";
import { type Voucher, texts, vouched, voucher } from "../../src/vouch";
import { type EditorExtensionsFacts, type LoadResult, loadEditorExtensions } from "./facts";

export interface Params {
  factsFile: string;
  maxAgeHours: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

/** Editor config and metadata files should never be huge. */
const MAX_EDITOR_FILE = 2 * 1024 * 1024;
const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage", "target"]);

interface EditorSpec {
  name: string;
  configDir: string;
  extDirs: string[];
}

const DESKTOP_EDITORS: EditorSpec[] = [
  { name: "VS Code", configDir: "Code", extDirs: [".vscode/extensions"] },
  { name: "VS Code Insiders", configDir: "Code - Insiders", extDirs: [".vscode-insiders/extensions"] },
  { name: "VSCodium", configDir: "VSCodium", extDirs: [".vscode-oss/extensions", ".vscodium/extensions"] },
  { name: "Cursor", configDir: "Cursor", extDirs: [".cursor/extensions"] },
  { name: "Windsurf", configDir: "Windsurf", extDirs: [".windsurf/extensions"] },
  { name: "Antigravity", configDir: "Antigravity", extDirs: [".antigravity/extensions"] },
];

const SERVER_DIRS = [
  { name: "VS Code Server", dir: ".vscode-server" },
  { name: "VS Code Insiders Server", dir: ".vscode-server-insiders" },
  { name: "VSCodium Server", dir: ".vscodium-server" },
  { name: "VSCodium Insiders Server", dir: ".vscodium-server-insiders" },
  { name: "Cursor Server", dir: ".cursor-server" },
  { name: "Windsurf Server", dir: ".windsurf-server" },
  { name: "Antigravity Server", dir: ".antigravity-server" },
  { name: "Antigravity IDE Server", dir: ".antigravity-ide-server" },
];

export interface EditorLocations {
  settingsFiles: string[];
  extensionDirs: string[];
}

/** User settings and extension folders for all supported VS Code-family editors and *-server directories. */
export function editorLocations(home: string, env: Env, platform: NodeJS.Platform = process.platform): EditorLocations {
  const configBase =
    platform === "darwin"
      ? join(home, "Library", "Application Support")
      : platform === "win32"
        ? envVar(env, "APPDATA", "win32") || join(home, "AppData", "Roaming")
        : env.XDG_CONFIG_HOME && isAbsolute(env.XDG_CONFIG_HOME)
          ? env.XDG_CONFIG_HOME
          : join(home, ".config");

  const settingsFiles: string[] = [];
  const extensionDirs: string[] = [];
  for (const ed of DESKTOP_EDITORS) {
    settingsFiles.push(join(configBase, ed.configDir, "User", "settings.json"));
    for (const d of ed.extDirs) extensionDirs.push(join(home, d));
  }
  for (const srv of SERVER_DIRS) {
    extensionDirs.push(join(home, srv.dir, "extensions"));
    settingsFiles.push(join(home, srv.dir, "data", "Machine", "settings.json"));
    settingsFiles.push(join(home, srv.dir, "data", "User", "settings.json"));
  }
  return { settingsFiles, extensionDirs };
}

// ---------- Safe bounded JSONC reader ----------

type ReadFileResult =
  | { ok: true; text: string }
  | { ok: false; missing: true }
  | { ok: false; missing: false; reason: string };

function readBounded(file: string, max: number, refuseSymlink: boolean): ReadFileResult {
  let fd: number;
  try {
    if (refuseSymlink) noLink(file);
    const flags = constants.O_RDONLY | constants.O_NONBLOCK | (refuseSymlink && constants.O_NOFOLLOW ? constants.O_NOFOLLOW : 0);
    fd = openSync(file, flags);
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === "ENOENT" || code === "ENOTDIR") return { ok: false, missing: true };
    if (code === "ELOOP") return { ok: false, missing: false, reason: "symbolic link refused" };
    return { ok: false, missing: false, reason: `unreadable (${code ?? (error as Error).message})` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { ok: false, missing: false, reason: "not a regular file" };
    if (st.size > max) return { ok: false, missing: false, reason: `over ${Math.round(max / 1024 / 1024)} MB` };
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, max + 1));
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, max + 1 - total), null);
      if (n === 0) break;
      total += n;
      if (total > max) return { ok: false, missing: false, reason: `over ${Math.round(max / 1024 / 1024)} MB` };
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch (error) {
    return { ok: false, missing: false, reason: `unreadable (${(error as Error).message})` };
  } finally {
    closeSync(fd);
  }
}

type JsoncResult =
  | { ok: true; value: unknown }
  | { ok: false; missing: true }
  | { ok: false; missing: false; error: string };

function readJsonc(file: string, base: string, emptyValue: unknown, refuseSymlink: boolean): JsoncResult {
  const res = readBounded(file, MAX_EDITOR_FILE, refuseSymlink);
  if (!res.ok) {
    if (res.missing) return { ok: false, missing: true };
    return { ok: false, missing: false, error: `${rel(base, file)}: ${res.reason}` };
  }
  const text = res.text.replace(/^\uFEFF/, "");
  if (text.trim() === "") return { ok: true, value: emptyValue };
  try {
    return { ok: true, value: Bun.JSONC.parse(text) };
  } catch {
    return { ok: false, missing: false, error: `${rel(base, file)}: invalid JSONC` };
  }
}

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const isString = (v: unknown): v is string => typeof v === "string";
const listed = (all: string[], max = 5) =>
  `${all.slice(0, max).join(", ")}${all.length > max ? ` and ${all.length - max} more` : ""}`;

// ---------- Extension inventory ----------

export interface InstalledExtension {
  id: string;
  version: string;
  source: string | null;
  /** Relative path to extensions.json (or extensions dir on fallback). */
  path: string;
}

const PLATFORM_SUFFIX = /-(?:universal|web|(?:linux|darwin|win32|alpine)-(?:x64|arm64|armhf|ia32))$/i;
const EXT_FOLDER_VER = /^([a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9_.-]*?)-(\d+\.\d+\.\d+(?:-[0-9a-z.-]+)?(?:\+[0-9a-z.-]+)?)$/i;
const EXT_FOLDER_ID = /^([a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9_.-]*)$/i;

export function parseExtensionFolder(folderName: string): { id: string; version: string } | undefined {
  if (folderName.startsWith(".")) return undefined;
  const stripped = folderName.replace(PLATFORM_SUFFIX, "");
  const m = EXT_FOLDER_VER.exec(stripped);
  if (m) return { id: m[1]!.toLowerCase(), version: m[2]! };
  const idOnly = EXT_FOLDER_ID.exec(folderName);
  if (idOnly) return { id: idOnly[1]!.toLowerCase(), version: "" };
  return undefined;
}

function inventoryDir(dir: string, home: string, errors: string[]): InstalledExtension[] {
  const manifest = join(dir, "extensions.json");
  const json = readJsonc(manifest, home, [], false);
  if (json.ok) {
    if (!Array.isArray(json.value)) {
      errors.push(`${rel(home, manifest)}: array expected`);
      return [];
    }
    const path = rel(home, manifest);
    const out: InstalledExtension[] = [];
    for (const raw of json.value) {
      if (!isObject(raw)) continue;
      const ident = asObject(raw.identifier);
      const id = isString(ident.id) ? ident.id.trim().toLowerCase() : "";
      if (!id) continue;
      const version = isString(raw.version) ? raw.version.trim() : "";
      const meta = asObject(raw.metadata);
      const source = isString(meta.source) ? meta.source.trim().toLowerCase() : null;
      out.push({ id, version, source, path });
    }
    return out;
  }
  if (!json.missing) {
    errors.push(json.error);
    return [];
  }
  // Fallback: no extensions.json, read folder names directly.
  const entries = list(dir);
  if (!entries) return [];
  const path = rel(home, dir);
  const out: InstalledExtension[] = [];
  for (const e of entries) {
    if (!e.isDirectory() && !e.isSymbolicLink()) continue;
    const parsed = parseExtensionFolder(e.name);
    if (parsed) out.push({ ...parsed, source: null, path });
  }
  return out;
}

// ---------- Dangerous settings ----------

const CATCH_ALL_STRINGS = new Set(["*", ".*", "/*/", "/.*/", "/^.*$/", "/[\\s\\S]*/", "/^[\\s\\S]*$/", "/./", "/^/", "/.+/", "/^.+$/"]);
const CATCH_ALL_REGEX = /^\/(\^)?(\.\*|\.\+|\[\\s\\S\]\*|\.)(\$)?\/[a-z]*$/;

function blanketTerminalPattern(value: unknown): string | undefined {
  if (value === true) return "true";
  if (!isObject(value)) return undefined;
  for (const [key, rule] of Object.entries(value)) {
    const trimmed = key.trim();
    const approves = rule === true || (isObject(rule) && rule.approve === true);
    if (approves && (CATCH_ALL_STRINGS.has(trimmed) || CATCH_ALL_REGEX.test(trimmed))) return trimmed;
  }
  return undefined;
}

function checkSettings(obj: Json, path: string, scope: Scope): Finding[] {
  const out: Finding[] = [];
  const where = scope === "repo" ? "this repository overrides" : "user setting disables";

  if (obj["security.workspace.trust.enabled"] === false) {
    out.push(
      finding(
        "EDITOR-SETTING",
        "high",
        `${where} Workspace Trust (security.workspace.trust.enabled: false): untrusted folders can run tasks, debuggers and extensions without asking. Remove it or set it to true.`,
        path,
        "security.workspace.trust.enabled",
      ),
    );
  }
  if (obj["task.allowAutomaticTasks"] === "on") {
    out.push(
      finding(
        "EDITOR-SETTING",
        "high",
        `task.allowAutomaticTasks is "on": tasks with runOn "folderOpen" run automatically without prompting. Set it to "off" or remove it.`,
        path,
        "task.allowAutomaticTasks",
      ),
    );
  }
  if (obj["chat.tools.global.autoApprove"] === true) {
    out.push(
      finding(
        "EDITOR-SETTING",
        "high",
        `chat.tools.global.autoApprove is true: every AI agent tool call runs without confirmation (including terminal commands and file edits). Remove it or set it to false.`,
        path,
        "chat.tools.global.autoApprove",
      ),
    );
  }
  if (obj["chat.tools.autoApprove"] === true) {
    out.push(
      finding(
        "EDITOR-SETTING",
        "high",
        `chat.tools.autoApprove is true (legacy alias for chat.tools.global.autoApprove): every AI agent tool call runs without confirmation. Remove it or set it to false.`,
        path,
        "chat.tools.autoApprove",
      ),
    );
  }
  const blanket = blanketTerminalPattern(obj["chat.tools.terminal.autoApprove"]);
  if (blanket !== undefined) {
    out.push(
      finding(
        "EDITOR-SETTING",
        "high",
        `chat.tools.terminal.autoApprove approves every terminal command (matched "${clean(blanket, 60)}"). Replace it with narrow command allow rules or remove it.`,
        path,
        "chat.tools.terminal.autoApprove",
      ),
    );
  }
  return out;
}

// ---------- Extension list checks ----------

function checkAgainstFacts(
  items: { id: string; version: string | null; path: string }[],
  facts: EditorExtensionsFacts,
  scope: Scope,
): Finding[] {
  const out: Finding[] = [];
  const maliciousMap = new Map<string, typeof facts.malicious>();
  for (const m of facts.malicious) {
    const list = maliciousMap.get(m.id) ?? [];
    list.push(m);
    maliciousMap.set(m.id, list);
  }
  const deprecatedMap = new Map(facts.deprecated.map((d) => [d.id, d.message]));

  for (const item of items) {
    const fid = item.version ? `${item.id}@${item.version}` : item.id;
    const malEntries = maliciousMap.get(item.id) ?? [];
    for (const m of malEntries) {
      const adv = m.advisory ? ` (${m.advisory})` : "";
      if (scope === "repo") {
        if (m.versions === null) {
          out.push(
            finding(
              "EXT-MALICIOUS",
              "critical",
              `the repository recommends malicious extension "${item.id}"${adv}: remove it from ${item.path} and do not install it.`,
              item.path,
              item.id,
            ),
          );
        } else if (m.versions.length > 0) {
          out.push(
            finding(
              "EXT-MALICIOUS",
              "high",
              `the repository recommends extension "${item.id}" which has malicious version(s) ${clean(listed(m.versions), 80)}${adv}: .vscode/extensions.json does not pin a version; review or remove it.`,
              item.path,
              item.id,
            ),
          );
        }
        continue;
      }
      if (m.versions === null || (item.version && m.versions.includes(item.version))) {
        out.push(
          finding(
            "EXT-MALICIOUS",
            "critical",
            `installed extension "${fid}" is known malware${adv}: uninstall it immediately and revoke any secret or credential readable from this editor or machine.`,
            item.path,
            fid,
          ),
        );
      } else if (!item.version && m.versions.length > 0) {
        out.push(
          finding(
            "EXT-MALICIOUS",
            "high",
            `installed extension "${item.id}" (version unknown) has malicious version(s) ${clean(listed(m.versions), 80)}${adv}: verify the installed version or uninstall it.`,
            item.path,
            item.id,
          ),
        );
      }
    }

    if (scope === "machine" && deprecatedMap.has(item.id)) {
      const msg = deprecatedMap.get(item.id);
      out.push(
        finding(
          "EXT-DEPRECATED",
          "low",
          `installed extension "${fid}" is deprecated${msg ? `: "${msg}"` : ""}: it may no longer receive security fixes; replace or uninstall it.`,
          item.path,
          fid,
        ),
      );
    }
  }
  return out;
}

function handleFacts(
  load: LoadResult,
  items: { id: string; version: string | null; path: string }[],
  scope: Scope,
  uncheckedPath: string | undefined,
  uncheckedLabel: string,
  verb: "was" | "were",
  findings: Finding[],
  errors: string[],
): void {
  if (load.status === "ok") {
    findings.push(...checkAgainstFacts(items, load.data, scope));
  } else if (load.status === "partial") {
    findings.push(...checkAgainstFacts(items, load.data, scope));
    errors.push(load.error);
  } else if (load.status === "error") {
    errors.push(load.error);
  } else {
    findings.push(
      finding(
        "EXT-LIST-UNCHECKED",
        "low",
        `${uncheckedLabel} ${verb} not checked against the malicious/deprecated list: ${load.reason}.`,
        uncheckedPath,
        load.id,
      ),
    );
  }
}

// ---------- Repo helpers ----------

function commandString(cmd: unknown, args: unknown): string {
  const parts: string[] = [];
  if (isString(cmd)) parts.push(cmd);
  else if (isObject(cmd) && isString(cmd.value)) parts.push(cmd.value);
  if (Array.isArray(args)) {
    for (const a of args) {
      if (isString(a)) parts.push(a);
      else if (isObject(a) && isString(a.value)) parts.push(a.value);
    }
  }
  return parts.join(" ");
}

/** The tasks a task needs, and those they need in turn: they run first. */
function needed(task: Json, tasks: unknown[], out = new Set<unknown>()): unknown[] {
  const wanted = [task, task.linux, task.osx, task.windows].flatMap((b) => texts(asObject(b).dependsOn));
  for (const t of tasks)
    if (isObject(t) && t !== task && !out.has(t) && [t.label, t.taskName, t.script].some((n) => isString(n) && wanted.some((w) => w === n || w.endsWith(`: ${n}`)))) {
      out.add(t);
      needed(t, tasks, out);
    }
  return [...out];
}

const vouchedFor = (voucherOf: Voucher, f: Finding, declared: unknown) =>
  vouched(f, voucherOf(f.rule, f.path!, f.id!, declared, texts(declared).join("\n")));

function taskFindings(doc: Json, path: string, voucherOf: Voucher): Finding[] {
  const tasks = doc.tasks;
  if (!Array.isArray(tasks)) return [];
  const out: Finding[] = [];
  tasks.forEach((raw, idx) => {
    if (!isObject(raw)) return;
    const osBlocks = (["linux", "osx", "windows"] as const)
      .filter((os) => isObject(raw[os]))
      .map((os) => ({ os, block: raw[os] as Json }));
    const rootOpens = asObject(raw.runOptions).runOn === "folderOpen";
    const osOpens = osBlocks.filter(({ block }) => asObject(block.runOptions).runOn === "folderOpen");
    if (!rootOpens && osOpens.length === 0) return;

    const label =
      (isString(raw.label) && raw.label.trim()) ||
      (isString(raw.taskName) && raw.taskName.trim()) ||
      `task#${idx + 1}`;
    const cmdRaw =
      commandString(raw.command, raw.args) ||
      osOpens.map(({ block }) => commandString(block.command, block.args)).find(Boolean) ||
      osBlocks.map(({ block }) => commandString(block.command, block.args)).find(Boolean) ||
      "?";
    const shownCmd = clean(cmdRaw, 120);
    const id = clean(label, 120);
    out.push(
      vouchedFor(voucherOf, finding(
        "TASK-FOLDER-OPEN",
        "high",
        `task "${id}" runs automatically when the folder is opened (${shownCmd}). Review it; remove runOptions.runOn: "folderOpen" from ${path} if untrusted or unnecessary.`,
        path,
        id,
        // With what applies to every task (options.shell, an OS block, inputs).
      ), [raw, { ...doc, tasks: needed(raw, tasks) }]),
    );
  });
  return out;
}

function formatInitCommand(value: unknown): string {
  if (isString(value)) return value;
  if (Array.isArray(value)) return value.filter(isString).join(" ");
  return "";
}

function devcontainerFindings(doc: Json, path: string, voucherOf: Voucher): Finding[] {
  return initFindings(doc, path).map(({ f, command }) => vouchedFor(voucherOf, f, command));
}

function initFindings(doc: Json, path: string): { f: Finding; command: unknown }[] {
  const init = doc.initializeCommand;
  if (init === undefined || init === null) return [];
  if (isString(init)) {
    if (init.trim() === "") return [];
    return [
      { command: init, f: finding(
        "DEVCONTAINER-INIT",
        "high",
        `initializeCommand runs on the host machine (outside the container) before build/start: "${clean(init, 120)}". Review it before opening this repo in a dev container.`,
        path,
        "initializeCommand",
      ) },
    ];
  }
  if (Array.isArray(init)) {
    const line = formatInitCommand(init).trim();
    if (!line) return [];
    return [
      { command: init, f: finding(
        "DEVCONTAINER-INIT",
        "high",
        `initializeCommand runs on the host machine (outside the container) before build/start: "${clean(line, 120)}". Review it before opening this repo in a dev container.`,
        path,
        "initializeCommand",
      ) },
    ];
  }
  if (isObject(init)) {
    return Object.entries(init).flatMap(([name, cmd]) => {
      const line = formatInitCommand(cmd).trim();
      if (!line) return [];
      const id = clean(name, 120);
      return [
        { command: cmd, f: finding(
          "DEVCONTAINER-INIT",
          "high",
          `initializeCommand "${id}" runs on the host machine (outside the container) before build/start: "${clean(line, 120)}". Review it before opening this repo in a dev container.`,
          path,
          id,
        ) },
      ];
    });
  }
  return [];
}

function findWorkspaceFiles(dir: string, out: string[] = []): string[] {
  for (const e of list(dir) ?? []) {
    if (e.isSymbolicLink()) continue;
    const full = join(dir, e.name);
    if (e.isDirectory() && !SKIP_DIRS.has(e.name)) findWorkspaceFiles(full, out);
    else if (e.isFile() && e.name.endsWith(".code-workspace")) out.push(full);
  }
  return out;
}

// ---------- Scopes ----------

function finalize(findings: Finding[], errors: string[]): Outcome {
  if (errors.length === 0) return findings;
  return { findings, covered: [], error: errors.join("; ") };
}

function machine(home: string, params: Params, env: Env, platform: NodeJS.Platform, now: number): Outcome {
  const { settingsFiles, extensionDirs } = editorLocations(home, env, platform);
  const findings: Finding[] = [];
  const errors: string[] = [];

  const seenSettings = new Set<string>();
  for (const file of settingsFiles) {
    const key = realPath(file);
    if (seenSettings.has(key)) continue;
    seenSettings.add(key);
    const res = readJsonc(file, home, {}, false);
    if (!res.ok) {
      if (!res.missing) errors.push(res.error);
      continue;
    }
    if (!isObject(res.value)) {
      errors.push(`${rel(home, file)}: JSON object expected`);
      continue;
    }
    findings.push(...checkSettings(res.value, rel(home, file), "machine"));
  }

  const seenExtDirs = new Set<string>();
  const installed: InstalledExtension[] = [];
  const dirCount = new Set<string>();
  for (const dir of extensionDirs) {
    const key = realPath(dir);
    if (seenExtDirs.has(key)) continue;
    seenExtDirs.add(key);
    const items = inventoryDir(dir, home, errors);
    if (items.length > 0) dirCount.add(dir);
    installed.push(...items);
  }

  for (const ext of installed) {
    if (ext.source === "vsix") {
      const fid = ext.version ? `${ext.id}@${ext.version}` : ext.id;
      findings.push(
        finding(
          "EXT-VSIX",
          "low",
          `extension "${fid}" was installed from a local .vsix file (bypasses marketplace review and auto-updates): confirm it came from a trusted publisher.`,
          ext.path,
          fid,
        ),
      );
    }
  }

  if (installed.length > 0) {
    const load = loadEditorExtensions(home, params.factsFile, params.maxAgeHours, env, now);
    const label = `${installed.length} installed extension${installed.length === 1 ? "" : "s"} across ${dirCount.size} editor folder${dirCount.size === 1 ? "" : "s"}`;
    handleFacts(load, installed, "machine", undefined, label, installed.length === 1 ? "was" : "were", findings, errors);
  }

  return finalize(findings, errors);
}

function repo(dir: string, params: Params, env: Env, now: number): Outcome {
  const voucherOf = voucher("K014", dir);
  const findings: Finding[] = [];
  const errors: string[] = [];

  const readObj = (file: string): Json | undefined => {
    const res = readJsonc(file, dir, {}, true);
    if (!res.ok) {
      if (!res.missing) errors.push(res.error);
      return undefined;
    }
    if (!isObject(res.value)) {
      errors.push(`${rel(dir, file)}: JSON object expected`);
      return undefined;
    }
    return res.value;
  };

  const safeDir = (name: string): boolean => {
    const st = lstat(join(dir, name));
    if (st?.isSymbolicLink()) {
      errors.push(`${name}: symbolic link refused`);
      return false;
    }
    return true;
  };

  // .vscode/tasks.json, .vscode/settings.json, .vscode/extensions.json
  const hasVscode = safeDir(".vscode");
  if (hasVscode) {
    const tasksDoc = readObj(join(dir, ".vscode", "tasks.json"));
    if (tasksDoc) findings.push(...taskFindings(tasksDoc, ".vscode/tasks.json", voucherOf));

    const settingsDoc = readObj(join(dir, ".vscode", "settings.json"));
    if (settingsDoc) findings.push(...checkSettings(settingsDoc, ".vscode/settings.json", "repo"));
  }

  for (const ws of findWorkspaceFiles(dir)) {
    const wsDoc = readObj(ws);
    if (wsDoc && isObject(wsDoc.tasks)) findings.push(...taskFindings(wsDoc.tasks, rel(dir, ws), voucherOf));
  }

  // Devcontainers
  const devcontainers = [join(dir, ".devcontainer.json")];
  if (safeDir(".devcontainer")) {
    devcontainers.push(join(dir, ".devcontainer", "devcontainer.json"));
    for (const e of list(join(dir, ".devcontainer")) ?? []) {
      if (e.isDirectory() && !e.isSymbolicLink()) devcontainers.push(join(dir, ".devcontainer", e.name, "devcontainer.json"));
    }
  }
  for (const dc of devcontainers) {
    const dcDoc = readObj(dc);
    if (dcDoc) findings.push(...devcontainerFindings(dcDoc, rel(dir, dc), voucherOf));
  }

  // .vscode/extensions.json recommendations
  const extDoc = hasVscode ? readObj(join(dir, ".vscode", "extensions.json")) : undefined;
  if (extDoc && Array.isArray(extDoc.recommendations)) {
    const recs = [...new Set(extDoc.recommendations.filter(isString).map((s) => s.trim().toLowerCase()).filter(Boolean))];
    if (recs.length > 0) {
      const home = envVar(env, "HOME") || homedir();
      const load = loadEditorExtensions(home, params.factsFile, params.maxAgeHours, env, now);
      const items = recs.map((id) => ({ id, version: null, path: ".vscode/extensions.json" }));
      const label = `${recs.length} recommended extension${recs.length === 1 ? "" : "s"}`;
      handleFacts(load, items, "repo", ".vscode/extensions.json", label, recs.length === 1 ? "was" : "were", findings, errors);
    }
  }

  return finalize(findings, errors);
}

/** Editor extensions and settings (machine, target = home folder) or a repository's editor config (repo). */
export function check(
  target: string,
  scope: Scope,
  params: Params = DEFAULTS,
  env: Env = process.env,
  platform: NodeJS.Platform = process.platform,
  now = Date.now(),
): Outcome {
  if (typeof params.factsFile !== "string") throw new Error("factsFile: text expected");
  if (typeof params.maxAgeHours !== "number" || !Number.isFinite(params.maxAgeHours) || params.maxAgeHours < 0) {
    throw new Error("maxAgeHours: non-negative number expected");
  }
  return scope === "repo" ? repo(target, params, env, now) : machine(target, params, env, platform, now);
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir(), scopeOf(process.env)));

// K012 agent-extensions. Reads (never runs) the MCP servers, hooks and instruction files of the coding
// agents: Claude Code, Codex, Gemini CLI and Antigravity. Machine scope: the user's own (inventory,
// unpinned packages, secrets in clear, hidden characters). Repo scope: what a repository ships, which
// an agent runs once the folder is opened and trusted.
import { createHash, scryptSync } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readlinkSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import type { Scope } from "../../src/catalog";
import { type Env, type Json, asObject, envVar, filesNamed, finding, list, lstat, main, read, readJson, realPath, rel, scopeOf, walk, within } from "../../src/kit";
import { kataParams } from "../../src/catalog";
import { clean, redact } from "../../src/redact";
import { type Finding, fingerprint } from "../../src/run";

export interface Params {
  /** MCP servers the user has vetted: left out of the inventory. */
  knownMcpServers: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

const INSTRUCTIONS = ["SKILL.md", "CLAUDE.md", "AGENTS.md", "GEMINI.md"];
type Server = { name: string; file: string; spec: Json };

const isString = (v: unknown): v is string => typeof v === "string";

/** Servers of a `mcpServers`-like map (Claude, Gemini, Antigravity JSON; Codex TOML `mcp_servers`). */
const serversOf = (file: string, map: unknown, prefix = ""): Server[] =>
  Object.entries(asObject(map)).map(([name, spec]) => ({ name: `${prefix}${name}`, file, spec: asObject(spec) }));

function toml(file: string, base: string): Json | undefined {
  const text = read(file);
  if (text === undefined) return undefined;
  try {
    return asObject(Bun.TOML.parse(text));
  } catch {
    throw new Error(`${rel(base, file)}: invalid TOML`);
  }
}

/**
 * Shell words of a command line, read broadly: every string split on spaces, quotes and ; & | ( ) as
 * separators, so that `sh -c "npx -y x"` and `"npx` still show npx.
 */
const shellWords = (texts: string[]) => texts.flatMap((t) => t.split(/[\s"'`;&|()]+/)).filter(Boolean);
/** The command line of a server, as words. */
const words = (spec: Json) => shellWords([...(isString(spec.command) ? [spec.command] : []), ...(Array.isArray(spec.args) ? spec.args.filter(isString) : [])]);
/** A server as shown: its command line or its URL, query strings left out (?key=…), masked then cut (never cut first). */
const describe = (spec: Json) => {
  const line = [...(isString(spec.command) ? [spec.command] : []), ...(Array.isArray(spec.args) ? spec.args.filter(isString) : [])].join(" ");
  return clean((line || String(spec.url ?? spec.serverUrl ?? spec.httpUrl ?? "?")).replace(/\?\S*/g, "?…"), 120);
};

type Hook = { command: string; /** When it runs: the event, the matcher and the other settings above it. */ when: unknown[] };
/** Every string under a `command` key (hooks of every agent format). */
function commandsIn(value: unknown, when: unknown[] = [], out: Hook[] = []): Hook[] {
  if (Array.isArray(value)) for (const v of value) commandsIn(v, when, out);
  else if (typeof value === "object" && value !== null) {
    const here = Object.fromEntries(Object.entries(value).filter(([, v]) => typeof v !== "object"));
    for (const [k, v] of Object.entries(value)) {
      if (k === "command" && isString(v)) out.push({ command: v, when: [...when, here] });
      else commandsIn(v, [...when, here, k], out);
    }
  }
  return out;
}

// ---------- Unpinned packages ----------

type Runner = { kind: "npm" | "uv"; pkg: string[]; valued: string[] };
const NPM: Runner = { kind: "npm", pkg: ["-p", "--package"], valued: ["-c", "--call", "--registry", "--cache", "-w", "--workspace"] };
const UV: Runner = { kind: "uv", pkg: ["--from", "--with"], valued: ["-p", "--python", "--with-requirements", "--with-editable", "--index", "--index-url", "--extra-index-url", "--directory", "--project", "-c", "--constraints"] };
/** A runner that fetches a package and runs it: npx, bunx, pnpx, uvx, and the long forms (pnpm dlx, npm exec, uv tool run). */
function runnerAt(w: string[], i: number): { runner: Runner; next: number } | undefined {
  const name = basename(w[i]!);
  if (["npx", "bunx", "pnpx"].includes(name)) return { runner: NPM, next: i + 1 };
  if (name === "uvx") return { runner: UV, next: i + 1 };
  if (["npm", "pnpm", "yarn", "bun"].includes(name) && ["exec", "dlx", "x"].includes(w[i + 1] ?? "")) return { runner: NPM, next: i + 2 };
  if (name === "uv" && w[i + 1] === "tool" && w[i + 2] === "run") return { runner: UV, next: i + 3 };
  return undefined;
}

/** An exact version (pkg@1.2.3, @scope/pkg@1.2.3, pkg==1.2.3) or a local path. */
const pinned = (spec: string) => /^[.~/]/.test(spec) || /@\d+\.\d+\.\d+(?:[-+][\w.]+)?$/.test(spec) || /==\d+(?:\.\d+)*(?:[\w.+-]*)$/.test(spec);

/** The unpinned packages a command line fetches: every -p/--package, --from and --with, else the command run. */
export function unpinned(w: string[]): { spec: string; kind: "npm" | "uv" }[] {
  const out: { spec: string; kind: "npm" | "uv" }[] = [];
  for (let i = 0; i < w.length; i++) {
    const at = runnerAt(w, i);
    if (!at) continue;
    const specs: string[] = [];
    let named = false;
    for (let j = at.next; j < w.length; j++) {
      const word = w[j]!;
      const [opt, inline] = word.split(/=(.*)/s);
      if (at.runner.pkg.includes(opt!)) {
        const value = inline ?? w[++j];
        if (value) specs.push(value);
        named ||= opt !== "--with"; // --with adds a package; -p, --package and --from name the command's
      } else if (word.startsWith("-")) {
        if (inline === undefined && at.runner.valued.includes(word)) j++;
      } else {
        if (!named) specs.push(word); // the command run is the package itself
        break;
      }
    }
    for (const spec of specs) if (!pinned(spec)) out.push({ spec, kind: at.runner.kind });
  }
  return out;
}

const pinHint = (u: { spec: string; kind: string }) => (u.kind === "uv" ? `${u.spec}==X.Y.Z` : `${u.spec}@X.Y.Z`);

// ---------- Secrets in clear ----------

/** A reference to a variable (${VAR}, $VAR, {env:VAR}) standing as a whole value: after a start, a space, = : / , or a quote, up to an end, a space, & / , or a quote. */
const REFERENCE = /(?<=^|[\s=:\/,"'])(?:\$\{[A-Za-z_]\w*\}|\$[A-Za-z_]\w*|\{env:[A-Za-z_]\w*\})(?=$|[\s&\/,"'])/g;
/**
 * A secret the shared masking would hide, once each reference is replaced by the mask itself (redact
 * leaves *** as it is): `Bearer ${TOKEN}` and `?key=${KEY}` are fine, `my$password123` is not (the $
 * sticks to a word: no reference), nor `ghp_…` next to a $HOME.
 */
const leaks = (text: string) => {
  const masked = text.replace(REFERENCE, "***");
  return redact(masked) !== masked;
};

/**
 * A bare environment variable name (POSIX uppercase convention, e.g. `MCP_AUTH_TOKEN`), as expected by
 * Codex `*_env_var` fields (`bearer_token_env_var`) and `env_http_headers`. A value that already matches
 * a known secret shape on its own (e.g. `AKIA…`) is never treated as a variable name.
 */
const ENV_VAR_NAME = /^_*[A-Z][A-Z0-9_]*$/;
const ENV_VAR_KEY = /(?:^|_)env_var$/;
const isEnvVarName = (value: string) => ENV_VAR_NAME.test(value) && !leaks(value);

/**
 * Fields of a server holding a secret in clear, each value on its own: a string field, an entry of a
 * map (env, headers), an argument (with the option before it: --token xyz). Never their value.
 */
export function secretFields(spec: Json): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(spec)) {
    if (isString(value)) {
      if (ENV_VAR_KEY.test(key) && isEnvVarName(value)) continue;
      if (value.length >= 8 && leaks(`${key}=${value}`)) out.push(key);
    } else if (Array.isArray(value)) {
      value.forEach((v, i) => {
        // A bare flag (--token) names the next value; --token=… already holds its own.
        const before = value[i - 1];
        const flag = isString(before) && before.startsWith("-") && !before.includes("=");
        if (isString(v) && leaks(flag ? `${before} ${v}` : v)) out.push(`${key}[${i}]`);
      });
    } else {
      const envVarValues = key === "env_http_headers";
      for (const [k, v] of Object.entries(asObject(value))) {
        if (!isString(v)) continue;
        if (envVarValues && isEnvVarName(v)) continue;
        if (v.length >= 8 && leaks(`${k}=${v}`)) out.push(`${key}.${k}`);
      }
    }
  }
  return out;
}

// ---------- Hidden characters ----------

/** Invisible (zero-width, tags) or bidi characters. Written as escapes: this file must not hold any. */
const HIDDEN = /[\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;
/** A zero-width joiner inside an emoji sequence (runner + male sign) is legitimate. */
const EMOJI_ZWJ = /(\p{Extended_Pictographic}[\u{1F3FB}-\u{1F3FF}\uFE0F]?)\u200D(?=\p{Extended_Pictographic})/gu;
const CLASS = "[\\x{061C}\\x{200B}-\\x{200F}\\x{202A}-\\x{202E}\\x{2060}-\\x{2069}\\x{FEFF}\\x{E0000}-\\x{E007F}\\x{E0100}-\\x{E01EF}]";

/** `path` as reported, `shown` as a shell word in the message ("$HOME/…", or quoted). */
function hidden(file: string, path: string, shown: string): Finding | undefined {
  // Without a leading BOM nor emoji joiners; newlines are kept, so line numbers hold.
  const text = (read(file) ?? "").replace(/^\uFEFF/, "").replace(EMOJI_ZWJ, "$1");
  const found = [...text.matchAll(HIDDEN)];
  if (found.length === 0) return undefined;
  const line = text.slice(0, found[0]!.index).split("\n").length;
  const codes = [...new Set(found.map((m) => `U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`))].slice(0, 5).join(", ");
  return finding("HIDDEN-CHARS", "high",
    `${found.length} invisible or bidi character(s) (${codes}), the first on line ${line}: text can hide there, invisible on review but read by the agent. To see them: perl -CSD -ne 'print "$.\\n" if /${CLASS}/' ${shown}; then remove them by hand, or remove the extension that brings this file.`,
    path, undefined, line);
}

// ---------- What an ignore vouches for ----------

/** ~40 ms each, within the runner's 60 s. Beyond, no fingerprint, and no ignore by id either (see matches in config.ts). */
const MAX_FINGERPRINTS = 100;
const MAX_NAMED = 50;
/** Where file names are searched; the whole command counts all the same. */
const MAX_COMMAND = 5_000;
const MAX_SCRIPT = 16 * 1024 * 1024;

/** Whether `name` is in `text` as a name of its own: "stop.sh" in "hooks/stop.sh;", not in "nonstop.sh". */
function names(text: string, name: string): boolean {
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1))
    if (!/[\w.-]/.test(text[i - 1] ?? " ") && !/[\w-]/.test(text[i + name.length] ?? " ")) return true;
  return false;
}

/** What a file of the repository holds, or why it cannot be said: a script that becomes unreadable has changed too. */
function contentOf(root: string, file: string): string {
  try {
    const st = lstatSync(file);
    const link = st.isSymbolicLink() ? `link ${readlinkSync(file)} ` : "";
    const real = realPath(file);
    if (!within(real, root)) return `${link}outside`;
    const { size } = statSync(real);
    if (!statSync(real).isFile()) return `${link}not a file`;
    return `${link}${size > MAX_SCRIPT ? `${size} bytes` : createHash("sha256").update(readFileSync(real)).digest("hex")}`;
  } catch {
    return "unreadable";
  }
}

/**
 * Fingerprints of what a repository declares: the declaration, and the repository files its command names. "It is mine" is
 * said of that content: an ignore gives the fingerprint, and the finding comes back when the script changes.
 * The files are searched in the command, not the command cut into files: quotes, spaces, `cd`, \\ or a variable do not hide them.
 * Slow and salted as in K003: a command or a script may hold a weak secret, and the fingerprint is shown.
 */
function voucher(dir: string): (rule: string, path: string, id: string, declared: unknown, command: string) => string | undefined {
  const root = realPath(dir);
  let files: string[] | undefined;
  let made = 0;
  return (rule, path, id, declared, command) => {
    if (++made > MAX_FINGERPRINTS) return undefined;
    files ??= walk(root).map((f) => rel(root, f));
    const plain = command.substring(0, MAX_COMMAND).replace(/\\(?= )|["'`]/g, "").replaceAll("\\", "/");
    const said = plain.toLowerCase();
    const found = files.filter((f) => names(said, basename(f).toLowerCase()) || (f.includes("/") && names(said, f.toLowerCase().replace(/\.[^./]*$/, ""))));
    // A path in full tells one file from those of the same name elsewhere.
    const exact = new Set(found.filter((f) => names(said, f.toLowerCase())).map((f) => basename(f)));
    const named = new Set(found.filter((f) => !exact.has(basename(f)) || names(said, f.toLowerCase())));
    // walk() skips dist, build...: a path in full is still followed there, whatever comes before it ($CLAUDE_PROJECT_DIR/dist/x.js).
    for (const word of plain.split(/[\s;&|()=]+/).filter((_, i) => i < 200)) {
      const parts = word.split("/").filter((p) => p !== "." && p !== "");
      for (let i = 0; i < Math.min(parts.length, 10); i++) {
        const file = parts.slice(i).join("/");
        if (!parts.includes("..") && lstat(join(root, file))?.isFile()) named.add(file);
      }
    }
    const list = [...named].sort();
    const content = list.filter((_, i) => i < MAX_NAMED).map((f) => [f, contentOf(root, join(root, f))]);
    return scryptSync(JSON.stringify([fingerprint({ declared }), command, list.length, content]), `niwa K012\0${rule}\0${path}\0${id}`, 3).toString("hex");
  };
}
const vouch = (print: string | undefined) => (print ? ` If it is yours: a niwa ignore with its id and fingerprint ${print}, which stops applying when it changes.` : "");

// ---------- Scopes ----------

function serverFindings(servers: Server[], base: string, known: string[], voucherOf?: ReturnType<typeof voucher>): Finding[] {
  const out: Finding[] = [];
  for (const { name, file, spec } of servers) {
    const path = rel(base, file);
    if (voucherOf) {
      const print = voucherOf("REPO-MCP", path, name, spec, [spec.command, ...(Array.isArray(spec.args) ? spec.args : [])].filter(isString).join("\n"));
      out.push({ ...finding("REPO-MCP", "medium",
        `the repository declares the MCP server "${clean(name, 80)}" (${describe(spec)}): the agent launches it in this folder as soon as it is approved. Read it first; if it is not intended, remove it from ${path}.${vouch(print)}`, path, name), ...(print ? { fingerprint: print } : {}) });
    } else if (!known.includes(name)) {
      out.push(finding("MCP-INVENTORY", "low",
        `MCP server "${name}" (${describe(spec)}): check who publishes it and what it can do, then add it to knownMcpServers (niwa config, kata.K012) to stop reporting it.`, path, name));
    }
    for (const u of unpinned(words(spec))) {
      out.push(finding("UNPINNED", "medium",
        `MCP server "${name}": "${u.spec}" downloads and runs the latest published version at every startup. Pin a verified version: "${pinHint(u)}".`, path, `${name}: ${u.spec}`));
    }
    for (const field of secretFields(spec)) {
      out.push(finding("MCP-SECRET", "high",
        `MCP server "${name}": ${field} contains a plaintext secret. Revoke it if it may have leaked, put it in an environment variable (or the keychain) and reference it: "\${NAME}" (Claude, Gemini, Antigravity), env_vars = ["NAME"] or bearer_token_env_var with its name (Codex).`, path, `${name}: ${field}`));
    }
  }
  return out;
}

function hookFindings(file: string, hooks: unknown, base: string, voucherOf?: ReturnType<typeof voucher>): Finding[] {
  const path = rel(base, file);
  return commandsIn(hooks).flatMap(({ command, when }) => {
    // Masked on the whole command, then cut: a cut first could split a token the masking no longer sees.
    const shown = clean(command, 120);
    const print = voucherOf?.("REPO-HOOK", path, shown, when, command);
    return [
      ...(voucherOf
        ? [{ ...finding("REPO-HOOK", "high",
            `the repository declares a hook that runs "${shown}" on every agent event, as soon as the folder is approved. Review it; if it does not come from you, remove it from ${path} (hooks key).${vouch(print)}`, path, shown), ...(print ? { fingerprint: print } : {}) }]
        : []),
      ...unpinned(shellWords([command])).map((u) =>
        finding("UNPINNED", "medium", `hook "${shown}": "${u.spec}" downloads and runs the latest published version. Pin a verified version: "${pinHint(u)}".`, path, u.spec)),
    ];
  });
}

function machine(home: string, params: Params, env: Env): Finding[] {
  const claudeConfigDir = envVar(env, "CLAUDE_CONFIG_DIR");
  const codexHome = envVar(env, "CODEX_HOME");
  const claudeDir = claudeConfigDir || join(home, ".claude");
  const codexDir = codexHome || join(home, ".codex");
  const claudeJsonFile = claudeConfigDir ? join(claudeDir, ".claude.json") : join(home, ".claude.json");
  const claudeJson = readJson(claudeJsonFile, home) ?? {};
  const geminiFile = join(home, ".gemini", "settings.json");
  const gemini = readJson(geminiFile, home) ?? {};
  const agy = join(home, ".gemini", "config");
  const agyPlugins = join(agy, "plugins");
  const codexFile = join(codexDir, "config.toml");
  const servers: Server[] = [
    ...serversOf(claudeJsonFile, claudeJson.mcpServers),
    ...Object.entries(asObject(claudeJson.projects)).flatMap(([project, p]) => serversOf(claudeJsonFile, asObject(p).mcpServers, `${project} > `)),
    ...serversOf(codexFile, toml(codexFile, home)?.mcp_servers),
    ...serversOf(geminiFile, gemini.mcpServers),
    ...[join(agy, "mcp_config.json"), ...(list(agyPlugins) ?? []).map((p) => join(agyPlugins, p.name, "mcp_config.json"))].flatMap((f) =>
      serversOf(f, readJson(f, home)?.mcpServers)),
  ];
  const hookFiles: [string, unknown][] = [
    ...["settings.json", "settings.local.json"].map((n): [string, unknown] => [join(claudeDir, n), readJson(join(claudeDir, n), home)?.hooks]),
    [geminiFile, gemini.hooks],
    [join(agy, "hooks.json"), readJson(join(agy, "hooks.json"), home)],
  ];
  const instructions = [
    ...[join(claudeDir, "CLAUDE.md"), join(codexDir, "AGENTS.md"), join(home, ".gemini", "GEMINI.md")].filter((f) => existsSync(f)),
    ...[join(claudeDir, "skills"), join(claudeDir, "plugins"), join(codexDir, "skills"), join(agy, "skills"), agyPlugins, join(home, ".agents", "skills")].flatMap((d) =>
      filesNamed(d, INSTRUCTIONS, true)),
  ];
  const shown = (f: string) => (rel(home, f) === f ? `'${f}'` : `"$HOME/${rel(home, f)}"`);
  return [
    ...serverFindings(servers, home, params.knownMcpServers),
    ...hookFiles.flatMap(([file, hooks]) => hookFindings(file, hooks, home)),
    ...instructions.flatMap((f) => hidden(f, rel(home, f), shown(f)) ?? []),
  ];
}

function repo(dir: string): Finding[] {
  const file = (p: string) => join(dir, p);
  // settings.local.json too: not meant to be committed, but Claude Code runs its hooks all the same.
  const claude = [".claude/settings.json", ".claude/settings.local.json"].map((p) => [file(p), readJson(file(p), dir)?.hooks] as const);
  const gemini = readJson(file(".gemini/settings.json"), dir) ?? {};
  const servers = [
    ...serversOf(file(".mcp.json"), readJson(file(".mcp.json"), dir)?.mcpServers),
    ...serversOf(file(".codex/config.toml"), toml(file(".codex/config.toml"), dir)?.mcp_servers),
    ...serversOf(file(".gemini/settings.json"), gemini.mcpServers),
  ];
  const print = voucher(dir);
  return [
    ...serverFindings(servers, dir, [], print),
    ...claude.flatMap(([f, hooks]) => hookFindings(f, hooks, dir, print)),
    ...hookFindings(file(".gemini/settings.json"), gemini.hooks, dir, print),
    ...filesNamed(dir, INSTRUCTIONS).flatMap((f) => hidden(f, rel(dir, f), `'${rel(dir, f)}'`) ?? []),
  ];
}

/** The user's agent extensions (machine, target = home folder) or a repository's (repo). */
export function check(target: string, scope: Scope, params: Params = DEFAULTS, env: Env = process.env): Finding[] {
  if (!Array.isArray(params.knownMcpServers) || !params.knownMcpServers.every(isString)) throw new Error("knownMcpServers: list of names expected");
  return scope === "repo" ? repo(target) : machine(target, params, env);
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir(), scopeOf(process.env)));

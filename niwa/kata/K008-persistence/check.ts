// K008 persistence. Everything that starts by itself, one low finding per entry not approved: its id
// holds a slow salted fingerprint (scrypt, 24 bits, as K003) of the command (and user script content
// when eligible), so that `niwa diff` reports a new entry and a changed one alike without exposing
// weak secrets to offline guessing. High only when the entry is suspicious in itself (see
// suspicious.ts). Files and listing commands only: nothing is run, enabled or disabled.
import { createHash, scryptSync } from "node:crypto";
import { homedir } from "node:os";
import { basename, isAbsolute, join } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, NO_POWERSHELL, type Outcome, asObject, finding, list, listOf, lostCounts, lstat, main, powershell, read, realPath, rel, run, within } from "../../src/kit";
import { readPlist } from "../../src/plist";
import { clean } from "../../src/redact";
import type { Finding } from "../../src/run";
import { me } from "../../src/trust";
import { type Context, hiddenCode, programs, suspicious, suspiciousFile } from "./suspicious";

export interface Params {
  approved: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

export interface Entry {
  /** What starts it, for the message: "user crontab", "systemd user unit"… */
  kind: string;
  name: string;
  path: string;
  command: string;
  /** Text of a script the system runs from a folder: it is the command, so it is what the fingerprint covers. */
  content?: string;
}

const MAX_FINGERPRINTS = 100;
type Fingerprinter = (kind: string, name: string, text: string) => string | undefined;

/**
 * Computed on the raw text with scrypt (salted by kind and name, truncated to 24 bits like K003):
 * a change inside a masked value still changes the id, while weak secrets cannot be brute-forced offline.
 */
function fingerprinter(): Fingerprinter {
  const known = new Map<string, string>();
  return (kind, name, text) => {
    const key = `${kind}\0${name}\0${text}`;
    if (!known.has(key) && known.size < MAX_FINGERPRINTS) {
      known.set(key, scryptSync(text, `niwa K008\0${kind}\0${name}`, 3).toString("hex"));
    }
    return known.get(key);
  };
}
/** Past the budget: the name alone would also cover what replaces it, so no approval nor ignore by id takes it (see matches in config.ts). */
const UNVERIFIED = "unverified";
const idOf = (fp: Fingerprinter, kind: string, name: string, text: string) => {
  const print = fp(kind, name, text);
  return `${clean(name, 150)} ${print ?? UNVERIFIED}`;
};

const approve = (id: string) => `add "${id}" to approved.`;

/** Lines of a script without its comments. */
const code = (text: string) => text.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");

const MAX_SCRIPT_BYTES = 256 * 1024;
const SCRIPT_EXT = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl)$/i;
const SKIP_SCRIPT_DIRS = ["/.local/share/mise/", "/.nvm/", "/.pyenv/", "/.rustup/", "/.t3/runtime/", "/.orca-remote/", "/node_modules/", "/.cargo/", "/.cache/", "/.bun/"];

/** Content of small user-owned text scripts under home, excluding versioned runtime folders. */
function userScriptContent(command: string, ctx: Context): string | undefined {
  if (ctx.platform === "win32" || !ctx.home) return undefined;
  const homeReal = realPath(ctx.home);
  const parts: string[] = [];
  for (const p of new Set(programs(command, ctx.home))) {
    const real = realPath(p);
    if (!within(real, homeReal) || SKIP_SCRIPT_DIRS.some((d) => real.includes(d))) continue;
    const body = read(real, MAX_SCRIPT_BYTES);
    if (body === undefined || body.includes("\0")) continue;
    if (!SCRIPT_EXT.test(real) && !body.startsWith("#!")) continue;
    parts.push(`${real}\0${body}`);
  }
  return parts.length > 0 ? parts.join("\n\0\n") : undefined;
}

export function entryFindings(entries: Entry[], ctx: Context, fp: Fingerprinter = fingerprinter()): Finding[] {
  return entries.map((e) => {
    const scriptContent = e.content === undefined ? userScriptContent(e.command, ctx) : undefined;
    const inspected = e.content ?? scriptContent;
    const why = suspicious(e.command, ctx) ?? (inspected === undefined ? undefined : hiddenCode(code(inspected)));
    const hashInput = e.content ?? (scriptContent !== undefined ? `${e.command}\0${scriptContent}` : e.command);
    const id = idOf(fp, e.kind, e.name, hashInput);
    return finding("AUTOSTART", why ? "high" : "low",
      `${e.kind} starts by itself${why ? ` and is suspicious: ${why}. If you did not set it up, disable it and find out what did` : ""}. ${why ? "Otherwise" : "Remove it if you do not know it, otherwise"} ${approve(id)} Command: ${e.command}`,
      e.path, id);
  });
}

const PRELOAD_VAR = "LD_PRELOAD|LD_AUDIT|DYLD_[A-Z_]+|NODE_OPTIONS|BASH_ENV|ENV|PROMPT_COMMAND|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|RUBYOPT";
const PRELOAD = new RegExp(`\\b(${PRELOAD_VAR})=(?:"([^"\\n]+)"|'([^'\\n]+)'|([^\\s"']+))`, "g");

const preload = (variable: string, value: string, path: string | undefined, ctx: Context, fp: Fingerprinter = fingerprinter()) => {
  const tokens = value.split(/[:\s=]+/);
  const why = hiddenCode(value) ?? tokens.filter((p) => p.startsWith("/")).map((p) => suspiciousFile(p, ctx)).find(Boolean);
  const id = idOf(fp, "preload", variable, value);
  return finding("PRELOAD", why ? "high" : "medium", `${variable} loads ${value} into every program it reaches${why ? `, and ${why}` : ""}. Remove it if you do not know it, otherwise ${approve(id)}`, path, id);
};

/** Libraries and interpreter/shell hooks forced into programs by a file that sets environment variables. */
export const preloads = (text: string, path: string, ctx: Context, fp: Fingerprinter = fingerprinter()) => [...code(text).matchAll(PRELOAD)].map(([, name, a, b, c]) => preload(name!, (a ?? b ?? c)!, path, ctx, fp));

/** Lines of a shell profile that run what they download; an alias only runs when typed. */
export function profileFindings(text: string, path: string, fp: Fingerprinter = fingerprinter()): Finding[] {
  return text.split("\n").flatMap((line, i) => {
    const why = /^\s*(?:#|alias\s)/.test(line) ? undefined : hiddenCode(line);
    if (!why) return [];
    const trimmed = line.trim();
    const id = `line ${fp("profile", path, trimmed) ?? `${i + 1} ${UNVERIFIED}`}`;
    return finding("PROFILE", "high", `each new shell runs a line that hides what it does: ${why}. Replace it with an installed, pinned tool. Line: ${trimmed}`, path, id, i + 1);
  });
}

// --- cron ---

/** Commands of a crontab; those of /etc (system) name their user. */
export function parseCrontab(text: string, system: boolean): { user?: string; command: string }[] {
  return text.split("\n").flatMap((line) => {
    if (/^\s*(?:#|$)/.test(line) || /^\s*[\w"']+\s*=/.test(line)) return [];
    const command = /^\s*(?:@\w+|(?:\S+\s+){4}\S+)\s+(.*\S)/.exec(line)?.[1];
    const m = system ? /^(\S+)\s+(.*)$/.exec(command ?? "") : null;
    if (!command || (system && !m)) return [];
    return m ? { user: m[1]!, command: m[2]! } : { command };
  });
}

// --- systemd ---

/**
 * Settings of a unit and its drop-ins, in order: an empty assignment forgets the values before it.
 * Follows systemd.syntax: comment lines never continue with `\`, while comments immediately after a
 * continued directive line are ignored and continuation resumes on the next line.
 */
export function parseUnit(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  let section = "";
  let pending = "";
  const flush = (raw: string) => {
    const m = /^\s*([A-Za-z]+)\s*=\s*(.*?)\s*$/.exec(raw);
    if (!m) return;
    if (section && !["unit", "service", "timer", "path", "socket", "install"].includes(section)) return;
    out.set(m[1]!, m[2] === "" ? [] : [...(out.get(m[1]!) ?? []), m[2]!]);
  };
  for (const line of lines) {
    const isComment = /^\s*[#;]/.test(line);
    if (pending) {
      if (isComment) continue;
      const joined = `${pending}${line}`;
      if (joined.endsWith("\\")) pending = `${joined.slice(0, -1)} `;
      else { flush(joined); pending = ""; }
      continue;
    }
    if (isComment) continue;
    const sec = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (sec) { section = sec[1]!.trim().toLowerCase(); continue; }
    if (line.endsWith("\\")) pending = `${line.slice(0, -1)} `;
    else flush(line);
  }
  if (pending) flush(pending);
  return out;
}

const execs = (unit: Map<string, string[]>) =>
  ["ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"].flatMap((k) => unit.get(k) ?? []).map((c) => c.replace(/^[-@:+!|]+/, ""));

const lexSort = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Services of unit folders (highest priority first) that start by themselves, enabled or through an
 * enabled timer, path or socket (including symlinks pointing outside the folders), and packaged ones
 * whose command a drop-in changes. `ours` tells the files that no package brought.
 */
export function units(kind: string, dirs: string[], ours: (file: string) => boolean, ctx: Context, fp: Fingerprinter = fingerprinter()): Finding[] {
  const files = new Map<string, string>();
  const enabled = new Set<string>();
  const dropInByName = new Map<string, Map<string, string>>(); // target ("foo.service" or "service") -> (filename -> path)
  const addDropIn = (target: string, filename: string, full: string) => {
    let map = dropInByName.get(target);
    if (!map) { map = new Map(); dropInByName.set(target, map); }
    // Highest-priority dir comes first: same drop-in filename in a later dir is masked.
    if (!map.has(filename)) map.set(filename, full);
  };
  for (const dir of dirs)
    for (const e of list(dir) ?? []) {
      const path = join(dir, e.name);
      if (/\.(?:wants|requires|upholds)$/.test(e.name)) {
        for (const l of list(path) ?? []) {
          enabled.add(l.name);
          // Follow symlinks pointing outside the standard unit dirs (systemctl --user link / enable <path>).
          if (/\.(?:service|timer|path|socket)$/.test(l.name) && !files.has(l.name)) {
            const target = realPath(join(path, l.name));
            if (target !== "/dev/null" && lstat(target)?.isFile()) files.set(l.name, target);
          }
        }
      } else if (/(?:^|\.)(?:service|timer|path|socket)\.d$/.test(e.name)) {
        const name = e.name.replace(/\.d$/, "");
        for (const f of (list(path) ?? []).filter((x) => x.name.endsWith(".conf"))) addDropIn(name, f.name, join(path, f.name));
      } else if (/\.(?:service|timer|path|socket)$/.test(e.name) && !files.has(e.name)) files.set(e.name, path);
    }
  const dropInsFor = (name: string): string[] => {
    const type = /\.(service|timer|path|socket)$/.exec(name)?.[1];
    const tpl = name.replace(/@[^.]+\./, "@.");
    const merged = new Map<string, string>();
    // systemd applies type-wide (service.d), template (foo@.service.d), then exact (foo@1.service.d).
    for (const key of [type, name.includes("@") ? tpl : undefined, name]) {
      if (!key) continue;
      for (const [fn, full] of dropInByName.get(key) ?? []) merged.set(fn, full);
    }
    return [...merged.entries()].sort(([a], [b]) => lexSort(a, b)).map(([, full]) => full);
  };
  const template = (name: string) => name.replace(/@[^.]+\./, "@.");
  const fileOf = (name: string) => files.get(name) ?? files.get(template(name));
  const text = (name: string) => [fileOf(name) ?? "", ...dropInsFor(name)].map((f) => (f && read(f)) || "").join("\n");

  const starts = new Map<string, string>(); // service, what starts it
  const triggerUnits = new Map<string, string>(); // service -> triggering timer/path/socket file
  for (const name of enabled) {
    if (name.endsWith(".service")) starts.set(name, "");
    else if (/\.(?:timer|path|socket)$/.test(name) && fileOf(name)) {
      const unit = parseUnit(text(name));
      const service = (unit.get("Unit") ?? unit.get("Service"))?.at(-1) ?? name.replace(/\.\w+$/, ".service");
      if (!starts.has(service)) { starts.set(service, ` (${name})`); triggerUnits.set(service, name); }
    }
  }
  const entries: Entry[] = [];
  const out: Finding[] = [];
  const reported = new Set<string>();
  for (const [name, by] of [...starts].sort(([a], [b]) => lexSort(a, b))) {
    const file = fileOf(name);
    const triggerName = triggerUnits.get(name);
    const triggerFile = triggerName ? fileOf(triggerName) : undefined;
    const isOurs = (file !== undefined && ours(realPath(file))) || (triggerFile !== undefined && ours(realPath(triggerFile)));
    const ownDropIns = dropInsFor(name).filter((f) => ours(realPath(f)));
    const dropInChangesCommand = ownDropIns.some((f) => {
      const body = read(f) ?? "";
      return execs(parseUnit(body)).length > 0 || preloads(body, rel(ctx.home, f), ctx, fp).length > 0;
    });
    if (!file || (!isOurs && !dropInChangesCommand)) continue;
    const command = execs(parseUnit(text(name))).join("; ");
    // snapd writes the units of the snaps it installs, they only call it.
    if (command === "" || /^\/usr\/bin\/snap run [^;]*$/.test(command)) continue;
    reported.add(name).add(template(name));
    entries.push({ kind: `${kind}${by}`, name, path: rel(ctx.home, file), command });
    out.push(...preloads(text(name), rel(ctx.home, file), ctx, fp));
  }
  for (const [name, confMap] of dropInByName) {
    if (["service", "timer", "path", "socket"].includes(name)) continue;
    for (const [, conf] of [...confMap.entries()].sort(([a], [b]) => lexSort(a, b))) {
      if (reported.has(name) || !ours(realPath(conf))) continue;
      // A drop-in of a unit of ours that does not start by itself changes nothing.
      if (fileOf(name) && ours(realPath(fileOf(name)!))) continue;
      const command = execs(parseUnit(read(conf) ?? "")).join("; ");
      if (command !== "") entries.push({ kind: `${kind} drop-in`, name: `${name}.d/${basename(conf)}`, path: rel(ctx.home, conf), command });
      out.push(...preloads(read(conf) ?? "", rel(ctx.home, conf), ctx, fp));
    }
  }
  return [...entryFindings(entries, ctx, fp), ...out];
}

// --- Linux packages ---

/** One path per file on merged-/usr systems, whose packages name either. */
const usr = (p: string) => p.replace(/^\/usr(?=\/(?:lib|lib64|bin|sbin)\/)/, "");

/**
 * Whether a system file is as its package installed it, undefined when niwa does not know the package
 * manager. dpkg also records the original of each configuration file: a changed one is not its package's.
 */
export function packageFiles(env: Env, root: string): ((file: string) => boolean) | undefined {
  const info = join(root, "var/lib/dpkg/info");
  const local = join(root, "var/lib/pacman/local");
  const owned = new Set<string>();
  const add = (text: string) => text.split("\n").forEach((p) => p && owned.add(usr(p)));
  const infoList = list(info);
  const localList = infoList ? undefined : list(local);
  if (infoList) for (const e of infoList) e.name.endsWith(".list") && add(read(join(info, e.name)) ?? "");
  else if (localList) for (const e of localList) add((read(join(local, e.name, "files")) ?? "").replace(/^(?=[^%\n])/gm, "/"));
  else {
    const all = run("rpm", ["-qal"], { ...env, LC_ALL: "C" });
    if (all?.code !== 0) return undefined;
    add(all.out);
  }
  const originals = new Map([...(read(join(root, "var/lib/dpkg/status")) ?? "").matchAll(/^ (\/\S+) ([0-9a-f]{32})$/gm)].map((m) => [usr(m[1]!), m[2]!]));
  return (file) => {
    const path = usr(root === "/" ? file : `/${rel(realPath(root), realPath(file))}`);
    if (!owned.has(path)) return false;
    const original = originals.get(path);
    return original === undefined || original === createHash("md5").update(read(file) ?? "").digest("hex");
  };
}

/** The [Desktop Entry] section only, so a [Desktop Action] with Hidden=true cannot hide an autostart item. */
function desktopEntrySection(text: string): string {
  let inEntry = false;
  const lines: string[] = [];
  for (const line of text.split("\n")) {
    const sec = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (sec) { inEntry = sec[1]!.trim() === "Desktop Entry"; continue; }
    if (inEntry) lines.push(line);
  }
  return lines.join("\n");
}

/** User git config directives that run arbitrary commands (core.hooksPath, core.fsmonitor, etc.). */
function gitConfigEntries(home: string, configHome: string): Entry[] {
  const out: Entry[] = [];
  const files = [join(home, ".gitconfig"), join(configHome, "git", "config")];
  const WATCH: Record<string, string[]> = {
    core: ["hookspath", "fsmonitor", "sshcommand", "pager"],
    diff: ["external"],
  };
  for (const file of files) {
    const text = read(file);
    if (!text) continue;
    let section = "";
    for (const raw of text.split("\n")) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      const sec = /^\[([a-zA-Z0-9-]+)(?:\s+"[^"]*")?\]$/.exec(line);
      if (sec) { section = sec[1]!.toLowerCase(); continue; }
      const kv = /^([a-zA-Z0-9-]+)\s*=\s*(.*)$/.exec(line);
      if (!kv) continue;
      const key = kv[1]!;
      const val = kv[2]!.trim();
      if (val && WATCH[section]?.includes(key.toLowerCase())) {
        out.push({ kind: "git config", name: key, path: rel(home, file), command: val });
      }
    }
  }
  return out;
}

/** Python user site-packages hooks (.pth files with executable import/exec lines, usercustomize.py, sitecustomize.py). */
function pythonHookEntries(home: string): Entry[] {
  const out: Entry[] = [];
  const pyLib = join(home, ".local/lib");
  for (const pyDir of (list(pyLib) ?? []).filter((e) => e.isDirectory() && e.name.startsWith("python"))) {
    const sp = join(pyLib, pyDir.name, "site-packages");
    for (const e of list(sp) ?? []) {
      const full = join(sp, e.name);
      if (e.name === "usercustomize.py" || e.name === "sitecustomize.py") {
        const body = read(full, MAX_SCRIPT_BYTES);
        if (body !== undefined) out.push({ kind: "Python startup hook", name: e.name, path: rel(home, full), command: full, content: body });
      } else if (e.name.endsWith(".pth")) {
        const body = read(full, MAX_SCRIPT_BYTES) ?? "";
        const execLine = body.split("\n").find((l) => /^\s*(?:import|exec)\b/.test(l));
        if (execLine) out.push({ kind: "Python .pth hook", name: e.name, path: rel(home, full), command: execLine.trim(), content: body });
      }
    }
  }
  return out;
}

/** The lines of a stock /etc/crontab: they run the folders below, whose scripts are checked one by one. */
const STOCK_JOB = /^(?:test -x \/usr\/sbin\/anacron \|\| [{(] )?(?:cd \/ && )?run-parts (?:--report )?\/etc\/cron\.\w+(?:; \}| \))?$/;

/** Folders whose every executable the system runs: scheduled, at boot or at login. */
const RUN_PARTS = [
  "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "etc/cron.yearly",
  "etc/init.d", "etc/update-motd.d",
  "etc/systemd/system-generators", "etc/systemd/user-generators",
  "usr/local/lib/systemd/system-generators", "usr/local/lib/systemd/user-generators",
];

function xdgDir(env: Env, name: string, fallback: string): string {
  const val = env[name];
  return val && isAbsolute(val) ? val : fallback;
}

function linux(home: string, env: Env, root: string, ctx: Context, fp: Fingerprinter): Finding[] {
  const at = (p: string) => join(root, p);
  const configHome = xdgDir(env, "XDG_CONFIG_HOME", join(home, ".config"));
  const dataHome = xdgDir(env, "XDG_DATA_HOME", join(home, ".local/share"));
  const files = (dir: string) => (list(dir) ?? []).map((e) => join(dir, e.name)).filter((f) => !lstat(realPath(f))?.isDirectory());
  const pristine = packageFiles(env, root);
  const ours = (file: string) => pristine !== undefined && !pristine(file);
  const out: Finding[] = [];
  if (!pristine) out.push(finding("UNREAD", "low", "system entries not checked: neither dpkg, rpm nor pacman tells which files a package installed. Look at /etc/cron.d, /etc/systemd/system and /etc/init.d yourself.", undefined, "system"));

  const entries: Entry[] = [];
  for (const file of [at("etc/crontab"), ...files(at("etc/cron.d")).filter((f) => ours(realPath(f)))]) {
    const text = read(file) ?? "";
    const jobs = parseCrontab(text, true).filter((j) => !STOCK_JOB.test(j.command));
    entries.push(...jobs.map((j) => ({ kind: `system crontab, as ${j.user}`, name: basename(file), path: file, command: j.command })));
    out.push(...preloads(text, file, ctx, fp));
  }
  const userGenerators = [join(configHome, "systemd/user-generators"), join(dataHome, "systemd/user-generators")];
  for (const file of [...userGenerators.flatMap(files), at("etc/rc.local"), ...RUN_PARTS.flatMap((d) => files(at(d)))]) {
    const real = realPath(file);
    const isUser = userGenerators.some((g) => within(real, realPath(g)));
    if (lstat(real)?.isFile() && (lstat(real)!.mode & 0o111) && (isUser || ours(real))) {
      entries.push({ kind: isUser ? "systemd user generator" : "system script", name: basename(file), path: isUser ? rel(home, file) : file, command: real, content: read(real) ?? "" });
    }
  }
  for (const file of files(at("etc/udev/rules.d")).filter((f) => f.endsWith(".rules") && ours(realPath(f)))) {
    const body = read(file) ?? "";
    for (const line of body.split("\n")) {
      if (/^\s*#/.test(line)) continue;
      const m = /\bRUN(?:\+?=)\s*"([^"]+)"/.exec(line);
      if (m) entries.push({ kind: "udev rule", name: basename(file), path: file, command: m[1]! });
    }
  }
  for (const file of [...files(join(configHome, "autostart")), ...files(at("etc/xdg/autostart")).filter((f) => ours(realPath(f)))].filter((f) => f.endsWith(".desktop"))) {
    const entry = desktopEntrySection(read(file) ?? "");
    const command = /^Exec\s*=\s*(.*\S)/m.exec(entry)?.[1];
    if (command && !/^(?:Hidden\s*=\s*true|X-GNOME-Autostart-enabled\s*=\s*false)/im.test(entry)) entries.push({ kind: "desktop autostart", name: basename(file), path: rel(home, file), command });
  }
  const preloaded = (read(at("etc/ld.so.preload")) ?? "").split(/[\s:]+/).filter(Boolean);
  return [
    ...out,
    ...entryFindings(entries, ctx, fp),
    ...units("systemd user unit", [join(configHome, "systemd/user"), at("etc/systemd/user"), join(dataHome, "systemd/user"), at("usr/lib/systemd/user")], (f) => within(f, realPath(home)) || ours(f), ctx, fp),
    ...units("systemd system unit", ["etc/systemd/system", "usr/local/lib/systemd/system", "usr/lib/systemd/system", "lib/systemd/system"].map(at), ours, ctx, fp),
    ...preloaded.map((p) => preload("/etc/ld.so.preload", p, "/etc/ld.so.preload", ctx, fp)),
  ];
}

// --- macOS ---

const quote = (word: string) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", "'\\''")}'`);

/** The entry of a launchd property list, undefined when it is disabled or runs nothing. */
export function launchdEntry(plist: unknown, path: string, kind: string): Entry | undefined {
  const job = asObject(plist);
  const args = (Array.isArray(job.ProgramArguments) ? job.ProgramArguments : []).map(String);
  const command = typeof job.Program === "string" ? [job.Program, ...args.slice(1)] : args;
  if (job.Disabled === true || command.length === 0) return undefined;
  return { kind, name: typeof job.Label === "string" ? job.Label : basename(path), path, command: command.map(quote).join(" ") };
}

function macos(home: string, env: Env, root: string, ctx: Context, fp: Fingerprinter): Finding[] {
  const dirs: [string, string][] = [
    [join(home, "Library/LaunchAgents"), "launchd agent"],
    [join(root, "Library/LaunchAgents"), "launchd agent of every account"],
    [join(root, "Library/LaunchDaemons"), "launchd daemon (root)"],
  ];
  return dirs.flatMap(([dir, kind]) =>
    (list(dir) ?? []).filter((e) => e.name.endsWith(".plist")).flatMap((e) => {
      const path = rel(home, join(dir, e.name));
      const plist = readPlist(join(dir, e.name), env);
      if (plist === undefined) return finding("UNREAD", "low", `${kind} ${e.name} starts by itself but cannot be read by this account. sudo plutil -p ${quote(join(dir, e.name))} shows what it runs.`, path, e.name);
      const entry = launchdEntry(plist, path, kind);
      const variables = Object.entries(asObject(asObject(plist).EnvironmentVariables)).map(([k, v]) => `${k}="${v}"`).join("\n");
      return [...(entry ? entryFindings([entry], ctx, fp) : []), ...preloads(variables, path, ctx, fp)];
    }),
  );
}

// --- Shared by Linux and macOS ---

const PROFILES = [".profile", ".bash_profile", ".bash_login", ".bashrc", ".bash_aliases", ".bash_logout", ".zshenv", ".zprofile", ".zshrc", ".zlogin", ".xprofile", ".xsessionrc", ".xinitrc", ".pam_environment"];
const SYSTEM_PROFILES = ["profile", "bash.bashrc", "bashrc", "zshenv", "zprofile", "zshrc", "zsh/zshenv", "zsh/zprofile", "zsh/zshrc", "zsh/zlogin", "environment"];

function unix(home: string, env: Env, root: string, ctx: Context, fp: Fingerprinter): Finding[] {
  const configHome = xdgDir(env, "XDG_CONFIG_HOME", join(home, ".config"));
  const inside = (dir: string) => (list(dir) ?? []).map((e) => join(dir, e.name));
  const profiles = [
    ...PROFILES.map((p) => join(p.startsWith(".z") ? env.ZDOTDIR || home : home, p)),
    join(configHome, "fish/config.fish"),
    ...inside(join(configHome, "fish/conf.d")),
    ...inside(join(configHome, "environment.d")),
    ...SYSTEM_PROFILES.map((p) => join(root, "etc", p)),
    ...inside(join(root, "etc/profile.d")),
    ...inside(join(root, "etc/environment.d")),
  ];
  const out = profiles.flatMap((file) => {
    const text = read(file) ?? "";
    return [...profileFindings(text, rel(home, file), fp), ...preloads(text, rel(home, file), ctx, fp)];
  });
  out.push(...entryFindings([...gitConfigEntries(home, configHome), ...pythonHookEntries(home)], ctx, fp));
  for (const name of Object.keys(env).filter((k) => new RegExp(`^(?:${PRELOAD_VAR})$`).test(k))) if (env[name]) out.push(preload(name, env[name], undefined, ctx, fp));

  const cron = run("crontab", ["-l"], { ...env, LC_ALL: "C" });
  if (cron?.code === 0) {
    out.push(...entryFindings(parseCrontab(cron.out, false).map((j) => ({ kind: "user crontab", name: "crontab", path: "crontab", command: j.command })), ctx, fp), ...preloads(cron.out, "crontab", ctx, fp));
  } else if (cron && !/no crontab for/i.test(cron.err)) out.push(finding("UNREAD", "low", "user crontab not checked: crontab -l failed. Run it to see why.", undefined, "crontab"));
  return out;
}

// --- Windows ---

/** What the script prints; null where a part failed (unknown state). */
export interface WinStatus {
  run: { key: string; name: string; command: string }[] | null;
  startup: { path: string; command: string }[] | null;
  tasks: { path: string; user: string; command: string }[] | null;
  profiles: { path: string; text: string }[] | null;
  lost?: Record<string, number> | null;
}

/** Read-only: registry values (Run, RunOnce, Policies Run, UserInitMprLogonScript, Command Processor AutoRun), shortcuts opened without being saved, enabled scheduled tasks this account may see, PowerShell profiles. */
export const WIN_SCRIPT = `$o = [ordered]@{ run = $null; startup = $null; tasks = $null; profiles = $null; lost = [ordered]@{} }
function miss($k) { $o.lost[$k] = 1 + [int]$o.lost[$k] }
try {
  $items = @(foreach ($k in 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion') {
    foreach ($n in 'Run', 'RunOnce') { try { $i = Get-Item "$k\\$n" -ErrorAction Stop; if ($i) { foreach ($v in $i.GetValueNames()) { if ($v) { try { [ordered]@{ key = "$k\\$n"; name = $v; command = [string]$i.GetValue($v, '', 'DoNotExpandEnvironmentNames') } } catch { miss 'run'; [ordered]@{ key = "$k\\$n"; name = $v; command = '' } } } } } } catch [System.Management.Automation.ItemNotFoundException] {} catch { miss 'run' } }
  })
  foreach ($k in 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run', 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run') {
    try { $i = Get-Item $k -ErrorAction Stop; if ($i) { foreach ($v in $i.GetValueNames()) { if ($v) { try { $items += [ordered]@{ key = $k; name = $v; command = [string]$i.GetValue($v, '', 'DoNotExpandEnvironmentNames') } } catch { miss 'run'; $items += [ordered]@{ key = $k; name = $v; command = '' } } } } } } catch [System.Management.Automation.ItemNotFoundException] {} catch { miss 'run' }
  }
  foreach ($pair in @(@('HKCU:\\Environment', 'UserInitMprLogonScript'), @('HKCU:\\Software\\Microsoft\\Command Processor', 'AutoRun'), @('HKLM:\\SOFTWARE\\Microsoft\\Command Processor', 'AutoRun'))) {
    try { $i = Get-Item $pair[0] -ErrorAction Stop; if ($i) { $val = [string]$i.GetValue($pair[1], '', 'DoNotExpandEnvironmentNames'); if ($val) { $items += [ordered]@{ key = $pair[0]; name = $pair[1]; command = $val } } } } catch [System.Management.Automation.ItemNotFoundException] {} catch { miss 'run' }
  }
  $o.run = $items
} catch {}
try { $w = New-Object -ComObject WScript.Shell; $o.startup = @(foreach ($d in [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')) { try { if ($d -and (Test-Path -LiteralPath $d)) { Get-ChildItem -LiteralPath $d -File -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { try { $c = $_.FullName; if ($_.Extension -eq '.lnk') { try { $l = $w.CreateShortcut($_.FullName); $c = ('"' + $l.TargetPath + '" ' + $l.Arguments).Trim() } catch { miss 'startup' } }; [ordered]@{ path = $_.FullName; command = $c } } catch { miss 'startup' } } } } catch { miss 'startup' } }) } catch {}
try { $o.tasks = @(Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.Triggers } | ForEach-Object { try { $t = $_; $c = @($t.Actions | ForEach-Object { try { if ($_.Execute) { ($_.Execute + ' ' + $_.Arguments).Trim() } elseif ($_.ClassId) { 'COM ' + $_.ClassId } } catch { miss 'task-actions' } }) -join '; '; [ordered]@{ path = [string]$t.TaskPath + [string]$t.TaskName; user = [string]$t.Principal.UserId; command = $c } } catch { miss 'tasks' } }) } catch {}
try {
  $paths = @($PROFILE.AllUsersAllHosts, $PROFILE.AllUsersCurrentHost, $PROFILE.CurrentUserAllHosts, $PROFILE.CurrentUserCurrentHost, ([Environment]::GetFolderPath('MyDocuments') + '\\PowerShell\\Microsoft.PowerShell_profile.ps1'), ([Environment]::GetFolderPath('MyDocuments') + '\\PowerShell\\profile.ps1')) | Where-Object { $_ } | Select-Object -Unique
  $o.profiles = @(foreach ($p in $paths) { try { if (Test-Path -LiteralPath $p -PathType Leaf) { [ordered]@{ path = $p; text = [IO.File]::ReadAllText($p) } } } catch { miss 'profiles' } })
} catch {}
$o | ConvertTo-Json -Depth 4 -Compress`;

export function windowsFindings(status: WinStatus, ctx: Context): Finding[] {
  const entries: Entry[] = [
    ...(listOf<NonNullable<WinStatus["run"]>[number]>(status.run) ?? []).map((r) => ({ kind: "Run key", name: r.name || "(default)", path: r.key, command: r.command })),
    ...(listOf<NonNullable<WinStatus["startup"]>[number]>(status.startup) ?? []).map((s) => ({ kind: "startup folder", name: s.path.split("\\").at(-1)!, path: s.path, command: s.command })),
  ].filter((e) => e.command !== "");
  const tasks = (listOf<NonNullable<WinStatus["tasks"]>[number]>(status.tasks) ?? [])
    .filter((t) => t.command !== "")
    .map((t) => ({ kind: `scheduled task, as ${t.user || "a group"}`, name: t.path, path: t.path, command: t.command }));
  // Windows brings about two hundred tasks of its own there: only a suspicious one is worth a look.
  entries.push(...tasks.filter((t) => !/^\\Microsoft\\/i.test(t.path) || suspicious(t.command, ctx)));
  const unread = (["run", "startup", "tasks", "profiles"] as const).filter((k) => status[k] === null);
  return [
    ...entryFindings(entries, ctx),
    ...(listOf<NonNullable<WinStatus["profiles"]>[number]>(status.profiles) ?? []).flatMap((p) => profileFindings(p.text, p.path)),
    ...(unread.length > 0 ? [finding("UNREAD", "low", `not reported by Windows to this account: ${unread.join(", ")}. Look at Task Manager > Startup apps and Task Scheduler.`, undefined, unread.join(", "))] : []),
    ...lostCounts(status.lost).map(([area, count]) => finding("UNREAD", "low", `not fully reported by Windows: ${area} (${count} item(s) could not be read). Look at Task Manager > Startup apps and Task Scheduler.`, undefined, `lost:${area}`)),
  ];
}

export function check(target: string, params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform, root = "/"): Outcome {
  if (!Array.isArray(params.approved) || !params.approved.every((a) => typeof a === "string")) throw new Error("approved: list of finding ids expected");
  let found: Finding[];
  if (platform === "win32") {
    const raw = powershell(WIN_SCRIPT, env);
    if (raw === undefined) return { skip: NO_POWERSHELL };
    found = windowsFindings(asObject(raw) as unknown as WinStatus, { platform, home: target });
  } else if (platform === "linux" || platform === "darwin") {
    const fp = fingerprinter();
    const ctx: Context = { platform, home: target, who: me(platform, root) };
    found = [...(platform === "linux" ? linux : macos)(target, env, root, ctx, fp), ...unix(target, env, root, ctx, fp)];
  } else return { skip: "neither Linux, macOS nor Windows: nothing to check on this system" };
  const approved = new Set(params.approved);
  return found.filter((f) => !approved.has(f.id ?? "") || f.id!.endsWith(` ${UNVERIFIED}`));
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

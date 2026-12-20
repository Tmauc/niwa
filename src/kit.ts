// Shared by the kata scripts: findings with clean texts, commands looked up on the PATH they are
// given (tests pass fake ones), read-only git, and the entry point printing the result.
import { accessSync, constants, type Dirent, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, delimiter, dirname, isAbsolute, join, relative, sep } from "node:path";
import type { Scope } from "./catalog";
import { clean } from "./redact";
import type { Finding, Severity } from "./run";

export type Env = Record<string, string | undefined>;
export type Json = Record<string, unknown>;
export type Outcome = Finding[] | { skip: string };

/** A finding, its texts cleaned here so that ids are computed on what the report shows (the runner cleans again). */
export const finding = (rule: string, severity: Severity, message: string, path?: string, id?: string, line?: number): Finding => ({
  rule,
  severity,
  message: clean(message),
  ...(path !== undefined ? { path: clean(path, 300) } : {}),
  ...(id !== undefined ? { id: clean(id, 200) } : {}),
  ...(line ? { line } : {}),
});

/** A path relative to base when inside it (`.ssh/id_ed25519`, with / on every OS), absolute otherwise. */
export function rel(base: string, file: string): string {
  const r = relative(base, file);
  return r === ".." || r.startsWith(`..${sep}`) || isAbsolute(r) ? file : r.split(sep).join("/");
}

/**
 * A variable of env. Windows names are case-insensitive and the search path is usually `Path`:
 * process.env hides that, but a copy of it (`{ ...process.env }`, a filtered one) does not, so on
 * Windows the name is looked up whatever its case (the exact name first).
 */
export function envVar(env: Env, name: string, platform: NodeJS.Platform = process.platform): string | undefined {
  if (env[name] !== undefined || platform !== "win32") return env[name];
  const upper = name.toUpperCase();
  const key = Object.keys(env).find((k) => k.toUpperCase() === upper);
  return key === undefined ? undefined : env[key];
}

/** Absolute path of a command on env.PATH (then the extra folders), undefined when absent: an absent tool is a skip, never an error. */
export const which = (name: string, env: Env, extra: string[] = []) =>
  Bun.which(name, { PATH: [envVar(env, "PATH") ?? "", ...extra].filter(Boolean).join(delimiter) }) ?? undefined;

/** Runs a command found by `which`, never through a shell; undefined when it is absent. `code` is null when killed (timeout). */
export function run(name: string, args: string[], env: Env, { extra = [], timeout = 20_000, cwd }: { extra?: string[]; timeout?: number; cwd?: string } = {}): { code: number | null; out: string } | undefined {
  const bin = which(name, env, extra);
  if (!bin) return undefined;
  const proc = Bun.spawnSync([bin, ...args], { env: env as Record<string, string>, stdout: "pipe", stderr: "pipe", timeout, cwd });
  return { code: proc.signalCode ? null : proc.exitCode, out: proc.stdout.toString() };
}

/**
 * A repository is hostile: its config and files choose programs git would run. Every git call goes
 * through here, with what could run something set to nothing:
 * - no inherited GIT_* variable (GIT_DIR, GIT_EXTERNAL_DIFF, GIT_SSH_COMMAND, GIT_CONFIG_PARAMETERS…);
 * - no pager, no optional lock (nothing is written), no fsmonitor, no hook, no external diff, no
 *   signature check (log.showSignature would run gpg.program), no transport at all (no network):
 *   GIT_ALLOW_PROTOCOL empty wins over any protocol.<scheme>.allow of the repository config, and
 *   GIT_NO_LAZY_FETCH stops a promisor remote from being fetched for a missing object;
 * - only commands that never read the working tree through filters (clean, smudge, process of
 *   .gitattributes): niwa never calls git status, diff or add; see changedFiles.
 * A ref or a path taken from the repository goes after --end-of-options (or --), never where an option is read.
 */
/**
 * A hooks folder that cannot exist. Git for Windows does not translate /dev/null in a hooks path: it
 * would look for hooks in \dev\null of the current drive, a folder any account may create. NUL is a
 * reserved device name, never a folder, on every Windows drive.
 */
export const NO_HOOKS = (platform: NodeJS.Platform = process.platform) => (platform === "win32" ? "NUL" : "/dev/null");

const GIT_SAFE = [
  "--no-pager",
  "--no-optional-locks",
  ...["core.fsmonitor=false", `core.hooksPath=${NO_HOOKS()}`, "core.pager=cat", "diff.external=", "log.showSignature=false", "core.sshCommand=false", "protocol.allow=never", "credential.helper="].flatMap((c) => ["-c", c]),
];

/** env without any inherited GIT_* variable, git never prompting, never fetching, no transport allowed. */
const gitEnv = (env: Env): Env => ({
  // GIT_* in any case: Windows variable names are case-insensitive (git_dir is GIT_DIR there).
  ...Object.fromEntries(Object.entries(env).filter(([k]) => !k.toUpperCase().startsWith("GIT_"))),
  GIT_TERMINAL_PROMPT: "0",
  GIT_NO_LAZY_FETCH: "1",
  GIT_ALLOW_PROTOCOL: "",
});

/**
 * git in read-only, hardened mode (see GIT_SAFE). Output without trailing whitespace. A failure,
 * timeout included, throws unless its exit code is in `allowed` (git config: 1 when the key is unset).
 */
export function git(repo: string, args: string[], env: Env, allowed: number[] = [0]): { code: number; out: string } {
  const r = run("git", [...GIT_SAFE, "-C", repo, ...args], gitEnv(env));
  if (!r) throw new Error("git not found");
  if (r.code === null || !allowed.includes(r.code)) throw new Error(`git ${args[0]} failed${r.code === null ? " (timed out)" : ` (exit ${r.code})`}: ${repo}`);
  return { code: r.code, out: r.out.trimEnd() };
}

/**
 * Tracked files changed in the working tree, and untracked ones (not ignored), without git status: a
 * file whose size or modification time differ from the index is hashed without filters (hash-object
 * --no-filters) and compared with its blob. A file under a filter (Git LFS, eol conversion) touched
 * since its checkout then counts as changed, and so does one niwa may not read (its size or time differ).
 */
export function changedFiles(repo: string, env: Env): string[] {
  const index = git(repo, ["ls-files", "-z", "-s", "--debug"], env).out;
  // Racy entry: changed in the second the index was written, its stat still matches: hashed too.
  const indexFile = git(repo, ["rev-parse", "--path-format=absolute", "--git-path", "index"], env).out;
  const written = Math.floor((lstat(indexFile)?.mtimeMs ?? Infinity) / 1000);
  const ENTRY = /(\d{6}) ([0-9a-f]+) \d\t([^\0]*)\0 {2}ctime: [^\n]*\n {2}mtime: (\d+):\d+\n[^\n]*\n[^\n]*\n {2}size: (\d+)[^\n]*\n?/g;
  const out: string[] = [];
  const suspects = new Map<string, string>();
  for (const [, mode, oid, path, mtime, size] of index.matchAll(ENTRY)) {
    if (mode === "160000") continue; // a submodule: its own repository
    const st = lstat(join(repo, path!));
    if (!st) continue; // deleted: nothing left to date
    if (Math.floor(st.mtimeMs / 1000) === Number(mtime) && st.size === Number(size) && Number(mtime) < written) continue;
    if (mode === "120000" || !st.isFile() || !readable(join(repo, path!))) out.push(path!);
    else suspects.set(path!, oid!);
  }
  const paths = [...suspects.keys()];
  for (let i = 0; i < paths.length; i += 200) {
    const chunk = paths.slice(i, i + 200);
    const hashes = git(repo, ["hash-object", "--no-filters", "--", ...chunk], env).out.split("\n");
    chunk.forEach((p, k) => hashes[k] !== suspects.get(p) && out.push(p));
  }
  const untracked = git(repo, ["ls-files", "-z", "--others", "--exclude-standard"], env).out.split("\0").filter(Boolean);
  return [...out, ...untracked];
}

/** lstat, undefined when the path cannot be read (missing, broken link, no permission). */
export function lstat(path: string) {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}

const readable = (path: string) => {
  try {
    accessSync(path, constants.R_OK);
    return true;
  } catch {
    return false;
  }
};

/** The entries of a folder, undefined when it cannot be listed (missing, a file, no permission, a link loop). */
export function list(dir: string): Dirent[] | undefined {
  try {
    return readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return undefined;
  }
}

/** Larger files are not read: no instruction or config file is that big, and memory stays bounded. */
const MAX_READ = 16 * 1024 * 1024;

/**
 * A file's text, undefined when it is not a regular file (a FIFO would block, a device never ends; a
 * link is followed to its target), is too large or cannot be read: a kata reads what it can, never more.
 */
export function read(file: string): string | undefined {
  try {
    const st = statSync(file);
    return st.isFile() && st.size <= MAX_READ ? readFileSync(file, "utf8") : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The JSON object of a file, undefined when missing; an invalid one is an error (never a silent pass).
 * An empty file (only whitespace) is an empty object: agents create their config files empty
 * (Antigravity's mcp_config.json) and read them as no setting. A UTF-8 byte order mark, written by
 * Windows editors, is not part of the text.
 */
export function readJson(file: string, base: string): Json | undefined {
  const raw = read(file);
  if (raw === undefined) return undefined;
  const text = raw.replace(/^\uFEFF/, "");
  if (text.trim() === "") return {};
  try {
    return asObject(JSON.parse(text));
  } catch {
    throw new Error(`${rel(base, file)}: invalid JSON`);
  }
}

export const asObject = (value: unknown): Json => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {});

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage", "target"]);

/**
 * Files under dir whose name is in `names`, sorted; heavy folders (node_modules, .git, builds) not
 * entered. Symbolic links are followed only with `follow` (a skills folder of the user often links
 * to a dotfiles copy), each real folder once (no loop); never in a repository, whose link may lead anywhere.
 */
export function filesNamed(dir: string, names: string[], follow = false, out: string[] = [], seen = new Set<string>()): string[] {
  if (follow) {
    const real = realpath(dir);
    if (!real || seen.has(real)) return out;
    seen.add(real);
  }
  for (const e of list(dir) ?? []) {
    const full = join(dir, e.name);
    let isDir = e.isDirectory();
    let isFile = e.isFile();
    if (follow && e.isSymbolicLink()) {
      try {
        const st = statSync(full);
        [isDir, isFile] = [st.isDirectory(), st.isFile()];
      } catch {
        continue; // broken link or loop
      }
    }
    if (isDir && !SKIP_DIRS.has(e.name)) filesNamed(full, names, follow, out, seen);
    else if (isFile && names.includes(e.name)) out.push(full);
  }
  return out;
}

const realpath = (p: string) => {
  try {
    return realpathSync(p);
  } catch {
    return undefined;
  }
};

/**
 * The real path of the nearest existing ancestor (links resolved: /var is /private/var on macOS), then
 * the rest as written: a missing folder under a link is compared where it would be. A path with a
 * `.` or `..` segment is returned as written, never normalized lexically (Bun's realpathSync turns
 * /nonexistent/.. into /): it then matches no real path (the config refuses such segments anyway).
 */
export function realPath(p: string): string {
  if (p.split(/[\\/]/).some((s) => s === "." || s === "..")) return p;
  const real = realpath(p);
  if (real !== undefined) return real;
  const parent = dirname(p);
  if (parent === p) return p;
  const base = realPath(parent);
  return base.endsWith(sep) ? base + basename(p) : base + sep + basename(p);
}

/** Whether `dir` is `folder` or inside it, compared as written (real paths from realPath): no `..` resolved. */
export const within = (dir: string, folder: string) => dir === folder || dir.startsWith(folder.endsWith(sep) ? folder : folder + sep);

/** Whether a real path is one of the excluded folders (real paths) or under one. */
export const excluded = (dir: string, exclude: string[]) => exclude.some((e) => within(dir, e));

/** The part a kata of both scopes checks, from NIWA_SCOPE (set by the runner); machine by default. */
export const scopeOf = (env: Env): Scope => (env.NIWA_SCOPE === "repo" ? "repo" : "machine");

/** Entry point of a check script: prints its findings or skip as JSON; a thrown error exits 1 (a niwa error). */
export function main(check: () => Outcome): void {
  try {
    console.log(JSON.stringify(check()));
  } catch (error) {
    console.error((error as Error).message);
    process.exit(1);
  }
}

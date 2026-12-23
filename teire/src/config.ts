// Caller config: strictly validated, read only. teire never creates or edits it, and never reads it from a repository, lot, receipt or worker.
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, posix, win32 } from "node:path";
import { envValue, findOnPath, launcherCandidates, resolveLauncher, type Env } from "./process";

export { envValue, findOnPath, launcherCandidates, resolveLauncher };

export type Lang = "en" | "fr";

export interface Config {
  /** The only GitHub account (user or organization) teire reads from or pushes to. */
  owner: string;
  /** Optional absolute path (or ~/...) to the niwa launcher; defaults to `niwa` on PATH. */
  niwa?: string;
  /** Optional absolute path (or ~/...) to the ido launcher; defaults to `ido` on PATH. */
  ido?: string;
  /**
   * Optional argv array for `teire ship` that prints the approval events as JSON.
   * `{item}` in any element is replaced with the numeric item id; otherwise the id is appended.
   */
  approvalCommand?: string[];
  /** Optional author of the commits teire makes, "Name <email>": hosts such as Vercel refuse one that GitHub ties to no account. */
  commitAuthor?: { name: string; email: string };
  /** Language of reader-facing texts (daily summary and PR descriptions); defaults to "en". */
  lang: Lang;
}

export class ConfigError extends Error {}

const ALLOWED_KEYS = ["owner", "niwa", "ido", "approvalCommand", "commitAuthor", "lang"] as const;
const GITHUB_OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
const LANGUAGES: readonly Lang[] = ["en", "fr"];

const typeName = (v: unknown) => (Array.isArray(v) ? "array" : v === null ? "null" : typeof v);
const isObject = (v: unknown): v is Record<string, unknown> => typeName(v) === "object";

export function isValidOwner(value: string): boolean {
  return value.length >= 1 && value.length <= 39 && GITHUB_OWNER.test(value);
}

/** Validates a GitHub repository name: allows `.github`, refuses `.`, `..`, leading `-` and trailing `.git`. */
export function isValidRepo(value: string): boolean {
  return /^[A-Za-z0-9._-]{1,100}$/.test(value) && value !== "." && value !== ".." && !value.startsWith("-") && !value.endsWith(".git");
}

/** Validates a GitHub user or organization login: pure ASCII, no URLs, slashes, whitespace or look-alike characters. */
export function validateOwner(value: unknown, where = "owner"): string {
  if (typeof value !== "string" || value.trim() === "") throw new ConfigError(`${where}: non-empty GitHub owner expected`);
  if (value !== value.trim()) throw new ConfigError(`${where}: leading or trailing whitespace refused`);
  if (!isValidOwner(value)) throw new ConfigError(`${where}: invalid GitHub account name ${JSON.stringify(value)} (expected 1-39 ASCII alphanumeric characters or single internal hyphens)`);
  return value;
}

function homeDir(env: Env, platform: NodeJS.Platform): string {
  return envValue(env, "HOME", platform)
    || (platform === "win32" ? envValue(env, "USERPROFILE", platform) : undefined)
    || homedir();
}

/**
 * Resolves the caller config path: `TEIRE_CONFIG`, else `$XDG_CONFIG_HOME/teire/config.json` (~/.config by default).
 * A relative `TEIRE_CONFIG` is resolved against `TEIRE_CWD` (set by the launcher), else `process.cwd()`.
 */
export function configPath(env: Env = process.env, platform: NodeJS.Platform = process.platform): { path: string; explicit: boolean } {
  const p = platform === "win32" ? win32 : posix;
  const explicitCfg = envValue(env, "TEIRE_CONFIG", platform);
  if (explicitCfg !== undefined) {
    if (explicitCfg.trim() === "") throw new ConfigError("TEIRE_CONFIG: empty path");
    return { path: p.resolve(envValue(env, "TEIRE_CWD", platform) || process.cwd(), explicitCfg), explicit: true };
  }
  const base = envValue(env, "XDG_CONFIG_HOME", platform) || p.join(homeDir(env, platform), ".config");
  return { path: p.join(base, "teire", "config.json"), explicit: false };
}

function parseExecutablePath(value: unknown, where: string, env: Env, platform: NodeJS.Platform): string {
  const p = platform === "win32" ? win32 : posix;
  if (typeof value !== "string" || value.trim() === "") throw new ConfigError(`${where}: non-blank path expected`);
  if (value.includes("\0")) throw new ConfigError(`${where}: null byte refused`);
  // Refused before any normalization: join would turn ~/nope/.. into ~.
  if (value.split(/[\\/]/).some(s => s === "." || s === "..")) throw new ConfigError(`${where}: segment . or .. refused: ${value}`);
  const home = homeDir(env, platform);
  const expanded = value === "~"
    ? home
    : value.startsWith("~/") || (platform === "win32" && value.startsWith("~\\"))
      ? p.join(home, value.slice(2))
      : value;
  if (!p.isAbsolute(expanded) || (platform === "win32" && p.parse(expanded).root.length === 1)) throw new ConfigError(`${where}: absolute path or path starting with ~/ expected: ${value}`);
  return expanded;
}

/** Strictly validates a parsed config object: unknown keys, missing owner and bad types throw ConfigError. */
export function parseConfig(raw: unknown, env: Env = process.env, platform: NodeJS.Platform = process.platform): Config {
  const fail = (where: string, what: string): never => {
    throw new ConfigError(`${where}: ${what}`);
  };
  if (!isObject(raw)) return fail("config", "JSON object expected");
  for (const k of Object.keys(raw)) {
    if (!(ALLOWED_KEYS as readonly string[]).includes(k)) {
      fail(k, `unknown key (expected: ${ALLOWED_KEYS.join(", ")})`);
    }
  }
  if (!Object.hasOwn(raw, "owner")) fail("owner", "required key missing");
  const owner = validateOwner(raw.owner, "owner");

  let lang: Lang = "en";
  if (raw.lang !== undefined) {
    if (typeof raw.lang !== "string" || !(LANGUAGES as readonly string[]).includes(raw.lang)) {
      fail("lang", 'expected "en" or "fr"');
    }
    lang = raw.lang as Lang;
  }

  const config: Config = { owner, lang };
  if (raw.niwa !== undefined) config.niwa = parseExecutablePath(raw.niwa, "niwa", env, platform);
  if (raw.ido !== undefined) config.ido = parseExecutablePath(raw.ido, "ido", env, platform);
  if (raw.approvalCommand !== undefined) {
    const cmd = raw.approvalCommand;
    if (!Array.isArray(cmd) || cmd.length === 0) {
      fail("approvalCommand", "non-empty array of command arguments expected");
    }
    config.approvalCommand = (cmd as unknown[]).map((arg, i): string => {
      if (typeof arg !== "string" || arg.trim() === "" || arg.includes("\0")) {
        return fail(`approvalCommand[${i}]`, "non-blank argument string expected");
      }
      return arg;
    });
  }
  if (raw.commitAuthor !== undefined) {
    const m = typeof raw.commitAuthor === "string" ? /^([^<>\x00-\x1f\x7f]{1,100}) <([^<>\s@]{1,64}@[^<>\s@]{1,190})>$/.exec(raw.commitAuthor) : null;
    if (!m || m[1] !== m[1]!.trim()) return fail("commitAuthor", '"Name <email>" expected');
    config.commitAuthor = { name: m[1]!, email: m[2]! };
  }
  return config;
}

/** Git options that sign teire's commits: the author of the config, else teire itself. */
export const commitIdentity = (config: Config | null | undefined, what: string): string[] =>
  ["-c", `user.name=${config?.commitAuthor?.name ?? `teire ${what}`}`, "-c", `user.email=${config?.commitAuthor?.email ?? "teire@localhost"}`];

function readConfigFile(path: string, env: Env): Config {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
  } catch (error) {
    throw new ConfigError(`config ${path}: unreadable JSON (${(error as Error).message})`);
  }
  try {
    return parseConfig(raw, env);
  } catch (error) {
    throw new ConfigError(`config ${path}: ${(error as Error).message}`);
  }
}

/** Loads the caller config; throws ConfigError if missing or invalid. */
export function loadConfig(env: Env = process.env): { config: Config; file: string } {
  const { path } = configPath(env);
  if (!existsSync(path)) {
    throw new ConfigError(`config not found: ${path} (create it with at least {"owner": "<github-account>"})`);
  }
  return { config: readConfigFile(path, env), file: path };
}

/** Loads the caller config when present; returns null only when the default config path does not exist. */
export function loadOptionalConfig(env: Env = process.env): { config: Config | null; file: string | null } {
  const { path, explicit } = configPath(env);
  if (!existsSync(path)) {
    if (explicit) throw new ConfigError(`config not found: ${path}`);
    return { config: null, file: null };
  }
  return { config: readConfigFile(path, env), file: path };
}

/** The launcher of niwa or ido: the one of the config, else the one on PATH, else the one of this repository. */
export function resolveTool(
  name: "niwa" | "ido",
  configured: string | undefined,
  env: Env = process.env,
  platform: NodeJS.Platform = process.platform,
  exists?: (p: string) => boolean,
): string {
  if (configured) return resolveLauncher(configured, platform, exists);
  const found = findOnPath(name, env, platform, exists);
  return found ?? resolveLauncher(join(import.meta.dir, "..", "..", name, name), platform, exists);
}

// User config: optional, minimal, strictly validated. Read only: niwa never creates or edits it.
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { type Kata, findKata } from "./catalog";
import type { CheckResult, Finding } from "./run";

export interface Ignore {
  kata: string;
  /** Target identity (github.com/acme/app, machine:x): the ignore applies to that target only. */
  identity?: string;
  rule?: string;
  path?: string;
  /** Exactly the finding's id. Not enough for a finding that has a fingerprint: see matches. */
  id?: string;
  /** Exactly the finding's fingerprint: that content (that secret) and no other. */
  fingerprint?: string;
  reason: string;
  /** Last day (YYYY-MM-DD, inclusive) the ignore applies. */
  until?: string;
}

export interface Config {
  /** Absolute folders where repositories (and their agent settings) are looked for. */
  roots: string[];
  /** Absolute folders left out under the roots: no repository found, no agent settings read there. */
  exclude: string[];
  /** Per kata (upper-case id): enabled, and parameter overrides. */
  kata: Record<string, { enabled: boolean; params: Record<string, unknown> }>;
  ignore: Ignore[];
  /** Folder of niwa's state (history of saved runs); default $XDG_STATE_HOME/niwa. Absolute. */
  stateDir?: string;
  /** Saved runs kept (the oldest are deleted); default 30. */
  keepRuns?: number;
}

export class ConfigError extends Error {}

export const EMPTY_CONFIG: Config = { roots: [], exclude: [], kata: {}, ignore: [] };

/**
 * --config, else NIWA_CONFIG, else $XDG_CONFIG_HOME/niwa/config.json (~/.config by default). A
 * relative path is resolved against the folder niwa was called from (NIWA_CWD, set by the launcher).
 */
export function configPath(flag: string | undefined, env = process.env): { path: string; explicit: boolean } {
  if (flag !== undefined && flag.trim() === "") throw new ConfigError("--config: empty path");
  const given = flag ?? env.NIWA_CONFIG;
  if (given) return { path: resolve(env.NIWA_CWD || process.cwd(), given), explicit: true };
  return { path: join(env.XDG_CONFIG_HOME || join(homedir(), ".config"), "niwa", "config.json"), explicit: false };
}

const typeName = (v: unknown) => (Array.isArray(v) ? "array" : v === null ? "null" : typeof v);
const isObject = (v: unknown): v is Record<string, unknown> => typeName(v) === "object";

/**
 * Same JSON shape as the default: arrays by their first element, objects as maps by their first
 * value. A text must not be blank; a number must be a non-negative integer when the default is one.
 */
function sameShape(value: unknown, sample: unknown): boolean {
  if (typeName(value) !== typeName(sample)) return false;
  if (typeof value === "string") return value.trim() !== "";
  if (typeof value === "number") return !(Number.isInteger(sample) && (sample as number) >= 0) || (Number.isInteger(value) && value >= 0);
  if (Array.isArray(sample)) return sample.length === 0 || (value as unknown[]).every((v) => sameShape(v, sample[0]));
  if (isObject(sample)) {
    const first = Object.values(sample)[0];
    return first === undefined || Object.entries(value as object).every(([k, v]) => k.trim() !== "" && sameShape(v, first));
  }
  return true;
}

function validDate(s: string): boolean {
  const d = new Date(`${s}T00:00:00Z`);
  return /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(d.getTime()) && d.toISOString().startsWith(s);
}

/** Validates a parsed config against the catalog: unknown key or wrong type throws ConfigError. */
export function parseConfig(raw: unknown, catalog: Kata[]): Config {
  const fail = (where: string, what: string): never => {
    throw new ConfigError(`${where}: ${what}`);
  };
  const onlyKeys = (obj: Record<string, unknown>, allowed: string[], where: string) => {
    for (const k of Object.keys(obj)) if (!allowed.includes(k)) fail(where ? `${where}.${k}` : k, `unknown key (expected: ${allowed.join(", ")})`);
  };
  const kataId = (id: unknown, where: string) =>
    (typeof id === "string" && findKata(catalog, id)?.id) || fail(where, `unknown kata: ${JSON.stringify(id)}`);
  const text = (v: unknown, where: string) => (typeof v === "string" && v.trim() !== "" ? v : fail(where, "non-blank text expected"));

  if (!isObject(raw)) return fail("config", "JSON object expected");
  onlyKeys(raw, ["roots", "exclude", "kata", "ignore", "stateDir", "keepRuns"], "");
  const config: Config = { roots: [], exclude: [], kata: {}, ignore: [] };
  const folder = (v: unknown, where: string) => {
    const dir = text(v, where);
    // Refused before any normalization: join would turn ~/nope/.. into ~, a whole home excluded.
    if (dir.split(/[\\/]/).some((s) => s === "." || s === "..")) fail(where, `segment . or .. refused: ${dir}`);
    const expanded = dir === "~" ? homedir() : dir.startsWith("~/") ? join(homedir(), dir.slice(2)) : dir;
    return isAbsolute(expanded) ? expanded : fail(where, `absolute path or path starting with ~/ expected: ${dir}`);
  };

  for (const key of ["roots", "exclude"] as const) {
    if (raw[key] === undefined) continue;
    if (!Array.isArray(raw[key])) fail(key, "list of folders expected");
    config[key] = (raw[key] as unknown[]).map((r, i) => folder(r, `${key}[${i}]`));
  }
  if (raw.stateDir !== undefined) config.stateDir = folder(raw.stateDir, "stateDir");
  if (raw.keepRuns !== undefined) {
    if (!Number.isInteger(raw.keepRuns) || (raw.keepRuns as number) < 1) fail("keepRuns", "integer greater than or equal to 1 expected");
    config.keepRuns = raw.keepRuns as number;
  }

  if (raw.kata !== undefined) {
    if (!isObject(raw.kata)) fail("kata", "object expected ({ \"K001\": { ... } })");
    for (const [key, value] of Object.entries(raw.kata as object)) {
      const id = kataId(key, `kata.${key}`);
      const defaults = findKata(catalog, id)!.params;
      if (!isObject(value)) fail(`kata.${key}`, "object expected");
      const { enabled = true, ...params } = value as Record<string, unknown>;
      if (typeof enabled !== "boolean") fail(`kata.${key}.enabled`, "true or false expected");
      for (const [name, v] of Object.entries(params)) {
        const where = `kata.${key}.${name}`;
        if (!Object.hasOwn(defaults, name)) fail(where, `unknown parameter (parameters of ${id}: ${Object.keys(defaults).join(", ") || "none"})`);
        if (!sameShape(v, defaults[name])) fail(where, `same type as the default value (${JSON.stringify(defaults[name])}), without empty text or negative number`);
      }
      config.kata[id] = { enabled: enabled as boolean, params };
    }
  }

  if (raw.ignore !== undefined) {
    if (!Array.isArray(raw.ignore)) fail("ignore", "list expected");
    config.ignore = (raw.ignore as unknown[]).map((entry, i) => {
      const where = `ignore[${i}]`;
      if (!isObject(entry)) fail(where, "object expected");
      const e = entry as Record<string, unknown>;
      onlyKeys(e, ["kata", "identity", "rule", "path", "id", "fingerprint", "reason", "until"], where);
      const ignore: Ignore = { kata: kataId(e.kata, `${where}.kata`), reason: text(e.reason, `${where}.reason`) };
      if (e.identity !== undefined) ignore.identity = text(e.identity, `${where}.identity`);
      if (e.rule !== undefined) ignore.rule = text(e.rule, `${where}.rule`);
      if (e.path !== undefined) {
        // A precise file or folder: "/", "." or "~" would hide every finding.
        const path = slashes(text(e.path, `${where}.path`)).replace(/^(\.\/)+/, "").replace(/\/+$/, "");
        if (["", ".", "~"].includes(path)) fail(`${where}.path`, `precise path expected (file or folder), not ${JSON.stringify(e.path)}`);
        ignore.path = path;
      }
      if (e.id !== undefined) ignore.id = text(e.id, `${where}.id`);
      if (e.fingerprint !== undefined) ignore.fingerprint = text(e.fingerprint, `${where}.fingerprint`);
      if (e.until !== undefined) {
        if (typeof e.until !== "string" || !validDate(e.until)) fail(`${where}.until`, "date expected as YYYY-MM-DD");
        ignore.until = e.until as string;
      }
      return ignore;
    });
  }
  return config;
}

/** The config at `path`; none (EMPTY_CONFIG, file null) when the default path does not exist. */
export function loadConfig(path: string, explicit: boolean, catalog: Kata[]): { config: Config; file: string | null } {
  if (!existsSync(path)) {
    if (explicit) throw new ConfigError(`config not found: ${path}`);
    return { config: EMPTY_CONFIG, file: null };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new ConfigError(`config ${path}: unreadable JSON (${(error as Error).message})`);
  }
  try {
    return { config: parseConfig(raw, catalog), file: path };
  } catch (error) {
    throw new ConfigError(`config ${path}: ${(error as Error).message}`);
  }
}

/** Local date as YYYY-MM-DD. */
export function today(d = new Date()): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

/** Paths compared with / whatever the OS. */
const slashes = (p: string) => p.replaceAll("\\", "/");

/**
 * An id names one exact finding, but every gitleaks match of a rule in a file has the same id: when the
 * finding has a fingerprint, an ignore by id must also give it, else it would cover the next secret too.
 */
const matches = (i: Ignore, f: Finding, identity: string | null) => {
  const path = slashes(f.path ?? "");
  // K003, K008, K012 and K014 stop computing fingerprints after their budget, but an id still says nothing of a secret nor of a script.
  const needsFingerprint = f.fingerprint !== undefined || (i.kata === "K003" && f.rule === "SECRET") || (i.kata === "K012" && f.rule.startsWith("REPO-")) || f.rule === "TASK-FOLDER-OPEN" || f.rule === "DEVCONTAINER-INIT" || (i.kata === "K008" && (f.id ?? "").endsWith(" unverified"));
  return (
    (i.identity === undefined || i.identity === identity) &&
    (i.rule === undefined || i.rule === f.rule) &&
    (i.path === undefined || path === i.path || path.startsWith(`${i.path}/`)) &&
    (i.id === undefined || i.id === f.id) &&
    (i.fingerprint === undefined ? i.id === undefined || !needsFingerprint : i.fingerprint === f.fingerprint)
  );
};

/**
 * Moves the findings an active ignore covers to `ignored`; an expired ignore (until < day)
 * no longer applies and is listed in `expiredIgnores` of the targets where it would still hide a
 * finding (not of every repository found: one ignore, one mention where it matters).
 */
export function applyIgnores(result: CheckResult, ignores: Ignore[], day = today()): CheckResult {
  const own = ignores.filter((i) => i.kata === result.kata);
  const active = own.filter((i) => !i.until || i.until >= day);
  const expired = own.filter((i) => i.until && i.until < day && result.findings.some((f) => matches(i, f, result.identity)));
  const findings: CheckResult["findings"] = [];
  const ignored: NonNullable<CheckResult["ignored"]> = [];
  for (const f of result.findings) {
    const by = active.find((i) => matches(i, f, result.identity));
    if (by) ignored.push({ ...f, reason: by.reason });
    else findings.push(f);
  }
  const status = result.status === "findings" && findings.length === 0 ? "ok" : result.status;
  return { ...result, status, findings, ...(ignored.length ? { ignored } : {}), ...(expired.length ? { expiredIgnores: expired } : {}) };
}

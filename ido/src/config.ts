// User config: optional, strictly validated, read only.
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { type Env, configPath } from "./files";
import { OWNER } from "./sources";
import { isObject } from "./types";

export interface Config {
  /** Absolute folders: repositories, or folders holding some. */
  paths: string[];
  /** GitHub users or organisations. */
  github: string[];
  /** Package names never sent anywhere, `*` for any text: "@acme/*". */
  private: string[];
}

/** Wrong command line or config: exit code 2. */
export class UsageError extends Error {}

export const owner = (value: string) => {
  if (!OWNER.test(value)) throw new UsageError(`invalid GitHub owner: ${JSON.stringify(value)}`);
  return value;
};

export function loadConfig(file: string | undefined, env: Env): Config {
  const path = file ?? configPath(env);
  const config: Config = { paths: [], github: [], private: [] };
  if (file === undefined && !existsSync(path)) return config;
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    throw new UsageError(`config ${path}: ${error instanceof SyntaxError ? "invalid JSON" : "cannot be read"}`);
  }
  if (!isObject(raw)) throw new UsageError(`config ${path}: object expected`);
  for (const [key, value] of Object.entries(raw)) {
    if (!Object.hasOwn(config, key)) throw new UsageError(`config: unknown key ${JSON.stringify(key)} (expected: ${Object.keys(config).join(", ")})`);
    if (!Array.isArray(value) || !value.every((v): v is string => typeof v === "string" && v.trim() !== "")) throw new UsageError(`config: ${key}: list of non-blank texts expected`);
    config[key as keyof Config] = value;
  }
  config.github.forEach(owner);
  config.paths = config.paths.map((p) => {
    const full = p === "~" || p.startsWith("~/") ? join(env.HOME || homedir(), p.slice(1)) : p;
    if (!isAbsolute(full)) throw new UsageError(`config: paths: absolute path or path starting with ~/ expected: ${JSON.stringify(p)}`);
    return full;
  });
  return config;
}

/** Linear-time wildcard match (* matches any sequence, case-insensitive) without regex backtracking. */
function wildcardMatch(pattern: string, text: string): boolean {
  const p = pattern.toLowerCase();
  const s = text.toLowerCase();
  let pi = 0;
  let si = 0;
  let star = -1;
  let match = 0;
  while (si < s.length) {
    if (pi < p.length && p[pi] === s[si]) {
      pi++;
      si++;
    } else if (pi < p.length && p[pi] === "*") {
      star = pi++;
      match = si;
    } else if (star >= 0) {
      pi = star + 1;
      si = ++match;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === "*") pi++;
  return pi === p.length;
}

/** Whether a name matches one of the patterns, whatever its case. */
export function matcher(patterns: string[]): (name: string) => boolean {
  return (name) => patterns.some((p) => wildcardMatch(p, name));
}

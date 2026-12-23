// What every lockfile parser receives and returns.
import type { Ecosystem } from "../types";
import type { UserRegistries } from "../user-registries";

export interface Locked {
  name: string;
  version: string;
  /** Resolved from a registry that is not the public one: never looked up. */
  private?: boolean;
}

export interface Parsed {
  ecosystem: Ecosystem;
  packages: Locked[];
  /** Packages declared by the project itself; undefined when the lockfile and its neighbours do not say. */
  direct?: Locked[];
  /** Dependencies no source can speak about (git, tarball URL, local file outside workspace), as `name (kind)`. */
  unchecked?: string[];
  /** What was read but not understood: each becomes an error of the facts, the rest is kept. */
  problems?: string[];
}

/** Formats an unchecked dependency without ever including a URL or token. */
export const uncheckedEntry = (name: string, kind: "git" | "tarball" | "file"): string => `${name.replace(/https?:\/\/\S+/gi, "").replace(/[?#].*$/, "").trim() || "(unnamed)"} (${kind})`;

export interface Lockfile {
  text: string;
  /** Repository-relative path of the lockfile, with `/`. */
  path?: string;
  /** Scope/registry declarations parsed from the user's own config files (never tokens). */
  userRegistries?: UserRegistries;
  /** A file of the repository, from the lockfile's folder ("package.json") or from the root ("/.npmrc"); undefined when absent. */
  read: (path: string) => Promise<string | undefined>;
  /** Files of the repository below the lockfile's folder, relative to it. */
  below: string[];
}

export type Parser = (file: Lockfile) => Promise<Parsed> | Parsed;

export const SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** The host of an http(s) URL without credentials; undefined for anything else (a path, a variable, git+ssh, user:pass@). */
export function hostOf(url: string): string | undefined {
  try {
    const u = new URL(url);
    if (u.protocol !== "https:" && u.protocol !== "http:") return undefined;
    if (u.username !== "" || u.password !== "") return undefined;
    return u.host.toLowerCase();
  } catch {
    return undefined;
  }
}

/** Rejects duplicate keys inside any JSON/JSONC object (JSON.parse silently keeps the last). */
export function assertNoDuplicateJsonKeys(text: string, jsonc = false): void {
  const stack: ({ kind: "obj"; keys: Set<string>; expectKey: boolean } | { kind: "arr" })[] = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch <= " ") continue;
    if (jsonc && ch === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i + 2);
      if (nl < 0) break;
      i = nl;
      continue;
    }
    if (jsonc && ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) throw new Error("unterminated comment");
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') {
        if (text[j] === "\\") j++;
        j++;
      }
      if (j >= text.length) throw new Error("unterminated string");
      const top = stack.at(-1);
      if (top?.kind === "obj" && top.expectKey) {
        const raw = text.slice(i, j + 1);
        const key = raw.includes("\\") ? String(JSON.parse(raw)) : raw.slice(1, -1);
        if (top.keys.has(key)) throw new Error(`duplicate key: ${key.slice(0, 80)}`);
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    } else if (ch === "{") {
      stack.push({ kind: "obj", keys: new Set(), expectKey: true });
    } else if (ch === "[") {
      stack.push({ kind: "arr" });
    } else if (ch === "}" || ch === "]") {
      stack.pop();
    } else if (ch === ",") {
      const top = stack.at(-1);
      if (top?.kind === "obj") top.expectKey = true;
    }
  }
}

/** Rejects duplicate keys inside YAML block mappings (Bun.YAML.parse silently keeps the last). */
function assertNoDuplicateYamlKeys(text: string): void {
  const stack: { indent: number; keys: Set<string> }[] = [];
  let scalarIndent = -1;
  for (const line of text.split("\n")) {
    if (line.trim() === "" || /^\s*#/.test(line)) continue;
    const indent = line.length - line.trimStart().length;
    if (scalarIndent >= 0) {
      if (indent > scalarIndent) continue;
      scalarIndent = -1;
    }
    const trimmed = line.trim();
    if (indent === 0 && (trimmed === "---" || trimmed === "...")) {
      stack.length = 0;
      continue;
    }
    if (trimmed.startsWith("- ") || trimmed === "-") {
      while (stack.length > 0 && stack.at(-1)!.indent > indent) stack.pop();
      continue;
    }
    const m = /^("(?:[^"\\]|\\.)*"|'[^']*'|.+?):(?:\s(.*))?$/.exec(trimmed);
    if (!m) continue;
    while (stack.length > 0 && stack.at(-1)!.indent > indent) stack.pop();
    let frame = stack.at(-1);
    if (!frame || frame.indent < indent) {
      frame = { indent, keys: new Set() };
      stack.push(frame);
    }
    let key = m[1]!;
    if (key.startsWith('"')) {
      try {
        key = String(JSON.parse(key));
      } catch {
        // leave raw
      }
    } else if (key.startsWith("'") && key.endsWith("'")) {
      key = key.slice(1, -1).replace(/''/g, "'");
    }
    if (frame.keys.has(key)) throw new Error(`duplicate key: ${key.slice(0, 80)}`);
    frame.keys.add(key);
    const rest = (m[2] ?? "").trim();
    if (/^[|>][+-]?\d*$/.test(rest)) scalarIndent = indent;
  }
}

/** `name@rest`, the @ of a scope skipped. */
export function splitAt(s: string): [name: string, rest: string] | undefined {
  const at = s.indexOf("@", 1);
  return at < 0 ? undefined : [s.slice(0, at), s.slice(at + 1)];
}

/**
 * YAML of a lockfile. Yarn and pnpm write a key above 1024 characters as `? key` then `: value`,
 * which Bun 1.3.10 refuses after a first entry: rewritten as a plain key, which it reads at any length.
 */
export function parseYaml(text: string): unknown {
  const normalized = text.replace(/\r\n/g, "\n").replace(/^( *)\? (.+)\n\1:(?: (.*))?$/gm, (_, indent: string, key: string, value?: string) => `${indent}${key}:${value ? `\n${indent}  ${value}` : ""}`);
  assertNoDuplicateYamlKeys(normalized);
  return Bun.YAML.parse(normalized);
}

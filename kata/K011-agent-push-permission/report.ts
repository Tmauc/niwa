// Shared reporting, file reading, project-folder discovery and text helpers for K011.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { type Json, asObject, excluded, rel as kitRel, realPath } from "../../src/kit";
import { clean } from "../../src/redact";
import type { Finding, Severity } from "../../src/run";

export type Loaded = { file: string; text: string; json: Json };

/** A rule quoted in a message: masked while raw, then cut (never serialized first: an escaped quote would hide a secret). */
export const quote = (raw: string) => `"${clean(raw, 120)}"`;
export const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : []);
export const lineAt = (text: string, index: number) => (index < 0 ? undefined : text.slice(0, index).split("\n").length);
export const lineOf = (text: string, needle: string, from = 0) => lineAt(text, text.indexOf(needle, Math.max(from, 0)));
export const nonNull = <T>(v: T | null): v is T => v !== null;

/**
 * Index of the last character of the string literal opening at i: "…", '…', or Starlark's
 * triple-quoted """…""" and '''…''' (several lines). -1 when unclosed; a one-line string stops at a newline.
 */
export function stringEnd(text: string, i: number): number {
  const q = text[i]!;
  const triple = text.startsWith(q.repeat(3), i);
  for (let j = i + (triple ? 3 : 1); j < text.length; j++) {
    if (text[j] === "\\") j++;
    else if (triple ? text.startsWith(q.repeat(3), j) : text[j] === q) return triple ? j + 2 : j;
    else if (!triple && text[j] === "\n") return -1;
  }
  return -1;
}

/** Index just past the bracket closing the one at `open`, quotes respected; -1 when unclosed. */
export function closing(text: string, open: number): number {
  const pairs: Record<string, string> = { "(": ")", "[": "]" };
  const stack: string[] = [];
  for (let i = open; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'") {
      i = stringEnd(text, i);
      if (i === -1) return -1;
    } else if (pairs[c]) stack.push(pairs[c]);
    else if (c === stack[stack.length - 1]) {
      stack.pop();
      if (stack.length === 0) return i + 1;
    }
  }
  return -1;
}

export class Report {
  readonly findings: Finding[] = [];
  /** Rules already reported, raw: the same rule written twice is one finding. */
  private readonly seen = new Set<string>();
  constructor(readonly home: string) {}

  /** Relative to the home folder when inside it (with / on every OS, as kit.ts rel), absolute otherwise (a root elsewhere). */
  rel = (file: string) => kitRel(this.home, file);

  add(rule: string, file: string, line: number | undefined, severity: Severity, id: string, message: string): void {
    const path = clean(this.rel(file), 300);
    // Two rules equal once masked stay two findings: the runner numbers equal keys.
    if (this.seen.has(`${rule}|${path}|${id}`)) return;
    this.seen.add(`${rule}|${path}|${id}`);
    this.findings.push({ rule, path, ...(line ? { line } : {}), severity, id: clean(id, 200), message: clean(message) });
  }

  /**
   * A missing file, a broken link, a link loop or a special file (FIFO, device) is nothing to read; one
   * the permissions forbid is reported (UNREADABLE: its rules are not checked) and the kata goes on.
   * Never quotes the content.
   */
  read(file: string): string | undefined {
    try {
      if (!statSync(file).isFile()) return undefined;
      return readFileSync(file, "utf8");
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === "EACCES" || code === "EPERM") {
        this.add("UNREADABLE", file, undefined, "medium", "",
          `${this.rel(file)} is unreadable (permissions): its rules are not checked. Make it readable by its owner (chmod u+r), then run niwa again.`);
      }
      return undefined;
    }
  }

  json(file: string): { text: string; json: Json } | undefined {
    // A byte order mark (Windows editors) is not text; an empty file is no setting (see readJson in kit.ts).
    const text = this.read(file)?.replace(/^\uFEFF/, "");
    if (text === undefined) return undefined;
    if (text.trim() === "") return { text, json: {} };
    try {
      return { text, json: asObject(JSON.parse(text)) };
    } catch {
      throw new Error(`${this.rel(file)}: invalid JSON`);
    }
  }
}

const AGENT_DIRS = [".claude", ".codex"];
const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage", "target", ...AGENT_DIRS]);

/**
 * Project .claude and .codex folders under root (a repo, or a subfolder an agent is started from),
 * none under an excluded folder (real paths; realRoot follows root, no other link being entered).
 */
export function agentDirs(root: string, realRoot: string, exclude: string[], out: string[] = [], top = true): string[] {
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    if (top) throw new Error(`missing or unreadable root: ${root}`);
    return out; // a subfolder we may not list holds no config we could read either
  }
  for (const entry of entries) {
    const full = join(root, entry.name);
    const realFull = join(realRoot, entry.name);
    if (excluded(realFull, exclude)) continue;
    // A symlinked .claude is followed; other symlinked folders are not (no loop).
    const isDir = entry.isDirectory() || (entry.isSymbolicLink() && AGENT_DIRS.includes(entry.name) && existsSync(full) && statSync(full).isDirectory());
    if (!isDir) continue;
    // A linked .claude is excluded by the link's place or by its target.
    if (entry.isSymbolicLink() && excluded(realPath(full), exclude)) continue;
    if (AGENT_DIRS.includes(entry.name)) out.push(full);
    else if (!SKIP_DIRS.has(entry.name)) agentDirs(full, realFull, exclude, out, false);
  }
  return out;
}

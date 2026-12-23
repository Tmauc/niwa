// Decision log: one JSON line per refusal, hidden version and exception used, each line holding the
// hash of the previous one. Appended by several mon processes, hence the lock.
import { Database } from "bun:sqlite";
import { createHash } from "node:crypto";
import { appendFileSync, chmodSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, rmSync, statSync, truncateSync } from "node:fs";
import { join } from "node:path";
import { stateDir } from "./policy";

export interface Decision {
  action: "refuse" | "hide" | "exception" | "observe";
  ecosystem: string;
  name: string;
  versions: string[];
  rule: string;
  detail: string;
}

const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, "[REDACTED_PRIVATE_KEY]"],
  [/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GH_TOKEN]"],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_GH_TOKEN]"],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]"],
  [/\bAIza[0-9A-Za-z_-]{30,}\b/g, "[REDACTED_GOOGLE_KEY]"],
  [/\bnpm_[A-Za-z0-9]{20,}\b/g, "[REDACTED_NPM_TOKEN]"],
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, "$1 [REDACTED]"],
  [/(:\/\/[^/\s:@]+:)[^/\s@]+(@)/g, "$1[REDACTED]$2"],
  [/\b(password|passwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token)\s*([=:])\s*("[^"]*"|'[^']*'|[^\s"'&;|]+)/gi, "$1$2[REDACTED]"],
];

/** Masks common tokens, private keys, URL credentials and key=value secrets before logging. */
export function redactSecrets(text: string): string {
  let out = text;
  for (const [pattern, replacement] of SECRET_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

export interface Entry extends Decision {
  seq: number;
  at: string;
  prev: string;
  hash: string;
}

const CURRENT = "decisions.jsonl";
const ROTATED = /^decisions\.(\d{12})\.jsonl$/;
export const GENESIS = "0".repeat(64);
const MAX_LINE = 64 * 1024;

const hashOf = (body: Omit<Entry, "hash">) => createHash("sha256").update(JSON.stringify(body)).digest("hex");

function parseEntry(line: string): Entry | null {
  try {
    const entry = JSON.parse(line) as Entry;
    return Number.isInteger(entry.seq) && /^[0-9a-f]{64}$/.test(entry.hash) ? entry : null;
  } catch {
    return null;
  }
}

/** The last complete line of a file, read from its end. */
function lastLine(path: string): string | undefined {
  const fd = openSync(path, "r");
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;
    const limit = Math.min(size, 16 * 1024 * 1024);
    let length = Math.min(limit, MAX_LINE + 1);
    while (true) {
      const buffer = Buffer.alloc(length);
      const start = size - length;
      readSync(fd, buffer, 0, length, start);
      if (buffer.at(-1) !== 10) throw new Error(`${path}: last line incomplete. Run mon log verify`);
      const text = buffer.toString("utf8").trimEnd();
      const nl = text.lastIndexOf("\n");
      if (nl >= 0 || start === 0 || length >= limit) return text.slice(nl + 1) || undefined;
      length = Math.min(limit, length * 2);
    }
  } finally {
    closeSync(fd);
  }
}

/** Files of the log, oldest first. */
const files = (dir: string) => [
  ...readdirSync(dir)
    .filter((f) => ROTATED.test(f))
    .sort(),
  ...(existsSync(join(dir, CURRENT)) ? [CURRENT] : []),
];

/** `maxBytes` before a rotation, `keep` rotated files. Throws when the line cannot be written. */
export function openLog(dir = stateDir(), { maxBytes = 5 * 1024 * 1024, keep = 10, busyMs = 5000 } = {}): (d: Decision) => Entry {
  if (!Number.isSafeInteger(keep) || keep < 0) throw new RangeError("keep: non-negative integer expected");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, CURRENT);
  // An SQLite write transaction is only used as a lock: the OS frees it if the process dies.
  const lock = new Database(join(dir, "decisions.lock"), { create: true });
  chmodSync(join(dir, "decisions.lock"), 0o600);
  // Short random waits: SQLite's own grow to 100 ms, and on Windows a third of 50 hooks at once never got their turn.
  lock.run("PRAGMA busy_timeout = 0");
  const take = () => {
    const deadline = performance.now() + busyMs;
    for (;;) {
      try {
        return lock.run("BEGIN IMMEDIATE");
      } catch (error) {
        const code = (error as { code?: string }).code;
        const remaining = deadline - performance.now();
        if ((code !== "SQLITE_BUSY" && code !== "SQLITE_BUSY_RECOVERY") || !(remaining > 0)) throw error;
        Bun.sleepSync(Math.min(Math.round(2 + Math.random() * 13), Math.ceil(remaining)));
      }
    }
  };
  return (decision) => {
    take();
    try {
      // An append that ran out of space just after rotation leaves an empty current file.
      const currentSize = statSync(path, { throwIfNoEntry: false })?.size;
      const newest = files(dir).at(currentSize === 0 ? -2 : -1);
      const line = newest && lastLine(join(dir, newest));
      const last = line ? parseEntry(line) : undefined;
      // Never a new chain by itself: that would hide the damage.
      if (last === null) throw new Error(`${join(dir, newest!)}: last line damaged. Look at it with mon log verify, then move the file elsewhere`);
      // The oldest versions go first when a list is too long for a line.
      const kept: string[] = [];
      let used = 0;
      for (const v of decision.versions.slice(-200).reverse()) {
        const size = Buffer.byteLength(JSON.stringify(v)) + 1;
        if (kept.length > 0 && used + size > MAX_LINE - 8192) break;
        kept.push(v);
        used += size;
      }
      const body = { seq: (last?.seq ?? 0) + 1, at: new Date().toISOString(), ...decision, versions: kept.reverse(), detail: redactSecrets(decision.detail).slice(0, 2000), prev: last?.hash ?? GENESIS };
      const entry: Entry = { ...body, hash: hashOf(body) };
      const rotate = currentSize && currentSize >= maxBytes;
      if (rotate) {
        const first = JSON.parse(readFileSync(path, "utf8").split("\n", 1)[0]!) as Entry;
        renameSync(path, join(dir, `decisions.${String(first.seq).padStart(12, "0")}.jsonl`));
      }
      const before = statSync(path, { throwIfNoEntry: false })?.size;
      try {
        appendFileSync(path, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
      } catch (error) {
        // A full disk takes a part of the line: left there, it would stop the log for good, even with room again.
        if (existsSync(path)) truncateSync(path, before ?? 0);
        throw error;
      }
      // With keep=0 the previous head still has to survive a failed first append.
      if (rotate || !currentSize) {
        for (const old of files(dir).slice(0, -(keep + 1))) rmSync(join(dir, old));
      }
      return entry;
    } finally {
      lock.run("ROLLBACK");
    }
  };
}

/** The last decisions, newest last, for a person: pnpm, bun and uv show a 403 without its reason. */
export function recent(dir = stateDir(), count = 20): string[] {
  const path = join(dir, CURRENT);
  if (!existsSync(path)) return [];
  const lines = readFileSync(path, "utf8").trimEnd().split("\n").slice(-count);
  return lines.map((line) => {
    const e = parseEntry(line);
    if (!e) return "(line damaged: run mon log verify)";
    const versions = [e.versions].flat();
    const shown = versions.length > 3 ? `${versions.slice(-3).join(", ")} and ${versions.length - 3} more` : versions.join(", ");
    return `${e.at}  ${e.action}  ${e.ecosystem} ${e.name} ${shown}  ${e.rule}: ${e.detail}`.replace(/[^\x20-\x7e]/g, "?");
  });
}

export interface Verification {
  ok: boolean;
  lines: number;
  /** First and last lines found; the head is what to keep elsewhere. */
  first?: number;
  head?: { seq: number; hash: string };
  problems: string[];
}

/** Checks every line and link; with `known` (a head noted earlier), that it is still in the chain. */
export function verifyLog(dir = stateDir(), known?: { seq: number; hash: string }): Verification {
  const problems: string[] = [];
  let previous: Entry | undefined;
  let first: number | undefined;
  let lines = 0;
  let seen = false;
  for (const file of existsSync(dir) ? files(dir) : []) {
    const content = readFileSync(join(dir, file), "utf8");
    if (content !== "" && !content.endsWith("\n")) problems.push(`${file}: last line incomplete`);
    for (const [i, line] of content.split("\n").entries()) {
      if (line === "") continue;
      lines++;
      const where = `${file}:${i + 1}`;
      let entry: Entry;
      try {
        entry = JSON.parse(line) as Entry;
      } catch {
        problems.push(`${where}: not JSON`);
        continue;
      }
      if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
        problems.push(`${where}: object expected`);
        continue;
      }
      const { hash, ...body } = entry;
      if (hashOf(body) !== hash || JSON.stringify(entry) !== line) problems.push(`${where}: line edited (its hash does not match)`);
      if (previous ? entry.prev !== previous.hash || entry.seq !== previous.seq + 1 : entry.seq === 1 && entry.prev !== GENESIS)
        problems.push(`${where}: chain broken (line ${previous?.seq ?? 0} then ${entry.seq}): lines removed, added or edited before it`);
      if (known && entry.seq === known.seq && hash === known.hash) seen = true;
      first ??= entry.seq;
      previous = entry;
    }
  }
  if (known && first !== undefined && known.seq < first) problems.push(`the head given (${known.seq}) is older than the oldest line kept (${first}): rotated out, or removed`);
  else if (known && !seen) problems.push(`the head given (${known.seq}:${known.hash}) is not in this log: it was cut or rewritten since`);
  return { ok: problems.length === 0, lines, first, ...(previous ? { head: { seq: previous.seq, hash: previous.hash } } : {}), problems };
}

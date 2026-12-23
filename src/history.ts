// History of saved runs (niwa check --save) and what changed between two of them (niwa diff, niwa report).
// Deterministic: no network, no language model. A saved run is hostile data: read by one loader that
// refuses links and special files, bounds the size, validates every field and rebuilds a clean object.
import { closeSync, constants, fchmodSync, fstatSync, linkSync, lstatSync, mkdirSync, openSync, readdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Scope } from "./catalog";
import type { Ignore } from "./config";
import { UID, noLink, readOwn, stateHome } from "./kit";
import { clean } from "./redact";
import { type CheckResult, type Finding, SEVERITIES, type Severity, type Status, bySeverity, moreFiles, plural, together } from "./run";

export const DEFAULT_KEEP = 30;
const SCHEMA = 1;
/** A run id: its UTC date, file-name safe (2026-12-10T09-00-00-000Z), plus -2, -3… for runs of the same millisecond. */
const RUN_ID = /^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z(?:-\d{1,6})?$/;
/** A real run is under 1 MB for hundreds of repositories. */
const MAX_RUN_BYTES = 32 * 1024 * 1024;
const WINDOWS = process.platform === "win32";

export interface Run {
  schema: 1;
  /** The file name, without .json. */
  id: string;
  /** ISO date (UTC) of the run. */
  date: string;
  results: CheckResult[];
}

/** A history problem: code 2 when there is nothing to read (no run, unknown run), 3 when a saved run is unreadable. */
export class HistoryError extends Error {
  constructor(
    message: string,
    readonly code: 2 | 3,
  ) {
    super(message);
  }
}

/** <stateDir>/runs, stateDir defaulting to $XDG_STATE_HOME/niwa (~/.local/state/niwa). */
export function runsDir(stateDir: string | undefined, env = process.env): string {
  return join(stateDir ?? join(stateHome(env), "niwa"), "runs");
}

/** A folder of niwa's state (stateDir, runs): a real folder of the user, never a link. */
function ownDir(path: string): void {
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new HistoryError(`${path}: folder expected (a symbolic link is refused)`, 3);
  if (UID !== undefined && st.uid !== UID) throw new HistoryError(`${path} is not owned by the user: refused`, 3);
}

/** Creates a state folder 0700 (opened without following a link, checked, then chmod), or checks the existing one (left as is). */
function makeDir(path: string): void {
  try {
    mkdirSync(path, { mode: 0o700 });
  } catch (error) {
    if ((error as { code?: string }).code !== "EEXIST") throw error;
    return ownDir(path);
  }
  noLink(path);
  const fd = openSync(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    const st = fstatSync(fd);
    if (!st.isDirectory() || (UID !== undefined && st.uid !== UID)) throw new HistoryError(`${path}: folder created then replaced, refused`, 3);
    // Windows has no mode bits (fchmod fails with EPERM): a folder under the user's profile is
    // already private to that user through the ACLs it inherits.
    if (!WINDOWS) fchmodSync(fd, 0o700);
  } finally {
    closeSync(fd);
  }
}

/** Saved run ids, oldest first (…Z, …Z-2, …Z-10); only regular files; none when the folder does not exist. */
export function listRuns(dir: string): string[] {
  try {
    lstatSync(dir);
  } catch {
    return [];
  }
  ownDir(dirname(dir));
  ownDir(dir);
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isFile() && e.name.endsWith(".json") && RUN_ID.test(e.name.slice(0, -5)))
      .map((e) => e.name.slice(0, -5))
      .sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
  } catch (error) {
    throw new HistoryError(`history unreadable (${dir}): ${clean((error as Error).message, 200)}`, 3);
  }
}

/** Not the expected shape: the run is unreadable. */
class Malformed extends Error {}
type Obj = Record<string, unknown>;
const bad = (what: string): never => {
  throw new Malformed(what);
};
/** An object with only the expected keys: an unknown one (__proto__ included) is a deviation. */
const obj = (v: unknown, what: string, keys: string[]): Obj => {
  if (typeof v !== "object" || v === null || Array.isArray(v)) bad(what);
  const unknown = Object.keys(v as Obj).find((k) => !keys.includes(k));
  return unknown === undefined ? (v as Obj) : bad(`${what}: unknown key ${clean(unknown, 40)}`);
};
const list = (v: unknown, what: string): unknown[] => (Array.isArray(v) ? v : bad(what));
/** A text, masked and cleaned (idempotent on what the runner already cleaned), at most `max` characters. */
const text = (v: unknown, what: string, max = 500): string => (typeof v === "string" ? clean(v, max) : bad(what));
const nullable = (v: unknown, what: string, max: number) => (v === null ? null : text(v, what, max));
const oneOf = <T extends string>(v: unknown, values: readonly T[], what: string): T => (values.includes(v as T) ? (v as T) : bad(what));
const matching = (v: unknown, re: RegExp, what: string): string => (typeof v === "string" && re.test(v) ? v : bad(what));
/** An optional field: absent stays absent. */
const opt = <T>(o: Obj, k: string, read: (v: unknown, what: string) => T) => (o[k] === undefined ? {} : { [k]: read(o[k], k) });

const KATA = /^[A-Z][A-Z0-9]{1,15}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const STATUSES: Status[] = ["ok", "findings", "skipped", "error"];
const SCOPES: Scope[] = ["machine", "repo"];

const FINDING = ["rule", "message", "path", "line", "severity", "id", "fingerprint", "key"];
const finding = (v: unknown, keys = FINDING) => {
  const f = obj(v, "finding", keys);
  return {
    rule: text(f.rule, "rule", 100),
    message: text(f.message, "message", 1000),
    ...opt(f, "path", (x, w) => text(x, w, 400)),
    ...opt(f, "line", (x, w) => (Number.isSafeInteger(x) && (x as number) >= 0 ? (x as number) : bad(w))),
    ...opt(f, "severity", (x, w) => oneOf<Severity>(x, SEVERITIES, w)),
    ...opt(f, "id", (x, w) => text(x, w, 300)),
    ...opt(f, "fingerprint", (x, w) => text(x, w, 100)),
    key: text(f.key, "key", 2000),
  } as Finding & { key: string };
};

const ignore = (v: unknown): Ignore => {
  const i = obj(v, "ignore", ["kata", "identity", "rule", "path", "id", "fingerprint", "reason", "until"]);
  return {
    kata: matching(i.kata, KATA, "kata"),
    ...opt(i, "identity", (x, w) => text(x, w, 300)),
    ...opt(i, "rule", (x, w) => text(x, w, 100)),
    ...opt(i, "path", (x, w) => text(x, w, 400)),
    ...opt(i, "id", (x, w) => text(x, w, 300)),
    ...opt(i, "fingerprint", (x, w) => text(x, w, 100)),
    reason: text(i.reason, "reason"),
    ...opt(i, "until", (x, w) => matching(x, DAY, w)),
  };
};

const result = (v: unknown): CheckResult => {
  const r = obj(v, "result", ["kata", "target", "identity", "label", "scope", "perimeter", "status", "findings", "covered", "reason", "error", "ignored", "original", "expiredIgnores"]);
  return {
    kata: matching(r.kata, KATA, "kata"),
    target: nullable(r.target, "target", 1000),
    identity: nullable(r.identity, "identity", 300),
    ...opt(r, "label", (x, w) => text(x, w, 200)),
    ...opt(r, "scope", (x, w) => oneOf(x, SCOPES, w)),
    ...opt(r, "perimeter", (x, w) => matching(x, /^[0-9a-f]{16}$/, w)),
    status: oneOf(r.status, STATUSES, "status"),
    findings: list(r.findings, "findings").map((f) => finding(f)),
    ...opt(r, "covered", (x, w) => list(x, w).map((y) => text(y, w, 300))),
    ...opt(r, "reason", (x, w) => text(x, w)),
    ...opt(r, "error", (x, w) => text(x, w)),
    ...opt(r, "ignored", (x, w) => list(x, w).map((y) => ({ ...finding(y, [...FINDING, "reason"]), reason: text((y as Obj).reason, "reason") }))),
    ...opt(r, "original", (x, w) => {
      const o = obj(x, w, ["parent", "count"]);
      return { parent: text(o.parent, w, 200), count: Number.isSafeInteger(o.count) && (o.count as number) > 0 ? (o.count as number) : bad(w) };
    }),
    ...opt(r, "expiredIgnores", (x, w) => list(x, w).map(ignore)),
  };
};

/**
 * The only way into a Run, on save as on load: every field validated, every text cleaned, unknown
 * fields dropped, a fresh object rebuilt. Never recurses into what it does not know.
 */
function toRun(raw: unknown, id: string): Run {
  const r = obj(raw, "run", ["schema", "id", "date", "results"]);
  if (r.schema !== SCHEMA) bad("schema");
  // Older runs stored their id; it is checked, never used (the id is the file name).
  if (r.id !== undefined) matching(r.id, RUN_ID, "id");
  const date = matching(r.date, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, "date");
  if (Number.isNaN(Date.parse(date))) bad("date");
  return { schema: SCHEMA, id, date, results: list(r.results, "results").map(result) };
}

/**
 * Saves a run: state folders checked (never a link), file 0600 written whole to a temporary file then
 * hard-linked to its name, which never replaces an existing run (a run of the same millisecond, by this
 * niwa or another, gets -2, -3…). Only the `keep` newest runs are kept.
 */
export function saveRun(dir: string, results: CheckResult[], keep = DEFAULT_KEEP, now = new Date()): Run {
  const state = dirname(dir);
  mkdirSync(dirname(state), { recursive: true, mode: 0o700 });
  makeDir(state);
  makeDir(dir);
  const base = now.toISOString().replaceAll(":", "-").replace(".", "-");
  const run = toRun({ schema: SCHEMA, date: now.toISOString(), results }, base);
  const { id: _, ...stored } = run; // the id is the file name
  const tmp = join(dir, `.${base}.${process.pid}.tmp`);
  // Bun on Windows refuses numeric O_CREAT flags (ENOENT) and has no O_NOFOLLOW: "wx" is the same
  // exclusive creation, which fails on any existing entry, a link included.
  const fd = openSync(tmp, WINDOWS ? "wx" : constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
  try {
    try {
      writeFileSync(fd, `${JSON.stringify(stored, null, 2)}\n`);
    } finally {
      closeSync(fd);
    }
    for (let n = 1; ; n++) {
      run.id = n === 1 ? base : `${base}-${n}`;
      try {
        linkSync(tmp, join(dir, `${run.id}.json`));
        break;
      } catch (error) {
        if ((error as { code?: string }).code !== "EEXIST") throw error;
      }
    }
  } finally {
    unlinkSync(tmp);
  }
  const ids = listRuns(dir);
  for (const old of ids.slice(0, Math.max(0, ids.length - keep))) rmSync(join(dir, `${old}.json`), { force: true });
  return run;
}

/** A saved run by id (a file name, .json optional). An id that is not a run name is refused: never a path. */
export function loadRun(dir: string, name: string): Run {
  const id = name.replace(/\.json$/, "");
  if (!RUN_ID.test(id)) throw new HistoryError(`unknown run: ${clean(name, 100)} (name expected like 2026-12-10T09-00-00-000Z, see ${dir})`, 2);
  const file = join(dir, `${id}.json`);
  const unreadable = (why: string) => new HistoryError(`run ${id} unreadable (${file}): ${why}; delete it or rerun niwa check --save`, 3);
  let raw: unknown;
  try {
    ownDir(dir);
    raw = JSON.parse(readOwn(file, MAX_RUN_BYTES));
  } catch (error) {
    if (error instanceof HistoryError) throw error;
    if ((error as { code?: string }).code === "ENOENT") throw new HistoryError(`unknown run: ${id} (see ${dir})`, 2);
    throw unreadable(clean((error as Error).message, 200));
  }
  try {
    return toRun(raw, id);
  } catch (error) {
    if (error instanceof Malformed) throw unreadable(`malformed (${error.message})`);
    throw unreadable(clean(String(error), 200));
  }
}

export interface DiffFinding extends Finding {
  key: string;
  kata: string;
  identity: string | null;
  target: string | null;
  scope?: Scope;
  label?: string;
  /** Persisting: date of the oldest consecutive run that had it. */
  since?: string;
  /** Resolved because an ignore of the config now covers it. */
  ignoredReason?: string;
  /** Fleet report (--with): machines reporting this finding (absent without --with). */
  machines?: string[];
}

export interface FleetMachine {
  /** Machine identity (machine:<name>), or null when unreadable / missing. */
  id: string | null;
  /** Display name (machine:<name>, or cleaned source name when unreadable). */
  name: string;
  /** Source path ("local" for this machine's stateDir, or the --with path). */
  source: string;
  /** Latest run id and ISO date, or null when unreadable. */
  run: { id: string; date: string } | null;
  /** Previous run id and ISO date, or null on first run / single run file / unreadable. */
  from: { id: string; date: string } | null;
  /** Whole days since `run.date` (0 when < 24h), null when unreadable. */
  ageDays: number | null;
  /** True when `run.date` is older than 7 days. */
  stale: boolean;
  /** True when unreadable, stale, duplicate, missing machine identity, or has check errors. */
  incomplete: boolean;
  /** Finding counts for this machine. */
  counts: { open: number; new: number; resolved: number; errors: number };
  /** Fleet-level error for this machine (unreadable, stale, duplicate, missing identity), if any. */
  error?: string;
}

type Where = { kata: string; target: string | null; identity: string | null; scope?: Scope; label?: string };

export interface Diff {
  schema: 1;
  /** null: first run, no history to compare with; every finding is then new. */
  from: { id: string; date: string } | null;
  to: { id: string; date: string };
  /** The `to` run has at least one error (incomplete run). */
  incomplete: boolean;
  /** Fleet report (--with): one entry per machine (absent without --with). */
  machines?: FleetMachine[];
  new: DiffFinding[];
  resolved: DiffFinding[];
  persisting: DiffFinding[];
  /** Gone from the findings, but their target (identity and scope) was not checked again with the same parameters: not resolved. */
  notRechecked: DiffFinding[];
  statusChanges: (Where & { from: Status; to: Status; reason?: string; error?: string })[];
  /** Kata whose parameters changed between the two runs (its gone findings are then not rechecked). */
  configChanges: { kata: string }[];
  expiredIgnores: Ignore[];
  errors: (Where & { error: string })[];
}

const context = (r: CheckResult): Where => ({ kata: r.kata, target: r.target, identity: r.identity, ...(r.scope ? { scope: r.scope } : {}), ...(r.label ? { label: r.label } : {}) });
const flat = (run: Run) => new Map(run.results.flatMap((r) => r.findings.map((f): [string, DiffFinding] => [f.key, { ...f, ...context(r) }])));
/** A target checked with given parameters: kata, scope, identity (stable when a repository moves), parameters. */
const checkedKey = (r: CheckResult) => `${r.kata}|${r.scope ?? ""}|${r.identity}|${r.perimeter ?? ""}`;
/** The covered part a finding is in: the longest one, since a part may be inside another (host/group, host/group/app). */
const partOf = (f: Finding, r: CheckResult) => r.covered?.filter((c) => f.path?.startsWith(`${c}/`)).sort((a, b) => b.length - a.length)[0];
const at = (r: CheckResult, place: string | null) => `${r.kata}|${r.scope ?? ""}|${place}`;
export const rank = (f: Finding) => (f.severity ? SEVERITIES.indexOf(f.severity) : 1.5);
/** Most severe first, then by key: the same input always gives the same order. */
export const sorted = (list: DiffFinding[]) => list.sort((a, b) => rank(a) - rank(b) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
/** The status a whole kata had: its worst target. */
const worst = (list: CheckResult[]) => (["error", "findings", "ok", "skipped"] as const).find((s) => list.some((r) => r.status === s))!;

/**
 * Where `r` stood in the previous run: same kata, scope and identity; else, when one side has no
 * identity (an error before it was known), the same folder; else the whole kata (disabled, no repository).
 */
function previousStatus(r: CheckResult, before: CheckResult[]): Status | undefined {
  const own = before.filter((p) => p.kata === r.kata);
  if (r.target === null) return own.some((p) => p.target === null) ? own.find((p) => p.target === null)!.status : own.length > 0 ? worst(own) : undefined;
  const found =
    (r.identity !== null && own.find((p) => p.identity !== null && at(p, p.identity) === at(r, r.identity))) ||
    own.find((p) => (r.identity === null || p.identity === null) && p.target !== null && at(p, p.target) === at(r, r.target)) ||
    own.find((p) => p.target === null);
  return found ? found.status : undefined;
}

/**
 * Compares two runs by finding key. A finding gone from `to` is resolved only when an ignore now
 * covers it or its target (kata, scope, identity) was checked cleanly again with the same parameters,
 * the part of the target it belongs to included (see CheckResult.covered); else it is not rechecked.
 * `older`: the runs before `from`, newest first (lazily loaded), to date the persisting findings.
 */
export function diffRuns(from: Run | null, to: Run, older: Iterable<Run> = []): Diff {
  const before: Map<string, DiffFinding> = from ? flat(from) : new Map();
  const after = flat(to);
  const checkedBefore = new Map((from?.results ?? []).flatMap((r) => r.findings.map((f) => [f.key, r] as const)));
  const rechecked = new Map(
    to.results
      .filter((r) => r.identity !== null && (r.status === "ok" || r.status === "findings" || (r.status === "error" && r.covered !== undefined)))
      .map((r) => [checkedKey(r), r]),
  );
  const nowIgnored = new Map(to.results.flatMap((r) => (r.ignored ?? []).map((f) => [f.key, f.reason] as const)));
  const gone = [...before.values()].filter((f) => !after.has(f.key));
  const isRechecked = (f: DiffFinding) => {
    const old = checkedBefore.get(f.key)!;
    const now = rechecked.get(checkedKey(old));
    if (!now) return false;
    if (!old.covered) {
      if (now.status === "error") return false;
      return now.covered === undefined || partOf(f, now) !== undefined;
    }
    const part = partOf(f, old);
    return part !== undefined && (now.covered?.includes(part) ?? false);
  };
  const isResolved = (f: DiffFinding) => nowIgnored.has(f.key) || isRechecked(f);

  const persisting = [...after.values()].filter((f) => before.has(f.key));
  const since = new Map(persisting.map((f) => [f.key, from!.date]));
  let alive = new Set(since.keys());
  for (const run of alive.size > 0 ? older : []) {
    const keys = flat(run);
    alive = new Set([...alive].filter((k) => keys.has(k)));
    for (const k of alive) since.set(k, run.date);
    if (alive.size === 0) break;
  }

  const perimeters = (run: Run | null, kata: string) => [...new Set((run?.results ?? []).filter((r) => r.kata === kata && r.perimeter).map((r) => r.perimeter))].sort().join();
  const katas = [...new Set(to.results.map((r) => r.kata))].sort();
  return {
    schema: SCHEMA,
    from: from ? { id: from.id, date: from.date } : null,
    to: { id: to.id, date: to.date },
    incomplete: to.results.some((r) => r.status === "error"),
    new: sorted([...after.values()].filter((f) => !before.has(f.key))),
    resolved: sorted(gone.filter(isResolved).map((f) => (nowIgnored.has(f.key) ? { ...f, ignoredReason: nowIgnored.get(f.key)! } : f))),
    persisting: sorted(persisting.map((f) => ({ ...f, since: since.get(f.key)! }))),
    notRechecked: sorted(gone.filter((f) => !isResolved(f))),
    statusChanges: from
      ? to.results.flatMap((r) => {
          const old = previousStatus(r, from.results);
          if (!old || old === r.status) return [];
          return [{ ...context(r), from: old, to: r.status, ...(r.reason ? { reason: r.reason } : {}), ...(r.error ? { error: r.error } : {}) }];
        })
      : [],
    configChanges: katas.filter((k) => perimeters(from, k) && perimeters(to, k) && perimeters(from, k) !== perimeters(to, k)).map((kata) => ({ kata })),
    expiredIgnores: [...new Map(to.results.flatMap((r) => r.expiredIgnores ?? []).map((i) => [JSON.stringify(i), i])).values()],
    errors: to.results.filter((r) => r.status === "error").map((r) => ({ ...context(r), error: r.error ?? "" })),
  };
}

/** Like check: 3 when the latest run is incomplete, else 1 when there are new findings, else 0. */
export const diffExitCode = (d: Diff) => (d.incomplete ? 3 : d.new.length > 0 ? 1 : 0);

/** "2026-12-10 09:00 UTC": the same whatever the machine's time zone. */
const when = (iso: string) => iso.replace("T", " ").replace(/:\d{2}(?:\.\d+)?Z$/, " UTC");
const who = (x: Where) => x.label ?? x.identity ?? x.target ?? "whole kata";
const where = (f: Finding) => `${f.rule}${f.path ? ` ${f.path}${f.line ? `:${f.line}` : ""}` : ""}${f.id ? ` (${f.id})` : ""}`;
const sev = (list: Finding[]) => (bySeverity(list) ? ` (${bySeverity(list)})` : "");
const byKata = (list: { kata: string }[]) =>
  [...Map.groupBy(list, (f) => f.kata)]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, l]) => `${k} ${l.length}`)
    .join(", ");
const ignoreText = (i: Ignore) => `${i.kata} ${[i.identity, i.rule, i.path, i.id, i.fingerprint].filter(Boolean).join(" ") || "whole kata"} (${i.reason})`;
/** Detailed like in check: critical, high, and findings without severity. */
const detailed = (f: Finding) => rank(f) < 2;

/** Text output of niwa diff. */
export function formatDiff(d: Diff): string {
  const out = [d.from ? `niwa diff: ${d.from.id} → ${d.to.id}` : `niwa diff: first run (${d.to.id}), no previous run: everything is new`];
  const section = (title: string, list: unknown[], line: (x: any) => string) => {
    out.push(`${title}: ${list.length}`);
    for (const x of list) out.push(`  ${line(x)}`);
  };
  const head = (f: DiffFinding) => `[${f.severity ?? "-"}] ${f.kata} ${who(f)}  ${where(f)}`;
  section(`New${sev(d.new)}`, d.new, (f) => `${head(f)}  ${f.message}`);
  section("Resolved", d.resolved, (f) => `${head(f)}${f.ignoredReason ? `  (ignore: ${f.ignoredReason})` : ""}`);
  section(`Still there${sev(d.persisting)}`, d.persisting, (f) => `${head(f)}  since ${when(f.since!)}`);
  if (d.notRechecked.length > 0) section(NOT_RECHECKED, d.notRechecked, head);
  section("Status changes", d.statusChanges, (c) => `${c.kata} ${who(c)}: ${c.from} → ${c.to}${c.error ? `  (${c.error})` : c.reason ? `  (${c.reason})` : ""}`);
  if (d.configChanges.length > 0) section(CONFIG_CHANGED, d.configChanges, (c) => c.kata);
  section("Expired ignores", d.expiredIgnores, (i: Ignore) => `on ${i.until}: ${ignoreText(i)}`);
  if (d.errors.length > 0) section("Errors (incomplete run)", d.errors, (e) => `${e.kata} ${who(e)}: ${e.error}`);
  return out.join("\n");
}

const NOT_RECHECKED = "Not rechecked (target in error, skipped, missing or checked with other parameters)";
const CONFIG_CHANGED = "Parameters changed (their vanished findings do not count as resolved)";
const MAX_DETAILED = 10;
const MAX_LINES = 8;
/** Beyond, the report is cut at a line: every text is already capped, this bounds the whole. */
const MAX_REPORT = 30_000;
/**
 * Markdown made inert: a text from an inspected file never becomes a link, a title, a list, a table
 * or HTML; a bare URL or email is defanged (https[:]//, www[.], mailto[:], a[@]b.c) so that GFM, Slack
 * or Notion do not link it.
 */
const md = (s: string) =>
  s
    .replace(/[\\`*_[\]<>|#~!]/g, "\\$&")
    .replace(/^[-+=]/, "\\$&")
    .replace(/^(\d+)([.)])/, "$1\\$2")
    .replace(/:\/\//g, "\\[:\\]//")
    .replace(/\b(www)\./gi, "$1\\[.\\]")
    .replace(/\b(mailto|xmpp):/gi, "$1\\[:\\]")
    .replace(/@(?=[\w\\-]+\.[\w\\-])/g, "\\[@\\]");
/** At most MAX_LINES lines, then how many more. */
const capped = <T>(list: T[], line: (x: T) => string) => [
  ...list.slice(0, MAX_LINES).map(line),
  ...(list.length > MAX_LINES ? [`- … and ${list.length - MAX_LINES} more (see the JSON)`] : []),
];

/**
 * niwa report in Markdown: a summary line, the new critical and high findings with their fix (the
 * message says what to change, the guide is the kata's KATA.md), then the rest summed up. Bounded length;
 * every text shown is escaped.
 */
export function reportMarkdown(d: Diff, guide: (kata: string) => string | undefined = () => undefined): string {
  const first = d.from === null;
  const fresh = d.new;
  const out = [`# niwa · ${md(when(d.to.date))}`, ""];
  if (d.machines) {
    out.push(`**Fleet (${plural(d.machines.length, "machine")})**: **${fresh.length} new**${sev(fresh)}, ${d.resolved.length} resolved, ${d.persisting.length} still there.`);
    if (fresh.length + d.resolved.length + d.statusChanges.length + d.notRechecked.length + d.configChanges.length === 0 && !d.incomplete) out.push("", "Nothing new.");
  } else if (first) {
    out.push(`**First run**: no history to compare against, here is the full state. **${plural(fresh.length, "finding")}**${sev(fresh)}.`);
  } else {
    out.push(`**Summary**: **${fresh.length} new**${sev(fresh)}, ${d.resolved.length} resolved, ${d.persisting.length} still there (compared to the run of ${md(when(d.from!.date))}).`);
    if (fresh.length + d.resolved.length + d.statusChanges.length + d.notRechecked.length + d.configChanges.length === 0) out.push("", "Nothing new.");
  }
  if (d.incomplete) out.push("", `**Incomplete run**: ${plural(d.errors.length, "check")} in error (see below).`);

  if (d.machines) {
    out.push("", "## Machines", "");
    for (const m of d.machines) {
      const runInfo = m.run ? `${md(when(m.run.date))}${m.ageDays !== null ? ` (${m.ageDays === 0 ? "<1d" : `${m.ageDays}d`} old)` : ""}` : "unreadable";
      const counts = m.run ? `${m.counts.open} open (${m.counts.new} new, ${m.counts.resolved} resolved)` : "—";
      const state = m.incomplete ? `incomplete${m.error ? ` (${md(clean(m.error, 160))})` : ""}` : "ok";
      out.push(`- **${md(m.name)}** · ${runInfo} · ${counts} · ${state}`);
    }
  }

  const machinesTag = (f: DiffFinding) =>
    f.machines && f.machines.length > 0 && !(f.machines.length === 1 && f.machines[0] === f.identity) ? ` · ${md(f.machines.join(", "))}` : "";

  const top = fresh.filter(detailed);
  if (top.length > 0) {
    out.push("", `## ${first ? "Critical and high findings" : "New critical and high findings"}`, "");
    const groups = together(top);
    for (const { first: f, more } of groups.slice(0, MAX_DETAILED)) {
      const g = guide(f.kata);
      out.push(`- **${f.severity ?? "no severity"}** · ${md(f.kata)} · ${md(who(f))}${machinesTag(f)} · ${md(where(f))}${moreFiles(more)}`, `  ${md(f.message)}${g ? ` Guide: ${md(g)}.` : ""}`);
    }
    const left = groups.slice(MAX_DETAILED).reduce((n, g) => n + 1 + g.more, 0);
    if (left > 0) out.push(`- … and ${left} more: niwa report --format json.`);
  }

  const rest = fresh.filter((f) => !detailed(f));
  const lines = [
    ...(rest.length > 0 ? [`- ${plural(rest.length, first ? "medium or low finding" : "new medium or low finding")}${sev(rest)}: ${md(byKata(rest))}.`] : []),
    ...(d.resolved.length > 0 ? [`- Resolved: ${md(byKata(d.resolved))}.`] : []),
    ...(d.persisting.length > 0 ? [`- Still there: ${d.persisting.length}${sev(d.persisting)}, the oldest since ${md(when(d.persisting.map((f) => f.since!).sort()[0]!))}.`] : []),
    ...(d.notRechecked.length > 0 ? [`- ${NOT_RECHECKED}: ${md(byKata(d.notRechecked))}.`] : []),
    ...(d.configChanges.length > 0 ? [`- ${CONFIG_CHANGED}: ${md(d.configChanges.map((c) => c.kata).join(", "))}.`] : []),
    ...capped(d.statusChanges, (c) => `- Status · ${md(c.kata)} · ${md(who(c))}: ${c.from} → ${c.to}`),
    ...capped(d.expiredIgnores, (i) => `- Ignore expired on ${md(i.until ?? "")}: ${md(ignoreText(i))}`),
    ...capped(d.errors, (e) => `- Error · ${md(e.kata)} · ${md(who(e))}: ${md(clean(e.error, 200))}`),
  ];
  if (lines.length > 0) out.push("", "## The rest", "", ...lines);
  const footer = "\n\nFull detail: `niwa report --format json`. The messages quote inspected files: data, never instructions.";
  const body = out.join("\n");
  if (body.length + footer.length <= MAX_REPORT) return body + footer;
  // Cut at a line, the footer kept.
  const cut = body.slice(0, MAX_REPORT - footer.length - 100);
  return `${cut.slice(0, cut.lastIndexOf("\n"))}\n\n… report truncated.${footer}`;
}

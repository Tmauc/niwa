import { createHash } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import type { Kata, Scope } from "./catalog";
import type { Ignore } from "./config";
import { type Identity, machineIdentity, repoIdentity } from "./identity";
import { excluded, realPath, within } from "./kit";
import { clean } from "./redact";

export const SEVERITIES = ["critical", "high", "medium", "low"] as const;
export type Severity = (typeof SEVERITIES)[number];

/** What a check script prints, one entry per finding. */
export interface Finding {
  rule: string;
  message: string;
  path?: string;
  line?: number;
  severity?: Severity;
  /** Tells apart findings sharing rule and path, stably (an action, a setting, package@version). */
  id?: string;
  /** Tells apart the content behind equal ids (which secret), without revealing it. Not part of the key; an ignore may require it. */
  fingerprint?: string;
}

/** "1 finding", "2 findings". */
export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** "high 3, low 2" for the findings that have a severity. */
export const bySeverity = (findings: Finding[]) =>
  SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${s} ${n}`)
    .join(", ");

/**
 * The same thing to do in several files of a target (one vulnerable package, twelve lockfiles) once: findings
 * equal but for their path, told apart by an id. In the order of their first one, `more` counting the others.
 */
export function together<T extends Finding & { key: string }>(findings: T[]): { first: T; more: number }[] {
  const groups = Map.groupBy(findings, (f) => (!f.id || f.path === undefined ? f.key : JSON.stringify([f.key.split("|").toSpliced(3, 1), f.severity, f.message])));
  return [...groups.values()].map((list) => ({ first: list[0]!, more: list.length - 1 }));
}

/** " (+2 more files)", "" when alone. */
export const moreFiles = (n: number) => (n > 0 ? ` (+${plural(n, "more file")})` : "");

export type Status = "ok" | "findings" | "skipped" | "error";

export interface CheckResult {
  kata: string;
  target: string | null;
  /** Stable identity of the target (see identity.ts), null when the kata did not run. */
  identity: string | null;
  label?: string;
  /** The part checked (machine or repo): one folder may be both, ~ when it is a repository too. */
  scope?: Scope;
  /** Fingerprint of the parameters the check ran with (see fingerprint): a changed perimeter is not a fix. */
  perimeter?: string;
  status: Status;
  findings: (Finding & { key: string })[];
  /**
   * For a check whose target holds parts it may read or not (K013: the repositories of a facts file):
   * the parts read, each a prefix of the finding paths. A finding gone with its part is not a fix.
   */
  covered?: string[];
  reason?: string;
  error?: string;
  /** Findings an active ignore of the config covers, with its reason. */
  ignored?: (Finding & { key: string; reason: string })[];
  /** In a fork: how many findings are on parts left as in the original project (see forks.ts). */
  original?: { parent: string; count: number };
  /** Exceptions of the config past their `until` date: they no longer apply. */
  expiredIgnores?: Ignore[];
}

const TIMEOUT_MS = 60_000;
/** Cap worker count so multi-threaded tools (gitleaks) do not thrash CPU or RAM on large hosts. */
const MAX_POOL = 8;

export const defaultPoolSize = (cpus = availableParallelism()): number => Math.max(1, Math.min(cpus, MAX_POOL));

/** Runs the tasks, at most `size` at a time; results in the order of the tasks. */
export async function pool<T>(tasks: (() => Promise<T>)[], size: number): Promise<T[]> {
  if (tasks.length === 0) return [];
  const limit = Math.max(1, Math.min(Math.floor(size) || 1, tasks.length));
  const out: T[] = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await tasks[i]!();
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
  return out;
}

/** Kills a process and, on POSIX when detached, its entire process group (children like gitleaks or git). */
function killTree(proc: ReturnType<typeof Bun.spawn>, signal: NodeJS.Signals): void {
  if (process.platform !== "win32" && proc.pid) {
    try {
      process.kill(-proc.pid, signal);
      return;
    } catch {
      // Group already exited; fall back to direct kill if needed.
    }
  }
  try {
    proc.kill(signal);
  } catch {
    // Already exited.
  }
}

/** Active check processes, killed together on SIGINT/SIGTERM. */
export class CheckController {
  private readonly procs = new Set<ReturnType<typeof Bun.spawn>>();
  aborted = false;

  track(proc: ReturnType<typeof Bun.spawn>): () => void {
    this.procs.add(proc);
    if (this.aborted) killTree(proc, "SIGTERM");
    return () => this.procs.delete(proc);
  }

  abort(signal: NodeJS.Signals = "SIGTERM"): void {
    if (this.aborted) {
      for (const proc of this.procs) killTree(proc, "SIGKILL");
      return;
    }
    this.aborted = true;
    for (const proc of this.procs) killTree(proc, signal);
  }
}

/** niwa's own Bun config: passed explicitly, so the bunfig.toml of the current folder (an untrusted repository) is never loaded. */
export const BUNFIG = join(import.meta.dir, "..", "bunfig.toml");

/** A kata script is a .ts file run with Bun (niwa's bunfig, no .env file), or any executable. */
export function scriptCommand(script: string): string[] {
  return script.endsWith(".ts") ? [process.execPath, `--config=${BUNFIG}`, "--no-env-file", script] : [script];
}

/** Stable across runs and machines: target identity, no line number (it moves with every edit). A | inside a part is escaped. */
export const findingKey = (identity: string, kata: string, f: Finding) =>
  [identity, kata, f.rule, f.path ?? "", f.id ?? ""].map((part) => part.replaceAll("%", "%25").replaceAll("|", "%7C")).join("|");

/** Every text of a finding comes from untrusted files: secrets masked, control characters removed, length capped. */
const sanitize = (f: Finding): Finding => ({
  ...f,
  rule: clean(f.rule, 60),
  message: clean(f.message),
  ...(f.path !== undefined ? { path: clean(f.path, 300) } : {}),
  ...(f.id !== undefined ? { id: clean(f.id, 200) } : {}),
  ...(f.fingerprint !== undefined ? { fingerprint: clean(f.fingerprint, 100) } : {}),
});

/**
 * Findings with the same key (two rules equal once masked, a missing id) are all kept: the second gets
 * ", #2" in its id, the third ", #3"…, in output order, skipping any key already taken.
 */
function numbered(identity: string, kata: string, findings: Finding[]): (Finding & { key: string })[] {
  const taken = new Set(findings.map((f) => findingKey(identity, kata, f)));
  const seen = new Set<string>();
  return findings.map((f) => {
    let key = findingKey(identity, kata, f);
    if (seen.has(key)) {
      const base = f.id ? `${f.id}, ` : "";
      for (let n = 2; taken.has(key); n++) {
        f = { ...f, id: `${base}#${n}` };
        key = findingKey(identity, kata, f);
      }
      taken.add(key);
    }
    seen.add(key);
    return { ...f, key };
  });
}

function isFinding(value: unknown): value is Finding {
  if (typeof value !== "object" || value === null) return false;
  const f = value as Record<string, unknown>;
  return (
    typeof f.rule === "string" &&
    typeof f.message === "string" &&
    (f.path === undefined || typeof f.path === "string") &&
    (f.line === undefined || Number.isInteger(f.line)) &&
    (f.severity === undefined || SEVERITIES.includes(f.severity as Severity)) &&
    (f.id === undefined || typeof f.id === "string") &&
    (f.fingerprint === undefined || typeof f.fingerprint === "string")
  );
}

/**
 * Turns a check script's exit code and stdout into a result. Contract: exit 0 and stdout is
 * an array of findings, {"skip": "reason"}, or {"findings", "covered", "error"?}: the parts of the target
 * read, and an error when some could not be, the findings of the others kept. Anything else is an error, never "ok".
 */
export function interpret(kata: string, target: string, identity: string, code: number | null, stdout: string, stderr: string): CheckResult {
  const base = { kata, target, identity, findings: [] };
  const error = (why: string) => ({ ...base, status: "error" as const, error: clean(why) });
  if (code !== 0) return error(`${code === null ? "timed out or process killed" : `exit ${code}`}: ${stderr || stdout}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return error(`unreadable output (JSON expected): ${clean(stdout, 200)}`);
  }
  const done = (list: Finding[], covered?: string[], why?: string): CheckResult => {
    const findings = numbered(identity, kata, list.map(sanitize));
    const status = why !== undefined ? "error" : findings.length > 0 ? "findings" : "ok";
    return { ...base, status, findings, ...(covered ? { covered: covered.map((c) => clean(c, 300)) } : {}), ...(why !== undefined ? { error: clean(why) } : {}) };
  };
  const findings = (v: unknown): v is Finding[] => Array.isArray(v) && v.every(isFinding);
  if (findings(parsed)) return done(parsed);
  const part = (parsed ?? {}) as { findings?: unknown; covered?: unknown; error?: unknown };
  const isText = (v: unknown) => typeof v === "string";
  if (findings(part.findings) && Array.isArray(part.covered) && part.covered.every(isText) && (part.error === undefined || isText(part.error))) {
    return done(part.findings, part.covered as string[], part.error as string | undefined);
  }
  const skip = (parsed as { skip?: unknown } | null)?.skip;
  if (!Array.isArray(parsed) && typeof skip === "string") return { ...base, status: "skipped", reason: clean(skip) };
  return error(`output outside the contract: ${clean(stdout, 200)}`);
}

/** Same parameters, same fingerprint, whatever the order of their keys. */
export const fingerprint = (params: Record<string, unknown>) =>
  createHash("sha256")
    .update(
      JSON.stringify(params, (_, v) =>
        v !== null && typeof v === "object" && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) : v,
      ),
    )
    .digest("hex")
    .slice(0, 16);

/**
 * What a check verifies on a target: its parameters, never the roots nor the exclusions (which targets
 * are checked is told by their identity, a target missing is not rechecked), unless the kata reads
 * files under them (K011): then the folders read, real paths (the folder called from is a real path, a
 * root may go through a link: /var and /private/var on macOS), sorted, a root inside another or under
 * an exclusion dropped, so that running from a repository already under the roots changes nothing; the
 * repository named or called from kept when under an exclusion (it is read anyway); and every exclusion,
 * real paths, sorted (none: no key, as before). An exclusion that changes nothing read still counts:
 * at worst a configChange (findings not rechecked), never a finding resolved by mistake.
 */
export function perimeter(kata: Kata, params: Record<string, unknown>, scope?: Scope): string {
  const { roots, exclude, repo, ...rest } = params;
  // K003 repo scope reclassified generic test matches into SECRET-TEST: pre-change runs must not resolve vanished SECRET keys.
  const own = kata.id === "K003" && scope === "repo" ? { ...rest, rulesVersion: 2 } : rest;
  if (!kata.readsRoots) return fingerprint(own);
  const real = (dirs: unknown) => [...new Set(Array.isArray(dirs) ? (dirs as string[]).map(realPath) : [])].sort();
  const out = real(exclude);
  const all = real(roots);
  const explicit = typeof repo === "string" ? realPath(repo) : undefined;
  const kept = explicit && excluded(explicit, out) ? [explicit] : [];
  const read = [...all.filter((r) => !all.some((p) => p !== r && within(r, p)) && !excluded(r, out)), ...kept].sort();
  return fingerprint({ ...own, roots: read, ...(out.length ? { exclude: out } : {}) });
}

/** Environment of a kata script: its parameters as JSON in NIWA_PARAMS, the part to check (machine or repo) in NIWA_SCOPE. */
const scriptEnv = (params: Record<string, unknown>, scope: Scope) => ({ ...process.env, NIWA_PARAMS: JSON.stringify(params), NIWA_SCOPE: scope });

/**
 * Runs a kata's check on a target: the target is verified first, the script gets it as argument,
 * its parameters in NIWA_PARAMS and the scope in NIWA_SCOPE. `identity` skips computing it again.
 */
export async function runCheck(
  kata: Kata,
  target: string,
  params: Record<string, unknown> = kata.params,
  {
    scope = kata.scopes[0]!,
    identity: known,
    timeoutMs = TIMEOUT_MS,
    controller,
  }: { scope?: Scope; identity?: Identity; timeoutMs?: number; controller?: CheckController } = {},
): Promise<CheckResult> {
  const part = { scope, perimeter: perimeter(kata, params, scope) };
  const fail = (error: string): CheckResult => ({ kata: kata.id, target, identity: null, ...part, status: "error", findings: [], error: clean(error) });
  if (controller?.aborted) return fail("interrupted");
  if (!existsSync(target) || !statSync(target).isDirectory()) return fail(`missing target: ${target}`);
  if (scope === "repo" && !existsSync(join(target, ".git"))) return fail(`not a git repository: ${target}`);
  let identity: Identity;
  try {
    identity = known ?? (scope === "repo" ? repoIdentity(target) : machineIdentity());
  } catch (error) {
    return fail((error as Error).message);
  }
  if ("skip" in identity) return { kata: kata.id, target, identity: null, ...part, status: "skipped", findings: [], reason: identity.skip };
  if (controller?.aborted) return fail("interrupted");
  const start = () =>
    Bun.spawn([...scriptCommand(kata.check), target], {
      cwd: kata.dir,
      stdout: "pipe",
      stderr: "pipe",
      detached: process.platform !== "win32",
      env: scriptEnv(params, scope),
    });
  let proc: ReturnType<typeof start>;
  try {
    proc = start();
  } catch (error) {
    // Thrown, it would lose the results of every other check and leave their processes running.
    return fail(`cannot start: ${(error as Error).message}`);
  }
  const untrack = controller?.track(proc);
  let timedOut = false;
  let forceTimer: ReturnType<typeof setTimeout> | undefined;
  const timer = setTimeout(() => {
    timedOut = true;
    killTree(proc, "SIGTERM");
    // Give the script a brief moment to clean up temporary directories (K003) before SIGKILL.
    forceTimer = setTimeout(() => killTree(proc, "SIGKILL"), 2_000);
    forceTimer.unref();
  }, timeoutMs);
  timer.unref();
  try {
    const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
    await proc.exited;
    const code = timedOut || proc.signalCode ? null : proc.exitCode;
    return { ...interpret(kata.id, target, identity.id, code, stdout, stderr), ...part, label: clean(identity.label, 200) };
  } finally {
    clearTimeout(timer);
    if (forceTimer) clearTimeout(forceTimer);
    // The script is gone; what is left of its group ignored the signal.
    if (timedOut || controller?.aborted) killTree(proc, "SIGKILL");
    untrack?.();
  }
}

export const skipped = (kata: Kata, reason: string): CheckResult => ({ kata: kata.id, target: null, identity: null, status: "skipped", findings: [], reason });

/** CLI exit code: 3 when the run is incomplete (any error), else 1 when there are findings, else 0. */
export function exitCode(results: CheckResult[]): number {
  if (results.some((r) => r.status === "error")) return 3;
  return results.some((r) => r.status === "findings") ? 1 : 0;
}

/**
 * Apply contract: the script gets the target, then --write or --dry-run (always one of them: a script
 * writes only on --write), NIWA_PARAMS, and the ignores of the config as JSON in NIWA_IGNORES, so that
 * it leaves alone what they cover; output goes to the terminal.
 */
export async function runApply(kata: Kata, target: string, write: boolean, params: Record<string, unknown> = kata.params, ignores: Ignore[] = []): Promise<number> {
  if (!kata.apply) throw new Error(`${kata.id} has no apply script: see its KATA.md.`);
  const proc = Bun.spawn([...scriptCommand(kata.apply), target, write ? "--write" : "--dry-run"], {
    cwd: kata.dir,
    stdout: "inherit",
    stderr: "inherit",
    env: { ...scriptEnv(params, kata.scopes[0]!), NIWA_IGNORES: JSON.stringify(ignores) },
  });
  const interrupt = () => proc.kill("SIGINT");
  const terminate = () => proc.kill("SIGTERM");
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", terminate);
  try {
    return await proc.exited;
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", terminate);
  }
}

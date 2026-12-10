import { createHash } from "node:crypto";
import { existsSync, statSync } from "node:fs";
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
}

/** "1 finding", "2 findings". */
export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** "high 3, low 2" for the findings that have a severity. */
export const bySeverity = (findings: Finding[]) =>
  SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${s} ${n}`)
    .join(", ");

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
  reason?: string;
  error?: string;
  /** Findings an active ignore of the config covers, with its reason. */
  ignored?: (Finding & { key: string; reason: string })[];
  /** Exceptions of the config past their `until` date: they no longer apply. */
  expiredIgnores?: Ignore[];
}

const TIMEOUT_MS = 60_000;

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
    (f.id === undefined || typeof f.id === "string")
  );
}

/**
 * Turns a check script's exit code and stdout into a result. Contract: exit 0 and stdout is
 * either an array of findings or {"skip": "reason"}. Anything else is an error, never "ok".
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
  if (Array.isArray(parsed) && parsed.every(isFinding)) {
    const findings = numbered(identity, kata, parsed.map(sanitize));
    return { ...base, status: findings.length > 0 ? "findings" : "ok", findings };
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
export function perimeter(kata: Kata, params: Record<string, unknown>): string {
  const { roots, exclude, repo, ...own } = params;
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
  { scope = kata.scopes[0]!, identity: known }: { scope?: Scope; identity?: Identity } = {},
): Promise<CheckResult> {
  const part = { scope, perimeter: perimeter(kata, params) };
  const fail = (error: string): CheckResult => ({ kata: kata.id, target, identity: null, ...part, status: "error", findings: [], error: clean(error) });
  if (!existsSync(target) || !statSync(target).isDirectory()) return fail(`missing target: ${target}`);
  if (scope === "repo" && !existsSync(join(target, ".git"))) return fail(`not a git repository: ${target}`);
  let identity: Identity;
  try {
    identity = known ?? (scope === "repo" ? repoIdentity(target) : machineIdentity());
  } catch (error) {
    return fail((error as Error).message);
  }
  if ("skip" in identity) return { kata: kata.id, target, identity: null, ...part, status: "skipped", findings: [], reason: identity.skip };
  const proc = Bun.spawn([...scriptCommand(kata.check), target], { cwd: kata.dir, stdout: "pipe", stderr: "pipe", timeout: TIMEOUT_MS, env: scriptEnv(params, scope) });
  const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  await proc.exited;
  return { ...interpret(kata.id, target, identity.id, proc.signalCode ? null : proc.exitCode, stdout, stderr), ...part, label: clean(identity.label, 200) };
}

export const skipped = (kata: Kata, reason: string): CheckResult => ({ kata: kata.id, target: null, identity: null, status: "skipped", findings: [], reason });

/** CLI exit code: 3 when the run is incomplete (any error), else 1 when there are findings, else 0. */
export function exitCode(results: CheckResult[]): number {
  if (results.some((r) => r.status === "error")) return 3;
  return results.some((r) => r.status === "findings") ? 1 : 0;
}

/** Apply contract: the script gets the target, plus --dry-run when asked, and NIWA_PARAMS; output goes to the terminal. */
export async function runApply(kata: Kata, target: string, dryRun: boolean, params: Record<string, unknown> = kata.params): Promise<number> {
  if (!kata.apply) throw new Error(`${kata.id} has no apply script: see its KATA.md.`);
  const args = dryRun ? [target, "--dry-run"] : [target];
  const proc = Bun.spawn([...scriptCommand(kata.apply), ...args], { cwd: kata.dir, stdout: "inherit", stderr: "inherit", env: scriptEnv(params, kata.scopes[0]!) });
  return proc.exited;
}

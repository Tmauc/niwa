import { existsSync, statSync } from "node:fs";
import { join } from "node:path";
import type { Kata } from "./catalog";
import { type Identity, machineIdentity, repoIdentity } from "./identity";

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

export type Status = "ok" | "findings" | "skipped" | "error";

export interface CheckResult {
  kata: string;
  target: string | null;
  /** Stable identity of the target (see identity.ts), null when the kata did not run. */
  identity: string | null;
  label?: string;
  status: Status;
  findings: (Finding & { key: string })[];
  reason?: string;
  error?: string;
}

const TIMEOUT_MS = 60_000;

/** A kata script is a .ts file run with Bun, or any executable. */
export function scriptCommand(script: string): string[] {
  return script.endsWith(".ts") ? [process.execPath, script] : [script];
}

/** Stable across runs and Macs: target identity, no line number (it moves with every edit). */
export const findingKey = (identity: string, kata: string, f: Finding) => `${identity}|${kata}|${f.rule}|${f.path ?? ""}|${f.id ?? ""}`;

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
  const error = (why: string) => ({ ...base, status: "error" as const, error: why });
  if (code !== 0) return error(`${code === null ? "timed out or process killed" : `exit ${code}`}: ${(stderr || stdout).trim().slice(0, 500)}`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return error(`unreadable output (JSON expected): ${stdout.trim().slice(0, 200)}`);
  }
  if (Array.isArray(parsed) && parsed.every(isFinding)) {
    const findings = parsed.map((f) => ({ ...f, key: findingKey(identity, kata, f) }));
    const twice = findings.find((f, i) => findings.findIndex((g) => g.key === f.key) !== i);
    if (twice) return error(`two findings have the same key (missing id?): ${twice.key}`);
    return { ...base, status: findings.length > 0 ? "findings" : "ok", findings };
  }
  const skip = (parsed as { skip?: unknown } | null)?.skip;
  if (!Array.isArray(parsed) && typeof skip === "string") return { ...base, status: "skipped", reason: skip };
  return error(`output outside the contract: ${stdout.trim().slice(0, 200)}`);
}

/** Runs a kata's check on a target: the target is verified first, the script gets it as argument. */
export async function runCheck(kata: Kata, target: string): Promise<CheckResult> {
  const fail = (error: string): CheckResult => ({ kata: kata.id, target, identity: null, status: "error", findings: [], error });
  if (!existsSync(target) || !statSync(target).isDirectory()) return fail(`missing target: ${target}`);
  if (kata.scope === "repo" && !existsSync(join(target, ".git"))) return fail(`not a git repository: ${target}`);
  let identity: Identity;
  try {
    identity = kata.scope === "repo" ? repoIdentity(target) : machineIdentity();
  } catch (error) {
    return fail((error as Error).message);
  }
  if ("skip" in identity) return { kata: kata.id, target, identity: null, status: "skipped", findings: [], reason: identity.skip };
  const proc = Bun.spawn([...scriptCommand(kata.check), target], { stdout: "pipe", stderr: "pipe", timeout: TIMEOUT_MS });
  const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  await proc.exited;
  return { ...interpret(kata.id, target, identity.id, proc.signalCode ? null : proc.exitCode, stdout, stderr), label: identity.label };
}

export const skipped = (kata: Kata, reason: string): CheckResult => ({ kata: kata.id, target: null, identity: null, status: "skipped", findings: [], reason });

/** CLI exit code: 3 when the run is incomplete (any error), else 1 when there are findings, else 0. */
export function exitCode(results: CheckResult[]): number {
  if (results.some((r) => r.status === "error")) return 3;
  return results.some((r) => r.status === "findings") ? 1 : 0;
}

/** Apply contract: the script gets the target, plus --dry-run when asked; output goes to the terminal. */
export async function runApply(kata: Kata, target: string, dryRun: boolean): Promise<number> {
  if (!kata.apply) throw new Error(`${kata.id} has no apply script: see its KATA.md.`);
  const args = dryRun ? [target, "--dry-run"] : [target];
  const proc = Bun.spawn([...scriptCommand(kata.apply), ...args], { stdout: "inherit", stderr: "inherit" });
  return proc.exited;
}

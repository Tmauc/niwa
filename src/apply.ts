// Helpers shared by kata apply scripts: finding matching, ignore checks, post-apply verification,
// signal-safe rollback guarding, and terminal output formatting.
import { type Ignore, applyIgnores } from "./config";
import { clean } from "./redact";
import { type CheckResult, type Finding, plural } from "./run";

/** Finding identity without the trailing #n rank, which shifts when an earlier equal finding is fixed. */
export const sameFinding = (f: Finding) => [f.rule, f.path, f.line, f.message].join("\0");
const base = (f: Finding) => [f.rule, f.path, f.id?.replace(/#\d+$/, "")].join("\0");
const rank = (f: Finding) => Number(/#(\d+)$/.exec(f.id ?? "")?.[1] ?? 1);

/** Compact single-line description of a finding. Each part cleaned alone: joined first, SSH-PASSWORD or SUDO-NOPASSWD would mask the word after it. */
export const describeFinding = (f: Finding) =>
  [clean(f.rule, 60), ...(f.path ? [`${clean(f.path, 300)}${f.line ? `:${f.line}` : ""}`] : []), clean(f.message)].join(" ");

/** Whether fixing `f` would shift the #n rank of a later ignored occurrence. */
export const shiftsIgnored = (f: Finding, ignored: (Finding & { reason: string })[] = []) =>
  ignored.some((g) => base(g) === base(f) && rank(g) > rank(f));

/** Whether `ignores` covers `f` under the target metadata of `result`. */
export const isIgnored = (f: Pick<Finding, "rule" | "path" | "id"> & { message?: string }, result: CheckResult, ignores: Ignore[]) =>
  applyIgnores({ ...result, findings: [{ ...f, message: f.message ?? "", key: "" }] }, ignores).findings.length === 0;

/** What is wrong after an apply: a finding it had to remove still there, a new one, or a broken check. */
export function unexpected(before: Finding[], fixed: Finding[], after: CheckResult): string[] {
  if (after.status === "error" || after.status === "skipped") return [`the check no longer runs: ${after.error ?? after.reason}`];
  const left = new Map<string, number>();
  for (const f of before) left.set(sameFinding(f), (left.get(sameFinding(f)) ?? 0) + 1);
  for (const f of fixed) left.set(sameFinding(f), left.get(sameFinding(f))! - 1);
  return after.findings.flatMap((f) => {
    const n = left.get(sameFinding(f)) ?? 0;
    left.set(sameFinding(f), n - 1);
    return n > 0 ? [] : [`${fixed.some((g) => sameFinding(g) === sameFinding(f)) ? "still there" : "new finding"}: ${describeFinding(f)}`];
  });
}

/** Runs an apply transaction while recording SIGINT/SIGTERM so verification can trigger rollback. */
export async function withSignals<T>(fn: (signal: () => string | undefined) => Promise<T>): Promise<T> {
  let interrupted: string | undefined;
  const interrupt = () => { interrupted = "SIGINT"; };
  const terminate = () => { interrupted = "SIGTERM"; };
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", terminate);
  try {
    return await fn(() => interrupted);
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", terminate);
  }
}

/** Parses NIWA_IGNORES passed by the runner to an apply script. */
export const readApplyIgnores = (env: Record<string, string | undefined> = process.env): Ignore[] =>
  JSON.parse(env.NIWA_IGNORES ?? "[]") as Ignore[];

/** Prints a titled indented section when it has lines. */
export function printSection(title: string, lines: string[]): void {
  if (lines.length > 0) console.log([`\n${title}:`, ...lines.map((l) => `  ${l}`)].join("\n"));
}

/** Standard head line of an apply script. */
export function formatSummary(kataId: string, label: string | undefined, total: number, fixable: number, byHand: number, ignored: number): string {
  return `${kataId} ${label ?? ""}: ${plural(total, "finding")}, ${fixable} niwa can fix, ${byHand} by hand${ignored ? `, ${ignored} ignored` : ""}`;
}

/** Formats remaining findings with their per-finding or per-rule reason. */
export function formatReasons(findings: Finding[], why: Map<string, string>, fallback: Record<string, string>): string[] {
  return findings.flatMap((f) => [describeFinding(f), `  by hand: ${clean(why.get(sameFinding(f)) ?? fallback[f.rule] ?? "see KATA.md", 300)}`]);
}

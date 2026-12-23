// `niwa check` of several kata, in the terminal: what a person reads first.
import type { Kata } from "./catalog";
import { clean } from "./redact";
import { type CheckResult, type Finding, SEVERITIES, bySeverity, plural } from "./run";

/** Detailed by default: critical and high; medium and low only with --verbose, else summed up. */
export const detailed = (f: Finding) => f.severity === undefined || f.severity === "critical" || f.severity === "high";

/** The subject of a kata, without the list of what it covers. */
const subject = (kata: Kata) => `${kata.id} ${kata.title.split(": ")[0]!.replace(/ \(.*\)$/, "")}`;

/** Findings to look at first shown by the overview, the most serious ones: a list nobody ends is not read. */
const MAX_FIRST = 25;

const rated = (findings: Finding[]) => {
  const unrated = findings.filter((f) => f.severity === undefined).length;
  return [bySeverity(findings), ...(unrated > 0 ? [`unrated ${unrated}`] : [])].filter(Boolean).join(", ");
};

/**
 * Several kata at once, for a person: what could not be checked, what to do first, then one line per kata. A finding is
 * not a failure of niwa, and reads as such. The rest is one command away: a single kata, or --verbose.
 */
export function overview(runs: { kata: Kata; results: CheckResult[] }[]): string {
  const out: string[] = [];
  const section = (title: string, lines: string[]) => lines.length > 0 && out.push(`${title}\n${[...new Set(lines)].map((l) => `  ${l}`).join("\n")}\n`);
  const all = runs.flatMap(({ kata, results }) => results.map((result) => ({ kata, result, name: result.label ?? result.target ?? "" })));
  const findings = all.flatMap(({ kata, result }) => result.findings.map((f) => ({ kata, result, f })));
  const broken = all.filter(({ result }) => result.status === "error");
  section("Could not be checked (an error, not a pass):", broken.map(({ kata, result, name }) => `${subject(kata)}${name ? `, ${name}` : ""}: ${result.error}`));

  // The most serious one speaks for the others of its rule in the same file.
  const rank = ({ f }: { f: Finding }) => (f.severity === undefined ? 2 : SEVERITIES.indexOf(f.severity));
  const first = findings.filter(({ f }) => detailed(f)).sort((a, b) => rank(a) - rank(b));
  const groups = [...Map.groupBy(first, ({ kata, result, f }) => [kata.id, result.target, f.rule, f.path].join("\0")).values()];
  const left = groups.slice(MAX_FIRST).flat().map(({ f }) => f);
  section("To look at first:", [
    ...groups.slice(0, MAX_FIRST).map(([top, ...others]) => {
      const { kata, result, f } = top!;
      const where = [result.scope === "repo" ? result.label : undefined, f.path ? `${f.path}${f.line ? `:${f.line}` : ""}` : undefined].filter(Boolean).join(" ");
      const more = others.length > 0 ? `\n      and ${others.length} more of this rule there (${rated(others.map((o) => o.f))}): niwa check ${kata.id}` : "";
      return `[${f.severity ?? "unrated"}] ${kata.id} ${f.rule}${where ? `  ${where}` : ""}\n      ${f.message}${more}`;
    }),
    ...(left.length > 0 ? [`… and ${left.length} more (${rated(left)}): niwa check --verbose`] : []),
  ]);

  const rest = runs.map(({ kata, results }) => ({ kata, list: results.flatMap((r) => r.findings.filter((f) => !detailed(f))) })).filter(({ list }) => list.length > 0);
  const width = Math.max(0, ...rest.map(({ kata }) => subject(kata).length));
  // UNREAD says that a part of the kata saw nothing: never lost among the counts.
  section("Less urgent:", rest.map(({ kata, list }) => `${subject(kata).padEnd(width)}  ${bySeverity(list)}${list.some((f) => f.rule === "UNREAD") ? "  (a part could not be read)" : ""}`));
  section("Nothing to report:", runs.filter(({ results }) => results.some((r) => r.status === "ok") && results.every((r) => r.status === "ok" || r.status === "skipped")).map(({ kata }) => subject(kata)));
  const skips = all.filter(({ result }) => result.status === "skipped");
  section("Skipped:", runs.flatMap(({ kata, results }) =>
    [...Map.groupBy(results.filter((r) => r.status === "skipped"), (r) => r.reason ?? "")].map(([reason, list]) =>
      `${subject(kata)}${results.length > 1 ? ` (${list.length} of ${results.length} targets)` : ""}: ${reason}`)));
  section("Already in the original project of a fork, not yours to fix:", all.flatMap(({ kata, result, name }) => (result.original ? [`${kata.id} ${name}: ${result.original.count} from ${result.original.parent}`] : [])));
  section("Ignores that expired, and no longer apply:", all.flatMap(({ kata, result, name }) =>
    (result.expiredIgnores ?? []).map((i) => clean(`${kata.id} ${name} ${[i.rule, i.path, i.id, i.fingerprint].filter(Boolean).join(" ") || "whole kata"}, on ${i.until}  (${i.reason})`, 500))));

  const ignored = all.reduce((n, { result }) => n + (result.ignored?.length ?? 0), 0);
  out.push([
    broken.length > 0 ? `${plural(broken.length, "check")} did not finish.` : skips.length > 0 ? "No check failed, some were skipped." : "Every check ran to its end.",
    findings.length > 0 ? `${plural(findings.length, "finding")}: ${rated(findings.map(({ f }) => f))}.` : "No finding.",
    ...(ignored > 0 ? [`${ignored} ignored by your config.`] : []),
  ].join(" "));
  if (findings.length > 0) out.push(`Details of one line: niwa check ${(rest[0]?.kata ?? first[0]!.kata).id} --verbose. All of them: niwa check --verbose.`);
  return out.join("\n");
}

// K001 apply: fixes the mechanical findings (fixes.ts) of a repository. Shows the diff; writes only
// with --write, then checks again and puts every file back unless the result is exactly the expected
// one. Never commits, runs nothing from the repository. Exit codes: 0 shown or written (or nothing to
// fix), 1 refused or put back, 3 the check itself failed.
import { relative, sep } from "node:path";
import { describeFinding, formatReasons, formatSummary, isIgnored, printSection, readApplyIgnores, sameFinding, shiftsIgnored, unexpected } from "../../src/apply";
import { findKata, kataParams, loadCatalog } from "../../src/catalog";
import { type Ignore, applyIgnores } from "../../src/config";
import { type Edit, diffText, misplaced, readText, refusals, writeVerified } from "../../src/edit";
import { clean } from "../../src/redact";
import { type CheckResult, type Finding, runCheck } from "../../src/run";
import type { Params } from "./check";
import { walk } from "../../src/kit";
import { BY_HAND, FIXERS, type Fix, NEXT, type Repo } from "./fixes";

export { unexpected };

export interface Plan {
  edits: Edit[];
  fixed: Finding[];
  byHand: { finding: Finding; why: string }[];
}

/** The edits for the findings of a check, ignores already set apart: an ignored finding is never fixed. */
export function plan(root: string, params: Params, result: CheckResult, ignores: Ignore[]): Plan {
  const originals = new Map<string, string | undefined>();
  const texts = new Map<string, string>();
  const original = (path: string) => {
    if (!originals.has(path)) {
      const why = misplaced(root, path);
      if (why) throw new Error(why);
      originals.set(path, readText(root, path));
    }
    return originals.get(path);
  };
  const repo: Repo = {
    params,
    files: new Set(walk(root).map((f) => relative(root, f).split(sep).join("/"))),
    original,
    read: (path) => texts.get(path) ?? original(path),
    ignored: (f) => isIgnored(f, result, ignores),
  };
  const out: Plan = { edits: [], fixed: [], byHand: [] };
  for (const f of result.findings) {
    let fix: Fix;
    try {
      // Fixing the first of two equal findings would give its id to the second, out of its ignore.
      fix = shiftsIgnored(f, result.ignored)
        ? { byHand: "an ignore names a later occurrence by its number, which this fix would shift" }
        : (FIXERS[f.rule]?.(f, repo) ?? { byHand: BY_HAND[f.rule] ?? "no automatic fix" });
      if ("path" in fix) original(fix.path); // a file created must have a place too
    } catch (error) {
      fix = { byHand: `file not edited: ${clean((error as Error).message, 200)}` };
    }
    if ("byHand" in fix) out.byHand.push({ finding: f, why: fix.byHand });
    else {
      texts.set(fix.path, fix.text);
      out.fixed.push(f);
    }
  }
  out.edits = [...texts].map(([path, after]) => ({ path, before: originals.get(path), after }));
  return out;
}

async function main(root: string, write: boolean): Promise<number> {
  const params = kataParams<Params>(import.meta.dir);
  const ignores = readApplyIgnores();
  const kata = findKata(loadCatalog(), "K001")!;
  const check = async () => applyIgnores(await runCheck(kata, root, params as unknown as Record<string, unknown>, { scope: "repo" }), ignores);

  const before = await check();
  if (before.status === "error" || before.status === "skipped") {
    console.error(`niwa: K001 ${before.status}: ${before.error ?? before.reason}`);
    return 3;
  }
  const { edits, fixed, byHand } = plan(root, params, before, ignores);
  const why = new Map(byHand.map((b) => [sameFinding(b.finding), b.why]));
  const ignored = (before.ignored ?? []).map((f) => `${describeFinding(f)} (${f.reason})`);
  console.log(formatSummary("K001", before.label, before.findings.length, fixed.length, byHand.length, ignored.length));

  if (edits.length > 0) console.log(`\n${diffText(edits, process.env)}`);
  const refused = refusals(root, edits, process.env);

  if (!write || refused.length > 0 || edits.length === 0) {
    printSection("Would fix", fixed.map(describeFinding));
    printSection("Remains", formatReasons(byHand.map((b) => b.finding), why, BY_HAND));
    printSection("Ignored by the config, left as is", ignored);
    printSection(write ? "Refused" : "--write would be refused", refused);
    console.log(edits.length === 0 ? "\nNothing to write." : `\nNothing written.${write || refused.length > 0 ? "" : " Run again with --write to apply this diff."}`);
    return refused.length > 0 ? 1 : 0;
  }

  let after = before;
  const problems = await writeVerified(root, edits, async () => {
    after = await check();
    return unexpected(before.findings, fixed, after);
  });
  if (problems.length > 0) {
    printSection("Put back, nothing changed, unless a file is named as not restored", problems);
    return 1;
  }
  printSection("Written", edits.map((e) => clean(e.path, 300)));
  printSection("Gone from the check", fixed.map(describeFinding));
  printSection("Remains", formatReasons(after.findings, why, BY_HAND));
  printSection("Ignored by the config, left as is", ignored);
  printSection("Next", [
    ...Object.entries(NEXT).flatMap(([rule, note]) => (fixed.some((f) => f.rule === rule) ? [`${rule}: ${note}`] : [])),
    "nothing is committed: review with git diff, verify no dependency version changed, then run a cold frozen install, the tests, the build, and niwa check K001.",
  ]);
  return 0;
}

if (import.meta.main) {
  try {
    process.exit(await main(process.argv[2]!, process.argv.includes("--write")));
  } catch (error) {
    console.error(`niwa: ${clean((error as Error).message)}`);
    process.exit(3);
  }
}

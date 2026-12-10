// Entry point. Run it through the ./niwa launcher: a plain `bun src/index.ts` from a repository would
// load that repository's bunfig.toml, tsconfig.json or jsconfig.json and .env (see ../niwa).
import { existsSync } from "node:fs";
import { availableParallelism, homedir } from "node:os";
import { join, relative, resolve } from "node:path";
import { parseArgs } from "node:util";
import { type Kata, findKata, loadCatalog } from "./catalog";
import { type Config, ConfigError, applyIgnores, configPath, loadConfig } from "./config";
import { findRepos, uniqueRepos } from "./discover";
import { HistoryError, type Run, diffExitCode, diffRuns, formatDiff, listRuns, loadRun, reportMarkdown, runsDir, saveRun } from "./history";
import { clean } from "./redact";
import { type CheckResult, type Finding, type Status, bySeverity, exitCode, plural, runApply, runCheck, skipped } from "./run";

const USAGE = `niwa: checks a machine, its agents' config and its repositories from the outside (kata).

  niwa list                              lists the kata
  niwa check [K001 ...] [--repo <dir>]   checks (all kata by default)
             [--json]                    JSON output (all findings, with their severity)
             [--verbose]                 also details medium and low findings
             [--save]                    saves the result in the history (stateDir)
  niwa diff [--from <run>] [--to <run>] [--json]
                                         what changed between two saved runs (the last two by default)
  niwa report [--format md|json]         the diff of the last run, ready to publish (md by default)
  niwa apply <kata> [--repo <dir>]       applies a kata
             [--dry-run]                 shows what would be done
  --config <file>                        config (else $NIWA_CONFIG, else ~/.config/niwa/config.json)

"repo" kata check --repo; otherwise the current folder if it has a .git, plus the repositories found under the config roots.
check exit codes: 0 compliant or ignored, 1 findings, 2 usage or invalid config, 3 incomplete run (error).
diff and report exit codes: 0 nothing new, 1 new findings, 2 usage or no history, 3 last run incomplete or history unreadable.`;

class UsageError extends Error {}

/** The folder niwa was called from: the launcher runs Bun from niwa's own folder and passes it in NIWA_CWD. */
const CALLED_FROM = process.env.NIWA_CWD || process.cwd();

/** The repository named by --repo, else the folder niwa was called from when it holds a .git; absolute. */
function repoTarget(repo: string | undefined): string | undefined {
  if (repo) return resolve(CALLED_FROM, repo);
  return existsSync(join(CALLED_FROM, ".git")) ? CALLED_FROM : undefined;
}

/** Target of an apply: the home folder for a machine kata, a repository otherwise. */
const targetFor = (kata: Kata, repo: string | undefined) => (kata.scopes[0] === "repo" ? repoTarget(repo) : homedir());

/** Repositories of the "repo" kata: --repo alone, else the folder called from (when a repository) and those under the roots, one per identity. */
function repoTargets(config: Config, repo: string | undefined) {
  const named = repoTarget(repo);
  if (repo) return named ? [{ dir: named }] : [];
  return uniqueRepos([...(named ? [named] : []), ...findRepos(config.roots, config.exclude)]);
}

/** Runs the tasks, at most `size` at a time; results in the order of the tasks. */
async function pool<T>(tasks: (() => Promise<T>)[], size: number): Promise<T[]> {
  const out: T[] = new Array(tasks.length);
  let next = 0;
  const worker = async () => {
    while (next < tasks.length) {
      const i = next++;
      out[i] = await tasks[i]!();
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, tasks.length) }, worker));
  return out;
}

const isMap = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Parameters a kata script receives: kata.json defaults, overridden by the config (an object
 * parameter is merged key by key, anything else replaced), plus the roots to search, the folders
 * excluded under them and the repository named or called from (`repo`: read even when excluded).
 */
function paramsFor(kata: Kata, config: Config, repo: string | undefined): Record<string, unknown> {
  const params = { ...kata.params };
  for (const [name, value] of Object.entries(config.kata[kata.id]?.params ?? {})) {
    params[name] = isMap(value) && isMap(params[name]) ? { ...(params[name] as object), ...(value as object) } : value;
  }
  // The targeted repository counts as a root, so its own agent settings are read too.
  const target = repoTarget(repo);
  const roots = [...new Set([...config.roots, ...(target ? [target] : [])])];
  return { ...params, roots, exclude: config.exclude, ...(target ? { repo: target } : {}) };
}

/** Detailed by default: critical and high; medium and low only with --verbose, else summed up. */
const detailed = (f: Finding) => f.severity === undefined || f.severity === "critical" || f.severity === "high";

const MARK: Record<Status, string> = { ok: "✓", findings: "✗", skipped: "-", error: "!" };
const count = (findings: Finding[]) => {
  const severities = bySeverity(findings);
  return findings.length > 0 ? ` (${findings.length}${severities ? `: ${severities}` : ""})` : "";
};

const notDetailed = (hidden: Finding[]) => `${plural(hidden.length, "finding")} not detailed (${bySeverity(hidden)}): --verbose to see everything (--json contains them all).`;

/**
 * One result: a head line, then its findings and notes. `inKata` for a target of a kata of several:
 * its medium and low findings are then summed up once for the kata, not per target.
 */
function printResult(head: string, result: CheckResult, verbose: boolean, inKata = false): void {
  const log = (line: string) => console.log(`${inKata ? "  " : ""}${line}`);
  log(`${MARK[result.status]} ${head}${count(result.findings)}`);
  const hidden = verbose ? [] : result.findings.filter((f) => !detailed(f));
  if (hidden.length > 0 && !inKata) {
    // A finding without file is counted under its rule.
    const files = Map.groupBy(hidden, (f) => f.path ?? `(${f.rule})`);
    log("    not detailed, by file or rule:");
    for (const [path, list] of [...files].sort(([a], [b]) => a.localeCompare(b))) log(`      ${path}  ${list.length} (${bySeverity(list)})`);
  }
  for (const f of result.findings.filter((f) => !hidden.includes(f))) {
    const where = f.path ? ` ${f.path}${f.line ? `:${f.line}` : ""}` : "";
    log(`    ${f.rule}${f.severity ? ` [${f.severity}]` : ""}${where}  ${f.message}`);
  }
  if (hidden.length > 0 && !inKata) log(`    ${notDetailed(hidden)}`);
  if (result.reason) log(`    skipped: ${result.reason}`);
  if (result.error) log(`    error: ${result.error}`);
  for (const f of result.ignored ?? []) log(`    ignore: ${f.rule}${f.path ? ` ${f.path}` : ""}  (${f.reason})`);
  for (const i of result.expiredIgnores ?? []) {
    log(`    ignore expired on ${i.until}, no longer applies: ${[i.rule, i.path].filter(Boolean).join(" ") || "whole kata"}  (${i.reason})`);
  }
}

/**
 * A kata of several targets: a summary line; in detail, the targets with an error, an ignore or a
 * finding to detail (critical, high; any with --verbose); the medium and low findings of the others
 * summed up per severity; the compliant and skipped targets counted.
 */
function printKata(kata: Kata, results: CheckResult[], verbose: boolean): void {
  const head = `${kata.id} ${kata.title}`;
  if (results.length === 1) return printResult(head, results[0]!, verbose);
  const status = (["error", "findings", "ok", "skipped"] as const).find((s) => results.some((r) => r.status === s))!;
  console.log(`${MARK[status]} ${head}: ${results.length} targets${count(results.flatMap((r) => r.findings))}`);
  const shown = results.filter((r) => r.status === "error" || r.ignored || r.expiredIgnores || r.findings.some((f) => verbose || detailed(f)));
  for (const r of shown) printResult(r.label ?? r.target ?? "", r, verbose, true);
  const hidden = verbose ? [] : results.flatMap((r) => r.findings.filter((f) => !detailed(f)));
  const targets = results.filter((r) => r.findings.some((f) => hidden.includes(f))).length;
  if (hidden.length > 0) console.log(`    ${notDetailed(hidden).replace(" not detailed", ` across ${plural(targets, "target")}, not detailed`)}`);
  const ok = results.filter((r) => r.status === "ok" && !shown.includes(r)).length;
  if (ok > 0) console.log(`    ${ok} compliant`);
  for (const [reason, list] of Map.groupBy(results.filter((r) => r.status === "skipped" && !shown.includes(r)), (r) => r.reason ?? "")) console.log(`    ${list.length} skipped: ${reason}`);
}

function select(catalog: Kata[], ids: string[]): Kata[] {
  return ids.length > 0 ? ids.map((id) => findKata(catalog, id) ?? usage(`unknown kata: ${id}`)) : catalog;
}

async function check(kata: Kata[], config: Config, repo: string | undefined, json: boolean, verbose: boolean, save: boolean): Promise<number> {
  const repos = kata.some((k) => k.scopes.includes("repo")) ? repoTargets(config, repo) : [];
  // One task per kata and target (machine first, then each repository), run in parallel.
  const tasks = kata.flatMap((k): [Kata, () => Promise<CheckResult>][] => {
    if (config.kata[k.id]?.enabled === false) return [[k, async () => skipped(k, "disabled in the config")]];
    const params = paramsFor(k, config, repo);
    const runs: (() => Promise<CheckResult>)[] = [];
    if (k.scopes.includes("machine")) runs.push(() => runCheck(k, homedir(), params, { scope: "machine" }));
    if (k.scopes.includes("repo")) {
      for (const r of repos) runs.push(() => runCheck(k, r.dir, params, { scope: "repo", identity: r.identity }));
      if (runs.length === 0) runs.push(async () => skipped(k, "no repository: run from a repository, pass --repo or declare roots"));
    }
    return runs.map((run) => [k, run]);
  });
  const done = await pool(tasks.map(([, run]) => run), availableParallelism());
  const results = done.map((r) => applyIgnores(r, config.ignore));
  if (json) console.log(JSON.stringify(results, null, 2));
  else for (const k of kata) printKata(k, results.filter((_, i) => tasks[i]![0] === k), verbose);
  if (save) {
    const dir = runsDir(config.stateDir);
    try {
      console.error(`niwa: run saved: ${join(dir, `${saveRun(dir, results, config.keepRuns).id}.json`)}`);
    } catch (error) {
      console.error(`niwa: run not saved in ${dir}: ${clean((error as Error).message, 300)}`);
      return 3;
    }
  }
  return exitCode(results);
}

/** The runs before index `at` (none when -1), newest first, loaded one at a time; stops at an unreadable one. */
function* olderRuns(dir: string, ids: string[], at: number): Generator<Run> {
  for (const id of ids.slice(0, Math.max(0, at)).reverse()) {
    try {
      yield loadRun(dir, id);
    } catch {
      return;
    }
  }
}

/** Diff of two saved runs: `to` defaults to the latest, `from` to the run before `to` (none: first run). */
function diffOf(config: Config, fromId: string | undefined, toId: string | undefined) {
  const dir = runsDir(config.stateDir);
  const ids = listRuns(dir);
  if (ids.length === 0) throw new HistoryError(`no run saved in ${dir}: run niwa check --save first`, 2);
  const to = loadRun(dir, toId ?? ids.at(-1)!);
  const fromName = fromId ?? ids[ids.indexOf(to.id) - 1];
  const from = fromName ? loadRun(dir, fromName) : null;
  return diffRuns(from, to, from ? olderRuns(dir, ids, ids.indexOf(from.id)) : []);
}

function usage(message: string): never {
  throw new UsageError(message);
}

async function main(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      repo: { type: "string" },
      json: { type: "boolean", default: false },
      verbose: { type: "boolean", short: "v", default: false },
      "dry-run": { type: "boolean", default: false },
      save: { type: "boolean", default: false },
      from: { type: "string" },
      to: { type: "string" },
      format: { type: "string" },
      config: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  const [command, ...rest] = positionals;
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const catalog = loadCatalog();
  if (command === "list") {
    for (const kata of catalog) console.log(`${kata.id}  [${kata.scopes.join("+")}]  ${kata.title}${kata.apply ? "" : "  (guided apply)"}`);
    return 0;
  }
  const where = configPath(values.config);
  const { config, file } = loadConfig(where.path, where.explicit, catalog);
  // On stderr, so that --json output stays parseable.
  if (command === "check" && config.roots.length === 0) {
    console.error(
      `niwa: ${file ? `no root (roots) in ${file}` : `no config (${where.path})`}: agent settings read for the user, and "repo" kata on the targeted repository only.`,
    );
  }

  switch (command) {
    case "check":
      return check(select(catalog, rest), config, values.repo, values.json, values.verbose, values.save);
    case "diff": {
      if (rest.length > 0) usage("niwa diff [--from <run>] [--to <run>] [--json]");
      const diff = diffOf(config, values.from, values.to);
      console.log(values.json ? JSON.stringify(diff, null, 2) : formatDiff(diff));
      return diffExitCode(diff);
    }
    case "report": {
      // --json is --format json, as for check and diff.
      const format = values.format ?? (values.json ? "json" : "md");
      if (rest.length > 0 || !["md", "json"].includes(format) || (values.json && format !== "json")) usage("niwa report [--format md|json]");
      const diff = diffOf(config, undefined, undefined);
      const guides = new Map(catalog.map((k) => [k.id, relative(join(import.meta.dir, ".."), join(k.dir, "KATA.md"))]));
      console.log(format === "json" ? JSON.stringify(diff, null, 2) : reportMarkdown(diff, (id) => guides.get(id)));
      return diffExitCode(diff);
    }
    case "apply": {
      if (rest.length !== 1) usage("niwa apply <kata>");
      const [kata] = select(catalog, rest);
      if (!kata?.apply) usage(`${kata?.id} has no apply script: see its KATA.md`);
      const target = targetFor(kata, values.repo) ?? usage("no repository: pass --repo");
      return runApply(kata, target, values["dry-run"], paramsFor(kata, config, values.repo));
    }
    default:
      return usage(command ? `unknown command: ${command}` : "missing command");
  }
}

try {
  process.exit(await main());
} catch (error) {
  // parseArgs errors (unknown option, missing value) are usage errors too.
  const parseError = String((error as { code?: unknown }).code).startsWith("ERR_PARSE_ARGS");
  if (error instanceof HistoryError) {
    console.error(`niwa: ${error.message}`);
    process.exit(error.code);
  }
  if (error instanceof ConfigError) console.error(`niwa: ${error.message}`);
  else if (error instanceof UsageError || parseError) console.error(`${(error as Error).message}\n\n${USAGE}`);
  else throw error;
  process.exit(2);
}

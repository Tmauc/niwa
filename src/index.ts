// Entry point. Run it through the ./niwa launcher: a plain `bun src/index.ts` from a repository would
// load that repository's bunfig.toml, tsconfig.json or jsconfig.json and .env (see ../niwa).
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { type Kata, findKata, loadCatalog } from "./catalog";
import { type Config, ConfigError, applyIgnores, configPath, loadConfig } from "./config";
import { type CheckResult, type Finding, SEVERITIES, exitCode, runApply, runCheck, skipped } from "./run";

const USAGE = `niwa: checks a machine, its agents' config and its repositories from the outside (kata).

  niwa list                              lists the kata
  niwa check [K001 ...] [--repo <dir>]   checks (all kata by default)
             [--json]                    JSON output (all findings, with their severity)
             [--verbose]                 also details medium and low findings
  niwa apply <kata> [--repo <dir>]       applies a kata
             [--dry-run]                 shows what would be done
  --config <file>                        config (else $NIWA_CONFIG, else ~/.config/niwa/config.json)

"repo" kata check --repo, otherwise the current folder if it has a .git.
check exit codes: 0 compliant or ignored, 1 findings, 2 usage or invalid config, 3 incomplete run (error).`;

class UsageError extends Error {}

/** The folder niwa was called from: the launcher runs Bun from niwa's own folder and passes it in NIWA_CWD. */
const CALLED_FROM = process.env.NIWA_CWD || process.cwd();

/** The repository named by --repo, else the folder niwa was called from when it holds a .git; absolute. */
function repoTarget(repo: string | undefined): string | undefined {
  if (repo) return resolve(CALLED_FROM, repo);
  return existsSync(join(CALLED_FROM, ".git")) ? CALLED_FROM : undefined;
}

/** Target of a kata: the home folder for a machine kata, a repository otherwise. */
const targetFor = (kata: Kata, repo: string | undefined) => (kata.scope === "repo" ? repoTarget(repo) : homedir());

const isMap = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * Parameters a kata script receives: kata.json defaults, overridden by the config (an object
 * parameter is merged key by key, anything else replaced), plus the roots to search.
 */
function paramsFor(kata: Kata, config: Config, repo: string | undefined): Record<string, unknown> {
  const params = { ...kata.params };
  for (const [name, value] of Object.entries(config.kata[kata.id]?.params ?? {})) {
    params[name] = isMap(value) && isMap(params[name]) ? { ...(params[name] as object), ...(value as object) } : value;
  }
  // The targeted repository counts as a root, so its own agent settings are read too.
  const roots = [...new Set([...config.roots, ...[repoTarget(repo)].filter((r) => r !== undefined)])];
  return { ...params, roots };
}

/** "1 finding", "2 findings". */
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** "high 3, low 2" for the findings that have a severity. */
const bySeverity = (findings: Finding[]) =>
  SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length] as const)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `${s} ${n}`)
    .join(", ");

/** Detailed by default: critical, high and findings without severity; medium and low only with --verbose, else summed up per file. */
const detailed = (f: Finding) => f.severity === undefined || f.severity === "critical" || f.severity === "high";

function printResult(kata: Kata, result: CheckResult, verbose: boolean): void {
  const mark = { ok: "✓", findings: "✗", skipped: "-", error: "!" }[result.status];
  const severities = bySeverity(result.findings);
  const count = result.findings.length > 0 ? ` (${result.findings.length}${severities ? `: ${severities}` : ""})` : "";
  console.log(`${mark} ${kata.id} ${kata.title}${count}`);
  const hidden = verbose ? [] : result.findings.filter((f) => !detailed(f));
  if (hidden.length > 0) {
    const files = Map.groupBy(result.findings, (f) => f.path ?? "(no file)");
    console.log("    by file:");
    for (const [path, list] of [...files].sort(([a], [b]) => a.localeCompare(b))) console.log(`      ${path}  ${list.length} (${bySeverity(list)})`);
  }
  for (const f of result.findings.filter((f) => !hidden.includes(f))) {
    const where = f.path ? ` ${f.path}${f.line ? `:${f.line}` : ""}` : "";
    console.log(`    ${f.rule}${f.severity ? ` [${f.severity}]` : ""}${where}  ${f.message}`);
  }
  if (hidden.length > 0) console.log(`    ${plural(hidden.length, "finding")} not detailed (${bySeverity(hidden)}): --verbose to see everything (--json contains them all).`);
  if (result.reason) console.log(`    skipped: ${result.reason}`);
  if (result.error) console.log(`    error: ${result.error}`);
  for (const f of result.ignored ?? []) console.log(`    ignore: ${f.rule}${f.path ? ` ${f.path}` : ""}  (${f.reason})`);
  for (const i of result.expiredIgnores ?? []) {
    console.log(`    ignore expired on ${i.until}, no longer applies: ${[i.rule, i.path].filter(Boolean).join(" ") || "whole kata"}  (${i.reason})`);
  }
}

function select(catalog: Kata[], ids: string[]): Kata[] {
  return ids.length > 0 ? ids.map((id) => findKata(catalog, id) ?? usage(`unknown kata: ${id}`)) : catalog;
}

async function check(kata: Kata[], config: Config, repo: string | undefined, json: boolean, verbose: boolean): Promise<number> {
  const results: CheckResult[] = [];
  for (const k of kata) {
    const target = targetFor(k, repo);
    let result: CheckResult;
    if (config.kata[k.id]?.enabled === false) result = skipped(k, "disabled in the config");
    else if (!target) result = skipped(k, "no repository: run from a repository or pass --repo");
    else result = await runCheck(k, target, paramsFor(k, config, repo));
    result = applyIgnores(result, config.ignore);
    results.push(result);
    if (!json) printResult(k, result, verbose);
  }
  if (json) console.log(JSON.stringify(results, null, 2));
  return exitCode(results);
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
    for (const kata of catalog) console.log(`${kata.id}  [${kata.scope}]  ${kata.title}${kata.apply ? "" : "  (guided apply)"}`);
    return 0;
  }
  const where = configPath(values.config);
  const { config, file } = loadConfig(where.path, where.explicit, catalog);
  // On stderr, so that --json output stays parseable.
  if (command === "check" && config.roots.length === 0) {
    console.error(
      `niwa: ${file ? `no root (roots) in ${file}` : `no config (${where.path})`}: agent settings read for the user and the targeted repository only.`,
    );
  }

  switch (command) {
    case "check":
      return check(select(catalog, rest), config, values.repo, values.json, values.verbose);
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
  if (error instanceof ConfigError) console.error(`niwa: ${error.message}`);
  else if (error instanceof UsageError || parseError) console.error(`${(error as Error).message}\n\n${USAGE}`);
  else throw error;
  process.exit(2);
}

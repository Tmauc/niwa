#!/usr/bin/env bun
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { type Kata, findKata, loadCatalog } from "./catalog";
import { type CheckResult, exitCode, runApply, runCheck, skipped } from "./run";

const USAGE = `niwa: keeps the machine, the Claude config and the repositories aligned with the kata.

  niwa list                              lists the kata
  niwa check [K001 ...] [--repo <dir>]   checks (all kata by default)
             [--json]                    JSON output
  niwa apply <kata> [--repo <dir>]       applies a kata
             [--dry-run]                 shows what would be done

"repo" kata check --repo, otherwise the current folder if it has a .git.
check exit codes: 0 compliant or ignored, 1 findings, 2 usage, 3 incomplete run (error).`;

class UsageError extends Error {}

/** Target of a kata: the home folder for machine and Claude kata, a repository otherwise. */
function targetFor(kata: Kata, repo: string | undefined): string | undefined {
  if (kata.scope !== "repo") return homedir();
  if (repo) return resolve(repo);
  return existsSync(join(process.cwd(), ".git")) ? process.cwd() : undefined;
}

function printResult(kata: Kata, result: CheckResult): void {
  const mark = { ok: "✓", findings: "✗", skipped: "-", error: "!" }[result.status];
  const count = result.findings.length > 0 ? ` (${result.findings.length})` : "";
  console.log(`${mark} ${kata.id} ${kata.title}${count}`);
  for (const f of result.findings) {
    const where = f.path ? ` ${f.path}${f.line ? `:${f.line}` : ""}` : "";
    console.log(`    ${f.rule}${f.severity ? ` [${f.severity}]` : ""}${where}  ${f.message}`);
  }
  if (result.reason) console.log(`    skipped: ${result.reason}`);
  if (result.error) console.log(`    error: ${result.error}`);
}

function select(catalog: Kata[], ids: string[]): Kata[] {
  return ids.length > 0 ? ids.map((id) => findKata(catalog, id) ?? usage(`unknown kata: ${id}`)) : catalog;
}

async function check(kata: Kata[], repo: string | undefined, json: boolean): Promise<number> {
  const results: CheckResult[] = [];
  for (const k of kata) {
    const target = targetFor(k, repo);
    const result = target ? await runCheck(k, target) : skipped(k, "no repository: run from a repository or pass --repo");
    results.push(result);
    if (!json) printResult(k, result);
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
      "dry-run": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  const [command, ...rest] = positionals;
  if (values.help) {
    console.log(USAGE);
    return 0;
  }
  const catalog = loadCatalog();

  switch (command) {
    case "list":
      for (const kata of catalog) console.log(`${kata.id}  [${kata.scope}]  ${kata.title}${kata.apply ? "" : "  (guided apply)"}`);
      return 0;
    case "check":
      return check(select(catalog, rest), values.repo, values.json);
    case "apply": {
      if (rest.length !== 1) usage("niwa apply <kata>");
      const [kata] = select(catalog, rest);
      if (!kata?.apply) usage(`${kata?.id} has no apply script: see its KATA.md`);
      const target = targetFor(kata, values.repo) ?? usage("no repository: pass --repo");
      return runApply(kata, target, values["dry-run"]);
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
  if (!(error instanceof UsageError) && !parseError) throw error;
  console.error(`${(error as Error).message}\n\n${USAGE}`);
  process.exit(2);
}

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { type Outside, collect, outside } from "./collect";
import { UsageError, loadConfig, owner } from "./config";
import { type Env, factsPath, writePrivate } from "./files";
import { type Facts, clean, messageOf } from "./types";

const USAGE = `ido: collects facts about the exact package versions locked in repositories. It never judges.

  ido collect [--path <folder>]...    a repository, or a folder holding some
              [--github <owner>]...   the repositories of a GitHub user or organisation, through gh
              [--settings]            also collect GitHub repository security settings (read-only)
              [--editors]             download public malicious and deprecated VS Code extension lists
              [--config <file>]       config (else ~/.config/ido/config.json)
              [--out <file>]          facts file (else ~/.local/state/ido/facts.json)
  ido show <key> [--out <file>]       the facts of one package: "npm|lodash|4.17.21"

--path and --github replace the sources of the config; its private names always apply.
Exit codes: 0 complete, 1 key not found, 2 usage or invalid config, 3 incomplete facts (written all the same).`;

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : word.endsWith("y") ? "" : "s"}`;

function summary(facts: Facts, path: string): string {
  const packages = Object.values(facts.packages);
  const count = (keep: (p: Facts["packages"][string]) => boolean) => packages.filter(keep).length;
  const lines = [
    `${plural(facts.repos.length, "repo")}, ${plural(facts.repos.flatMap((r) => r.lockfiles).length, "lockfile")}, ${plural(packages.length, "package")}`,
    `with advisories: ${count((p) => p.advisories.length > 0)}, malware: ${count((p) => p.advisories.some((a) => a.malware))}, deprecated: ${count((p) => p.deprecated !== null)}, withdrawn: ${count((p) => p.withdrawn)}, private (not looked up): ${count((p) => p.private === true)}`,
  ];
  if (facts.editorExtensions) {
    const ext = facts.editorExtensions;
    lines.push(`editor extensions: ${ext.malicious.length} malicious, ${ext.deprecated.length} deprecated (${ext.complete ? "complete" : "incomplete"})`);
  }
  if (facts.githubSettings) {
    const gs = facts.githubSettings;
    const unreadable = gs.repos.filter((r) => r.unreadable.length > 0).length;
    lines.push(`github settings (${gs.owner}): ${plural(gs.repos.length, "repo")}${unreadable > 0 ? `, ${unreadable} with unreadable fields` : ""} (${gs.complete ? "complete" : "incomplete"})`);
  }
  lines.push(`facts: ${path}`);
  if (!facts.complete) lines.push(`INCOMPLETE: ${plural(facts.errors.length, "error")}`, ...facts.errors.slice(0, 20).map((e) => `  ${e.scope}: ${e.message}`));
  if (facts.errors.length > 20) lines.push(`  ... ${facts.errors.length - 20} more in the facts file`);
  return lines.join("\n");
}

/** The command line; `out` and `err` receive the texts, the exit code is returned. */
export async function main(argv: string[], env: Env, out: (s: string) => void, err: (s: string) => void, world: Outside = outside(env)): Promise<number> {
  const from = env.IDO_CWD || process.cwd();
  try {
    let args;
    try {
      const text = { type: "string" } as const;
      args = parseArgs({ args: argv, allowPositionals: true, options: { path: { ...text, multiple: true }, github: { ...text, multiple: true }, settings: { type: "boolean" }, editors: { type: "boolean" }, config: text, out: text, help: { type: "boolean", short: "h" } } });
    } catch (error) {
      throw new UsageError((error as Error).message);
    }
    const { values, positionals } = args;
    const [command, key, ...rest] = positionals;
    if (values.help) {
      out(USAGE);
      return 0;
    }
    for (const [name, v] of Object.entries(values)) if ([v].flat().some((s) => typeof s === "string" && s.trim() === "")) throw new UsageError(`--${name}: empty value`);
    const path = values.out ? resolve(from, values.out) : factsPath(env);

    if (command === "collect" && key === undefined) {
      const config = loadConfig(values.config && resolve(from, values.config), env);
      if (values.path || values.github) Object.assign(config, { paths: (values.path ?? []).map((p) => resolve(from, p)), github: (values.github ?? []).map(owner) });
      if (values.settings && config.github.length === 0) throw new UsageError("--settings requires --github or github in the config");
      if (config.paths.length + config.github.length === 0 && !values.editors) throw new UsageError("no source: pass --path, --github or --editors, or declare paths or github in the config");
      const facts = await collect(config, env, world, { editors: values.editors, settings: values.settings });
      writePrivate(path, `${JSON.stringify(facts, null, 1)}\n`);
      out(summary(facts, path));
      return facts.complete ? 0 : 3;
    }

    if (command === "show" && key !== undefined && rest.length === 0) {
      let facts: Facts;
      try {
        facts = JSON.parse(readFileSync(path, "utf8")) as Facts;
      } catch {
        throw new UsageError(`no readable facts file: ${path} (run ido collect first)`);
      }
      if (facts.schema !== 1) throw new UsageError(`facts file of another schema: ${path}`);
      if (!Object.hasOwn(facts.packages, key)) {
        err(`ido: not in the facts of ${facts.generatedAt}: ${clean(key, 300)}`);
        return 1;
      }
      const usedBy = facts.repos.flatMap((r) => r.lockfiles.filter((l) => l.packages.includes(key)).map((l) => `${r.identity}/${l.path}${l.direct.includes(key) ? " (direct)" : ""}`));
      out(JSON.stringify({ key, generatedAt: facts.generatedAt, complete: facts.complete, usedBy, ...facts.packages[key] }, null, 2));
      return 0;
    }
    throw new UsageError(USAGE);
  } catch (error) {
    err(`ido: ${error instanceof UsageError ? error.message : messageOf(error)}`);
    return error instanceof UsageError ? 2 : 3;
  }
}

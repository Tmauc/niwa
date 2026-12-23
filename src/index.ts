import { parseArgs } from "node:util";
import { resolve } from "node:path";
import { envValue, loadOptionalConfig, resolveLauncher, resolveTool } from "./config";
import { verify, type Options } from "./verify";
import { bump, defaultBumpReceipt, isSafePackageName, SEVERITIES, type Severity } from "./bump";
import { daily } from "./daily";
import { propose } from "./propose";
import { fix } from "./fix";
import { check, prepare, ship } from "./ship";
import { prCheck } from "./pr";

export const USAGE = `Usage: teire verify --worktree <dir> --base <sha> --keys <file> --out <receipt.json>
  [--origin <checkout>] [--niwa <cli>] [--niwa-sha <sha>] [--config <frozen-config>]
  [--allow <flag>]... [--allow-sensitive] [--run <command>]... [--timeout <seconds>]
Exit: 0 pass, 1 fail, 3 blocked/not-reproducible, 2 usage.
The candidate must be committed and clean. A pre-worker --config is required for pass.
K004 requires a separate origin-only workflow.

Config: $TEIRE_CONFIG or $XDG_CONFIG_HOME/teire/config.json (~/.config/teire/config.json).
Required key: "owner" (GitHub account). Optional: "niwa", "ido", "approvalCommand", "commitAuthor", "lang" ("en" | "fr").

Lots (state in $XDG_STATE_HOME/teire/item-<n>, inputs frozen before the worker starts):
  teire prepare --item <n> --origin <checkout> --keys <file> [--run <command>]...
  teire fix --item <n>                        no agent: commit niwa's own mechanical fixes on teire/item-<n>, then check them
    Exit: 0 pass, 4 pass but some keys are left for a worker, 1 fail, 3 blocked or nothing niwa can fix
  teire check --item <n> --worktree <dir>     verify with the frozen inputs, record the commit for the card
  teire ship --item <n> --worktree <dir>      re-verify, require the owner's answer naming the commit, push, draft PR

The daily run, for a scheduler or a bot (reads, checks, proposes; never fixes, pushes, merges or comments):
  teire daily [--github] [--max-prs <n>] [--json]
    ido collect --editors, niwa check --save and its reports; with --github (one machine only), ido also reads the
    owner's repositories and their settings, and the Dependabot PRs of the configured owner's repositories, tested once per commit. GH_TOKEN: a read-only token.
    Prints a summary ready to post (in the configured "lang", default "en"), or the whole result as JSON; state in $XDG_STATE_HOME/teire/daily.
    Exit: 0 complete, 3 incomplete (what is missing is named first), 2 nothing could be read.

Dependabot pull requests (no worker; the owner merges on GitHub):
  teire pr-check (--origin <checkout> | --repo <name>) --pr <n> --out <receipt.json> [--run <command>]... [--timeout <seconds>]
    --repo fetches the PR from github.com/<owner>/<name> (GH_TOKEN for private repos), no local clone needed;
    checks the PR head out in a throwaway folder and runs the repo's frozen install, lint, typecheck,
    test and build (or the --run commands), sandboxed (Linux bwrap, network limited to the npm and PyPI registries; blocked elsewhere).
    Exit: 0 pass, 1 fail, 3 nothing to run or no sandbox.

Vulnerable package bumps (no agent; reads niwa K013 JSON and ido facts, proves against base):
  teire bump (--origin <checkout> | --repo <name>) [--keys <file>] [--min-severity <critical|high|medium|low>]
    [--major <package>] [--out <receipt.json>] [--run <command>]... [--timeout <seconds>] [--min-age-days <n>] [--branch <name>]
    Lowest version that fixes the flaw, same major, at least 7 days old. With --major <package>, upgrades one declared
    package across a major (plus declared same-project peer companions if needed) and requires a test check passing
    before and after. A new scan, the lockfile and checks must agree, else nothing is committed. Never pushes.
    Exit: 0 pass, 4 pass but vulnerabilities are left, 1 fail, 3 blocked, nothing fixable or no check that proves anything.
  teire propose --receipt <receipt.json>
    Opens the commit of a bump that passed as a draft pull request on the owner's repository. Never merges.`;

function lotArgs(argv: string[], cwd: string) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, strict: true, options: {
    item: { type: "string" }, origin: { type: "string" }, keys: { type: "string" }, worktree: { type: "string" },
    run: { type: "string", multiple: true },
  } });
  const item = Number(values.item);
  if (!Number.isInteger(item) || item <= 0) throw new Error("--item must be a positive integer");
  const need = (name: "origin" | "keys" | "worktree") => { if (!values[name]?.trim()) throw new Error(`Missing --${name}`); return resolve(cwd, values[name]!); };
  return { command: positionals[0], item, need, commands: values.run ?? [] };
}

export function parse(argv: string[], cwd = envValue(process.env, "TEIRE_CWD") || process.cwd(), env = process.env): Options | null {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, strict: true, options: {
    worktree: { type: "string" }, base: { type: "string" }, keys: { type: "string" }, out: { type: "string" },
    origin: { type: "string" }, niwa: { type: "string" }, "niwa-sha": { type: "string" }, config: { type: "string" },
    allow: { type: "string", multiple: true }, "allow-sensitive": { type: "boolean" },
    run: { type: "string", multiple: true },
    timeout: { type: "string", default: "60" }, help: { type: "boolean" },
  } });
  if (values.help) return null;
  if (positionals.length !== 1 || positionals[0] !== "verify") throw new Error(`unknown command: ${positionals.join(" ") || "(none)"}; expected one of verify, prepare, fix, check, ship, daily, pr-check, bump, propose`);
  for (const name of ["worktree", "base", "keys", "out"] as const) if (!values[name]?.trim()) throw new Error(`Missing --${name}`);
  if (!/^[0-9a-f]{7,64}$/i.test(values.base!)) throw new Error("--base must be a commit SHA, not a branch or expression");
  if (values["niwa-sha"] !== undefined && !/^[0-9a-f]{7,64}$/i.test(values["niwa-sha"])) throw new Error("--niwa-sha must be a commit SHA");
  const seconds = Number(values.timeout);
  if (!Number.isFinite(seconds) || seconds <= 0 || seconds > 3600) throw new Error("--timeout must be between 0 and 3600 seconds");
  if (values.run?.some(command => !command.trim())) throw new Error("--run cannot be empty");
  if (values.allow?.some(flag => !flag.trim())) throw new Error("--allow cannot be empty");
  const niwa = values.niwa ? resolveLauncher(resolve(cwd, values.niwa)) : resolveTool("niwa", loadOptionalConfig(env).config?.niwa, env);
  return {
    worktree: resolve(cwd, values.worktree!), base: values.base!, keysFile: resolve(cwd, values.keys!), out: resolve(cwd, values.out!),
    origin: values.origin ? resolve(cwd, values.origin) : undefined,
    niwa,
    niwaSha: values["niwa-sha"],
    config: values.config ? resolve(cwd, values.config) : undefined,
    allowSensitive: values["allow-sensitive"] ?? false, allowFlags: values.allow ?? [],
    commands: values.run ?? [], timeoutMs: seconds * 1000, cwd,
  };
}

if (import.meta.main) {
  try {
    const argv = process.argv.slice(2), cwd = process.env.TEIRE_CWD || process.cwd();
    if (["prepare", "fix", "check", "ship"].includes(argv[0] ?? "")) {
      const a = lotArgs(argv, cwd);
      if (a.command === "prepare") console.log(JSON.stringify(await prepare({ item: a.item, origin: a.need("origin"), keysFile: a.need("keys"), commands: a.commands }, process.env), null, 2));
      else if (a.command === "fix") {
        const r = await fix(a.item, process.env);
        console.log(JSON.stringify(r, null, 2));
        process.exit(r.verdict === "pass" ? (r.partial ? 4 : 0) : r.verdict === "fail" ? 1 : 3);
      } else if (a.command === "check") {
        const r = await check(a.item, a.need("worktree"), process.env);
        console.log(`teire check: ${r.verdict} ${r.candidate?.slice(0, 7) ?? ""} (${r.reasons.map(x => x.code).join(", ") || "verified"})`);
        process.exit(r.verdict === "pass" ? 0 : r.verdict === "fail" ? 1 : 3);
      } else console.log(JSON.stringify(await ship(a.item, a.need("worktree"), process.env), null, 2));
      process.exit(0);
    }
    if (argv[0] === "pr-check") {
      const { values } = parseArgs({ args: argv.slice(1), strict: true, options: {
        origin: { type: "string" }, repo: { type: "string" }, pr: { type: "string" }, out: { type: "string" },
        run: { type: "string", multiple: true }, timeout: { type: "string", default: "900" },
      } });
      const pr = Number(values.pr), seconds = Number(values.timeout);
      if (!values.origin === !values.repo || !values.out || !Number.isInteger(pr) || pr <= 0) throw new Error("pr-check needs one of --origin or --repo, --pr <number> and --out");
      if (!(seconds > 0 && seconds <= 3600)) throw new Error("--timeout must be between 0 and 3600 seconds");
      const r = await prCheck({ origin: values.origin ? resolve(cwd, values.origin) : undefined, repo: values.repo, pr, commands: values.run ?? [], out: resolve(cwd, values.out), timeoutMs: seconds * 1000 }, process.env);
      console.log(`teire pr-check: ${r.verdict} ${r.repo}#${r.pr} ${r.head.slice(0, 7)} (${r.steps.map(s => `${s.command} → ${s.timedOut ? "timeout" : s.exit}`).join("; ") || "nothing to run"})`);
      if (r.blocked) console.log(`blocked: ${r.blocked}`);
      process.exit(r.verdict === "pass" ? 0 : r.verdict === "fail" ? 1 : 3);
    }
    if (argv[0] === "bump") {
      if (argv.filter(a => a === "--major" || a.startsWith("--major=")).length > 1) throw new Error("--major accepts only one package at a time");
      const { values } = parseArgs({ args: argv.slice(1), strict: true, options: {
        origin: { type: "string" }, repo: { type: "string" }, keys: { type: "string" },
        "min-severity": { type: "string", default: "low" }, out: { type: "string" },
        run: { type: "string", multiple: true }, timeout: { type: "string", default: "900" },
        "min-age-days": { type: "string", default: "7" }, branch: { type: "string" },
        major: { type: "string" },
      } });
      const seconds = Number(values.timeout), minAgeDays = Number(values["min-age-days"]);
      if (!values.origin === !values.repo) throw new Error("bump needs exactly one of --origin or --repo");
      if (values.major !== undefined && !isSafePackageName(values.major)) throw new Error("--major must be a valid package name");
      if (!(seconds > 0 && seconds <= 3600)) throw new Error("--timeout must be between 0 and 3600 seconds");
      if (!Number.isFinite(minAgeDays) || minAgeDays < 0 || minAgeDays > 365) throw new Error("--min-age-days must be between 0 and 365");
      if (!SEVERITIES.includes(values["min-severity"] as Severity)) throw new Error("--min-severity must be critical, high, medium, or low");
      const repoLabel = values.repo ?? values.origin!.split(/[\\/]/).filter(Boolean).pop() ?? "repo";
      const out = values.out ? resolve(cwd, values.out) : defaultBumpReceipt(process.env, repoLabel);
      const r = await bump({
        origin: values.origin ? resolve(cwd, values.origin) : undefined,
        repo: values.repo,
        keysFile: values.keys ? resolve(cwd, values.keys) : undefined,
        minSeverity: values["min-severity"] as Severity,
        commands: values.run ?? [],
        out,
        timeoutMs: seconds * 1000,
        minAgeDays,
        branch: values.branch,
        major: values.major,
      }, process.env);
      console.log(`teire bump: ${r.verdict}${r.partial ? " (partial)" : ""} ${r.repo} ${r.commit?.slice(0, 7) ?? ""}`.trim());
      if (r.major) console.log(`  major: ${r.major.package} ${r.major.from} -> ${r.major.to}${r.major.companions?.length ? ` (companions: ${r.major.companions.join(", ")})` : ""}`);
      for (const a of r.applied) console.log(`  applied [${a.strategy}]: ${a.package} ${a.current} -> ${a.target} (${a.detail})`);
      for (const d of r.decisions) console.log(`  decision [${d.reason}]: ${d.package} ${d.current}${d.target ? ` -> ${d.target}` : ""} (${d.detail})`);
      if (r.lockfileChanges.length) console.log(`  packages moved: ${r.lockfileChanges.length}`);
      for (const left of r.remaining) console.log(`  still vulnerable: ${left}`);
      if (r.preExistingFailures.length) console.log(`  pre-existing failures: ${r.preExistingFailures.join(", ")}`);
      if (r.reasons.length) console.log(`  reasons: ${r.reasons.join("; ")}`);
      console.log(`Receipt: ${out}`);
      process.exit(r.verdict === "pass" ? (r.partial ? 4 : 0) : r.verdict === "fail" ? 1 : 3);
    }
    if (argv[0] === "propose") {
      const { values } = parseArgs({ args: argv.slice(1), strict: true, options: { receipt: { type: "string" } } });
      if (!values.receipt) throw new Error("Missing --receipt");
      console.log((await propose(resolve(cwd, values.receipt), process.env)).url);
      process.exit(0);
    }
    if (argv[0] === "daily") {
      const { values } = parseArgs({ args: argv.slice(1), strict: true, options: { github: { type: "boolean", default: false }, "max-prs": { type: "string", default: "10" }, json: { type: "boolean" } } });
      const maxPrs = Number(values["max-prs"]);
      if (!Number.isInteger(maxPrs) || maxPrs < 0 || maxPrs > 100) throw new Error("--max-prs must be between 0 and 100");
      const d = await daily({ github: values.github!, maxPrs, prBudgetMs: 45 * 60_000 }, process.env);
      console.log(values.json ? JSON.stringify(d, null, 2) : d.summary);
      process.exit(d.missing.length ? 3 : 0);
    }
    const options = parse(argv);
    if (!options) { console.log(USAGE); process.exit(0); }
    const receipt = await verify(options);
    console.log(`teire verify: ${receipt.verdict} (${receipt.reasons.map(r => r.code).join(", ") || "verified"})`);
    console.log(`Receipt: ${options.out}`);
    process.exit(receipt.verdict === "pass" ? 0 : receipt.verdict === "fail" ? 1 : 3);
  } catch (error) {
    console.error(`teire: ${(error as Error).message}\nteire --help shows every command.`);
    process.exit(2);
  }
}

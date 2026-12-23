// Mechanical lot fix: runs niwa's own `apply` without any agent. The commit goes through the
// same verification as a worker's, and `ship` still needs the owner's answer naming it.
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { commitIdentity, loadConfig, resolveTool } from "./config";
import { execute, privateMode, redact, reducedEnv, safeGitEnv, safeGitOptions, type Env } from "./process";
import { check, lotDir, readLot, writeLot } from "./ship";
import type { Receipt } from "./verify";

export interface Fixed {
  verdict: Receipt["verdict"] | "nothing-fixable";
  /** Some targeted keys are left for a worker or the owner: the commit is good, the lot is not finished. */
  partial: boolean;
  commit: string | null; branch: string | null; worktree: string | null;
  fixed: string[]; left: string[]; reasons: string[];
  /** What niwa printed, with why each remaining finding is "by hand". */
  niwa: string;
}

export async function fix(item: number, env: Env): Promise<Fixed> {
  const { config: teireConfig } = loadConfig(env);
  const dir = lotDir(env, item), lot = readLot(dir), niwa = resolveTool("niwa", teireConfig.niwa, env);
  if (lot.fix || lot.verified) throw new Error(`Lot ${item} already has a commit; prepare a new lot`);
  const worktree = join(dir, "tree"), branch = `teire/item-${item}`, config = join(dir, "niwa.json");
  if (existsSync(worktree)) throw new Error(`${worktree} already exists: an earlier fix was interrupted, remove that worktree first`);
  const keys = readFileSync(join(dir, "keys.txt"), "utf8").split(/\r?\n/).map(k => k.trim()).filter(Boolean);
  const katas = [...new Set(keys.map(k => k.split("|")[1] ?? ""))];
  if (!keys.length || katas.some(k => !/^K\d{3}$/.test(k))) throw new Error("The lot's keys file is empty or malformed");

  const gitEnv = safeGitEnv(env);
  // Checkout filters are programs chosen by the repository's configuration (including include.path): none may run.
  const options = await safeGitOptions(lot.origin, gitEnv, commitIdentity(teireConfig, "fix"));
  const git = async (cwd: string, args: string[], codes = [0]) => {
    const r = await execute(["git", ...options, ...args], cwd, gitEnv, 120_000);
    if (!codes.includes(r.code ?? -1) || r.truncated) throw new Error(`git ${args[0]} failed: ${redact(r.stderr || r.stdout).trim().slice(-300)}`);
    return r.stdout;
  };

  await git(lot.origin, ["worktree", "add", "--quiet", "-b", branch, worktree, lot.base]);
  const keysFixed = join(dir, "keys-fixed.txt");
  let keep = false, cleaned = false;
  const cleanupSync = () => {
    if (cleaned || keep) return;
    cleaned = true;
    delete lot.fix;
    writeLot(dir, lot);
    rmSync(keysFixed, { force: true });
    spawnSync("git", [...options, "worktree", "remove", "--force", worktree], { cwd: lot.origin, env: gitEnv });
    spawnSync("git", [...options, "branch", "--quiet", "-D", branch], { cwd: lot.origin, env: gitEnv });
  };
  const onSigint = () => { cleanupSync(); process.exit(130); };
  const onSigterm = () => { cleanupSync(); process.exit(143); };
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);
  try {
    const run = async (args: string[], codes: number[]) => {
      const r = await execute([niwa, ...args, "--repo", worktree, "--config", config], dir, reducedEnv(env), 120_000, 8_000_000);
      if (!codes.includes(r.code ?? -1) || r.timedOut || r.truncated) throw new Error(`niwa ${args.slice(0, 2).join(" ")} failed (exit ${r.code}): ${redact(r.stderr || r.stdout).trim().slice(-500)}`);
      return r.stdout;
    };
    const out: string[] = [];
    // Only the kata with an apply script; the keys of the others stay for a worker.
    const list = await execute([niwa, "list"], dir, reducedEnv(env), 60_000);
    if (list.code !== 0 || list.timedOut || list.truncated) throw new Error(`niwa list failed (exit ${list.code}): ${redact(list.stderr).trim().slice(-500)}`);
    const fixable = list.stdout.split(/\r?\n/).filter(l => l.includes("(niwa apply:")).map(l => l.slice(0, 4));
    for (const kata of katas.filter(k => fixable.includes(k))) out.push(await run(["apply", kata, "--write"], [0]));
    const text = redact(out.join("\n")).slice(-20_000);

    const present = new Set<string>();
    const rows = JSON.parse(await run(["check", ...katas, "--json"], [0, 1])) as { kata: string; status: string; findings: { key: string }[]; ignored?: { key: string }[] }[];
    // A kata that checked nothing would make its findings look fixed.
    for (const kata of katas) if (!rows.some(r => r.kata === kata && (r.status === "ok" || r.status === "findings"))) throw new Error(`niwa could not check the result: ${kata}`);
    for (const row of rows) {
      if (row.status === "error") throw new Error("niwa could not check the result");
      for (const f of [...row.findings, ...(row.ignored ?? [])]) present.add(f.key);
    }
    const fixed = keys.filter(k => !present.has(k)), left = keys.filter(k => present.has(k));
    const changed = (await git(worktree, ["status", "--porcelain=v1", "-z", "--untracked-files=all"])).split("\0").filter(Boolean).map(l => l.slice(3));
    if (!changed.length || !fixed.length) return { verdict: "nothing-fixable", partial: false, commit: null, branch: null, worktree: null, fixed: [], left: keys, reasons: [], niwa: text };

    await git(worktree, ["add", "--", ...changed]);
    await git(worktree, ["commit", "--quiet", "-m", `chore(security): apply niwa ${katas.filter(k => fixable.includes(k)).join(", ")} fixes`]);
    const commit = (await git(worktree, ["rev-parse", "HEAD"])).trim();
    // The verification targets what this commit claims, and nothing more.
    rmSync(keysFixed, { force: true });
    writeFileSync(keysFixed, fixed.join("\n") + "\n", { mode: privateMode(true) });
    lot.fix = { commit, left };
    writeLot(dir, lot);
    const receipt = await check(item, worktree, env);
    keep = receipt.verdict === "pass";
    return { verdict: receipt.verdict, partial: left.length > 0, commit: keep ? commit : null, branch: keep ? branch : null, worktree: keep ? worktree : null, fixed: keep ? fixed : [], left: keep ? left : keys, reasons: receipt.reasons.map(r => `${r.code}: ${r.message}`), niwa: text };
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    if (!keep && !cleaned) {
      cleaned = true;
      delete lot.fix;
      writeLot(dir, lot);
      rmSync(keysFixed, { force: true });
      await git(lot.origin, ["worktree", "remove", "--force", worktree]);
      await git(lot.origin, ["branch", "--quiet", "-D", branch]);
    }
  }
}

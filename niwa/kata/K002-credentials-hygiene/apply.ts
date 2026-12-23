// K002 apply: tightens POSIX permissions on ~/.ssh, its private keys and listed credential files
// (chmod only, Linux and macOS, never reads or prints file contents, only removes bits). Shows
// `path: 0644 -> 0600` first; writes only with --write, checks again, and restores modes on failure.
// Repo findings (URL tokens, .npmrc, tracked .env, user.email) always stay by hand with their reason.
import { isAbsolute } from "node:path";
import {
  describeFinding,
  formatReasons,
  formatSummary,
  isIgnored,
  printSection,
  readApplyIgnores,
  sameFinding,
  shiftsIgnored,
  unexpected,
} from "../../src/apply";
import { findKata, kataParams, loadCatalog } from "../../src/catalog";
import { type Ignore, applyIgnores } from "../../src/config";
import { type ModeChange, type ModeOptions, chmodVerified, formatMode, inspectMode } from "../../src/edit";
import { clean } from "../../src/redact";
import { type CheckResult, type Finding, runCheck } from "../../src/run";
import type { Params } from "./check";

export const BY_HAND: Record<string, string> = {
  "SSH-ROOT-KEY": "protect the key with a passphrase, log in with fewer rights, or restrict it on the other machine",
  "GIT-URL-TOKEN": "revoke the credential, remove it from .git/config, and use a credential manager (gh auth setup-git, git-credential-manager, osxkeychain)",
  "NPMRC-TOKEN": "revoke the token and replace it with ${NPM_TOKEN} (or remove credentials from the registry URL)",
  "ENV-TRACKED": "remove it from git tracking (git rm --cached), add it to .gitignore, and revoke any leaked secrets",
  IDENTITY: "set user.email for this repository or configure [includeIf] in ~/.gitconfig",
};

export interface ModePlan {
  changes: ModeChange[];
  fixed: Finding[];
  byHand: { finding: Finding; why: string }[];
}

const formatChange = (c: ModeChange) => `${clean(c.path, 300)}: ${formatMode(c.from)} -> ${formatMode(c.to)}`;

function classifyPath(rule: string, path: string | undefined, params: Params): { isDir: boolean } | undefined {
  if (!path || isAbsolute(path) || path.includes("\0") || path.includes("\\")) return undefined;
  const segs = path.split("/");
  if (segs.some((s) => !s || s === "." || s === "..")) return undefined;
  if (rule === "SSH-PERMS") {
    if (path === ".ssh") return { isDir: true };
    if (segs.length === 2 && segs[0] === ".ssh") return { isDir: false };
    return undefined;
  }
  if (rule === "CRED-PERMS" && params.credentialFiles.includes(path)) return { isDir: false };
  return undefined;
}

/** Plans permission-tightening changes for K002 findings; ignores and non-mechanical rules stay untouched. */
export function plan(home: string, params: Params, result: CheckResult, ignores: Ignore[], opts: ModeOptions = {}): ModePlan {
  const out: ModePlan = { changes: [], fixed: [], byHand: [] };
  const byPath = new Map<string, ModeChange>();

  for (const f of result.findings) {
    if (shiftsIgnored(f, result.ignored)) {
      out.byHand.push({ finding: f, why: "an ignore names a later occurrence by its number, which this fix would shift" });
      continue;
    }
    if (f.rule !== "SSH-PERMS" && f.rule !== "CRED-PERMS") {
      out.byHand.push({ finding: f, why: BY_HAND[f.rule] ?? "no automatic fix" });
      continue;
    }
    if (isIgnored(f, result, ignores)) continue;
    const target = classifyPath(f.rule, f.path, params);
    if (!target) {
      out.byHand.push({ finding: f, why: "path is outside K002 permission scope or invalid" });
      continue;
    }
    try {
      const change = inspectMode(home, f.path!, target.isDir, opts);
      if (change.to === change.from) continue;
      if (!byPath.has(change.path)) byPath.set(change.path, change);
      out.fixed.push(f);
    } catch (error) {
      out.byHand.push({ finding: f, why: `file not changed: ${clean((error as Error).message, 200)}` });
    }
  }

  // Directories before files so ~/.ssh is tightened before its keys (and restored after them).
  out.changes = [...byPath.values()].sort((a, b) => Number(b.isDir) - Number(a.isDir) || a.path.localeCompare(b.path));
  return out;
}

async function main(home: string, write: boolean): Promise<number> {
  if (process.platform === "win32") {
    console.log("K002: skipped on Windows — POSIX permissions do not apply here. Nothing written.");
    return 0;
  }
  const params = kataParams<Params & { repo?: string }>(import.meta.dir);
  const ignores = readApplyIgnores();
  const kata = findKata(loadCatalog(), "K002")!;
  const rawParams = params as unknown as Record<string, unknown>;
  const check = async () => applyIgnores(await runCheck(kata, home, rawParams, { scope: "machine" }), ignores);

  const before = await check();
  if (before.status === "error") {
    console.error(`niwa: K002 error: ${before.error}`);
    return 3;
  }
  if (before.status === "skipped") {
    console.log(`K002: skipped — ${before.reason}. Nothing written.`);
    return 0;
  }

  const { changes, fixed, byHand } = plan(home, params, before, ignores);

  // When a repository is targeted (or niwa is called inside one), list its findings as by hand only.
  const repoByHand: { finding: Finding; why: string }[] = [];
  let repoIgnored: (Finding & { key: string; reason: string })[] = [];
  if (typeof params.repo === "string") {
    const repoResult = applyIgnores(await runCheck(kata, params.repo, rawParams, { scope: "repo" }), ignores);
    if (repoResult.status === "error") {
      console.error(`niwa: K002 repo check skipped: ${repoResult.error}`);
    } else if (repoResult.status === "findings" || repoResult.ignored?.length) {
      for (const f of repoResult.findings) repoByHand.push({ finding: f, why: BY_HAND[f.rule] ?? "no automatic fix" });
      repoIgnored = repoResult.ignored ?? [];
    }
  }

  const allByHand = [...byHand, ...repoByHand];
  const why = new Map(allByHand.map((b) => [sameFinding(b.finding), b.why]));
  const ignored = [...(before.ignored ?? []), ...repoIgnored].map((f) => `${describeFinding(f)} (${f.reason})`);
  const total = before.findings.length + repoByHand.length;
  console.log(formatSummary("K002", before.label, total, fixed.length, allByHand.length, ignored.length));

  if (changes.length > 0) console.log(`\n${changes.map((c) => `  ${formatChange(c)}`).join("\n")}`);

  if (!write || changes.length === 0) {
    printSection("Would fix", fixed.map(describeFinding));
    printSection("Remains", formatReasons(allByHand.map((b) => b.finding), why, BY_HAND));
    printSection("Ignored by the config, left as is", ignored);
    console.log(changes.length === 0 ? "\nNothing to write." : "\nNothing written. Run again with --write to apply these permission changes.");
    return 0;
  }

  let after = before;
  const problems = await chmodVerified(home, changes, async () => {
    after = await check();
    return unexpected(before.findings, fixed, after);
  });
  if (problems.length > 0) {
    printSection("Put back, nothing changed, unless a file is named as not restored", problems);
    return 1;
  }
  printSection("Changed", changes.map(formatChange));
  printSection("Gone from the check", fixed.map(describeFinding));
  printSection("Remains", formatReasons([...after.findings, ...repoByHand.map((b) => b.finding)], why, BY_HAND));
  printSection("Ignored by the config, left as is", ignored);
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

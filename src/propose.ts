// Opens what `bump` proved as a DRAFT pull request, for the owner to read and merge. The only push without his answer on a
// card, so everything it may touch is fixed here and not chosen by the receipt: his own repositories, one new branch
// under a reserved name, never the default branch, never a second proposal while one is open, never a merge.
import { readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename } from "node:path";
import { isSafePackageName, isTestCommand, type BumpReceipt } from "./bump";
import { isValidRepo, loadConfig, type Lang } from "./config";
import { branchOf, compareLockfiles, dict, LOCKFILES, parseLockfile, sameProject } from "./lockfile";
import { execute, redact, SAFE_GIT, safeGitEnv, type Env } from "./process";
import { REGISTRY_HOSTS } from "./proxy";
import { pushClean } from "./ship";
import { MESSAGES } from "./text";

const PREFIX = "teire/security-";
export const PROPOSAL_TITLE = /^fix\(deps\)!?: .* \((?:major, )?security\)\s*$/i;
const OPEN_PR_LIMIT = 200;
const PURE_INSTALL = /^(?:pnpm|bun|npm) (?:install|ci)(?:\s+[^&|;\n]*)?$/;
const VERSION = /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;
const STRATEGIES = new Set(["in-range", "direct", "override"]);
const BIDI_AND_FORMAT = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;
const sanitize = (t: string, isPublic: boolean) => {
  const clean = redact(t).replace(BIDI_AND_FORMAT, "").replaceAll("`", "'").replace(/\s+/g, " ").trim();
  return isPublic ? clean.replace(/(?:\/home|\/Users)\/[^/\s"'`|]+/g, "<home>") : clean;
};
const code = (t: string, isPublic = false) => `\`${sanitize(t, isPublic).replaceAll("|", "\\|").slice(0, 200) || "-"}\``;
const safeTitleName = (n: string) =>
  isSafePackageName(n) ? n : sanitize(n, true).replace(/@(?=[A-Za-z0-9-]+(?:\s|$))/g, "").replace(/[\[\]()<>|`]/g, "").replace(/\s+/g, " ").trim().slice(0, 80) || "package";
const safeTitleVersion = (v: string) =>
  VERSION.test(v) ? v : sanitize(v, true).replace(/[\[\]()<>|`]/g, "").replace(/\s+/g, " ").trim().slice(0, 40) || "version";
const npmPackageUrl = (name: string): string | null =>
  isSafePackageName(name) ? `https://www.npmjs.com/package/${name}` : null;

const ALLOWED_DEP_FILE = /^(?:package\.json|pnpm-workspace\.yaml|pnpm-lock\.yaml|bun\.lock|package-lock\.json)$/;
const ALLOWED_PKG_KEYS = new Set(["dependencies", "devDependencies", "optionalDependencies", "overrides", "pnpm"]);
const isForbiddenDir = (path: string) => path.split("/").some(s => s === ".." || s === ".git" || s === ".github" || s === ".source" || s === "node_modules");

function stripKeys(obj: Record<string, unknown>, keys: Set<string>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.has(k)));
}

async function verifyCommitDiff(git: (args: string[]) => Promise<{ code: number | null; stdout: string; stderr: string }>, r: BumpReceipt): Promise<void> {
  const diff = await git(["diff-tree", "-r", "--no-renames", "--raw", "-z", r.base, r.commit!]);
  if (diff.code !== 0) throw new Error("the proven commit diff cannot be read; nothing pushed");
  const expected = new Set(r.changedFiles);
  const seen = new Set<string>();
  const parts = diff.stdout.split("\0");
  if (parts.at(-1) === "") parts.pop();
  if (parts.length % 2 !== 0) throw new Error("malformed commit diff; nothing pushed");
  const show = async (sha: string, path: string): Promise<string> => {
    const x = await git(["show", `${sha}:${path}`]);
    if (x.code !== 0) throw new Error(`cannot read ${path} from commit; nothing pushed`);
    return x.stdout;
  };
  for (let i = 0; i < parts.length; i += 2) {
    const meta = parts[i]!, path = parts[i + 1]!;
    const match = /^:(\d{6}) (\d{6}) [0-9a-f]{40} [0-9a-f]{40} ([A-Z])\d*$/.exec(meta);
    if (!match) throw new Error("malformed commit diff; nothing pushed");
    const [, oldMode = "", newMode = ""] = match;
    if (oldMode === "120000" || newMode === "120000" || oldMode === "160000" || newMode === "160000") {
      throw new Error(`symlink or submodule mode refused for ${path}; nothing pushed`);
    }
    const name = basename(path);
    if (!path || path.startsWith("/") || isForbiddenDir(path) || !ALLOWED_DEP_FILE.test(name)) {
      throw new Error(`disallowed file in commit: ${path}; nothing pushed`);
    }
    if (!expected.has(path)) throw new Error(`unexpected changed files in commit: ${path}; nothing pushed`);
    seen.add(path);
    if (name === "package.json") {
      if (oldMode === "000000" || newMode === "000000") throw new Error(`package.json cannot be added or deleted: ${path}; nothing pushed`);
      const before = dict(JSON.parse(await show(r.base, path))), after = dict(JSON.parse(await show(r.commit!, path)));
      if (!Bun.deepEquals(stripKeys(before, ALLOWED_PKG_KEYS), stripKeys(after, ALLOWED_PKG_KEYS), true)) {
        throw new Error(`package.json changed outside dependencies/overrides: ${path}; nothing pushed`);
      }
      if (!Bun.deepEquals(before.pnpm, after.pnpm, true)) {
        if (before.pnpm !== undefined && (typeof before.pnpm !== "object" || before.pnpm === null || Array.isArray(before.pnpm)) || after.pnpm !== undefined && (typeof after.pnpm !== "object" || after.pnpm === null || Array.isArray(after.pnpm))) {
          throw new Error(`package.json changed pnpm settings outside overrides: ${path}; nothing pushed`);
        }
        const bp = dict(before.pnpm), ap = dict(after.pnpm);
        if (!Bun.deepEquals(stripKeys(bp, new Set(["overrides"])), stripKeys(ap, new Set(["overrides"])), true)) {
          throw new Error(`package.json changed pnpm settings outside overrides: ${path}; nothing pushed`);
        }
      }
    } else if (name === "pnpm-workspace.yaml") {
      if (newMode === "000000") throw new Error(`pnpm-workspace.yaml cannot be deleted: ${path}; nothing pushed`);
      const before = oldMode === "000000" ? {} : dict(Bun.YAML.parse(await show(r.base, path)));
      const after = dict(Bun.YAML.parse(await show(r.commit!, path)));
      if (!Bun.deepEquals(stripKeys(before, new Set(["overrides"])), stripKeys(after, new Set(["overrides"])), true)) {
        throw new Error(`pnpm-workspace.yaml changed outside overrides: ${path}; nothing pushed`);
      }
      if (after.overrides !== undefined) {
        if (after.overrides === null || typeof after.overrides !== "object" || Array.isArray(after.overrides) || !Object.values(after.overrides).every(v => typeof v === "string")) {
          throw new Error(`pnpm-workspace.yaml has non-string overrides: ${path}; nothing pushed`);
        }
      }
    } else if (LOCKFILES[name]) {
      if (oldMode === "000000" || newMode === "000000") throw new Error(`lockfile cannot be added or deleted: ${path}; nothing pushed`);
      const pm = LOCKFILES[name]!;
      const before = parseLockfile(pm, await show(r.base, path), REGISTRY_HOSTS);
      const after = parseLockfile(pm, await show(r.commit!, path), REGISTRY_HOSTS);
      const actions = r.applied.filter(a => a.lockfile === path);
      if (!actions.length) throw new Error(`no upgrade for lockfile ${path}; nothing pushed`);
      const allowMajors = r.major ? new Map(actions.filter(a => a.target !== "removed").map(a => [a.package, a.target])) : undefined;
      const { problems } = compareLockfiles(before, after, actions.map(a => a.package), allowMajors);
      for (const action of actions) {
        for (const copy of [action, ...(action.parentFix ? [action.parentFix] : [])]) {
          const id = `${copy.package}@${copy.current}`;
          if (!before.packages.has(id)) problems.push(`missing from base: ${id}`);
          if (after.packages.has(id)) problems.push(`still locked: ${id}`);
        }
        if (action.target !== "removed" && !after.packages.has(`${action.package}@${action.target}`)) {
          problems.push(`missing target: ${action.package}@${action.target}`);
        }
      }
      if (problems.length) throw new Error(`lockfile check failed for ${path}: ${problems.slice(0, 3).join("; ")}; nothing pushed`);
    }
  }
  if (seen.size !== expected.size) throw new Error("changed files do not match the receipt; nothing pushed");
}

function validateReceipt(raw: unknown): BumpReceipt {
  const r = raw as BumpReceipt | null;
  if (!r || typeof r !== "object" || Array.isArray(r)) throw new Error("malformed receipt; nothing pushed");
  if (r.version !== 2 || r.verdict !== "pass" || !r.commit || !r.branch || !r.worktree || !Array.isArray(r.applied) || !r.applied.length) {
    throw new Error("the receipt does not hold a proven commit; nothing pushed");
  }
  if (typeof r.repo !== "string" || !isValidRepo(r.repo) || typeof r.commit !== "string" || !/^[0-9a-f]{40}$/.test(r.commit) || typeof r.base !== "string" || !/^[0-9a-f]{40}$/.test(r.base)) {
    throw new Error("malformed receipt; nothing pushed");
  }
  if (typeof r.worktree !== "string" || r.worktree.includes("\0") || typeof r.branch !== "string" || r.branch.startsWith("-") || r.branch.startsWith("refs/") || /[\s\0:+*?\[\\^~]|\.\.|@\{/.test(r.branch)) {
    throw new Error("malformed receipt; nothing pushed");
  }
  if (!Array.isArray(r.remaining) || !r.remaining.every(x => typeof x === "string") || !Array.isArray(r.changedFiles) || !r.changedFiles.every(x => typeof x === "string")) {
    throw new Error("malformed receipt; nothing pushed");
  }
  if (r.partial !== (r.remaining.length > 0)) throw new Error("malformed receipt; nothing pushed");
  for (const a of r.applied) {
    const fix = a?.parentFix;
    if (fix && (typeof a.lockfile !== "string" || !LOCKFILES[basename(a.lockfile)] || !r.changedFiles.includes(a.lockfile))) {
      throw new Error("parent upgrade has no changed lockfile; nothing pushed");
    }
    if (fix !== undefined && (!fix || typeof fix.package !== "string" || !isSafePackageName(fix.package)
      || typeof fix.current !== "string" || !VERSION.test(fix.current) || a.strategy !== "in-range")) {
      throw new Error("malformed parent fix; nothing pushed");
    }
    if (!a || typeof a.package !== "string" || !isSafePackageName(a.package) || typeof a.current !== "string" || !VERSION.test(a.current)
      || typeof a.target !== "string" || (a.target !== "removed" && !VERSION.test(a.target))
      || typeof a.strategy !== "string" || !STRATEGIES.has(a.strategy)) {
      throw new Error("malformed receipt; nothing pushed");
    }
  }
  if (r.major !== undefined) {
    const m = r.major;
    if (!m || typeof m !== "object" || Array.isArray(m)
      || typeof m.package !== "string" || !isSafePackageName(m.package)
      || typeof m.from !== "string" || !VERSION.test(m.from)
      || typeof m.to !== "string" || !VERSION.test(m.to)) {
      throw new Error("malformed major receipt; nothing pushed");
    }
    if (branchOf(m.from) === branchOf(m.to)) throw new Error("major receipt does not cross a major version; nothing pushed");
    const companions = m.companions ?? [];
    if (!Array.isArray(companions) || new Set(companions).size !== companions.length
      || companions.some(c => typeof c !== "string" || !isSafePackageName(c) || c === m.package || !sameProject(m.package, c))) {
      throw new Error("malformed major companions; nothing pushed");
    }
    const allowedApplied = new Set([m.package, ...companions]);
    if (!r.applied.some(a => a.package === m.package && a.current === m.from && a.target === m.to)
      || r.applied.some(a => !allowedApplied.has(a.package))) {
      throw new Error("major receipt applied packages do not match; nothing pushed");
    }
  }
  if (r.bun !== undefined && (typeof r.bun !== "string" || !VERSION.test(r.bun))) throw new Error("malformed receipt; nothing pushed");
  if (!Array.isArray(r.baseSteps) || !Array.isArray(r.candidateSteps) || r.baseSteps.length !== r.candidateSteps.length) {
    throw new Error("malformed receipt; nothing pushed");
  }
  for (let i = 0; i < r.baseSteps.length; i++) {
    const b = r.baseSteps[i]!, c = r.candidateSteps[i]!;
    if (!b || typeof b.command !== "string" || !c || typeof c.command !== "string") throw new Error("malformed receipt; nothing pushed");
    if (b.exit === 0 && !b.timedOut && (c.exit !== 0 || c.timedOut)) throw new Error("the receipt records a regression; nothing pushed");
  }
  const hasProven = r.candidateSteps.some((c, i) => !PURE_INSTALL.test(c.command) && c.exit === 0 && !c.timedOut && r.baseSteps[i]?.exit === 0 && !r.baseSteps[i]?.timedOut);
  if (!hasProven) throw new Error("the receipt does not hold a proven check; nothing pushed");
  if (r.major) {
    const hasMajorTest = r.candidateSteps.some((c, i) =>
      !PURE_INSTALL.test(c.command) && isTestCommand(c.command) && c.exit === 0 && !c.timedOut
      && r.baseSteps[i]?.exit === 0 && !r.baseSteps[i]?.timedOut);
    if (!hasMajorTest) throw new Error("a major receipt requires a test check passing before and after; nothing pushed");
  }
  return r;
}

/** What the owner needs to decide. What is still vulnerable is only counted in a public repository. */
export function describe(r: BumpReceipt, isPublic: boolean, lang: Lang = "en"): { title: string; body: string } {
  const t = MESSAGES[lang].propose;
  const names = [...new Set(r.applied.map(a => safeTitleName(a.package)))];
  const title = r.major
    ? `fix(deps)!: ${safeTitleName(r.major.package)} ${safeTitleVersion(r.major.from)} -> ${safeTitleVersion(r.major.to)} (major, security)`
    : `fix(deps): ${names.slice(0, 3).join(", ")}${names.length > 3 ? ` and ${names.length - 3} more` : ""} (security)`;
  const passed = r.candidateSteps.filter((s, i) => s.exit === 0 && r.baseSteps[i]?.exit === 0).map(s => s.command);
  const failed = r.candidateSteps.filter(s => s.exit !== 0).map(s => s.command);
  const retried = r.candidateSteps.filter(s => s.retried && passed.includes(s.command)).map(s => s.command);
  const tested = passed.some(isTestCommand);
  const overrides = r.applied.filter(a => a.strategy === "override");
  const how = (s: string) => (Object.hasOwn(t.how, s) ? t.how[s]! : code(String(s), isPublic));
  const c = (s: string) => code(s, isPublic);
  const majorUrl = r.major ? npmPackageUrl(r.major.package) : null;
  const intro = r.major
    ? [
        t.majorIntro(c(safeTitleName(r.major.package)), c(safeTitleVersion(r.major.from)), c(safeTitleVersion(r.major.to))),
        ...(majorUrl ? [t.majorLink(majorUrl)] : []),
        t.majorReleaseNotes,
        ...(r.major.companions?.length ? [t.majorCompanions(r.major.companions.map(x => c(safeTitleName(x))).join(", "))] : []),
      ]
    : [t.intro];
  const body = [
    ...intro,
    "", t.fixedHeading, t.tableHeader, "|---|---|---|---|",
    ...r.applied.map(a => `| ${c(a.package)} | ${c(a.current)} | ${c(a.target)} | ${how(a.strategy)} |`),
    ...(overrides.length ? ["", t.overrideNote(overrides.map(a => c(a.package)).join(", "))] : []),
    "", t.verifiedHeading,
    t.rescanBullet,
    t.passedBullet(passed.map(c).join(", ") || t.nothing),
    ...(failed.length ? [t.notProvenBullet(failed.map(c).join(", "))] : []),
    ...(retried.length ? [t.retriedBullet(retried.map(c).join(", "))] : []),
    ...(tested ? [] : [t.noTestWarning]),
    t.packagesChanged(r.lockfileChanges.length, r.minAgeDays),
    ...(r.bun ? [t.bunLock(VERSION.test(r.bun) ? r.bun : c(r.bun))] : []),
    "", t.remainingHeading,
    r.remaining.length === 0 ? t.noRemaining
      : isPublic ? t.remainingPublic(r.remaining.length) : r.remaining.map(x => `- ${c(x)}`).slice(0, 30).join("\n"),
  ].join("\n");
  return { title, body };
}

export async function propose(
  receiptFile: string,
  env: Env,
  { exec = execute }: { exec?: typeof execute } = {},
): Promise<{ url: string; branch: string }> {
  const { config } = loadConfig(env);
  const r = validateReceipt(JSON.parse(readFileSync(receiptFile, "utf8")));
  // The owner's own login on github.com only: never the bot token, enterprise host/token or inherited git vars.
  // Case-insensitive so lowercase variants on Windows cannot slip through.
  const own: Env = Object.fromEntries(Object.entries(env).filter(([k]) => !/^(?:GH_TOKEN|GITHUB_TOKEN|GH_HOST|GH_ENTERPRISE_TOKEN|GITHUB_ENTERPRISE_TOKEN|GH_REPO|GIT_)/i.test(k)));
  const gitEnv = safeGitEnv(env);
  const git = (args: string[]) => exec(["git", "--no-replace-objects", ...SAFE_GIT, ...args], r.worktree!, gitEnv, 60_000);
  const gh = async (...args: string[]) => {
    const x = await exec(["gh", ...args], tmpdir(), own, 60_000);
    if (x.code !== 0) throw new Error(`gh ${args[0]} failed: ${redact(x.stderr || x.stdout).trim().slice(-300)}`);
    return x.stdout.trim();
  };
  const validBranch = await git(["check-ref-format", "--branch", r.branch!]);
  if (validBranch.code !== 0) throw new Error("malformed receipt; nothing pushed");
  // Raw commit object headers ignore grafts, shallow boundaries and refs/replace.
  const commitObj = await git(["cat-file", "commit", r.commit!]);
  if (commitObj.code !== 0) throw new Error("the proven commit cannot be read; nothing pushed");
  const header = commitObj.stdout.split("\n\n", 1)[0] ?? "";
  const parents = header.split("\n").filter(l => l.startsWith("parent ")).map(l => l.slice(7));
  if (parents.length !== 1 || parents[0] !== r.base) throw new Error("the proven commit must have the base commit as its sole parent; nothing pushed");
  // Such a repository takes its pull requests on TanStack Source: GitHub only mirrors it.
  for (const sha of new Set([r.base, r.commit!])) {
    const source = await git(["ls-tree", "--name-only", "-z", sha]);
    if (source.code !== 0) throw new Error("the proven commit cannot be read; nothing pushed");
    if (source.stdout.split("\0").some(name => name.toLowerCase() === ".source")) {
      throw new Error("this repository is run from TanStack Source (.source/): open the pull request there; nothing pushed");
    }
  }
  await verifyCommitDiff(git, r);
  const full = `${config.owner}/${r.repo}`;
  const info = JSON.parse(await gh("repo", "view", full, "--json", "nameWithOwner,visibility,isArchived,isFork,defaultBranchRef")) as { nameWithOwner?: string; visibility?: string; isArchived?: boolean; isFork?: boolean; defaultBranchRef?: { name?: string } | null };
  if (typeof info.nameWithOwner !== "string" || info.nameWithOwner.toLowerCase() !== full.toLowerCase() || info.isArchived !== false || info.isFork !== false) throw new Error(`${full} is not an active repository of the owner; nothing pushed`);
  const target = info.defaultBranchRef?.name;
  const branch = `${PREFIX}${r.commit!.slice(0, 10)}`;
  if (!target || typeof target !== "string" || target.startsWith("-") || branch === target) throw new Error(`${full} has an unusable default branch; nothing pushed`);
  const open = JSON.parse(await gh("pr", "list", "-R", full, "--state", "open", "--limit", String(OPEN_PR_LIMIT), "--json", "headRefName,title,url")) as { headRefName: string; title: string; url: string }[];
  if (!Array.isArray(open) || open.length >= OPEN_PR_LIMIT) throw new Error("too many open pull requests to confirm none is open; nothing pushed");
  const same = open.find(p => p.headRefName.toLowerCase().startsWith(PREFIX) || PROPOSAL_TITLE.test(p.title));
  if (same) throw new Error(`a security proposal is already open: ${same.url}`);
  if (await gh("api", `repos/${full}/commits/${encodeURIComponent(target)}`, "--jq", ".sha") !== r.base) throw new Error(`${target} moved since the proof; run bump again`);
  const { title, body } = describe(r, info.visibility !== "PRIVATE", config.lang);
  await pushClean(r.worktree!, r.commit!, branch, `https://github.com/${full}.git`, env, `refs/heads/${r.branch}`, exec);
  return { url: await gh("pr", "create", "--draft", "-R", full, "--head", branch, "--base", target, "--title", title, "--body", body), branch };
}

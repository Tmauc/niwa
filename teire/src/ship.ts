// A lot is prepared before its worker starts (frozen inputs the worker cannot touch), verified,
// then shipped only after the owner's answer on the approval item names the verified commit.
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { isValidOwner, isValidRepo, loadConfig, resolveTool } from "./config";
import { execute, envValue, privateMode, replaceFileSync, SAFE_GIT, safeGitEnv, type Env } from "./process";
import { MESSAGES } from "./text";
import { verify, type Receipt } from "./verify";

export interface Lot {
  version: 1; item: number; origin: string; repo: string; defaultBranch: string; base: string;
  commands: string[]; createdAt: string; verified?: { candidate: string; at: string };
  /** Set by `teire fix`: the commit niwa's own fixes made, and the targeted keys they leave. */
  fix?: { commit: string; left: string[] };
}

const OWNER_REMOTE = /^(?:git@github\.com:|https:\/\/github\.com\/|ssh:\/\/git@github\.com\/)([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?$/;
const callerHome = (env: Env, platform: NodeJS.Platform = process.platform) =>
  envValue(env, "HOME", platform) || (platform === "win32" ? envValue(env, "USERPROFILE", platform) : undefined) || homedir();
export const stateDir = (env: Env, platform: NodeJS.Platform = process.platform) =>
  join(envValue(env, "XDG_STATE_HOME", platform) || join(callerHome(env, platform), ".local/state"), "teire");
export const lotDir = (env: Env, item: number) => join(stateDir(env), `item-${item}`);
export const readLot = (dir: string): Lot => JSON.parse(readFileSync(join(dir, "lot.json"), "utf8"));
export const writeLot = (dir: string, lot: Lot) => {
  const file = join(dir, "lot.json"), tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, JSON.stringify(lot, null, 2) + "\n", { mode: privateMode(false) });
  try { replaceFileSync(tmp, file); } finally { rmSync(tmp, { force: true }); }
};

async function sh(argv: string[], cwd: string, env: Env, timeoutMs = 120_000) {
  const r = await execute(argv, cwd, env, timeoutMs);
  if (r.code !== 0) throw new Error(`${argv.slice(0, 3).join(" ")} failed: ${(r.stderr || r.stdout).trim().slice(-300)}`);
  return r.stdout.trim();
}

/** Repository name when the remote is one of `owner`'s GitHub repositories, else null. */
export function ownerRepo(remoteUrl: string, owner: string): string | null {
  if (!isValidOwner(owner)) return null;
  const match = OWNER_REMOTE.exec(remoteUrl.trim());
  if (!match) return null;
  const [, remoteOwner = "", repo = ""] = match;
  if (!isValidOwner(remoteOwner) || remoteOwner.toLowerCase() !== owner.toLowerCase() || !isValidRepo(repo)) return null;
  return repo;
}

/** Builds the argv for the configured approval command, substituting `{item}` or appending the id. */
export function renderApprovalCommand(template: string[], item: number): string[] {
  if (!Number.isSafeInteger(item) || item <= 0) throw new Error("--item must be a positive integer");
  const id = String(item);
  let substituted = false;
  const argv = template.map(arg => {
    if (!arg.includes("{item}")) return arg;
    substituted = true;
    return arg.replaceAll("{item}", id);
  });
  return substituted ? argv : [...argv, id];
}

/**
 * Finds the owner's go for this commit in approval JSON output: `result.events[]` (or top-level `events[]`), each
 * `{ kind: "commented", actor: { kind: "owner" | "bot" }, data: { text }, at: <epoch ms> }`. Only an owner
 * comment dated after `since` that asks to push the commit (sha7) without a negation counts; bot comments and
 * question options never do, even with the same words. Returns the matching text.
 */
export function findApproval(itemJson: unknown, sha7: string, since: string): string | null {
  const root = itemJson as { result?: { events?: unknown }; events?: unknown } | null;
  const events = root?.result?.events ?? root?.events;
  if (!Array.isArray(events) || !/^[0-9a-f]{7,40}$/i.test(sha7)) return null;
  const after = new Date(since).getTime();
  const hasSha = new RegExp(`(?<![0-9a-f])${sha7}(?![0-9a-f])`, "i");
  const refusal = /\b(?:ne|pas|non|don'?t|not|stop|attends?|wait|hold|later|sans)\b|abandon|relire|annul/i;
  const ownerComments = (events as { kind?: unknown; actor?: { kind?: unknown }; data?: { text?: unknown }; at?: unknown }[])
    .filter((e): e is { kind: "commented"; actor: { kind: "owner" }; data: { text: string }; at: number } =>
      e?.kind === "commented" && e.actor?.kind === "owner" && typeof e.data?.text === "string" && typeof e.at === "number" && e.at > after)
    .sort((a, b) => b.at - a.at);
  for (const event of ownerComments) {
    const text = event.data.text;
    // A newer refusal or cancellation overrides any older approval on the item.
    if (refusal.test(text)) return null;
    if (!hasSha.test(text)) continue;
    if (/\?/.test(text)) return null;
    if (/\b(?:pousse[rz]?|push)\b/i.test(text)) return text;
  }
  return null;
}

export async function prepare(p: { item: number; origin: string; keysFile: string; commands: string[] }, env: Env): Promise<Lot> {
  const { config: teireConfig } = loadConfig(env);
  const dir = lotDir(env, p.item);
  if (existsSync(join(dir, "lot.json"))) throw new Error(`Lot ${p.item} already prepared in ${dir}`);
  const config = envValue(env, "NIWA_CONFIG") || join(envValue(env, "XDG_CONFIG_HOME") || join(callerHome(env), ".config"), "niwa/config.json");
  if (!existsSync(config)) throw new Error(`niwa has no config at ${config}: a lot freezes it. Create it, or set NIWA_CONFIG`);
  const git = (...args: string[]) => sh(["git", "-C", p.origin, ...args], p.origin, env);
  const repo = ownerRepo(await git("remote", "get-url", "origin"), teireConfig.owner);
  if (!repo) throw new Error(`The origin remote is not a ${teireConfig.owner} GitHub repository`);
  await git("fetch", "--quiet", "origin");
  const defaultBranch = (await git("symbolic-ref", "--short", "refs/remotes/origin/HEAD")).replace(/^origin\//, "");
  const base = await git("rev-parse", `origin/${defaultBranch}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  copyFileSync(config, join(dir, "niwa.json")); chmodSync(join(dir, "niwa.json"), privateMode(true));
  copyFileSync(p.keysFile, join(dir, "keys.txt")); chmodSync(join(dir, "keys.txt"), privateMode(true));
  const lot: Lot = { version: 1, item: p.item, origin: p.origin, repo, defaultBranch, base, commands: p.commands, createdAt: new Date().toISOString() };
  writeLot(dir, lot);
  return lot;
}

async function verifyLot(dir: string, lot: Lot, worktree: string, niwa: string, env: Env): Promise<Receipt> {
  const out = join(dir, `receipt-${Date.now()}.json`);
  // niwa's fixes do edit bunfig.toml or pyproject.toml. That is allowed for the exact commit `teire fix`
  // made, never for one built on it: its SHA is the proof that nobody else touched the content.
  const head = await sh(["git", ...SAFE_GIT, "-C", worktree, "rev-parse", "HEAD"], dir, safeGitEnv(env));
  const own = lot.fix?.commit === head;
  let allowConfig = false;
  if (own) {
    const changed = (await sh(["git", ...SAFE_GIT, "-C", worktree, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", lot.base, head], dir, safeGitEnv(env))).split("\0").filter(Boolean);
    const otherConfig = changed.some(p => {
      const n = basename(p);
      if (/^(?:bunfig\.toml|pyproject\.toml)$/i.test(n)) return false;
      return /^(?:vitest|jest|eslint|prettier)\.config\.[^/]+$/.test(n) || /^\.eslintrc(?:\..+)?$/.test(n) || /^tsconfig(?:\.[^/]+)?\.json$/.test(n) || /^biome\.jsonc?$/.test(n) || /^\.?ruff\.toml$/.test(n) || /^(?:pytest\.ini|mypy\.ini|\.flake8|setup\.cfg|Makefile|justfile)$/i.test(n);
    });
    allowConfig = !otherConfig;
  }
  return verify({ worktree, base: lot.base, keysFile: join(dir, own ? "keys-fixed.txt" : "keys.txt"), out, origin: lot.origin,
    niwa, config: join(dir, "niwa.json"), allowSensitive: false, allowFlags: allowConfig ? ["verification-config-changed"] : [],
    commands: lot.commands, timeoutMs: 300_000, cwd: dir }, env);
}

/** Verifies the worker's commit with the lot's frozen inputs and records it as the one a card may approve. */
export async function check(item: number, worktree: string, env: Env): Promise<Receipt> {
  const { config } = loadConfig(env);
  const niwa = resolveTool("niwa", config.niwa, env);
  const dir = lotDir(env, item), lot = readLot(dir);
  const receipt = await verifyLot(dir, lot, worktree, niwa, env);
  if (receipt.verdict === "pass" && receipt.candidate) { lot.verified = { candidate: receipt.candidate, at: receipt.finishedAt }; writeLot(dir, lot); }
  return receipt;
}

export interface Shipped { branch: string; sha: string; pr: string | null; compare: string }

/**
 * Pushes from a fresh repository that holds the commit and nothing else. The configuration of the verified one may have
 * been written by a worker: pushurl, insteadOf, sshCommand, proxies, credential helpers and hooks there never matter.
 * The owner's global configuration is not read either; over https his login comes from gh, as for the pull request.
 */
export async function pushClean(
  worktree: string,
  sha: string,
  branch: string,
  url: string,
  env: Env,
  ref = "HEAD",
  exec: typeof execute = execute,
): Promise<void> {
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("invalid commit SHA; nothing pushed");
  if (!branch || branch.startsWith("-") || branch.startsWith("refs/") || /[\s\0:+*?\[\\^~]|\.\.|@\{/.test(branch)) throw new Error("invalid branch name; nothing pushed");
  if (!ref || ref.startsWith("-") || ref.startsWith("+") || /[\s\0:]/.test(ref)) throw new Error("invalid ref; nothing pushed");
  const dir = mkdtempSync(join(tmpdir(), "teire-push-"));
  const rest: Env = Object.fromEntries(Object.entries(env).filter(([k]) => !/^(?:GH_TOKEN|GITHUB_TOKEN|GIT_SSH|GIT_SSH_COMMAND)$/i.test(k)));
  const gitEnv: Env = { ...safeGitEnv(rest), ...(rest.XDG_CONFIG_HOME ? { XDG_CONFIG_HOME: rest.XDG_CONFIG_HOME } : {}) };
  const git = async (...args: string[]) => {
    const argv = ["git", "--no-replace-objects", ...SAFE_GIT, "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential", "-C", dir, ...args];
    const r = await exec(argv, dir, gitEnv, 120_000);
    if (r.code !== 0) throw new Error(`${argv.slice(0, 3).join(" ")} failed: ${(r.stderr || r.stdout).trim().slice(-300)}`);
    return r.stdout.trim();
  };
  try {
    await git("init", "--quiet", "--bare");
    await git("check-ref-format", "--branch", branch);
    await git("fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--update-shallow", "--", resolve(worktree), ref);
    if (await git("rev-parse", "FETCH_HEAD") !== sha) throw new Error(`${ref} moved during the push; nothing pushed`);
    if (await git("cat-file", "-t", sha) !== "commit") throw new Error(`${ref} is not a commit; nothing pushed`);
    await git("push", "--quiet", url, `${sha}:refs/heads/${branch}`);
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** Pushes the approved commit to teire/item-<n> and opens a draft PR. Never merges, never forces. */
export async function ship(item: number, worktree: string, env: Env, itemJson?: string): Promise<Shipped> {
  const { config } = loadConfig(env);
  const owner = config.owner;
  const niwa = resolveTool("niwa", config.niwa, env);
  if (itemJson === undefined && !config.approvalCommand) {
    throw new Error('approvalCommand is not configured: set "approvalCommand" in the teire config before running ship; nothing pushed');
  }
  const dir = lotDir(env, item), lot = readLot(dir);
  if (!lot.verified) throw new Error("No verified commit: run `teire check` and post the card first");
  const receipt = await verifyLot(dir, lot, worktree, niwa, env);
  if (receipt.verdict !== "pass") throw new Error(`Verification is ${receipt.verdict} now; nothing pushed`);
  if (receipt.candidate !== lot.verified.candidate) throw new Error("HEAD is not the commit shown on the card; verify and ask again");
  const sha = receipt.candidate, sha7 = sha.slice(0, 7);
  const shown = itemJson ?? await sh(renderApprovalCommand(config.approvalCommand!, item), dir, env);
  writeFileSync(join(dir, `item-${Date.now()}.json`), shown, { mode: 0o600 });
  if (!findApproval(JSON.parse(shown), sha7, lot.verified.at)) throw new Error(`No answer from the owner approving ${sha7} after ${lot.verified.at}; nothing pushed`);
  const remote = (await sh(["git", ...SAFE_GIT, "-C", worktree, "config", "--get", "remote.origin.url"], worktree, safeGitEnv(env))).trim();
  if (ownerRepo(remote, owner) !== lot.repo) throw new Error(`The worktree remote is not the lot's ${owner} repository; nothing pushed`);
  const branch = `teire/item-${item}`;
  await pushClean(worktree, sha, branch, remote.startsWith("https:") ? `https://github.com/${owner}/${lot.repo}.git` : `git@github.com:${owner}/${lot.repo}.git`, env);
  const compare = `https://github.com/${owner}/${lot.repo}/compare/${lot.defaultBranch}...${branch}?expand=1`;
  // Draft PR with the owner's own gh auth, not the bot's read-only token; the compare URL is the fallback.
  const ghEnv: Env = Object.fromEntries(Object.entries(env).filter(([k]) => !/^(?:GH_TOKEN|GITHUB_TOKEN)$/i.test(k)));
  const msg = MESSAGES[config.lang].ship;
  const pr = await execute(["gh", "pr", "create", "--draft", "-R", `${owner}/${lot.repo}`, "--head", branch, "--base", lot.defaultBranch,
    "--title", msg.title(item), "--body", msg.body(receipt.patch.sha256 ?? "n/a", item)], worktree, ghEnv, 60_000);
  return { branch, sha, pr: pr.code === 0 ? pr.stdout.trim() : null, compare };
}

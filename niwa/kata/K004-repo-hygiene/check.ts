// K004 repo-hygiene. Work that exists on this machine only: changes left uncommitted, commits never
// pushed, branches without upstream, a detached HEAD, a repository without remote. No network: a
// remote is never contacted, only compared with what git already knows of it.
import { join } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, changedFiles, finding, git, lstat, main } from "../../src/kit";
import { type Finding, plural } from "../../src/run";

export interface Params {
  staleDays: number;
  unpushedDays: number;
  highCommits: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const DAY = 86_400_000;
const days = (ms: number) => Math.floor(ms / DAY);

/** Changed or new files (not ignored) whose last modification is older than staleDays. */
function staleChanges(dir: string, params: Params, env: Env, now: number): Finding[] {
  const old: [string, number][] = [];
  for (const path of changedFiles(dir, env)) {
    const st = lstat(join(dir, path));
    if (st && now - st.mtimeMs > params.staleDays * DAY) old.push([path, now - st.mtimeMs]);
  }
  if (old.length === 0) return [];
  const [path, age] = old.sort((a, b) => b[1] - a[1])[0]!;
  return [finding("STALE-CHANGES", "medium",
    `${old.length} file(s) modified or new, uncommitted for over ${params.staleDays} d (oldest: ${path}, ${days(age)} d): this work only exists here. Commit it on a branch (git switch -c wip/<name> && git add -A && git commit -m wip && git push -u origin HEAD) or abandon it.`)];
}

/**
 * Commit times reachable from `ref` (a full refname or HEAD) and from none of the `not` refs: rev-list
 * is plumbing (no signature check, no pretty format), the ref goes after --end-of-options.
 */
function times(dir: string, ref: string, not: string[], env: Env): number[] {
  const out = git(dir, ["rev-list", "--timestamp", "--not", ...not, "--not", "--end-of-options", ref], env).out;
  return out.split("\n").filter(Boolean).map((line) => Number(line.split(" ")[0]) * 1000);
}

/** The oldest of the times (no spread: a branch may hold 100 000 commits). */
const oldest = (list: number[]) => list.reduce((a, b) => Math.min(a, b), Infinity);

/** A short name for messages: refs/heads/x → x, refs/remotes/o/x → o/x. */
const short = (ref: string) => ref.replace(/^refs\/(heads|remotes)\//, "");

function branches(dir: string, remote: string, params: Params, env: Env, now: number): Finding[] {
  // Full refnames: a branch named --output=… stays refs/heads/--output=…, never read as an option.
  const refs = git(dir, ["for-each-ref", "--format=%(refname)%00%(upstream)%00%(upstream:remotename)%00%(upstream:track)", "refs/heads"], env).out.split("\n").filter(Boolean);
  const out: Finding[] = [];
  for (const line of refs) {
    const [ref = "", upstreamRef = "", upstreamRemote = "", track = ""] = line.split("\0");
    const branch = short(ref);
    // A local upstream (feat follows main) puts nothing on a remote: same as none.
    const upstream = upstreamRef.startsWith("refs/remotes/") && track !== "[gone]" ? upstreamRef : "";
    if (upstream && !track.includes("ahead")) continue;
    const local = times(dir, ref, upstream ? [upstream] : ["--remotes"], env);
    if (local.length === 0) continue;
    const age = now - oldest(local);
    if (age <= params.unpushedDays * DAY) continue;
    const what = `${local.length} commit(s) on no remote, the oldest ${days(age)} d ago`;
    // A branch deleted on the remote was most often merged there, squashed: its commits are rarely the only copy.
    const severity = local.length >= params.highCommits && track !== "[gone]" ? "high" : "medium";
    if (upstream) {
      out.push(finding("UNPUSHED", severity, `branch "${branch}": ${what}, ahead of ${short(upstream)}. git push ${upstreamRemote || remote} ${branch}`, undefined, branch));
    } else {
      const why = track === "[gone]" ? `: its upstream ${short(upstreamRef)} was deleted` : upstreamRef ? `: its upstream ${short(upstreamRef)} is a local branch` : "without upstream";
      out.push(finding("NO-UPSTREAM", severity,
        `branch "${branch}" ${why}, ${what}. git push -u ${remote} ${branch}; or, if this work is abandoned or already merged elsewhere, delete the branch (git branch -D ${branch}).`,
        undefined, branch));
    }
  }
  return out;
}

/** A detached HEAD; medium when it holds old commits found on no branch and no remote (lost at the next switch). */
function detached(dir: string, params: Params, env: Env, now: number): Finding[] {
  if (git(dir, ["symbolic-ref", "-q", "HEAD"], env, [0, 1]).code === 0) return [];
  const at = git(dir, ["rev-parse", "--short", "HEAD"], env, [0, 128]).out;
  const lost = at ? times(dir, "HEAD", ["--branches", "--remotes"], env) : [];
  const age = now - oldest(lost);
  const keep = "git switch <branch>; to keep the work: git switch -c <new-branch>.";
  if (lost.length > 0 && age > params.unpushedDays * DAY) {
    return [finding("DETACHED", "medium", `detached HEAD at ${at} with ${lost.length} commit(s) on no branch and no remote, the oldest ${days(age)} d ago: they are lost when switching branches. ${keep}`)];
  }
  return [finding("DETACHED", "low", `detached HEAD${at ? ` at ${at}` : ""}: a commit made here is lost when switching branches. ${keep}`)];
}

export function check(dir: string, params: Params = DEFAULTS, env: Env = process.env, now = Date.now()): Finding[] {
  const out = [...staleChanges(dir, params, env, now), ...detached(dir, params, env, now)];
  const remotes = git(dir, ["remote"], env).out.split("\n").filter(Boolean);
  if (remotes.length === 0) {
    const commits = Number(git(dir, ["rev-list", "--count", "--all"], env).out);
    out.push(finding("NO-REMOTE", commits >= params.highCommits ? "high" : "medium",
      `no remote: this repository (${commits === 0 ? "no commit yet" : plural(commits, "commit")}) only exists on this machine. ${commits === 0 ? "git add -A && git commit, then " : ""}git remote add origin <url> && git push -u origin --all; if intended (sandbox), add a niwa ignore.`));
  } else {
    out.push(...branches(dir, remotes.includes("origin") ? "origin" : remotes[0]!, params, env, now));
  }
  return out;
}

if (import.meta.main) main(() => check(process.argv[2]!, DEFAULTS));

// Repositories a "repo" kata runs on when none is named: found under the roots, one per identity.
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { type Identity, repoIdentity } from "./identity";
import { excluded, realPath } from "./kit";

/** Folders below a root searched for repositories: ~/Repo/org/group/app is 3 deep. */
export const MAX_DEPTH = 6;

/**
 * Git repositories under the roots, at most MAX_DEPTH folders below each (a root as wide as ~ would
 * otherwise walk all of ~/Library). A folder holding a .git (a folder, or a file for a worktree or a
 * submodule) is one, and is not searched further: a repository nested in it is not listed. Hidden
 * folders, node_modules and symbolic links are not entered; an unreadable folder is passed over.
 * A folder that is an exclusion or under one (compared as real paths) is neither listed nor entered.
 */
export function findRepos(roots: string[], exclude: string[] = []): string[] {
  const found: string[] = [];
  const out = exclude.map(realPath);
  // realDir follows dir: no link is entered below a root, so a child's real path is its parent's plus its name.
  const walk = (dir: string, realDir: string, depth: number) => {
    if (excluded(realDir, out)) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    if (entries.some((e) => e.name === ".git")) {
      found.push(dir);
      return;
    }
    if (depth >= MAX_DEPTH) return;
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) if (e.isDirectory() && !e.name.startsWith(".") && e.name !== "node_modules") walk(join(dir, e.name), join(realDir, e.name), depth + 1);
  };
  for (const root of roots) walk(root, realPath(root), 0);
  return found;
}

/**
 * One target per repository, the first met: the same identity (a repository cloned twice, its
 * worktrees) counts once. A repository without identity is kept apart by its real path; one git
 * cannot read keeps no identity, so the runner reports the error.
 */
export function uniqueRepos(dirs: string[]): { dir: string; identity?: Identity }[] {
  const seen = new Set<string>();
  const out: { dir: string; identity?: Identity }[] = [];
  for (const dir of dirs) {
    let identity: Identity | undefined;
    try {
      identity = repoIdentity(dir);
    } catch {
      identity = undefined;
    }
    const key = identity && "id" in identity ? identity.id : realPath(dir);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(identity ? { dir, identity } : { dir });
  }
  return out;
}

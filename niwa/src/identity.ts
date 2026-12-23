// Identity of a check target, the first part of every finding key: stable across moves, folder
// renames and machines, readable in a report, obtained without writing to the repo nor using the network.
import { createHash } from "node:crypto";
import { realpathSync } from "node:fs";
import { hostname } from "node:os";
import { basename } from "node:path";
import { git as kitGit } from "./kit";

/** `id` goes into finding keys, `label` is what a report shows. */
export type Identity = { id: string; label: string };

/** The hardened git of kit.ts (a discovered repository is untrusted too); ok false on failure. */
function git(dir: string, args: string[]): { ok: boolean; out: string } {
  try {
    return { ok: true, out: kitGit(dir, args, process.env).out.trim() };
  } catch {
    return { ok: false, out: "" };
  }
}

/**
 * A network remote URL as `host/path` in lower case, without scheme, credentials, port, query or
 * trailing `.git`. Undefined for a local remote (path, file://), which says nothing stable.
 */
export function normalizeRemote(url: string): string | undefined {
  const u = url.trim();
  // A remote helper (`git::https://…`) or anything else unusual falls back to the root commit.
  // A Windows path too (C:/repo, C:\repo, \\server\share, .\repo): git reads C:/x as a drive, not as host C.
  if (/^(\/|\.\.?[\\/]|~|file:|[a-z]:[\\/]|\\)/i.test(u) || u.includes("::")) return undefined;
  let host: string;
  let path: string;
  // A URL with a scheme is parsed as such only, never as scp: the authority ends at the first / ? or #.
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)(.*)$/i.exec(u);
  const scp = /^(?:[^/@]+@)?([^/:]+):(.+)$/.exec(u);
  if (u.includes("://")) {
    if (!withScheme) return undefined;
    [host, path] = [withScheme[1]!.replace(/^.*@/, "").replace(/:\d*$/, ""), withScheme[2]!];
  } else if (scp) [host, path] = [scp[1]!, scp[2]!];
  else return undefined;
  path = path.split(/[?#]/)[0]!.replace(/^\/+|\/+$/g, "").replace(/\.git$/i, "").replace(/\/+$/, "");
  const id = `${host}/${path}`.toLowerCase();
  // Safe by construction: credentials can only survive a misparse next to an @ or a :, so an id
  // holding either (or anything but a plain host name) is refused.
  return /^[a-z0-9.-]+\/[^\s|@:]+$/.test(id) ? id : undefined;
}

/** Oldest root commit reachable from `rev` (by commit time, then SHA), or undefined. */
function rootCommit(dir: string, rev: string): string | undefined {
  const { ok, out } = git(dir, ["rev-list", "--max-parents=0", "--format=%ct %H", ...(rev === "--all" ? ["--all"] : ["--end-of-options", rev])]);
  if (!ok) return undefined;
  const roots = out
    .split("\n")
    .filter((line) => line && !line.startsWith("commit "))
    .map((line) => line.split(" ") as [string, string])
    .sort(([ta, a], [tb, b]) => Number(ta) - Number(tb) || a.localeCompare(b));
  return roots[0]?.[1];
}

/**
 * What git gives no name to: the folder itself, until a first commit or a remote says better. Not skipped: an archive
 * unpacked then `git init` may hold hooks an agent runs, and nothing else would say so.
 */
export function folderIdentity(dir: string, why: string): Identity {
  const hash = createHash("sha256").update(realpathSync(dir)).digest("hex");
  return { id: `path:${hash.slice(0, 12)}`, label: `${basename(dir)} (${why} · ${hash.slice(0, 6)})` };
}

/** Whether two folders under the same remote hold the same project: clones and worktrees share their first commit, a copied address does not. */
export const sameProject = (a: string, b: string): boolean => {
  const root = rootCommit(a, "HEAD");
  return root !== undefined && root === rootCommit(b, "HEAD");
};

/** origin, else the only remote, when it is a network one; else the oldest root commit; else the folder. */
export function repoIdentity(dir: string): Identity {
  const remotes = git(dir, ["remote"]);
  if (!remotes.ok) throw new Error(`git cannot read the repository: ${dir}`);
  const names = remotes.out.split("\n").filter(Boolean);
  const remote = names.includes("origin") ? "origin" : names.length === 1 ? names[0] : undefined;
  const id = remote ? normalizeRemote(git(dir, ["remote", "get-url", "--end-of-options", remote]).out) : undefined;
  if (id) return { id, label: id };
  if (git(dir, ["rev-parse", "--is-shallow-repository"]).out === "true") return folderIdentity(dir, "shallow clone without remote");
  // HEAD first: other refs (an orphan branch, a fetched upstream) must not change the identity.
  // --all only when HEAD is unborn (a new orphan branch), since a born HEAD always has a root.
  const root = rootCommit(dir, "HEAD") ?? rootCommit(dir, "--all");
  if (!root) return folderIdentity(dir, "no commit yet");
  return { id: `local:${root.slice(0, 12)}`, label: `${basename(dir)} (local · ${root.slice(0, 6)})` };
}

/** macOS LocalHostName (stable across networks, unlike a DHCP-given host name); "" elsewhere or on failure. */
function macLocalHostName(): string {
  if (process.platform !== "darwin") return "";
  try {
    const proc = Bun.spawnSync(["scutil", "--get", "LocalHostName"], { stdout: "pipe", stderr: "pipe" });
    return proc.exitCode === 0 ? proc.stdout.toString().trim() : "";
  } catch {
    return "";
  }
}

/** machine:<name>: the macOS LocalHostName, else the host name (any OS), else "unknown". */
export function machineIdentity(name = macLocalHostName()): Identity {
  const slug = (name || hostname().replace(/\.local$/i, "")).toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "");
  const id = `machine:${slug || "unknown"}`;
  return { id, label: id };
}

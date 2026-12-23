// Who else than the user (and root) can change a file: mode bits, owners and groups on Linux and
// macOS, access rules on Windows.
import { statSync } from "node:fs";
import { dirname, join } from "node:path";
import { lstat, read, realPath } from "./kit";

export interface Me {
  uid: number;
  /** Whether a group lets another account in: a group that only holds the user or administrators does not. */
  shared: (gid: number) => boolean;
}

/** The user niwa runs as, from /etc/passwd and /etc/group (Linux). */
export function me(platform: string = process.platform, root = "/", uid = process.getuid?.() ?? -1): Me {
  // macOS: wheel and admin can become root anyway; staff holds every local account.
  if (platform === "darwin") return { uid, shared: (gid) => gid !== 0 && gid !== 80 };
  const rows = (file: string) => (read(join(root, "etc", file)) ?? "").split("\n").map((l) => l.split(":"));
  const users = rows("passwd");
  const trusted = new Set(["root", ...users.filter((u) => Number(u[2]) === uid).map((u) => u[0]!)]);
  const groups = new Map(rows("group").map((g) => [Number(g[2]), (g[3] ?? "").split(",").filter(Boolean)]));
  return {
    uid,
    // A group niwa cannot find (LDAP, no /etc/group) counts as shared: unknown is not safe.
    shared: (gid) => gid !== 0 && (!groups.has(gid) || [...groups.get(gid)!, ...users.filter((u) => Number(u[3]) === gid).map((u) => u[0]!)].some((n) => !trusted.has(n))),
  };
}

export interface Exposure {
  /** The file or folder another account controls: the path itself or one of its parents. */
  at: string;
  why: string;
}

/**
 * The first element of a path (from the root down, as written then links resolved) through which another
 * account can replace or create it; undefined when only the user and root can. Without the path, its
 * nearest existing parent decides: whoever writes there can create it.
 */
export function exposed(path: string, who: Me): Exposure | undefined {
  for (const start of new Set([path, realPath(path)])) {
    const chain = [start];
    while (dirname(chain[0]!) !== chain[0]) chain.unshift(dirname(chain[0]!));
    const existing = chain.filter((p) => lstat(p));
    for (const at of existing) {
      const owner = [lstat(at)!, stat(at)].find((s) => s && s.uid !== 0 && s.uid !== who.uid);
      if (owner) return { at, why: `owned by another account (uid ${owner.uid})` };
      const st = stat(at);
      if (!st) continue; // a broken link: its target is looked at in the resolved path
      // Sticky (/tmp): others create files there but cannot replace the ones that exist.
      if (st.mode & 0o1000 && at !== existing.at(-1)) continue;
      if (st.mode & 0o002) return { at, why: "writable by every account" };
      if (st.mode & 0o020 && who.shared(st.gid)) return { at, why: `writable by group ${st.gid}, which other accounts belong to` };
    }
  }
  return undefined;
}

const stat = (p: string) => {
  try {
    return statSync(p);
  } catch {
    return undefined;
  }
};

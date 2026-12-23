// Where lockfiles are read: folders of this machine, and GitHub repositories without a clone.
import { lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { join, posix, relative, sep } from "node:path";
import { git } from "./git";
import { repoIdentity } from "./identity";
import { lockfilesOf } from "./lockfiles";
import { type ForkFacts, asArray, asObject, asString, clean, isObject, messageOf, pool } from "./types";

/** No real lockfile is larger, and memory stays bounded. */
const MAX_FILE = 64 * 1024 * 1024;

export interface Repo {
  identity: string;
  /** Paths from the root, with /. */
  files: string[];
  /** Undefined when the repository has no such file; a file that cannot be read throws. */
  read: (path: string) => Promise<string | undefined>;
  /** The commit that holds everything read so far, null when there is none (local change, no commit yet). */
  commit: () => string | null;
  /** The blob of a path (GitHub only): equal blobs are not read twice. */
  blob?: (path: string) => string | undefined;
}

/** The owner's branch of a fork, and the original project at the commit it started from. */
export interface ForkBranch {
  head: Repo;
  base: Repo;
}

export interface Fork {
  facts: ForkFacts;
  /** Branches holding commits the original project does not have. */
  branches: ForkBranch[];
}

/** What a source gave: repositories, and what could not be read. */
export interface Found {
  repos: Repo[];
  forks?: Fork[];
  errors: { scope: string; message: string }[];
}

// Local folders

/** As niwa: a repository is not searched for others, hidden folders and links are not entered. */
const MAX_DEPTH = 6;

function findRepos(dir: string, depth = 0): string[] {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    if (depth === 0) throw error;
    return [];
  }
  if (entries.some((e) => e.name === ".git")) return [dir];
  if (depth >= MAX_DEPTH) return [];
  return entries
    .filter((e) => e.isDirectory() && !e.name.startsWith(".") && e.name !== "node_modules")
    .sort((a, b) => a.name.localeCompare(b.name))
    .flatMap((e) => findRepos(join(dir, e.name), depth + 1));
}

/** The bytes of a regular file inside root: no link followed, no FIFO, no huge file. */
function readInside(root: string, path: string): Buffer | undefined {
  const full = join(root, path);
  let stat;
  try {
    stat = lstatSync(full);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT" || (error as NodeJS.ErrnoException).code === "ENOTDIR") return undefined;
    throw new Error(`${path}: cannot be read`);
  }
  const real = realpathSync(root);
  if (!stat.isFile() || relative(real, realpathSync(full)).split(sep).join("/") !== path) throw new Error(`${path}: not a regular file of the repository`);
  if (stat.size > MAX_FILE) throw new Error(`${path}: larger than ${MAX_FILE} bytes`);
  try {
    return readFileSync(full);
  } catch {
    throw new Error(`${path}: cannot be read`);
  }
}

function localRepo(dir: string): Repo {
  const identity = repoIdentity(dir);
  if ("skip" in identity) throw new Error(`no stable identity: ${identity.skip}`);
  const files = git(dir, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]).split("\0").filter(Boolean);
  let head: string | undefined;
  try {
    head = git(dir, ["rev-parse", "--verify", "--end-of-options", "HEAD"]);
  } catch {
    // no commit yet
  }
  const committed = new Map((head ? git(dir, ["ls-tree", "-r", "-z", "--full-tree", "--end-of-options", head]) : "").split("\0").filter(Boolean).map((l) => [l.slice(l.indexOf("\t") + 1), l.split(/\s/)[2]!]));
  // Compared by content with the commit, without git status (it would run the repository's filters).
  let clean = head !== undefined && lockfilesOf([...committed.keys()]).every((f) => files.includes(f));
  return {
    identity: identity.id,
    files: [...new Set(files)],
    async read(path) {
      const bytes = readInside(dir, path);
      if (bytes) {
        const oid = committed.get(path);
        const hash = new Bun.CryptoHasher(oid?.length === 64 ? "sha256" : "sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
        if (hash !== oid) clean = false;
      } else if (committed.has(path)) clean = false;
      return bytes?.toString("utf8");
    },
    commit: () => (clean ? head! : null),
  };
}

/** The repositories below a folder, or the folder itself. One niwa could not name is an error: its facts would match nothing. */
export function localRepos(dir: string): Found {
  const found: Found = { repos: [], errors: [] };
  let dirs: string[];
  try {
    dirs = findRepos(dir);
  } catch (error) {
    return { repos: [], errors: [{ scope: "path", message: `${dir}: folder not read (${(error as NodeJS.ErrnoException).code ?? messageOf(error)})` }] };
  }
  if (dirs.length === 0) found.errors.push({ scope: "path", message: `${dir}: no git repository` });
  for (const d of dirs) {
    try {
      found.repos.push(localRepo(d));
    } catch (error) {
      found.errors.push({ scope: "path", message: `${d}: ${messageOf(error)}` });
    }
  }
  return found;
}

// GitHub

export class GithubError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly detail?: string,
  ) {
    super(message);
  }
}

/** One GET through `gh api`, which holds the token (GH_TOKEN, or gh's own login). */
export type GithubGet = (endpoint: string) => Promise<unknown>;

function parseErrorDetail(out: string, err: string): string | undefined {
  const trimmed = out.trim();
  if (trimmed.startsWith("{")) {
    try {
      const msg = asString(asObject(JSON.parse(trimmed)).message);
      if (msg && msg.trim() !== "") return clean(msg, 200);
    } catch {
      // fall through to stderr
    }
  }
  const cleaned = clean(err.replace(/^gh:\s*/i, "").replace(/\s*\(HTTP \d{3}\)\s*/gi, " "), 200);
  return cleaned || undefined;
}

export function ghApi(env: Record<string, string | undefined>, backoffMs = 1000): GithubGet {
  return async (endpoint) => {
    const bin = Bun.which("gh", { PATH: env.PATH ?? "" });
    if (!bin) throw new GithubError("gh not found");
    for (let attempt = 0; ; attempt++) {
      const proc = Bun.spawn([bin, "api", "--hostname", "github.com", "--method", "GET", "-H", "Accept: application/vnd.github+json", endpoint], {
        env: { ...env, GH_PROMPT_DISABLED: "1", GH_NO_UPDATE_NOTIFIER: "1" } as Record<string, string>,
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
        timeout: 120_000,
      });
      const [out, err, code] = await Promise.all([proc.stdout.text(), proc.stderr.text(), proc.exited]);
      let failure: GithubError;
      if (code === 0) {
        // HTTP 204 No Content (e.g. vulnerability-alerts enabled) returns an empty body.
        if (out.trim() === "") return null;
        try {
          return JSON.parse(out) as unknown;
        } catch {
          failure = new GithubError("GitHub API: invalid JSON");
        }
      } else {
        const status = Number(/\(HTTP (\d{3})\)/.exec(err)?.[1]) || undefined;
        const detail = parseErrorDetail(out, err);
        const rateLimited = status === 403 && /rate limit/i.test(err);
        failure = new GithubError(status ? `GitHub API: HTTP ${status}${rateLimited ? " (rate limit)" : ""}` : `gh api failed (exit ${code}): no login, or no network`, status, detail);
        // A rate limit is also a 403: it does not clear in a few seconds, it is reported.
        if (status !== undefined && status !== 429 && status < 500) throw failure;
      }
      if (attempt >= 2) throw failure;
      await Bun.sleep(backoffMs * 2 ** attempt);
    }
  };
}

export const PER_PAGE = 100;
export const MAX_GITHUB_PAGES = 100;
const SHA = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

export interface ListedGithubRepo {
  name: string;
  branch: string;
  archived: boolean;
  fork: boolean;
  visibility: "public" | "private" | "internal";
  pushedAt: string | null;
}

export function visibilityOf(repo: Record<string, unknown>): "public" | "private" | "internal" {
  if (repo.visibility === "internal") return "internal";
  if (repo.visibility === "private" || repo.private === true) return "private";
  return "public";
}

export async function listGithubRepos(owner: string, get: GithubGet): Promise<{ kind: string | undefined; repos: ListedGithubRepo[] }> {
  const kind = asString(asObject(await get(`users/${owner}`)).type);
  // A user's own list with the private ones is another address, only for the holder of the token.
  let list = kind === "Organization" ? `orgs/${owner}/repos?type=all` : `users/${owner}/repos?type=owner`;
  if (kind !== "Organization") {
    const login = await get("user").then((u) => asString(asObject(u).login), (error: unknown) => {
      // An app token has no user: the public list is what it may read.
      if (error instanceof GithubError && (error.status === 401 || error.status === 403)) return undefined;
      throw error;
    });
    if (login?.toLowerCase() === owner.toLowerCase()) list = "user/repos?affiliation=owner";
  }
  const repos: ListedGithubRepo[] = [];
  for (let page = 1; ; page++) {
    if (page > MAX_GITHUB_PAGES) throw new Error(`GitHub API: more than ${MAX_GITHUB_PAGES} pages of repositories`);
    const answer = await get(`${list}&per_page=${PER_PAGE}&page=${page}`);
    if (!Array.isArray(answer)) throw new Error("GitHub API: unexpected list of repositories");
    for (const r of answer.map(asObject)) {
      const [holder, name, ...rest] = String(r.full_name).split("/");
      if (holder?.toLowerCase() !== owner.toLowerCase() || !name || rest.length > 0 || !/^[\w.-]+$/.test(name) || /^\.+$/.test(name)) throw new Error("GitHub API: unexpected repository name");
      const archived = r.archived === true;
      const fork = r.fork === true;
      const branch = typeof r.default_branch === "string" ? r.default_branch : "";
      if (!archived && !fork && branch === "") throw new Error("GitHub API: repository without default branch");
      repos.push({
        name,
        branch,
        archived,
        fork,
        visibility: visibilityOf(r),
        pushedAt: asString(r.pushed_at) ?? null,
      });
    }
    if (answer.length < PER_PAGE) return { kind, repos };
  }
}

/** Followed branches of one fork, the last pushed first: beyond, old work. */
const MAX_FORK_BRANCHES = 20;

/**
 * A fork is the work of others, but for what its owner changed: the default branch and the branches the
 * owner pushed (a fork may hold thousands of branches of the original project), each compared with the original.
 */
async function githubFork(owner: string, name: string, person: boolean, get: GithubGet): Promise<Fork> {
  const detail = asObject(await get(`repos/${owner}/${name}`));
  const parent = asObject(detail.parent);
  const from = asString(parent.full_name) ?? "";
  const [main, original] = [asString(detail.default_branch), asString(parent.default_branch)];
  if (!/^[\w-]+\/(?!\.+$)[\w.-]+$/.test(from) || from.toLowerCase() === `${owner}/${name}`.toLowerCase() || !main || !original) throw new Error("GitHub API: fork without its original project");
  const pushed: string[] = [];
  // Organization forks are pushed by member logins, not by the organization name.
  const activity = await get(`repos/${owner}/${name}/activity?${person ? `actor=${owner}&` : ""}per_page=100`);
  if (!Array.isArray(activity)) throw new Error("GitHub API: unexpected activity");
  for (const { ref } of activity.map(asObject)) if (typeof ref === "string" && ref.startsWith("refs/heads/")) pushed.push(ref.slice(11));
  const bases = new Set<string>();
  const branches: ForkBranch[] = [];
  for (const branch of [...new Set([main, ...pushed])].slice(0, MAX_FORK_BRANCHES)) {
    let compared;
    try {
      // The second page: the counts and the commits of the comparison, without its patches.
      compared = asObject(await get(`repos/${from}/compare/${encodeURIComponent(original)}...${owner}:${encodeURIComponent(branch)}?per_page=1&page=2`));
    } catch (error) {
      // Pushed, then deleted: nothing left to follow.
      if (branch !== main && error instanceof GithubError && error.status === 404) continue;
      throw error;
    }
    const [start, tip] = [asObject(compared.merge_base_commit).sha, asObject(compared.base_commit).sha].map(String) as [string, string];
    if (!SHA.test(start) || !SHA.test(tip) || !Number.isInteger(compared.ahead_by) || (compared.ahead_by as number) < 0) throw new Error("GitHub API: unexpected comparison");
    bases.add(tip).add(start);
    if (compared.ahead_by === 0) continue;
    let head: Repo;
    try {
      head = await githubRepo(owner, name, branch, get);
    } catch (error) {
      if (branch !== main && error instanceof GithubError && error.status === 404) continue;
      throw error;
    }
    branches.push({ head, base: await githubRepo(owner, name, start, get) });
  }
  return { facts: { identity: `github.com/${owner}/${name}`.toLowerCase(), parent: `github.com/${from}`.toLowerCase(), bases: [...bases] }, branches };
}

async function githubRepo(owner: string, name: string, branch: string, get: GithubGet): Promise<Repo> {
  const identity = `github.com/${owner}/${name}`.toLowerCase();
  let commit: string | undefined;
  try {
    commit = asString(asObject(asArray(await get(`repos/${owner}/${name}/commits?sha=${encodeURIComponent(branch)}&per_page=1`))[0]).sha);
  } catch (error) {
    // 409: the repository is empty.
    if (error instanceof GithubError && error.status === 409) return { identity, files: [], read: async () => undefined, commit: () => null };
    throw error;
  }
  if (!commit || !SHA.test(commit)) throw new Error("GitHub API: no commit on the default branch");
  const tree = asObject(await get(`repos/${owner}/${name}/git/trees/${commit}?recursive=1`));
  if (!Array.isArray(tree.tree)) throw new Error("GitHub API: unexpected tree");
  if (tree.truncated === true) throw new Error("GitHub API: tree too large, cut by GitHub");
  // Mode 120000 is a link: its content is a path, not a lockfile.
  const entries = tree.tree.filter((e): e is Record<string, unknown> => isObject(e) && typeof e.path === "string");
  const blobs = new Map(entries.filter((e) => e.type === "blob" && e.mode !== "120000").map((e) => [String(e.path), e]));
  return {
    identity,
    files: [...blobs.keys()],
    async read(path) {
      const entry = blobs.get(path);
      if (!entry) return undefined;
      if (!SHA.test(String(entry.sha))) throw new Error(`${path}: unexpected blob`);
      if (typeof entry.size !== "number" || !Number.isInteger(entry.size) || entry.size < 0) throw new Error(`${path}: unexpected blob size`);
      if (entry.size > MAX_FILE) throw new Error(`${path}: larger than ${MAX_FILE} bytes`);
      const blob = await get(`repos/${owner}/${name}/git/blobs/${String(entry.sha)}`);
      if (!isObject(blob) || blob.encoding !== "base64" || typeof blob.content !== "string") throw new Error(`${path}: unexpected blob`);
      const bytes = Buffer.from(blob.content, "base64");
      if (bytes.length !== entry.size) throw new Error(`${path}: ${bytes.length} bytes read out of ${String(entry.size)}`);
      return bytes.toString("utf8");
    },
    commit: () => commit,
    blob: (path) => asString(blobs.get(path)?.sha),
  };
}

/** GitHub logins; checked before any call. */
export const OWNER = /^[a-z\d](?:[a-z\d]|-(?=[a-z\d])){0,38}$/i;

export async function githubRepos(owner: string, get: GithubGet): Promise<Found> {
  const found: Found = { repos: [], errors: [] };
  let list, kind;
  try {
    const all = await listGithubRepos(owner, get);
    [list, kind] = [all.repos.filter((r) => !r.archived), all.kind];
  } catch (error) {
    return { repos: [], errors: [{ scope: `source:github.com/${owner.toLowerCase()}`, message: messageOf(error) }] };
  }
  const read = async <T>(name: string, work: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await work();
    } catch (error) {
      found.errors.push({ scope: `repo:github.com/${owner}/${name}`.toLowerCase(), message: messageOf(error) });
      return undefined;
    }
  };
  const repos = await pool(list.filter((r) => !r.fork), 4, ({ name, branch }) => read(name, () => githubRepo(owner, name, branch, get)));
  const forks = await pool(list.filter((r) => r.fork), 4, ({ name }) => read(name, () => githubFork(owner, name, kind !== "Organization", get)));
  found.repos = repos.filter((r) => r !== undefined);
  found.forks = forks.filter((f) => f !== undefined);
  return found;
}

/** The lockfile's view of its repository: neighbours from its folder, or from the root with a leading /. */
export function neighbours(repo: Repo, lockfile: string): { read: (path: string) => Promise<string | undefined>; below: string[] } {
  const dir = posix.dirname(lockfile) === "." ? "" : `${posix.dirname(lockfile)}/`;
  const known = new Set(repo.files);
  return {
    read: async (path) => {
      const full = path.startsWith("/") ? path.slice(1) : `${dir}${path}`;
      return known.has(full) ? repo.read(full) : undefined;
    },
    below: repo.files.filter((f) => f.startsWith(dir)).map((f) => f.slice(dir.length)),
  };
}

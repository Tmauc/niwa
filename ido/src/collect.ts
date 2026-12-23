// The collection: lockfiles, then advisories and registries for the public packages, then the facts.
import { version } from "../../package.json";
import { scopeOf } from "./changes";
import { type Config, matcher } from "./config";
import { editorExtensions } from "./editors";
import { Cache, type Env, cacheDir } from "./files";
import { collectGithubSettings } from "./github-settings";
import { HTTP, type HttpOptions } from "./http";
import { isForeign, lockfilesOf, parseLockfile } from "./lockfiles";
import { advisories } from "./osv";
import { ENDPOINTS, type Endpoints, type Lookup, registryFacts, unknown } from "./registries";
import { type Fork, type Found, type GithubGet, type Repo, ghApi, githubRepos, localRepos, neighbours } from "./sources";
import { type UserRegistries, loadUserRegistries } from "./user-registries";

export interface Outside {
  endpoints: Endpoints;
  http: HttpOptions;
  github: GithubGet;
}

export const outside = (env: Env): Outside => ({ endpoints: ENDPOINTS, http: HTTP, github: ghApi(env) });

/** Beyond, the problems of one lockfile are counted: a hostile one cannot flood the facts. */
const MAX_PROBLEMS = 20;

interface Seen extends Lookup {
  private: boolean;
}

import { type FactError, type Facts, type LockfileFacts, type PackageFacts, type RepoFacts, clean, messageOf, pool } from "./types";

async function readRepo(repo: Repo, seen: Seen[], errors: FactError[], userRegistries: UserRegistries, paths = lockfilesOf(repo.files)): Promise<RepoFacts> {
  const scope = `repo:${repo.identity}`;
  const lockfiles: LockfileFacts[] = [];
  let complete = true;
  const problem = (message: string) => {
    complete = false;
    errors.push({ scope, message: clean(message, 300) });
  };
  for (const path of paths) {
    if (isForeign(path)) {
      lockfiles.push({ path: clean(path, 300), ecosystem: "unknown", packages: [], direct: [], directKnown: false, unchecked: ["all its packages (no source for this format)"] });
      continue;
    }
    try {
      const text = await repo.read(path);
      if (text === undefined) continue; // deleted here, still in the index
      const parsed = await parseLockfile(path, { text: text.replace(/^\uFEFF/, ""), path, userRegistries, ...neighbours(repo, path) });
      const problems = [...new Set(parsed.problems)];
      for (const p of problems.slice(0, MAX_PROBLEMS)) problem(`${path}: ${p}`);
      if (problems.length > MAX_PROBLEMS) problem(`${path}: ${problems.length - MAX_PROBLEMS} more problems`);
      const key = (p: { name: string; version: string }) => `${parsed.ecosystem}|${p.name}|${p.version}`;
      for (const p of parsed.packages) seen.push({ key: key(p), ecosystem: parsed.ecosystem, name: p.name, version: p.version, private: p.private === true });
      const keys = (list: { name: string; version: string }[]) => [...new Set(list.map(key))].sort();
      lockfiles.push({
        path: clean(path, 300),
        ecosystem: parsed.ecosystem,
        packages: keys(parsed.packages),
        direct: keys(parsed.direct ?? []),
        directKnown: parsed.direct !== undefined,
        unchecked: parsed.unchecked ?? [],
      });
    } catch (error) {
      problem(`${path}: ${messageOf(error)}`);
    }
  }
  return { identity: repo.identity, commit: repo.commit(), complete, lockfiles };
}

/** Every path of a lockfile, and what its branch adds to the original project: a package already locked there is theirs. */
async function readFork({ facts, branches }: Fork, seen: Seen[], errors: FactError[], userRegistries: UserRegistries): Promise<RepoFacts> {
  const merged = new Map<string, LockfileFacts>();
  let complete = true;
  for (const { head, base } of branches) {
    const current = lockfilesOf(head.files);
    const changed = current.filter((f) => !base.blob?.(f) || base.blob(f) !== head.blob?.(f));
    if (changed.length === 0) continue;
    const originals = lockfilesOf(base.files);
    const present = new Set(current);
    // A lockfile the original project does not have may be one that disappeared, moved: compare with removed ones only.
    const removed = originals.filter((f) => !present.has(f));
    const compared = [...new Set([...changed.filter((f) => originals.includes(f)), ...(changed.some((f) => !originals.includes(f)) ? removed : [])])];
    const theirs = await readRepo(base, [], errors, userRegistries, compared);
    const added: Seen[] = [];
    const ours = await readRepo(head, added, errors, userRegistries, changed);
    complete &&= theirs.complete && ours.complete;
    for (const lockfile of ours.lockfiles) {
      const twin = theirs.lockfiles.filter((l) => l.path === lockfile.path);
      const locked = twin.length > 0 ? twin : theirs.lockfiles.filter((l) => !present.has(l.path));
      const known = new Set(locked.flatMap((l) => l.packages));
      const unchecked = new Set(locked.flatMap((l) => l.unchecked));
      const kept = merged.get(lockfile.path);
      const join = (a: string[] | undefined, b: string[]) => [...new Set([...(a ?? []), ...b])].sort();
      const packages = lockfile.packages.filter((k) => !known.has(k));
      merged.set(lockfile.path, {
        ...lockfile,
        packages: join(kept?.packages, packages),
        direct: join(kept?.direct, lockfile.direct.filter((k) => !known.has(k))),
        directKnown: lockfile.directKnown && kept?.directKnown !== false,
        unchecked: join(kept?.unchecked, lockfile.unchecked.filter((u) => !unchecked.has(u))),
      });
      seen.push(...added.filter((p) => packages.includes(p.key)));
    }
  }
  const lockfiles = [...merged.values()].filter((l) => l.packages.length > 0 || l.unchecked.length > 0);
  // Several branches are no single commit.
  return { identity: facts.identity, commit: branches.length === 1 ? branches[0]!.head.commit() : null, complete, lockfiles };
}

export interface CollectOptions {
  editors?: boolean;
  settings?: boolean;
}

export async function collect(config: Config, env: Env, { endpoints, http, github }: Outside, options: CollectOptions = {}): Promise<Facts> {
  const errors: FactError[] = [];
  const sources: Found[] = [...config.paths.map(localRepos), ...(await pool(config.github, 1, (o) => githubRepos(o, github)))];
  errors.push(...sources.flatMap((s) => s.errors).map((e) => ({ scope: clean(e.scope, 300), message: clean(e.message, 300) })));
  // One entry per identity, the first met: a local folder before its copy on GitHub.
  const repos = new Map<string, Repo>();
  for (const repo of sources.flatMap((s) => s.repos)) if (!repos.has(repo.identity)) repos.set(repo.identity, repo);

  const userRegistries = loadUserRegistries(env);
  const seen: Seen[] = [];
  const read = await pool([...repos.values()], 4, (repo) => readRepo(repo, seen, errors, userRegistries));
  // A local folder named with paths is read whole, fork or not.
  const forks = sources.flatMap((s) => s.forks ?? []);
  read.push(...(await pool(forks.filter((f) => !repos.has(f.facts.identity)), 2, (f) => readFork(f, seen, errors, userRegistries))));

  // Private in one lockfile, or by its name in the config: private everywhere, whatever the version.
  const isPrivate = matcher(config.private);
  const nameKey = (p: Lookup) => `${p.ecosystem}|${p.name.toLowerCase()}`;
  const privateNames = new Set(seen.filter((p) => p.private || isPrivate(p.name)).map(nameKey));
  const unique = [...new Map(seen.map((p) => [p.key, p])).values()].sort((a, b) => (a.key < b.key ? -1 : 1));
  const lookups = unique.filter((p) => !privateNames.has(nameKey(p)));

  const cache = new Cache(cacheDir(env));
  const npmPrivacy = {
    defaultPrivate: userRegistries.npm.defaultPrivate,
    isPrivateName: (name: string) => privateNames.has(`npm|${name.toLowerCase()}`) || isPrivate(name),
    isUserPrivateScope: (name: string) => userRegistries.npm.scopes.has(scopeOf(name)),
  };
  const [osv, registries, editors, ghSettings] = await Promise.all([
    advisories(endpoints.osv, lookups, cache, http),
    registryFacts(lookups, endpoints, cache, http, npmPrivacy),
    options.editors ? editorExtensions(endpoints, cache, http) : Promise.resolve(undefined),
    options.settings && config.github.length > 0 ? collectGithubSettings(config.github, github) : Promise.resolve(undefined),
  ]);
  errors.push(...osv.errors.map((message) => ({ scope: "osv", message })), ...registries.errors);
  if (editors) errors.push(...editors.errors.map((message) => ({ scope: "editor-extensions", message })));
  if (ghSettings) errors.push(...ghSettings.errors);

  // A package with a fact missing makes every repository locking it incomplete.
  // A source:<host>/<owner> error makes every repository of that owner incomplete (Amendment 2).
  const missing = (key: string) => osv.failed.has(key) || registries.failed.has(key);
  const failedSources = errors
    .filter((e) => e.scope.startsWith("source:"))
    .map((e) => `${e.scope.slice(7).toLowerCase().replace(/\/+$/, "")}/`);
  for (const repo of read) {
    repo.complete &&= !repo.lockfiles.some((l) => l.packages.some(missing));
    const idLow = repo.identity.toLowerCase();
    if (failedSources.some((prefix) => prefix === "/" || idLow.startsWith(prefix))) repo.complete = false;
  }

  const packages: Record<string, PackageFacts> = {};
  for (const p of unique) {
    const hidden = privateNames.has(nameKey(p));
    packages[p.key] = { ...(registries.found.get(p.key) ?? unknown(p.ecosystem)), advisories: osv.found.get(p.key) ?? [], ...(hidden ? { private: true as const } : {}) };
  }
  return {
    schema: 1,
    tool: { name: "ido", version },
    generatedAt: new Date().toISOString(),
    complete: errors.length === 0,
    errors,
    repos: read,
    packages,
    ...(forks.length > 0 ? { forks: forks.map((f) => f.facts) } : {}),
    ...(editors ? { editorExtensions: editors.facts } : {}),
    ...(ghSettings ? { githubSettings: ghSettings.facts } : {}),
  };
}

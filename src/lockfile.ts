// What bump needs from a pnpm, bun or npm lockfile: who is locked, from where, who asks for whom, and what changed
// between two versions of the file.
import { REGISTRY_HOSTS } from "./proxy";

export type PackageManager = "pnpm" | "bun" | "npm";
export const LOCKFILES: Record<string, PackageManager> = { "pnpm-lock.yaml": "pnpm", "bun.lock": "bun", "package-lock.json": "npm" };

export interface Locked {
  name: string;
  version: string;
  /** Integrity and origin, compared as text: the same version must keep the same bytes. */
  source: string;
  /** Has an integrity and comes from a public registry. */
  registry: boolean;
  /** Without the peers: whoever provides a peer decides its version. */
  deps: { name: string; version: string }[];
  peers: Record<string, string>;
  /** The copy each peer got. */
  peerCopies?: { name: string; version: string }[];
}

export interface LockGraph {
  /** Format of the file: another one may be unreadable for the version the repository pins. */
  format: string;
  packages: Map<string, Locked>;
  /** Folders of the project's own package.json files, relative to the lockfile. */
  importers: string[];
  /** Overrides in force, `[selector, version]`. */
  overrides: [string, string][];
}

export interface LockfileChange { lockfile: string; name: string; from: string[]; to: string[] }

type Dict = Record<string, unknown>;
export const dict = (value: unknown): Dict => (value && typeof value === "object" && !Array.isArray(value) ? (value as Dict) : {});
const texts = (value: unknown) => Object.fromEntries(Object.entries(dict(value)).filter((e): e is [string, string] => typeof e[1] === "string"));

/** Versions of `^` can mix: 1.4 and 1.9, but not 0.4 and 0.5. */
export const branchOf = (version: string) => {
  const [major = "", minor = ""] = version.split(".");
  return major === "0" ? `0.${minor}` : major;
};

const scopeOf = (name: string) => {
  const slash = name.indexOf("/");
  return name.startsWith("@") && slash > 1 ? name.slice(1, slash) : null;
};

/** Packages from the same project ecosystem that may move together for peer ranges: @scope/*, or pkg with @pkg/* / @pkgjs/*. */
export function sameProject(a: string, b: string): boolean {
  if (a === b) return true;
  const sa = scopeOf(a), sb = scopeOf(b);
  if (sa && sb) return sa === sb;
  const [scope, base] = sa ? [sa, b] : sb ? [sb, a] : [null, ""];
  return scope !== null && (scope === base || scope === `${base}js`);
}

function isPublic(url: string, hosts: string[]): boolean {
  try { return hosts.includes(new URL(url).hostname); } catch { return false; }
}

/** The copy of `dep` that Node finds from `path`, the nearest first. */
function nearest<T>(path: string[], dep: string, find: (path: string[]) => T | undefined): T | undefined {
  for (let depth = path.length; depth >= 0; depth--) {
    const found = find([...path.slice(0, depth), dep]);
    if (found) return found;
  }
  return undefined;
}

export function parseLockfile(pm: PackageManager, text: string, hosts: string[] = REGISTRY_HOSTS): LockGraph {
  const graph: LockGraph = { format: "", packages: new Map(), importers: [], overrides: [] };
  const add = (p: Locked) => {
    const known = graph.packages.get(`${p.name}@${p.version}`);
    if (!known) return void graph.packages.set(`${p.name}@${p.version}`, p);
    if (!known.source.includes(p.source)) known.source += p.source;
    known.registry &&= p.registry;
    known.deps.push(...p.deps.filter(d => !known.deps.some(k => k.name === d.name && k.version === d.version)));
    if (p.peerCopies?.length) known.peerCopies = [...(known.peerCopies ?? []), ...p.peerCopies];
  };

  if (pm === "pnpm") {
    // pnpm 11 and later may put its own tools in a first document.
    const docs = [Bun.YAML.parse(text)].flat().map(dict);
    graph.format = docs.map(d => String(d.lockfileVersion)).join();
    const split = (key: string) => {
      const id = key.split("(")[0]!, at = id.indexOf("@", 1);
      return { name: id.slice(0, at), version: id.slice(at + 1) };
    };
    for (const doc of docs) {
      graph.importers.push(...Object.keys(dict(doc.importers)));
      graph.overrides.push(...Object.entries(texts(doc.overrides)));
      const packages = dict(doc.packages);
      for (const [key, value] of Object.entries({ ...packages, ...dict(doc.snapshots) })) {
        const id = split(key), about = dict(packages[key.split("(")[0]!]), resolution = dict(about.resolution), snapshot = dict(value);
        const peers = texts(about.peerDependencies);
        const { integrity, tarball, ...other } = resolution;
        const asked = Object.entries({ ...texts(snapshot.dependencies), ...texts(snapshot.optionalDependencies) }).map(([name, raw]) => {
          const version = raw.split("(")[0]!;
          return Object.hasOwn(packages, version) ? split(version) : { name, version };
        });
        add({
          ...id, source: JSON.stringify(resolution), peers,
          registry: typeof integrity === "string" && (tarball === undefined || isPublic(String(tarball), hosts)) && Object.keys(other).length === 0,
          deps: asked.filter(d => !(d.name in peers)), peerCopies: asked.filter(d => d.name in peers),
        });
      }
    }
    return graph;
  }

  if (pm === "bun") {
    const doc = dict(Bun.JSONC.parse(text)), packages = dict(doc.packages);
    graph.format = `${doc.lockfileVersion}`;
    graph.importers = Object.keys(dict(doc.workspaces)).map(path => path || ".");
    graph.overrides = Object.entries(texts(doc.overrides));
    const idOf = (key: string) => {
      const entry = packages[key], id = Array.isArray(entry) ? String(entry[0]) : "", at = id.indexOf("@", 1);
      return at > 0 ? { name: id.slice(0, at), version: id.slice(at + 1) } : undefined;
    };
    for (const [key, value] of Object.entries(packages)) {
      const id = idOf(key);
      if (!id || id.version.startsWith("workspace:")) continue;
      const entry = value as unknown[], [, url, about, integrity] = entry, meta = dict(about);
      const path = key.match(/(?:@[^/]+\/)?[^/]+/g) ?? [];
      add({
        ...id, source: JSON.stringify([url, integrity]), peers: texts(meta.peerDependencies),
        registry: entry.length === 4 && typeof integrity === "string" && integrity !== "" && (url === "" || isPublic(String(url), hosts)),
        peerCopies: Object.keys(texts(meta.peerDependencies)).flatMap(name => nearest(path, name, p => idOf(p.join("/"))) ?? []),
        deps: Object.keys({ ...texts(meta.dependencies), ...texts(meta.optionalDependencies) }).flatMap(name => nearest(path, name, p => idOf(p.join("/"))) ?? []),
      });
    }
    return graph;
  }

  const doc = dict(JSON.parse(text)), packages = dict(doc.packages);
  graph.format = `${doc.lockfileVersion}`;
  const idOf = (key: string) => {
    const about = dict(packages[key]);
    const name = key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    return typeof about.version === "string" ? { name: String(about.name ?? name), version: about.version } : undefined;
  };
  for (const [key, value] of Object.entries(packages)) {
    if (!/(?:^|\/)node_modules\//.test(key)) { graph.importers.push(key || "."); continue; }
    const about = dict(value), path = key.split("/"), id = idOf(key);
    if (!id) continue;
    add({
      ...id, source: JSON.stringify([about.resolved, about.integrity, about.hasInstallScript]), peers: texts(about.peerDependencies),
      registry: typeof about.integrity === "string" && isPublic(String(about.resolved), hosts),
      peerCopies: Object.keys(texts(about.peerDependencies)).flatMap(name => nearest(path, `node_modules/${name}`, p => idOf(p.join("/"))) ?? []),
      deps: Object.keys({ ...texts(about.dependencies), ...texts(about.optionalDependencies) }).flatMap(name => nearest(path, `node_modules/${name}`, p => idOf(p.join("/"))) ?? []),
    });
  }
  return graph;
}

export const versionsOf = (graph: LockGraph, name: string) =>
  [...graph.packages.values()].filter(p => p.name === name).map(p => p.version).sort(Bun.semver.order);

/** Who brings this copy in. When nobody depends on it, pnpm installed it for the packages that want it as a peer. */
export const parentsOf = (graph: LockGraph, name: string, version: string) => {
  const by = (list: (p: Locked) => Locked["deps"] | undefined) => [...graph.packages.values()].filter(p => list(p)?.some(d => d.name === name && d.version === version));
  const parents = by(p => p.deps);
  return parents.length ? parents : by(p => p.peerCopies);
};

/** Declared package names that directly or transitively bring `name@version` into `graph`. */
export function declaredParentsOf(graph: LockGraph, name: string, version: string, declaredNames: ReadonlySet<string>): string[] {
  const roots = new Set<string>();
  const visited = new Set<string>([`${name}@${version}`]);
  const queue: [string, string][] = [[name, version]];
  while (queue.length) {
    const [curName, curVer] = queue.shift()!;
    for (const parent of parentsOf(graph, curName, curVer)) {
      const pid = `${parent.name}@${parent.version}`;
      if (declaredNames.has(parent.name)) roots.add(parent.name);
      if (!visited.has(pid)) { visited.add(pid); queue.push([parent.name, parent.version]); }
    }
  }
  return [...roots].sort();
}

/** Required peers that are installed, but in no version the package accepts. */
function brokenPeers(graph: LockGraph): string[] {
  return [...graph.packages.values()].flatMap(p => Object.entries(p.peers).flatMap(([peer, range]) => {
    const copies = p.peerCopies?.filter(d => d.name === peer).map(d => d.version);
    const installed = copies?.length ? copies : versionsOf(graph, peer);
    return installed.length && !installed.some(v => Bun.semver.satisfies(v, range)) ? [`${p.name} wants ${peer} ${range}, installed: ${installed.join(", ")}`] : [];
  }));
}

/** Everything that moved, and every reason not to trust it. `targets`: names meant to move, with their dependencies. */
export function compareLockfiles(base: LockGraph, next: LockGraph, targets: string[], allowMajors?: ReadonlyMap<string, string>): { changes: Omit<LockfileChange, "lockfile">[]; problems: string[] } {
  const problems: string[] = [];
  if (base.format !== next.format) problems.push(`lockfile format ${base.format} became ${next.format}`);

  const expected = new Set(targets);
  // A Set also visits what is added to it while it is read.
  for (const name of expected) for (const graph of [base, next]) for (const v of versionsOf(graph, name)) for (const dep of graph.packages.get(`${name}@${v}`)!.deps) expected.add(dep.name);

  for (const [id, now] of next.packages) {
    const before = base.packages.get(id);
    if (before && before.source !== now.source) problems.push(`${id} has another origin or integrity`);
    if (!before && !now.registry) problems.push(`${id} does not come from a public registry`);
  }
  const changes = [];
  for (const name of [...new Set([...base.packages.values(), ...next.packages.values()].map(p => p.name))].sort()) {
    const from = versionsOf(base, name), to = versionsOf(next, name);
    const removed = from.filter(v => !to.includes(v)), added = to.filter(v => !from.includes(v));
    if (!removed.length && !added.length) continue;
    changes.push({ name, from, to });
    const move = `${name} ${from.join(", ") || "(none)"} -> ${to.join(", ") || "(none)"}`;
    // A copy less and the newest one kept: two parents now share it, and no new code comes in.
    const onlyFewer = !added.length && to.length > 0 && to.at(-1) === from.at(-1);
    if (!expected.has(name) && !onlyFewer) problems.push(`unrelated change: ${move}`);
    const { order } = Bun.semver;
    if (removed.length && added.length && (order(added[0]!, removed[0]!) < 0 || order(added.at(-1)!, removed.at(-1)!) < 0)) problems.push(`downgrade: ${move}`);
    // Gone altogether is fine: its parent no longer wants it.
    const allowedTarget = allowMajors?.get(name);
    if (targets.includes(name) && to.length) {
      if (allowedTarget !== undefined) {
        if (added.some(t => branchOf(t) !== branchOf(allowedTarget) || order(t, allowedTarget) > 0)) problems.push(`major version exceeds target ${allowedTarget}: ${move}`);
      } else if (removed.some(v => !to.some(t => branchOf(t) === branchOf(v)))) {
        problems.push(`major version crossed: ${move}`);
      }
    }
  }
  const known = brokenPeers(base);
  problems.push(...brokenPeers(next).filter(p => !known.includes(p)).map(p => `peer broken: ${p}`));
  return { changes, problems };
}

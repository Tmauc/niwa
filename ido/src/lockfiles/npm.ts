// The JavaScript lockfiles: pnpm, Bun, npm, Yarn 1 and Yarn 2+ (berry).
import { type Json, asArray, asObject, asString, isObject, own } from "../types";
import { type Locked, type Lockfile, type Parsed, type Parser, SEMVER, assertNoDuplicateJsonKeys, hostOf, parseYaml, splitAt, uncheckedEntry } from "./common";

const PUBLIC = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
/** Tarballs of a git host: a git dependency, not a registry one. */
const GIT_HOSTS = new Set(["codeload.github.com", "github.com", "gitlab.com", "bitbucket.org"]);
const DECLARED = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

const isPublic = (url: string) => PUBLIC.has(hostOf(url) ?? "");

/**
 * Whether a package comes from a registry other than the public one, from the settings of the
 * repository: pnpm and Yarn 2+ do not write the registry in the lockfile. Anything that is not
 * plainly a public URL (a ${VARIABLE}) counts as private: the name then stays here.
 */
async function registries(file: Lockfile): Promise<{ isPrivate: (name: string) => boolean; isUserScope: (name: string) => boolean }> {
  const userScopes = file.userRegistries?.npm.scopes ?? new Set<string>();
  let fallback: string | undefined = file.userRegistries?.npm.defaultPrivate ? "private" : undefined;
  const scopes = new Map<string, string>();
  const scope = (name: string, url: unknown) => typeof url === "string" && scopes.set(`@${name.replace(/^@/, "")}`.toLowerCase(), url);
  // The root first, then intermediate parent folders, then the lockfile's folder, which wins.
  const dirs = ["/"];
  if (file.path) {
    const parts = file.path.split("/").slice(0, -1);
    let cur = "/";
    for (let i = 0; i < parts.length - 1; i++) {
      cur += `${parts[i]}/`;
      dirs.push(cur);
    }
  }
  dirs.push("");
  for (const dir of dirs) {
    const text = (name: string) => file.read(`${dir}${name}`);
    for (const name of [".npmrc", ".yarnrc"]) {
      for (const line of ((await text(name)) ?? "").split(/\r?\n/)) {
        const m = /^\s*"?(?:(@[^:\s"]+):)?registry"?\s*[=\s]\s*"?([^"\s]+)/.exec(line);
        if (m?.[1]) scope(m[1], m[2]);
        else if (m) fallback = m[2];
      }
    }
    const yarn = asObject(Bun.YAML.parse((await text(".yarnrc.yml")) ?? ""));
    fallback = asString(yarn.npmRegistryServer) ?? fallback;
    for (const [name, v] of Object.entries(asObject(yarn.npmScopes))) scope(name, asObject(v).npmRegistryServer);
    const pnpm = asObject(asObject(Bun.YAML.parse((await text("pnpm-workspace.yaml")) ?? "")).registries);
    for (const [name, url] of Object.entries(pnpm)) name === "default" ? (fallback = asString(url) ?? fallback) : scope(name, url);
    const bun = asObject(asObject(Bun.TOML.parse((await text("bunfig.toml")) ?? "")).install);
    const url = (v: unknown) => asString(v) ?? asString(asObject(v).url);
    fallback = url(bun.registry) ?? fallback;
    for (const [name, v] of Object.entries(asObject(bun.scopes))) scope(name, url(v));
  }
  return {
    isPrivate: (name) => {
      const pkgScope = name.split("/")[0]!.toLowerCase();
      if (userScopes.has(pkgScope)) return true;
      const url = scopes.get(pkgScope) ?? fallback;
      return url !== undefined && !isPublic(url);
    },
    isUserScope: (name) => userScopes.has(name.split("/")[0]!.toLowerCase()),
  };
}

interface RegistryCheck {
  isPrivate: (name: string) => boolean;
  isUserScope: (name: string) => boolean;
}

function specKind(spec: string): "git" | "tarball" | "file" | undefined {
  if (/^workspace:/i.test(spec)) return undefined;
  if (/^(?:file|link|portal):/i.test(spec)) return "file";
  if (/^(?:git|github|gitlab|bitbucket|ssh)[+:]/i.test(spec) || /^[\w.-]+\/[\w.-]+(?:#|$)/.test(spec)) return "git";
  if (/^https?:\/\//i.test(spec)) {
    const h = hostOf(spec);
    if (h && GIT_HOSTS.has(h)) return "git";
    return "tarball";
  }
  return undefined;
}

/**
 * One locked package from its name, version and resolved URL; undefined for a git, file or link
 * entry. A public tarball that is not the one of this name and version (a tampered lockfile) is a problem.
 */
function entry(name: string, version: string, resolved: string | undefined, check: RegistryCheck | ((name: string) => boolean), problems: string[], unchecked?: string[]): Locked | undefined {
  const isPrivate = typeof check === "function" ? check : check.isPrivate;
  const isUserScope = typeof check === "function" ? () => false : check.isUserScope;
  if (!SEMVER.test(version)) {
    const kind = specKind(version);
    if (kind && unchecked) unchecked.push(uncheckedEntry(name, kind));
    return undefined;
  }
  const host = resolved === undefined ? undefined : hostOf(resolved);
  if (host === undefined) {
    if (resolved !== undefined) {
      const kind = specKind(resolved);
      if (kind && unchecked) {
        unchecked.push(uncheckedEntry(name, kind));
        return undefined;
      }
      if (/^(?:git|github|gitlab|bitbucket|file|link|ssh)\b/i.test(resolved)) return undefined;
    }
    return { name, version, private: isPrivate(name) };
  }
  if (GIT_HOSTS.has(host)) {
    unchecked?.push(uncheckedEntry(name, "git"));
    return undefined;
  }
  if (!PUBLIC.has(host)) return { name, version, private: true };
  if (isUserScope(name)) return { name, version, private: true };
  const parsedUrl = new URL(resolved!);
  // Bun writes the bare registry origin (e.g. https://registry.npmjs.org/) rather than a tarball path.
  if (parsedUrl.pathname === "/" && parsedUrl.search === "") return { name, version, private: false };
  let path = parsedUrl.pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // left as written: it cannot match below
  }
  if (path !== `/${name}/-/${name.split("/").at(-1)}-${version.split("+")[0]}.tgz`) {
    problems.push(`${name}@${version} resolves to another package: ${path}`);
    return { name, version, private: isPrivate(name) };
  }
  return { name, version, private: false };
}

/** `name@version(peers)`, with the leading / of v6, or its registry host when it is not the default one. */
function pnpmId(id: string): { name: string; version: string; host: boolean } | undefined {
  const m = /^(.*?\/)??((?:@[^/@]+\/)?[^/@]+)@([^@/]+)$/.exec(id.split("(")[0]!);
  if (!m || !SEMVER.test(m[3]!)) return undefined;
  return { name: m[2]!, version: m[3]!, host: m[1] !== undefined && m[1] !== "/" };
}

export const pnpm: Parser = async (file) => {
  const isPrivate = await registries(file);
  const packages = new Map<string, Locked>();
  const direct: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  // pnpm 11+ writes its own tools in a first document, the project in a second one.
  const parsed: unknown = parseYaml(file.text);
  const docs = (Array.isArray(parsed) ? parsed : [parsed]).filter((d) => d !== null);
  if (docs.length === 0) throw new Error("empty lockfile");
  for (const raw of docs) {
    const doc = asObject(raw);
    const major = Number.parseInt(String(doc.lockfileVersion), 10);
    if (major !== 6 && major !== 9) throw new Error(`pnpm lockfile version not supported: ${String(doc.lockfileVersion)}`);
    const snapshots = new Set(Object.keys(asObject(doc.snapshots)).map((k) => k.split("(")[0]!));
    for (const [key, value] of Object.entries(asObject(doc.packages))) {
      if (major === 9 && !snapshots.has(key.split("(")[0]!)) problems.push(`package without snapshot, truncated lockfile: ${key}`);
      const id = pnpmId(key);
      const resolution = asObject(asObject(value).resolution);
      const keyName = splitAt(key.replace(/^\//, ""))?.[0] ?? key.replace(/^\//, "").split("@")[0] ?? key;
      if (resolution.type === "git") {
        unchecked.push(uncheckedEntry(id?.name ?? keyName, "git"));
        continue;
      }
      if (resolution.type === "directory") {
        unchecked.push(uncheckedEntry(id?.name ?? keyName, "file"));
        continue;
      }
      if (!id) {
        const rest = splitAt(key.replace(/^\//, "").split("(")[0]!)?.[1] ?? "";
        const kind = specKind(rest) ?? (typeof resolution.tarball === "string" ? specKind(resolution.tarball) : undefined);
        if (kind) unchecked.push(uncheckedEntry(keyName, kind));
        else problems.push(`package not understood: ${key}`);
        continue;
      }
      const found = entry(id.name, id.version, asString(resolution.tarball), (n) => id.host || isPrivate.isPrivate(n), problems, unchecked);
      if (found) packages.set(`${found.name}@${found.version}`, found);
    }
    const importers = isObject(doc.importers) ? Object.values(doc.importers) : [doc];
    for (const importer of importers) {
      for (const kind of [...DECLARED, "configDependencies", "packageManagerDependencies"]) {
        for (const [name, dep] of Object.entries(asObject(asObject(importer)[kind]))) {
          const version = asString(asObject(dep).version) ?? asString(dep) ?? "";
          const id = SEMVER.test(version.split("(")[0]!) ? { name, version: version.split("(")[0]! } : pnpmId(version);
          if (!id) continue; // link:, file:, git (recorded from packages above)
          const found = packages.get(`${id.name}@${id.version}`);
          if (found) direct.push(found);
          else problems.push(`declared but not locked, truncated lockfile: ${id.name}@${id.version}`);
        }
      }
    }
  }
  return { ecosystem: "npm", packages: [...packages.values()], direct, unchecked, problems };
};

export const bun: Parser = async (file) => {
  const isPrivate = await registries(file);
  assertNoDuplicateJsonKeys(file.text, true);
  const doc = asObject(Bun.JSONC.parse(file.text));
  if (doc.lockfileVersion !== 0 && doc.lockfileVersion !== 1) throw new Error(`bun.lock version not supported: ${String(doc.lockfileVersion)}`);
  if (!isObject(doc.packages) && !isObject(doc.workspaces)) throw new Error("bun.lock without packages");
  const problems: string[] = [];
  const unchecked: string[] = [];
  const byKey = new Map<string, Locked>();
  for (const [key, value] of Object.entries(asObject(doc.packages))) {
    const [ident, registry] = asArray(value).map(asString);
    const id = splitAt(ident ?? "");
    if (!id) {
      problems.push(`unreadable package entry: ${key}`);
      continue;
    }
    const found = entry(id[0], id[1], registry || undefined, isPrivate, problems, unchecked);
    if (found) byKey.set(key, found);
  }
  const direct: Locked[] = [];
  for (const [path, raw] of Object.entries(asObject(doc.workspaces))) {
    const workspace = asObject(raw);
    for (const kind of DECLARED) {
      for (const name of Object.keys(asObject(workspace[kind]))) {
        const found = (path && byKey.get(`${String(workspace.name)}/${name}`)) || byKey.get(name);
        if (found) direct.push(found);
      }
    }
  }
  return { ecosystem: "npm", packages: [...byKey.values()], direct, unchecked, problems };
};

export const npm: Parser = async (file) => {
  const isPrivate = await registries(file);
  assertNoDuplicateJsonKeys(file.text);
  const doc = asObject(JSON.parse(file.text));
  if (doc.lockfileVersion !== 2 && doc.lockfileVersion !== 3) throw new Error(`package-lock version not supported: ${String(doc.lockfileVersion)}`);
  if (!isObject(doc.packages)) throw new Error("package-lock without packages");
  const problems: string[] = [];
  const unchecked: string[] = [];
  const byPath = new Map<string, Locked>();
  const importers: [string, Json][] = [];
  for (const [path, raw] of Object.entries(doc.packages)) {
    const value = asObject(raw);
    const at = path.lastIndexOf("node_modules/");
    if (at < 0) {
      importers.push([path, value]);
      continue;
    }
    const name = asString(value.name) ?? path.slice(at + "node_modules/".length);
    if (value.link === true) {
      const target = asString(value.resolved);
      if (target && !Object.hasOwn(doc.packages, target)) unchecked.push(uncheckedEntry(name, "file"));
      continue;
    }
    if (typeof value.version !== "string") problems.push(`package without version: ${name}`);
    else {
      const found = entry(name, value.version, asString(value.resolved), isPrivate, problems, unchecked);
      if (found) byPath.set(path, found);
    }
  }
  const direct: Locked[] = [];
  for (const [path, value] of importers) {
    for (const name of DECLARED.flatMap((kind) => Object.keys(asObject(value[kind])))) {
      // Node's lookup: the nearest node_modules, from the workspace's folder up to the root.
      for (let dir = path; ; dir = dir.includes("/") ? dir.slice(0, dir.lastIndexOf("/")) : "") {
        const key = `${dir ? `${dir}/` : ""}node_modules/${name}`;
        const found = byPath.get(key);
        if (found) direct.push(found);
        if (found || dir === "" || Object.hasOwn(doc.packages, key)) break;
      }
    }
  }
  return { ecosystem: "npm", packages: [...byPath.values()], direct, unchecked, problems };
};

/** `alias@npm:real@range` names the real package; a plain `name@range` names itself. */
function yarnName(descriptor: string): string {
  const [name, range] = splitAt(descriptor) ?? [descriptor, ""];
  const alias = range.startsWith("npm:") ? splitAt(range.slice(4)) : undefined;
  return alias ? alias[0] : name;
}

/** The dependencies of a workspace root's package.json and of the workspaces it declares, as `name@range`. */
async function declaredDescriptors(file: Lockfile): Promise<string[] | undefined> {
  const root = await file.read("package.json");
  if (root === undefined) return undefined;
  const manifest = asObject(JSON.parse(root));
  const patterns = asArray(Array.isArray(manifest.workspaces) ? manifest.workspaces : asObject(manifest.workspaces).packages).filter((p): p is string => typeof p === "string");
  const globs = patterns.map((p) => new Bun.Glob(`${p.replace(/^\.\//, "").replace(/\/+$/, "")}/package.json`));
  const members = await Promise.all(file.below.filter((f) => f !== "package.json" && globs.some((g) => g.match(f))).map((f) => file.read(f)));
  return [manifest, ...members.map((m) => asObject(JSON.parse(m ?? "{}")))].flatMap((m) =>
    DECLARED.filter((kind) => kind !== "peerDependencies").flatMap((kind) => Object.entries(asObject(m[kind])).map(([name, range]) => `${name}@${String(range)}`)),
  );
}

async function yarnClassic(file: Lockfile): Promise<Parsed> {
  const isPrivate = await registries(file);
  const problems: string[] = [];
  const unchecked: string[] = [];
  const entries: { keys: string[]; version?: string; resolved?: string }[] = [];
  const unquote = (s: string) => (s.startsWith('"') ? String(JSON.parse(s)) : s);
  for (const [i, line] of file.text.split(/\r?\n/).entries()) {
    if (line === "" || line.startsWith("#")) continue;
    const field = /^ {2}(version|resolved) (.+)$/.exec(line);
    const head = /^((?:"(?:[^"\\]|\\.)*"|[^\s",][^",]*)(?:, (?:"(?:[^"\\]|\\.)*"|[^\s",][^",]*))*):$/.exec(line);
    if (head) entries.push({ keys: head[1]!.match(/"(?:[^"\\]|\\.)*"|[^",\s][^",]*/g)!.map(unquote) });
    else if (field && entries.length > 0) entries.at(-1)![field[1] as "version" | "resolved"] = unquote(field[2]!);
    else if (!line.startsWith("  ")) throw new Error(`yarn.lock line ${i + 1} not understood`);
  }
  const byDescriptor = new Map<string, Locked>();
  for (const e of entries) {
    if (e.version === undefined) throw new Error(`yarn.lock entry without version: ${e.keys[0]}`);
    const range = splitAt(e.keys[0]!)?.[1] ?? "";
    // A range that is a path, a git or a tarball address: not a registry package.
    const kind = specKind(range);
    if (kind) {
      unchecked.push(uncheckedEntry(yarnName(e.keys[0]!), kind));
      continue;
    }
    const found = entry(yarnName(e.keys[0]!), e.version, e.resolved, isPrivate, problems, unchecked);
    if (found) for (const key of e.keys) byDescriptor.set(key, found);
  }
  const direct = (await declaredDescriptors(file))?.flatMap((d) => byDescriptor.get(d) ?? []);
  return { ecosystem: "npm", packages: [...new Set(byDescriptor.values())], direct, unchecked, problems };
}

async function yarnBerry(file: Lockfile): Promise<Parsed> {
  const isPrivate = await registries(file);
  const doc = asObject(parseYaml(file.text));
  if (!isObject(own(doc, "__metadata"))) throw new Error("yarn.lock without __metadata");
  const problems: string[] = [];
  const unchecked: string[] = [];
  const byDescriptor = new Map<string, Locked>();
  const workspaces: Json[] = [];
  for (const [keys, raw] of Object.entries(doc)) {
    if (keys === "__metadata") continue;
    const value = asObject(raw);
    const [name, reference] = splitAt(asString(value.resolution) ?? "") ?? [];
    if (name === undefined || reference === undefined) {
      problems.push(`unreadable package entry: ${keys}`);
      continue;
    }
    if (reference.startsWith("workspace:")) {
      workspaces.push(value);
      continue;
    }
    // patch:name@npm%3A1.2.3#...: the published version, patched here.
    if (!/^npm:|^patch:.*@npm(?::|%3A)/i.test(reference)) {
      if (!/^(?:virtual|builtin):/i.test(reference)) {
        const kind = specKind(reference);
        if (kind) unchecked.push(uncheckedEntry(name, kind));
        else problems.push(`source not understood: ${name}`);
      }
      continue;
    }
    if (typeof value.version !== "string" || !SEMVER.test(value.version)) {
      problems.push(`package without valid version: ${keys}`);
      continue;
    }
    const rawArchive = /::.*__archiveUrl=([^&]+)/.exec(reference)?.[1];
    let archive: string | undefined;
    let badArchive = false;
    if (rawArchive) {
      try {
        archive = decodeURIComponent(rawArchive);
      } catch {
        problems.push(`invalid archive URL in ${keys}`);
        badArchive = true;
      }
    }
    const found = entry(name, value.version, archive, (n) => badArchive || isPrivate.isPrivate(n), problems, unchecked);
    if (found) for (const key of keys.split(/,\s*/)) byDescriptor.set(key, found);
  }
  const direct = workspaces.flatMap((w) =>
    DECLARED.flatMap((kind) =>
      Object.entries(asObject(w[kind])).flatMap(([name, range]) => byDescriptor.get(`${name}@${String(range)}`) ?? byDescriptor.get(`${name}@npm:${String(range)}`) ?? []),
    ),
  );
  return { ecosystem: "npm", packages: [...new Set(byDescriptor.values())], direct, unchecked, problems };
}

export const yarn: Parser = (file) => {
  if (/^__metadata:/m.test(file.text)) return yarnBerry(file);
  if (file.text.includes("# yarn lockfile v1")) return yarnClassic(file);
  throw new Error("yarn.lock neither version 1 nor berry");
};

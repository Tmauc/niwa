// The other ecosystems: Cargo, Go, Bundler, Composer, NuGet, Pub.
import { asArray, asObject, asString, isObject } from "../types";
import { parseCargoConfig } from "../user-registries";
import { type Locked, type Parser, SEMVER, assertNoDuplicateJsonKeys, hostOf, uncheckedEntry } from "./common";

export const cargo: Parser = async (file) => {
  const doc = asObject(Bun.TOML.parse(file.text));
  if (doc.version === undefined && !Array.isArray(doc.package)) throw new Error("Cargo.lock without version nor package");
  const PUBLIC = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);
  let cratesIoReplaced = file.userRegistries?.cargo.cratesIoReplaced === true;
  for (const name of ["/.cargo/config.toml", "/.cargo/config", ".cargo/config.toml", ".cargo/config"]) {
    const cfg = await file.read(name);
    if (cfg !== undefined && parseCargoConfig(cfg).cratesIoReplaced) cratesIoReplaced = true;
  }
  const packages: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  const declared = new Set<string>();
  for (const p of asArray(doc.package).map(asObject)) {
    const source = asString(p.source);
    if (typeof p.name !== "string" || typeof p.version !== "string") problems.push(`package without name or version: ${String(p.name)}`);
    // No source: a member of the workspace, its dependencies are the declared ones.
    else if (source === undefined) for (const d of asArray(p.dependencies)) declared.add(String(d).split(" ").slice(0, 2).join(" "));
    else if (/^(?:registry|sparse)\+/.test(source)) packages.push({ name: p.name, version: p.version, private: cratesIoReplaced || !PUBLIC.has(source) });
    else if (/^git\+/.test(source)) unchecked.push(uncheckedEntry(p.name, "git"));
    else problems.push(`source not understood: ${p.name}`);
  }
  // "name", or "name version" when several versions are locked.
  const direct = packages.filter((p) => declared.has(p.name) || declared.has(`${p.name} ${p.version}`));
  return { ecosystem: "crates.io", packages, direct, unchecked, problems };
};

/** GOPRIVATE and GONOPROXY hold comma-separated path prefixes, with globs per path segment. */
export function goPrivate(name: string, env: Record<string, string | undefined> = process.env): boolean {
  const patterns = `${env.GOPRIVATE ?? ""},${env.GONOPROXY ?? ""},${env.GONOSUMDB ?? ""}`.split(",").map((p) => p.trim()).filter(Boolean);
  return patterns.some((p) => new Bun.Glob(p).match(name.split("/").slice(0, p.split("/").length).join("/")));
}

const goModule = (name: string, version: string): Locked => ({ name, version, private: goPrivate(name) });

/** go.mod lists every module of the build since Go 1.17; before, go.sum completes it. */
export const goMod: Parser = async (file) => {
  const text = file.text.replace(/\r/g, "");
  if (!/^module\s/m.test(text)) throw new Error("go.mod without module");
  const problems: string[] = [];
  const required = new Map<string, { version: string; direct: boolean }>();
  // By "module" or "module version".
  const replaced = new Map<string, { to: string; version?: string }>();
  let block: string | undefined;
  for (const raw of text.split("\n")) {
    const [code = "", comment = ""] = raw.split(/\s*\/\/\s*/, 2);
    const line = code.trim().replaceAll('"', "");
    if (line === "") continue;
    if (line === ")") {
      block = undefined;
      continue;
    }
    const open = /^(\w+)\s*\($/.exec(line);
    if (open) {
      block = open[1];
      continue;
    }
    const [verb, rest] = block ? [block, line] : [line.split(/\s+/)[0]!, line.replace(/^\w+\s*/, "")];
    if (verb === "require") {
      const [name, version] = rest.split(/\s+/);
      if (name && version) required.set(name, { version, direct: comment.trim() !== "indirect" && !comment.startsWith("indirect;") });
      else problems.push(`require not understood: ${rest}`);
    } else if (verb === "replace") {
      const m = /^(\S+)(?:\s+(\S+))?\s+=>\s+(\S+)(?:\s+(\S+))?$/.exec(rest);
      if (m) replaced.set(m[2] ? `${m[1]} ${m[2]}` : m[1]!, { to: m[3]!, version: m[4] });
      else problems.push(`replace not understood: ${rest}`);
    }
  }
  const packages: Locked[] = [];
  const direct: Locked[] = [];
  const unchecked: string[] = [];
  for (const [name, r] of required) {
    const by = replaced.get(`${name} ${r.version}`) ?? replaced.get(name);
    if (by && !by.version) {
      unchecked.push(uncheckedEntry(name, "file"));
      continue; // replaced by a local folder
    }
    const found = by ? goModule(by.to, by.version!) : goModule(name, r.version);
    packages.push(found);
    if (r.direct) direct.push(found);
  }
  const go = /^go\s+1\.(\d+)/m.exec(text);
  const sum = !go || Number(go[1]) < 17 ? await file.read("go.sum") : undefined;
  if (sum !== undefined) {
    // The newest build may use another version than the ones listed: every downloaded one is kept.
    packages.push(...goSumModules(sum).filter((p) => !replaced.has(p.name) && !replaced.has(`${p.name} ${p.version}`)));
  }
  return { ecosystem: "Go", packages, direct, unchecked, problems };
};

/** Modules whose code was downloaded: the lines ending in /go.mod only hold a manifest. */
function goSumModules(text: string): Locked[] {
  return text.split(/\r?\n/).filter(Boolean).flatMap((line, i) => {
    const m = /^(\S+) (v\S+) h1:\S+$/.exec(line);
    if (!m) throw new Error(`go.sum line ${i + 1} not understood`);
    return m[2]!.endsWith("/go.mod") ? [] : [goModule(m[1]!, m[2]!)];
  });
}

export const goSum: Parser = (file) => ({ ecosystem: "Go", packages: goSumModules(file.text) });

export const bundler: Parser = (file) => {
  const packages: Locked[] = [];
  const unchecked: string[] = [];
  const names = new Set<string>();
  let section = "";
  let remotes: string[] = [];
  if (!/^(GEM|GIT|PATH|PLATFORMS|DEPENDENCIES)$/m.test(file.text.replace(/\r/g, ""))) throw new Error("not a Gemfile.lock");
  for (const line of file.text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      section = line.trim();
      remotes = [];
    } else if (section === "GEM") {
      const remote = /^ {2}remote: (\S+)/.exec(line);
      if (remote) remotes.push(remote[1]!);
      // The platform follows the version: nokogiri (1.16.0-x86_64-linux).
      const spec = /^ {4}(\S+) \(([^)\s-]+)(?:-[^)]*)?\)$/.exec(line);
      if (spec) packages.push({ name: spec[1]!, version: spec[2]!, private: remotes.some((r) => hostOf(r) !== "rubygems.org") });
    } else if (section === "GIT" || section === "PATH") {
      const spec = /^ {4}(\S+) \(/.exec(line);
      if (spec) unchecked.push(uncheckedEntry(spec[1]!, section === "GIT" ? "git" : "file"));
    } else if (section === "DEPENDENCIES") {
      const name = /^ {2}([^\s!]+)/.exec(line)?.[1];
      if (name) names.add(name);
    }
  }
  return { ecosystem: "RubyGems", packages, direct: packages.filter((p) => names.has(p.name)), unchecked };
};

export const composer: Parser = async (file) => {
  assertNoDuplicateJsonKeys(file.text);
  const doc = asObject(JSON.parse(file.text));
  if (!Array.isArray(doc.packages)) throw new Error("composer.lock without packages");
  if (doc["packages-dev"] !== undefined && !Array.isArray(doc["packages-dev"])) throw new Error("composer.lock invalid packages-dev");
  const packages: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  for (const p of [...doc.packages, ...asArray(doc["packages-dev"])].map(asObject)) {
    if (typeof p.name !== "string" || typeof p.version !== "string") problems.push(`package without name or version: ${String(p.name)}`);
    // A branch (dev-main, 2.x-dev) or a path repository is not a published version.
    else if (asObject(p.dist).type === "path") unchecked.push(uncheckedEntry(p.name.toLowerCase(), "file"));
    else if (/^dev-|-dev$/.test(p.version)) unchecked.push(uncheckedEntry(p.name.toLowerCase(), "git"));
    else packages.push({ name: p.name.toLowerCase(), version: p.version, private: !["packagist.org", "repo.packagist.org"].includes(hostOf(String(p["notification-url"])) ?? "") });
  }
  const manifest = await file.read("composer.json");
  if (manifest === undefined) return { ecosystem: "Packagist", packages, unchecked, problems };
  const json = asObject(JSON.parse(manifest));
  const names = new Set([...Object.keys(asObject(json.require)), ...Object.keys(asObject(json["require-dev"]))].map((n) => n.toLowerCase()));
  return { ecosystem: "Packagist", packages, direct: packages.filter((p) => names.has(p.name)), unchecked, problems };
};

export const nuget: Parser = async (file) => {
  assertNoDuplicateJsonKeys(file.text);
  const doc = asObject(JSON.parse(file.text));
  if (!isObject(doc.dependencies)) throw new Error("packages.lock.json without dependencies");
  // The lockfile does not say which source served a package: one private or local source makes them all private.
  const configs = await Promise.all(["nuget.config", "NuGet.config", "NuGet.Config"].flatMap((n) => [file.read(n), file.read(`/${n}`)]));
  const sources = configs.flatMap((c) => {
    const sections = [...(c ?? "").matchAll(/<packageSources\b[^>]*>([\s\S]*?)<\/packageSources>/gi)].map((m) => m[1]!);
    const body = sections.length > 0 ? sections.join("\n") : (c ?? "");
    return [...body.matchAll(/<add\s[^<>]*\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)].map((m) => (m[1] ?? m[2] ?? "").trim());
  });
  const isPrivate = sources.some((s) => s !== "" && !["api.nuget.org", "www.nuget.org"].includes(hostOf(s) ?? ""));
  const packages: Locked[] = [];
  const direct: Locked[] = [];
  const problems: string[] = [];
  for (const [name, raw] of Object.values(doc.dependencies).flatMap((framework) => Object.entries(asObject(framework)))) {
    const value = asObject(raw);
    if (value.type === "Project") continue;
    if (typeof value.resolved !== "string") {
      problems.push(`package without version: ${name}`);
      continue;
    }
    const found = { name, version: value.resolved, private: isPrivate };
    packages.push(found);
    if (value.type === "Direct") direct.push(found);
  }
  return { ecosystem: "NuGet", packages, direct, problems };
};

export const pub: Parser = (file) => {
  const doc = asObject(Bun.YAML.parse(file.text));
  if (!Object.hasOwn(doc, "packages")) throw new Error("pubspec.lock without packages");
  const packages: Locked[] = [];
  const direct: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  for (const [name, raw] of Object.entries(asObject(doc.packages))) {
    const value = asObject(raw);
    if (value.source === "git") {
      unchecked.push(uncheckedEntry(name, "git"));
      continue;
    }
    if (value.source === "path") {
      unchecked.push(uncheckedEntry(name, "file"));
      continue;
    }
    if (value.source !== "hosted") continue;
    if (typeof value.version !== "string" || !SEMVER.test(value.version)) {
      problems.push(`package without version: ${name}`);
      continue;
    }
    const url = asString(asObject(value.description).url);
    const found = { name, version: value.version, private: !["pub.dev", "pub.dartlang.org"].includes(hostOf(url ?? "") ?? "") };
    packages.push(found);
    if (String(value.dependency).startsWith("direct")) direct.push(found);
  }
  return { ecosystem: "Pub", packages, direct, unchecked, problems };
};

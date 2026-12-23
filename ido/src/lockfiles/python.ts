// The Python lockfiles: uv, Poetry, and requirements files pinned with ==.
import { asArray, asObject, asString } from "../types";
import { type Locked, type Parser, hostOf, uncheckedEntry } from "./common";

const PUBLIC = new Set(["pypi.org", "pypi.python.org", "files.pythonhosted.org"]);
const isPublic = (url: string) => PUBLIC.has(hostOf(url) ?? "");

/** PEP 503: one name whatever its case and separators. */
export const normalize = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

const tomlPackages = (doc: Record<string, unknown>) => asArray(doc.package).map(asObject);

export const uv: Parser = (file) => {
  const doc = asObject(Bun.TOML.parse(file.text));
  if (doc.version !== 1) throw new Error(`uv.lock version not supported: ${String(doc.version)}`);
  const packages: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  /** "name", or "name version" when several versions are locked. */
  const declared = new Set<string>();
  for (const p of tomlPackages(doc)) {
    const source = asObject(p.source);
    const name = asString(p.name);
    if (!name) {
      problems.push("package without name");
      continue;
    }
    if (typeof source.registry === "string") {
      if (typeof p.version === "string") packages.push({ name: normalize(name), version: p.version, private: !isPublic(source.registry) });
      else problems.push(`package without version: ${name}`);
    } else if (source.editable !== undefined || source.virtual !== undefined) {
      const groups = [p.dependencies, ...Object.values(asObject(p["optional-dependencies"])), ...Object.values(asObject(p["dev-dependencies"]))];
      for (const d of groups.flatMap(asArray).map(asObject)) if (typeof d.name === "string") declared.add([normalize(d.name), asString(d.version)].filter(Boolean).join(" "));
    } else if (source.git !== undefined) {
      unchecked.push(uncheckedEntry(normalize(name), "git"));
    } else if (source.url !== undefined) {
      unchecked.push(uncheckedEntry(normalize(name), "tarball"));
    } else if (source.path !== undefined || source.directory !== undefined) {
      unchecked.push(uncheckedEntry(normalize(name), "file"));
    } else problems.push(`source not understood: ${name}`);
  }
  const direct = packages.filter((p) => declared.has(p.name) || declared.has(`${p.name} ${p.version}`));
  return { ecosystem: "PyPI", packages, direct, unchecked, problems };
};

/** Names a pyproject.toml declares: PEP 621, dependency groups and Poetry's own tables. */
function pyprojectNames(text: string): Set<string> {
  const doc = asObject(Bun.TOML.parse(text));
  const project = asObject(doc.project);
  const poetry = asObject(asObject(doc.tool).poetry);
  const specifiers = [project.dependencies, ...Object.values(asObject(project["optional-dependencies"])), ...Object.values(asObject(doc["dependency-groups"]))].flatMap(asArray);
  const tables = [poetry.dependencies, poetry["dev-dependencies"], ...Object.values(asObject(poetry.group)).map((g) => asObject(g).dependencies)];
  return new Set([...specifiers.flatMap((s) => (typeof s === "string" ? (/^\s*[\w.-]+/.exec(s)?.[0].trim() ?? []) : [])), ...tables.flatMap((t) => Object.keys(asObject(t)))].map(normalize));
}

export const poetry: Parser = async (file) => {
  const doc = asObject(Bun.TOML.parse(file.text));
  if (asString(asObject(doc.metadata)["lock-version"]) === undefined && !Array.isArray(doc.package)) throw new Error("poetry.lock without metadata");
  const defaultPrivate = file.userRegistries?.pypi.defaultPrivate === true;
  const packages: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  for (const p of tomlPackages(doc)) {
    const source = asObject(p.source);
    const kind = String(source.type);
    if (["git", "directory", "file", "url"].includes(kind)) {
      if (typeof p.name === "string") unchecked.push(uncheckedEntry(normalize(p.name), kind === "git" ? "git" : kind === "url" ? "tarball" : "file"));
      continue;
    }
    if (typeof p.name !== "string" || typeof p.version !== "string") problems.push(`package without name or version: ${String(p.name)}`);
    else packages.push({ name: normalize(p.name), version: p.version, private: source.url !== undefined ? !isPublic(String(source.url)) : defaultPrivate });
  }
  const manifest = await file.read("pyproject.toml");
  const names = manifest === undefined ? undefined : pyprojectNames(manifest);
  return { ecosystem: "PyPI", packages, direct: names && packages.filter((p) => names.has(p.name)), unchecked, problems };
};

export const requirements: Parser = (file) => {
  const lines = file.text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, "").trim()).filter(Boolean);
  // pip asks every index for every name: a single private one makes them all private.
  const indexes = lines.flatMap((l) => /^(?:-i|--index-url|--extra-index-url|--find-links|-f)[=\s]+(\S+)/.exec(l)?.[1] ?? []);
  const isPrivate = file.userRegistries?.pypi.defaultPrivate === true || indexes.some((url) => !isPublic(url));
  const packages: Locked[] = [];
  const problems: string[] = [];
  const unchecked: string[] = [];
  for (const line of lines) {
    const editable = /^(?:-e|--editable)\s+(\S+)/.exec(line);
    if (editable) {
      const target = editable[1]!;
      const egg = /#egg=([\w.-]+)/i.exec(target)?.[1];
      if (/^(?:git|hg|svn|bzr)\+/i.test(target)) unchecked.push(uncheckedEntry(egg ? normalize(egg) : "editable", "git"));
      else if (/^https?:\/\//i.test(target)) unchecked.push(uncheckedEntry(egg ? normalize(egg) : "editable", "tarball"));
      else unchecked.push(uncheckedEntry(egg ? normalize(egg) : "editable", "file"));
      continue;
    }
    if (line.startsWith("-")) continue;
    const directUrl = /^([\w.-]+)(?:\[[^\]]*\])?\s*@\s*(\S+)/.exec(line);
    if (directUrl) {
      const target = directUrl[2]!;
      const kind = /^(?:git|hg|svn|bzr)\+/i.test(target) ? "git" : /^file:/i.test(target) ? "file" : "tarball";
      unchecked.push(uncheckedEntry(normalize(directUrl[1]!), kind));
      continue;
    }
    if (/^[./]/.test(line)) {
      unchecked.push(uncheckedEntry("local", "file"));
      continue;
    }
    if (/^[a-z+]+:\/\//i.test(line)) {
      unchecked.push(uncheckedEntry("direct", /^(?:git|hg|svn|bzr)\+/i.test(line) ? "git" : /^file:/i.test(line) ? "file" : "tarball"));
      continue;
    }
    const pin = /^([\w.-]+)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.!+-]+)\s*(?:;|--|$)/.exec(line);
    if (pin) packages.push({ name: normalize(pin[1]!), version: pin[2]!, private: isPrivate });
    else problems.push(`requirement without an exact version, not looked up: ${line.slice(0, 80)}`);
  }
  return { ecosystem: "PyPI", packages, unchecked, problems };
};

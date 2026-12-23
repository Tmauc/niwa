// What each public registry says of a package: dates, deprecation, withdrawal, newer majors.
import { type DepInfo, type NpmSummary, type Transition, buildChanges, depInfoOf, extractNpmSummary, findTransition, isNpmSummary, scopeOf } from "./changes";
import type { Cache } from "./files";
import { HttpError, type HttpOptions, request } from "./http";
import { isValidName } from "./lockfiles";
import { type Ecosystem, type FactError, type Json, type RegistryFacts, asArray, asObject, asString, clean, isObject, messageOf, own, pool } from "./types";
import { compareVersions, isStable, majorOf } from "./versions";

/** Addresses, replaced by a local server in the tests. */
export interface Endpoints {
  osv: string;
  npm: string;
  pypi: string;
  crates: string;
  rubygems: string;
  packagist: string;
  nuget: string;
  pub: string;
  vscodeControl: string;
  osvVscode: string;
}

export const ENDPOINTS: Endpoints = {
  osv: "https://api.osv.dev",
  npm: "https://registry.npmjs.org",
  pypi: "https://pypi.org",
  crates: "https://index.crates.io",
  rubygems: "https://rubygems.org",
  packagist: "https://repo.packagist.org",
  nuget: "https://api.nuget.org",
  pub: "https://pub.dev",
  vscodeControl: "https://main.vscode-cdn.net",
  osvVscode: "https://osv-vulnerabilities.storage.googleapis.com",
};

/** A public package to look up; names and versions were validated with the lockfile. */
export interface Lookup {
  key: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
}

interface Release {
  version: string;
  publishedAt: string | null;
  deprecated?: string;
  withdrawn?: boolean;
}

interface Registry {
  /** In error scopes: registry:npm. */
  id: string;
  endpoint: keyof Endpoints;
  concurrency: number;
  /** Least time between two requests, for the registries that publish a rate limit. */
  intervalMs?: number;
  unsupported?: string[];
  releases: (name: string, get: (url: string) => Promise<unknown>, at: Endpoints) => Promise<Release[]>;
}

const samePythonName = (a: string, b: string) => a.toLowerCase().replace(/[-_.]+/g, "-") === b.toLowerCase().replace(/[-_.]+/g, "-");
const isReleases = (value: unknown): value is Release[] =>
  Array.isArray(value) && value.every((r) => isObject(r) && typeof r.version === "string" && (r.publishedAt === null || typeof r.publishedAt === "string"));

/** An ISO date, null for anything else: an unreadable date is unknown, never old. */
function date(value: unknown): string | null {
  const time = typeof value === "string" ? Date.parse(value) : Number.NaN;
  return Number.isNaN(time) ? null : new Date(time).toISOString();
}

const message = (value: unknown) => (typeof value === "string" && value.trim() !== "" ? clean(value) : value === true ? "deprecated" : undefined);

/** The document has not the shape of this registry: an error, not a package without versions. */
const shape = (ok: boolean) => {
  if (!ok) throw new Error("unexpected answer");
};

const npmReleasesOf = (doc: Json, name: string): Release[] => {
  shape((isObject(doc.versions) || isObject(doc.time)) && (doc.name === undefined || (typeof doc.name === "string" && doc.name.toLowerCase() === name.toLowerCase())));
  const versions = asObject(doc.versions);
  const time = asObject(doc.time);
  const known = new Set([...Object.keys(versions), ...Object.keys(time)]);
  for (const k of ["created", "modified", "unpublished"]) known.delete(k);
  // A version removed from the registry leaves its date behind.
  return [...known].map((v) => ({ version: v, publishedAt: date(own(time, v)), deprecated: message(asObject(own(versions, v)).deprecated), withdrawn: !Object.hasOwn(versions, v) }));
};

const npm: Registry = {
  id: "npm",
  endpoint: "npm",
  concurrency: 8,
  async releases(name, get, at) {
    return npmReleasesOf(asObject(await get(`${at.npm}/${name.replace("/", "%2f")}`)), name);
  },
};

const pypi: Registry = {
  id: "PyPI",
  endpoint: "pypi",
  concurrency: 4,
  unsupported: ["deprecated"],
  async releases(name, get, at) {
    const doc = asObject(await get(`${at.pypi}/pypi/${encodeURIComponent(name)}/json`));
    const infoName = asObject(doc.info).name;
    shape(isObject(doc.releases) && (infoName === undefined || (typeof infoName === "string" && samePythonName(infoName, name))));
    return Object.entries(asObject(doc.releases)).map(([version, raw]) => {
      shape(Array.isArray(raw));
      const files = (raw as unknown[]).map(asObject);
      const dates = files.map((f) => date(f.upload_time_iso_8601)).filter((d) => d !== null).sort();
      return { version, publishedAt: dates[0] ?? null, withdrawn: files.every((f) => f.yanked === true) };
    });
  },
};

const crates: Registry = {
  id: "crates.io",
  endpoint: "crates",
  concurrency: 8,
  unsupported: ["deprecated"],
  async releases(name, get, at) {
    // The index cargo itself reads: static files, without the one-request-per-second rule of the API.
    const n = name.toLowerCase();
    const folder = n.length < 3 ? n.length : n.length === 3 ? `3/${n[0]}` : `${n.slice(0, 2)}/${n.slice(2, 4)}`;
    const body = await get(`${at.crates}/${folder}/${n}`);
    const lines = (Array.isArray(body) ? body : [body]).map(asObject); // a single version: a single line
    shape(lines.length > 0 && lines.every((l) => typeof l.vers === "string" && (l.name === undefined || (typeof l.name === "string" && l.name.toLowerCase() === n))));
    return lines.map((l) => ({ version: String(l.vers), publishedAt: date(l.pubtime), withdrawn: l.yanked === true }));
  },
};

const rubygems: Registry = {
  id: "RubyGems",
  endpoint: "rubygems",
  concurrency: 4,
  intervalMs: 110, // 10 requests per second at most
  unsupported: ["deprecated"],
  async releases(name, get, at) {
    const list = await get(`${at.rubygems}/api/v1/versions/${encodeURIComponent(name)}.json`);
    shape(Array.isArray(list) && list.every((v) => isObject(v) && typeof v.number === "string" && v.number !== ""));
    // One entry per platform: the first one published dates the version. A yanked version is not listed.
    const byVersion = Map.groupBy((list as Json[]), (v) => String(v.number));
    return [...byVersion].map(([version, all]) => ({ version, publishedAt: all.map((v) => date(v.created_at)).filter((d) => d !== null).sort()[0] ?? null }));
  },
};

const packagist: Registry = {
  id: "Packagist",
  endpoint: "packagist",
  concurrency: 8,
  async releases(name, get, at) {
    const doc = asObject(await get(`${at.packagist}/p2/${name}.json`));
    const list = own(asObject(doc.packages), name);
    shape(Array.isArray(list));
    // Minified: a field absent from a version keeps the value of the one before, "__unset" removes it.
    let current: Json = {};
    return (list as unknown[]).map((raw) => {
      shape(isObject(raw));
      current = Object.fromEntries(Object.entries({ ...current, ...(raw as Json) }).filter(([, v]) => v !== "__unset"));
      shape(typeof current.version === "string" && current.version !== "");
      const by = current.abandoned;
      // Not `time`: it is the date of the commit, written by its author.
      return { version: String(current.version), publishedAt: date(current["published-time"]), deprecated: by ? `abandoned${typeof by === "string" ? `, replaced by ${clean(by, 200)}` : ""}` : undefined };
    });
  },
};

const nuget: Registry = {
  id: "NuGet",
  endpoint: "nuget",
  concurrency: 4,
  async releases(name, get, at) {
    const doc = asObject(await get(`${at.nuget}/v3/registration5-gz-semver2/${encodeURIComponent(name.toLowerCase())}/index.json`));
    shape(Array.isArray(doc.items));
    const origin = new URL(at.nuget).origin;
    const pages = await pool(doc.items as unknown[], nuget.concurrency, async (rawPage) => {
      shape(isObject(rawPage));
      const page = rawPage as Json;
      if (Array.isArray(page.items)) return page.items as unknown[];
      // The address of a page comes from the answer: it may not lead elsewhere.
      shape(typeof page["@id"] === "string");
      const url = new URL(page["@id"] as string);
      shape(url.origin === origin && url.username === "" && url.password === "");
      const items = asObject(await get(url.href)).items;
      shape(Array.isArray(items));
      return items as unknown[];
    });
    return pages.flat().map((item) => {
      shape(isObject(item) && isObject((item as Json).catalogEntry));
      const e = (item as Json).catalogEntry as Json;
      shape(typeof e.version === "string" && e.version !== "" && (e.id === undefined || (typeof e.id === "string" && e.id.toLowerCase() === name.toLowerCase())));
      const gone = e.listed === false;
      const why = asObject(e.deprecation);
      const reasons = asArray(why.reasons).join(", ");
      // An unlisted version is dated 1900 by the registry.
      return { version: String(e.version), publishedAt: gone ? null : date(e.published), withdrawn: gone, deprecated: message(why.message) ?? message(reasons) };
    });
  },
};

const pub: Registry = {
  id: "Pub",
  endpoint: "pub",
  concurrency: 4,
  async releases(name, get, at) {
    const doc = asObject(await get(`${at.pub}/api/packages/${encodeURIComponent(name)}`));
    shape(Array.isArray(doc.versions) && (doc.name === undefined || (typeof doc.name === "string" && doc.name.toLowerCase() === name.toLowerCase())));
    const by = asString(doc.replacedBy);
    const deprecated = doc.isDiscontinued === true ? `discontinued${by ? `, replaced by ${clean(by, 200)}` : ""}` : undefined;
    return (doc.versions as unknown[]).map((raw) => {
      shape(isObject(raw) && typeof (raw as Json).version === "string" && (raw as Json).version !== "");
      const v = raw as Json;
      return { version: String(v.version), publishedAt: date(v.published), withdrawn: v.retracted === true, deprecated };
    });
  },
};

const REGISTRIES: Partial<Record<Ecosystem, Registry>> = { npm, PyPI: pypi, "crates.io": crates, RubyGems: rubygems, Packagist: packagist, NuGet: nuget, Pub: pub };

/**
 * Go has no registry of publication dates: the time given by proxy.golang.org is the one of the
 * commit, chosen by its author. A backdated version would pass for an old one, so it is not read.
 */
const NOTHING = ["publishedAt", "deprecated", "withdrawn", "newer"];

export const unknown = (ecosystem: Ecosystem): RegistryFacts => {
  const registry = REGISTRIES[ecosystem];
  const unsupported = registry ? registry.unsupported : NOTHING;
  return { publishedAt: null, deprecated: null, withdrawn: false, newer: [], ...(unsupported ? { unsupported } : {}) };
};

/** For each major above this version, its first and its newest stable release still available. */
function newerMajors(releases: Release[], version: string): RegistryFacts["newer"] {
  const candidates = releases.filter((r) => !r.withdrawn && isStable(r.version) && majorOf(r.version) > majorOf(version));
  return [...Map.groupBy(candidates, (r) => majorOf(r.version))]
    .sort(([a], [b]) => a - b)
    .flatMap(([, list]) => {
      const sorted = list.sort((a, b) => compareVersions(a.version, b.version));
      return [...new Set([sorted[0]!, sorted.at(-1)!])];
    })
    .flatMap((r) => (r.publishedAt ? [{ version: clean(r.version, 128), publishedAt: r.publishedAt }] : []));
}

function factsOf(releases: Release[], p: Lookup): RegistryFacts {
  const found = releases.find((r) => r.version === p.version) ?? releases.find((r) => compareVersions(r.version, p.version) === 0);
  return {
    ...unknown(p.ecosystem),
    publishedAt: found?.publishedAt ?? null,
    deprecated: found?.deprecated ?? null,
    // Locked once, unknown to a registry that knows the package: removed since.
    withdrawn: found ? found.withdrawn === true : true,
    newer: newerMajors(releases, p.version),
  };
}

export const DAY = 24 * 60 * 60 * 1000;
/** After that many failures in a row, a registry is down: the other packages are not tried. */
const GIVE_UP = 5;
const MAX_NEW_DEP_FETCHES_PER_PACKAGE = 20;
const MAX_NEW_DEP_FETCHES_TOTAL = 200;

export interface NpmPrivacy {
  defaultPrivate: boolean;
  isPrivateName: (name: string) => boolean;
  isUserPrivateScope: (name: string) => boolean;
}

const NO_PRIVACY: NpmPrivacy = { defaultPrivate: false, isPrivateName: () => false, isUserPrivateScope: () => false };

interface NpmCached {
  releases: Release[];
  summary: NpmSummary | null;
}

const isNpmCached = (value: unknown): value is NpmCached =>
  isObject(value) && isReleases(value.releases) && (value.summary === null || isNpmSummary(value.summary));

/** The JSON of an answer; a crates.io index file holds one document per line. */
const parseBody = (text: string): unknown => {
  try {
    return JSON.parse(text);
  } catch (error) {
    if (!text.startsWith("{") || !text.trimEnd().includes("\n")) throw error;
    return text.trimEnd().split("\n").map((line) => JSON.parse(line) as unknown);
  }
};

export async function registryFacts(
  packages: Lookup[],
  at: Endpoints,
  cache: Cache,
  http: HttpOptions,
  privacy: NpmPrivacy = NO_PRIVACY,
): Promise<{ found: Map<string, RegistryFacts>; failed: Set<string>; errors: FactError[] }> {
  const found = new Map<string, RegistryFacts>();
  const errors: FactError[] = [];
  const failed = new Set<string>();
  const now = Date.now();
  await Promise.all(
    [...Map.groupBy(packages, (p) => p.ecosystem)].map(async ([ecosystem, ofEcosystem]) => {
      const registry = REGISTRIES[ecosystem];
      if (!registry) return;
      let failures = 0;
      let skipped = 0;
      let last = "";
      let slot = 0;
      const get = async (url: string) => {
        if (registry.intervalMs) {
          slot = Math.max(Date.now(), slot + registry.intervalMs);
          await Bun.sleep(slot - Date.now());
        }
        return request(url, parseBody, http);
      };

      if (ecosystem === "npm") {
        const summaries = new Map<string, NpmSummary>();
        const transitions: { lookup: Lookup; transition: Transition | null }[] = [];
        const fetchNpm = async (name: string): Promise<NpmCached> => {
          const doc = asObject(await get(`${at.npm}/${name.replace("/", "%2f")}`));
          const releases = npmReleasesOf(doc, name);
          const summary = extractNpmSummary(doc, now);
          return { releases, summary };
        };

        await pool([...Map.groupBy(ofEcosystem, (p) => p.name)], registry.concurrency, async ([name, versions]) => {
          const key = `registry npm v2 ${at.npm} ${name}`;
          const cached = cache.get<unknown>(key, DAY);
          let entry = isNpmCached(cached) ? cached : undefined;
          // A version published since the document was kept: read again.
          if (!entry || versions.some((p) => !entry!.releases.some((r) => compareVersions(r.version, p.version) === 0))) {
            if (failures >= GIVE_UP) {
              skipped += versions.length;
              for (const p of versions) failed.add(p.key);
              return;
            }
            try {
              entry = await fetchNpm(name);
              failures = 0;
              cache.set(key, entry);
            } catch (error) {
              const missing = error instanceof HttpError && (error.status === 404 || error.status === 410);
              if (!missing) failures++;
              last = messageOf(error);
              for (const p of versions) failed.add(p.key) && errors.push({ scope: `package:${p.key}`, message: missing ? "not in the public registry" : last });
              return;
            }
          }
          if (entry.summary) summaries.set(name, entry.summary);
          for (const p of versions) {
            found.set(p.key, factsOf(entry.releases, p));
            transitions.push({ lookup: p, transition: entry.summary ? findTransition(entry.summary, p.version) : null });
          }
        });
        if (skipped > 0) errors.push({ scope: "registry:npm", message: `${skipped} packages not looked up after ${GIVE_UP} failures in a row: ${last}` });

        // Fetch creation/owner info only for brand-new, non-direct, non-private, different-scope deps not already loaded.
        const depInfos = new Map<string, DepInfo>();
        for (const [name, summary] of summaries) depInfos.set(name, depInfoOf(summary));
        const toFetch = new Set<string>();
        for (const { lookup, transition } of transitions) {
          if (!transition || transition.prev === null) continue;
          const pScope = scopeOf(lookup.name);
          let perPkg = 0;
          for (const dep of transition.newDeps) {
            if (dep.direct || depInfos.has(dep.name) || toFetch.has(dep.name)) continue;
            if (!isValidName("npm", dep.name)) continue;
            if (privacy.defaultPrivate || privacy.isPrivateName(dep.name) || privacy.isUserPrivateScope(dep.name)) continue;
            const dScope = scopeOf(dep.name);
            if (pScope !== "" && pScope === dScope) continue;
            const cached = cache.get<unknown>(`registry npm v2 ${at.npm} ${dep.name}`, DAY);
            if (isNpmCached(cached) && cached.summary) {
              depInfos.set(dep.name, depInfoOf(cached.summary));
              continue;
            }
            if (perPkg >= MAX_NEW_DEP_FETCHES_PER_PACKAGE || toFetch.size >= MAX_NEW_DEP_FETCHES_TOTAL) continue;
            perPkg++;
            toFetch.add(dep.name);
          }
        }
        let depFailures = 0;
        await pool([...toFetch], registry.concurrency, async (name) => {
          if (depFailures >= GIVE_UP) return;
          try {
            const entry = await fetchNpm(name);
            depFailures = 0;
            cache.set(`registry npm v2 ${at.npm} ${name}`, entry);
            if (entry.summary) depInfos.set(name, depInfoOf(entry.summary));
          } catch (error) {
            const missing = error instanceof HttpError && (error.status === 404 || error.status === 410);
            if (!missing) {
              depFailures++;
              errors.push({ scope: "registry:npm", message: `new dependency lookup failed: ${messageOf(error)}` });
            }
          }
        });

        for (const { lookup, transition } of transitions) {
          const base = found.get(lookup.key);
          if (base) base.changes = buildChanges(lookup.name, transition, depInfos, now);
        }
        return;
      }

      // One document per package answers for all its locked versions.
      await pool([...Map.groupBy(ofEcosystem, (p) => p.name)], registry.concurrency, async ([name, versions]) => {
        const key = `registry ${registry.id} ${at[registry.endpoint]} ${name}`;
        const cached = cache.get<unknown>(key, DAY);
        let releases = isReleases(cached) ? cached : undefined;
        // A version published since the document was kept: read again.
        if (!releases || versions.some((p) => !releases!.some((r) => compareVersions(r.version, p.version) === 0))) {
          if (failures >= GIVE_UP) {
            skipped += versions.length;
            for (const p of versions) failed.add(p.key);
            return;
          }
          try {
            releases = await registry.releases(name, get, at);
            failures = 0;
            cache.set(key, releases);
          } catch (error) {
            const missing = error instanceof HttpError && (error.status === 404 || error.status === 410);
            // An answer about one package says nothing of the registry's health.
            if (!missing) failures++;
            last = messageOf(error);
            for (const p of versions) failed.add(p.key) && errors.push({ scope: `package:${p.key}`, message: missing ? "not in the public registry" : last });
            return;
          }
        }
        for (const p of versions) found.set(p.key, factsOf(releases, p));
      });
      if (skipped > 0) errors.push({ scope: `registry:${registry.id}`, message: `${skipped} packages not looked up after ${GIVE_UP} failures in a row: ${last}` });
    }),
  );
  return { found, failed, errors };
}

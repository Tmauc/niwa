// Pure npm metadata-diff logic (Amendment 4): compares a locked version against its semver
// predecessor(s) published before it. Ideas inspired by GuardDog (Apache-2.0); no code copied.
import { type Json, type NewDependency, type PackageChanges, asArray, asObject, asString, clean, isObject, own } from "./types";

const DAY_MS = 86_400_000;
/** Earliest believable npm publication timestamp (npm launched in 2009/2010). */
const MIN_NPM_MS = Date.UTC(2009, 0, 1);
/** Hostile registries may list tens of thousands of versions; beyond this, changes is null. */
const MAX_SUMMARY_VERSIONS = 25_000;
/** A script this young is not history yet: else the second release of a takeover would be excused by the first. */
const SETTLED_MS = 30 * DAY_MS;
const MAX_NEW_DEPS = 200;
const MAX_DEPS_PER_VERSION = 2_000;
const MAX_MAINT_PER_VERSION = 200;
const INSTALL_HOOKS = ["preinstall", "install", "postinstall"] as const;
const STRICT_STABLE = /^\d+\.\d+\.\d+$/;
const STRICT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?)?$/;

export interface NpmVersionSummary {
  v: string;
  ts: number | null;
  hooks: string[];
  gyp: boolean;
  prov: boolean;
  tp: boolean;
  pub: string;
  bot: boolean;
  repo: string;
  maint: string[];
  deps: string[];
  directDeps: string[];
}

export interface NpmSummary {
  created: number | null;
  latest: { repo: string; pub: string; bot: boolean; maint: string[] };
  versions: NpmVersionSummary[];
}

export interface DepInfo {
  created: number | null;
  repo: string;
  pub: string;
  bot: boolean;
  maint: string[];
}

export const scopeOf = (name: string): string => {
  if (!name.startsWith("@")) return "";
  const slash = name.indexOf("/");
  return slash > 1 ? name.slice(0, slash).toLowerCase() : "";
};

/** Parses a plausible npm ISO timestamp; rejects malformed, pre-2009, and future-forged dates. */
export function parseNpmTime(value: unknown, now = Date.now()): number | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  const m = ISO_DATE.exec(trimmed);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const h = Number(m[4] ?? 0);
  const mi = Number(m[5] ?? 0);
  const s = Number(m[6] ?? 0);
  const check = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() + 1 !== mo ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== h ||
    check.getUTCMinutes() !== mi ||
    check.getUTCSeconds() !== s
  ) {
    return null;
  }
  const ms = Date.parse(trimmed);
  if (!Number.isFinite(ms) || ms < MIN_NPM_MS || ms > now + DAY_MS) return null;
  return ms;
}

export function normalizeRepoUrl(repo: unknown): string {
  const raw = typeof repo === "string" ? repo : (asString(asObject(repo).url) ?? "");
  return raw
    .trim()
    .toLowerCase()
    .replace(/^git\+/, "")
    .replace(/^ssh:\/\/git@/, "https://")
    .replace(/^git@([^:]+):/, "https://$1/")
    .replace(/^git:\/\//, "https://")
    .replace(/^github:/, "https://github.com/")
    .replace(/^gitlab:/, "https://gitlab.com/")
    .replace(/^bitbucket:/, "https://bitbucket.org/")
    .replace(/#.*$/, "")
    .replace(/\.git$/, "")
    .replace(/\/+$/, "");
}

export function isDirectDepSpec(spec: string): boolean {
  const s = spec.trim().toLowerCase();
  return (
    s.startsWith("git+") ||
    s.startsWith("git://") ||
    s.startsWith("http://") ||
    s.startsWith("https://") ||
    s.startsWith("github:") ||
    s.startsWith("gitlab:") ||
    s.startsWith("bitbucket:") ||
    /^[^/@\s]+\/[^/@\s]+(#.*)?$/.test(s)
  );
}

const hasNonEmptyObject = (v: unknown): boolean => isObject(v) && Object.keys(v).length > 0;

function userId(user: unknown): string {
  const u = asObject(user);
  const name = asString(u.name)?.trim().toLowerCase() ?? "";
  if (name !== "") return name;
  return asString(u.email)?.trim().toLowerCase() ?? "";
}

function isBotUser(user: unknown): boolean {
  const u = asObject(user);
  const name = asString(u.name)?.trim().toLowerCase() ?? "";
  const email = asString(u.email)?.trim().toLowerCase() ?? "";
  return name === "github actions" || name === "github-actions[bot]" || email.includes("oidc") || hasNonEmptyObject(u.trustedPublisher);
}

function semverOrder(a: string, b: string): number | null {
  if (!STRICT_SEMVER.test(a) || !STRICT_SEMVER.test(b)) return null;
  try {
    return Bun.semver.order(a, b);
  } catch {
    return null;
  }
}

/** Extracts a compact, prototype-safe summary of an npm packument for caching and diffing. */
export function extractNpmSummary(doc: Json, now = Date.now()): NpmSummary | null {
  const versions = asObject(doc.versions);
  const time = asObject(doc.time);
  const versionKeys = Object.keys(versions);
  if (versionKeys.length > MAX_SUMMARY_VERSIONS) return null;

  let earliestTs: number | null = null;
  for (const k of Object.keys(time)) {
    if (k === "created" || k === "modified" || k === "unpublished") continue;
    const ts = parseNpmTime(own(time, k), now);
    if (ts !== null && (earliestTs === null || ts < earliestTs)) earliestTs = ts;
  }
  const created = parseNpmTime(own(time, "created"), now) ?? earliestTs;

  const list: NpmVersionSummary[] = [];
  let latestEntry: NpmVersionSummary | undefined;
  let latestTs = -1;

  for (const v of versionKeys) {
    const meta = asObject(own(versions, v));
    const ts = parseNpmTime(own(time, v), now);
    const scripts = asObject(meta.scripts);
    const hooks = INSTALL_HOOKS.filter((k) => {
      const s = own(scripts, k);
      return typeof s === "string" && s.trim() !== "";
    });
    const dist = asObject(meta.dist);
    const npmUser = meta._npmUser;
    const maintSet = new Set<string>();
    for (const rawM of asArray(meta.maintainers)) {
      if (maintSet.size >= MAX_MAINT_PER_VERSION) break;
      const id = userId(rawM);
      if (id !== "") maintSet.add(id);
    }

    const depSet = new Set<string>();
    const directSet = new Set<string>();
    for (const field of ["dependencies", "optionalDependencies"] as const) {
      const map = asObject(own(meta, field));
      for (const name of Object.keys(map)) {
        if (depSet.size >= MAX_DEPS_PER_VERSION) break;
        depSet.add(name);
        const spec = own(map, name);
        if (typeof spec === "string" && isDirectDepSpec(spec)) directSet.add(name);
      }
    }

    const entry: NpmVersionSummary = {
      v,
      ts,
      hooks,
      gyp: meta.gypfile === true,
      prov: hasNonEmptyObject(dist.attestations),
      tp: hasNonEmptyObject(asObject(npmUser).trustedPublisher),
      pub: userId(npmUser),
      bot: isBotUser(npmUser),
      repo: normalizeRepoUrl(meta.repository),
      maint: [...maintSet],
      deps: [...depSet],
      directDeps: [...directSet],
    };
    list.push(entry);
    if (ts !== null && ts >= latestTs) {
      latestTs = ts;
      latestEntry = entry;
    } else if (latestEntry === undefined) {
      latestEntry = entry;
    }
  }

  return {
    created,
    latest: latestEntry
      ? { repo: latestEntry.repo, pub: latestEntry.pub, bot: latestEntry.bot, maint: latestEntry.maint }
      : { repo: "", pub: "", bot: false, maint: [] },
    versions: list,
  };
}

export function isNpmSummary(value: unknown): value is NpmSummary {
  if (!isObject(value)) return false;
  if (value.created !== null && (typeof value.created !== "number" || !Number.isFinite(value.created))) return false;
  if (!isObject(value.latest)) return false;
  if (!Array.isArray(value.versions)) return false;
  return (
    typeof value.latest.repo === "string" &&
    typeof value.latest.pub === "string" &&
    typeof value.latest.bot === "boolean" &&
    Array.isArray(value.latest.maint)
  );
}

export const depInfoOf = (summary: NpmSummary): DepInfo => ({
  created: summary.created,
  repo: summary.latest.repo,
  pub: summary.latest.pub,
  bot: summary.latest.bot,
  maint: summary.latest.maint,
});

export function isRelatedDep(
  parentName: string,
  parent: { repo: string; pub: string; bot: boolean; maint: string[] },
  depName: string,
  dep?: DepInfo,
): boolean {
  const pScope = scopeOf(parentName);
  const dScope = scopeOf(depName);
  if (pScope !== "" && pScope === dScope) return true;
  if (!dep) return false;
  if (parent.repo !== "" && parent.repo === dep.repo) return true;
  const depMaint = new Set(dep.maint);
  if (!parent.bot && parent.pub !== "" && (depMaint.has(parent.pub) || (!dep.bot && parent.pub === dep.pub))) return true;
  return parent.maint.some((m) => depMaint.has(m));
}

export interface Transition {
  curr: NpmVersionSummary;
  prev: NpmVersionSummary | null;
  /** Earlier versions, without those whose install script is too young to be history. */
  priorCount: number;
  priorHadScript: boolean;
  priorHadGyp: boolean;
  priorHadProv: boolean;
  priorHadTp: boolean;
  priorPublishers: Set<string>;
  newDeps: { name: string; direct: boolean }[];
}

/**
 * Finds the previous version in SEMVER order among versions published before `target`.
 * Returns null if `target` is absent, unpublished, non-semver, or lacks a valid timestamp.
 */
export function findTransition(summary: NpmSummary, targetVersion: string, now = Date.now()): Transition | null {
  const curr = summary.versions.find((e) => e.v === targetVersion);
  if (!curr || curr.ts === null || !STRICT_SEMVER.test(curr.v)) return null;

  const currIsStable = STRICT_STABLE.test(curr.v);
  let prev: NpmVersionSummary | null = null;
  let priorCount = 0;
  let priorHadScript = false;
  let priorHadGyp = false;
  let priorHadProv = false;
  let priorHadTp = false;
  const priorPublishers = new Set<string>();

  for (const cand of summary.versions) {
    if (cand.v === curr.v || cand.ts === null || cand.ts > curr.ts) continue;
    if (currIsStable && !STRICT_STABLE.test(cand.v)) continue;
    const ord = semverOrder(cand.v, curr.v);
    if (ord === null || ord >= 0) continue;

    if ((cand.hooks.length === 0 && !cand.gyp) || cand.ts <= now - SETTLED_MS) {
      priorCount++;
      if (cand.hooks.length > 0) priorHadScript = true;
      if (cand.gyp) priorHadGyp = true;
    }
    if (cand.prov) priorHadProv = true;
    if (cand.tp) priorHadTp = true;
    if (cand.pub !== "") priorPublishers.add(cand.pub);

    if (prev === null || (semverOrder(cand.v, prev.v) ?? -1) > 0) prev = cand;
  }

  let newDeps: { name: string; direct: boolean }[] = [];
  if (prev !== null) {
    const prevDeps = new Set(prev.deps);
    const directSet = new Set(curr.directDeps);
    newDeps = curr.deps
      .filter((name) => !prevDeps.has(name))
      .map((name) => ({ name, direct: directSet.has(name) }))
      // Keep direct URL/git deps first so any downstream bound never drops them.
      .sort((a, b) => Number(b.direct) - Number(a.direct) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  }

  return { curr, prev, priorCount, priorHadScript, priorHadGyp, priorHadProv, priorHadTp, priorPublishers, newDeps };
}

/** Finalizes PackageChanges from a computed Transition and resolved new-dependency info. */
export function buildChanges(
  parentName: string,
  t: Transition | null,
  depInfos: Map<string, DepInfo>,
  now = Date.now(),
): PackageChanges | null {
  if (!t) return null;
  if (t.prev === null || t.curr.ts === null || t.prev.ts === null) {
    return { since: null, installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 0, newPublisher: null };
  }

  const installHooks: string[] = [];
  if (t.priorCount >= 3) {
    if (!t.priorHadScript && t.curr.hooks.length > 0) installHooks.push(...t.curr.hooks);
    if (!t.priorHadGyp && t.curr.gyp) installHooks.push("gypfile");
  }

  const provenanceLost = (t.priorHadProv && !t.curr.prov) || (t.priorHadTp && !t.curr.tp);
  const dormantDays = Math.max(0, Math.floor((t.curr.ts - t.prev.ts) / DAY_MS));
  const newPublisher =
    t.curr.pub === "" || t.curr.bot || t.priorPublishers.size === 0 ? null : !t.priorPublishers.has(t.curr.pub);

  const newDependencies: NewDependency[] = t.newDeps.slice(0, MAX_NEW_DEPS).map(({ name, direct }) => {
    if (direct) return { name: clean(name, 214), ageDays: null, related: false, direct: true };
    const dep = depInfos.get(name);
    const related = isRelatedDep(parentName, t.curr, name, dep);
    let ageDays: number | null = null;
    if (dep && dep.created !== null && dep.created <= now + DAY_MS) {
      ageDays = dep.created > t.curr.ts! ? 0 : Math.floor((t.curr.ts! - dep.created) / DAY_MS);
    }
    return { name: clean(name, 214), ageDays, related, direct: false };
  });

  return {
    since: clean(t.prev.v, 128),
    installHooks,
    provenanceLost,
    newDependencies,
    dormantDays,
    newPublisher,
  };
}

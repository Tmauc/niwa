// npm registry protocol (npm, pnpm, bun, yarn): the package document.
import { type Item, type Json, type Registry, isObject, objectOf } from "./registry";
import { publicationDate } from "./verdict";

/** One name, scope included; no %, no .., no leading dot. */
export const NPM_NAME = /^(?:@[a-z0-9~_-][a-z0-9._~-]*\/)?[a-z0-9~_-][a-z0-9._~-]*$/i;
export const SLIM = "application/vnd.npm.install-v1+json";
export const FULL = "application/json";

/** What installers read, as in the registry's own abbreviated document. */
const SLIM_FIELDS = [
  "name", "version", "deprecated", "dependencies", "optionalDependencies", "devDependencies", "bundleDependencies", "bundledDependencies",
  "peerDependencies", "peerDependenciesMeta", "bin", "directories", "dist", "engines", "cpu", "os", "libc", "funding", "_hasShrinkwrap",
];

const INSTALL_HOOKS = ["preinstall", "install", "postinstall"] as const;
const DAY = 86_400_000;
/** Matches K013's CHANGE_NEWS_DAYS and ido's MIN_BASELINE_VERSIONS. */
const CHANGE_NEWS_DAYS = 180;
const MIN_BASELINE_VERSIONS = 3;
/** A script this young is not history yet: else the second release of a takeover would be excused by the first. */
const SETTLED_DAYS = 30;

interface ScriptInfo {
  hooks: string[];
  gyp: boolean;
  unknown?: string;
}

interface NpmItem extends Item {
  manifest: Json;
  scripts: ScriptInfo;
}

const own = (obj: Json, key: string) => (Object.hasOwn(obj, key) ? obj[key] : undefined);
const isStable = (v: string) => !v.split("+")[0]!.includes("-");
const newest = (versions: string[]) => [...versions].sort(Bun.semver.order).at(-1);

function inspectScripts(manifest: Json): ScriptInfo {
  const hooks: string[] = [];
  let unknown: string | undefined;
  const scriptsRaw = own(manifest, "scripts");
  if (scriptsRaw !== undefined && scriptsRaw !== null) {
    if (!isObject(scriptsRaw)) {
      unknown = "scripts is not an object";
    } else {
      for (const hook of INSTALL_HOOKS) {
        const value = own(scriptsRaw, hook);
        if (value === undefined || value === null) continue;
        if (typeof value !== "string") {
          unknown = `scripts.${hook} is not a string`;
          break;
        }
        if (value.trim() !== "") hooks.push(hook);
      }
    }
  }
  const gypRaw = own(manifest, "gypfile");
  let gyp = false;
  if (gypRaw !== undefined && gypRaw !== null) {
    if (typeof gypRaw !== "boolean") unknown ??= "gypfile is not a boolean";
    else gyp = gypRaw;
  }
  return unknown ? { hooks, gyp, unknown } : { hooks, gyp };
}

/**
 * Flags recent versions (<= 180 days) that gain an install script or gypfile when at least 3 earlier
 * semver versions published before them had none (same rule as ido Amendment 4 / niwa K013).
 * Uses one linear sweep per semver-sorted slice so large packuments stay O(N log N).
 */
function markNewInstallScripts(items: NpmItem[], now: number): void {
  const cutoff = now - CHANGE_NEWS_DAYS * DAY;
  const unsettled = (item: NpmItem) => (item.scripts.hooks.length > 0 || item.scripts.gyp) && item.publishedAt !== null && item.publishedAt > now - SETTLED_DAYS * DAY;
  const isRecent = (ts: number | null) => ts === null || ts >= cutoff;

  let needStableSweep = false;
  let needAllSweep = false;
  for (const item of items) {
    if (!isRecent(item.publishedAt)) continue;
    if (item.scripts.unknown !== undefined) {
      item.unknownScripts = item.scripts.unknown;
      continue;
    }
    if (item.publishedAt !== null && (item.scripts.hooks.length > 0 || item.scripts.gyp)) {
      if (isStable(item.version)) needStableSweep = true;
      else needAllSweep = true;
    }
  }
  if (!needStableSweep && !needAllSweep) return;

  const sweep = (sorted: NpmItem[], onlyPrerelease: boolean) => {
    let min1 = Number.POSITIVE_INFINITY;
    let min2 = Number.POSITIVE_INFINITY;
    let min3 = Number.POSITIVE_INFINITY;
    let earliestHook = Number.POSITIVE_INFINITY;
    let earliestGyp = Number.POSITIVE_INFINITY;

    for (let i = 0; i < sorted.length; ) {
      // Versions equal under semver order (build metadata only) cannot serve as each other's predecessor.
      let end = i + 1;
      while (end < sorted.length && Bun.semver.order(sorted[end]!.version, sorted[i]!.version) === 0) end++;

      for (let k = i; k < end; k++) {
        const curr = sorted[k]!;
        if (onlyPrerelease && isStable(curr.version)) continue;
        const ts = curr.publishedAt;
        if (ts === null || ts < cutoff) continue;
        if (curr.scripts.hooks.length === 0 && !curr.scripts.gyp) continue;
        if (min3 > ts) continue;

        const added: string[] = [];
        if (curr.scripts.hooks.length > 0 && earliestHook > ts) added.push(...curr.scripts.hooks);
        if (curr.scripts.gyp && earliestGyp > ts) added.push("gypfile");
        if (added.length === 0) continue;

        let prev: NpmItem | undefined;
        for (let j = i - 1; j >= 0; j--) {
          const cand = sorted[j]!;
          if (cand.publishedAt !== null && cand.publishedAt <= ts && !unsettled(cand)) {
            prev = cand;
            break;
          }
        }
        if (prev) curr.newInstallScript = { hooks: added, since: prev.version };
      }

      for (let k = i; k < end; k++) {
        const cand = sorted[k]!;
        const t = cand.publishedAt;
        if (t === null || unsettled(cand)) continue;
        if (t < min1) {
          min3 = min2;
          min2 = min1;
          min1 = t;
        } else if (t < min2) {
          min3 = min2;
          min2 = t;
        } else if (t < min3) {
          min3 = t;
        }
        if (cand.scripts.hooks.length > 0 && t < earliestHook) earliestHook = t;
        if (cand.scripts.gyp && t < earliestGyp) earliestGyp = t;
      }
      i = end;
    }
  };

  if (needAllSweep) {
    const allSorted = [...items].sort((a, b) => Bun.semver.order(a.version, b.version));
    sweep(allSorted, true);
    if (needStableSweep) sweep(allSorted.filter((item) => isStable(item.version)), false);
  } else {
    const stableSorted = items.filter((item) => isStable(item.version)).sort((a, b) => Bun.semver.order(a.version, b.version));
    sweep(stableSorted, false);
  }
}

/**
 * Tags on the versions left. A tag whose version is gone disappears, except `latest`: it falls back
 * to the newest stable version below the one removed, not deprecated when there is a choice.
 */
export function distTags(tags: Json, kept: Map<string, Json>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [tag, version] of Object.entries(tags)) if (typeof version === "string" && kept.has(version)) out[tag] = version;
  const latest = tags.latest;
  if (!out.latest && typeof latest === "string") {
    const below = [...kept.keys()].filter((v) => isStable(v) && Bun.semver.order(v, latest) < 0);
    const fallback = newest(below.filter((v) => !kept.get(v)!.deprecated)) ?? newest(below);
    if (fallback) out.latest = fallback;
  }
  return out;
}

export const npm: Registry = {
  ecosystem: "npm",
  url: (base, name) => `${base}/${name.replace("/", "%2f")}`,
  // The abbreviated document has no dates.
  accept: FULL,
  types: [SLIM, FULL],
  parse(text, name, now = Date.now()) {
    const doc = objectOf(JSON.parse(text), "package document");
    if (doc.name !== name) throw new Error(`package document of ${JSON.stringify(doc.name)}`);
    const time = isObject(doc.time) ? doc.time : {};
    const base = name.split("/").at(-1)!;
    const items = Object.entries(objectOf(doc.versions, "versions")).map(([version, raw]): NpmItem => {
      const manifest = objectOf(raw, version);
      const dist = objectOf(manifest.dist, `${version} dist`);
      if (manifest.name !== name || manifest.version !== version || typeof dist.tarball !== "string") throw new Error(`version ${version}: inconsistent`);
      Bun.semver.order(version, version); // throws when it is not a version
      const url = new URL(dist.tarball);
      const canonical = `${base}-${version.split("+")[0]}.tgz`;
      const given = decodeURIComponent(url.pathname.split("/").at(-1)!);
      return {
        version,
        publishedAt: publicationDate(time[version]),
        withdrawn: false,
        files: given === canonical ? [canonical] : [canonical, given],
        url: url.href,
        manifest,
        scripts: inspectScripts(manifest),
      };
    });
    markNewInstallScripts(items, now);
    return {
      items,
      render(kept, gate, type) {
        const versions = new Map<string, Json>();
        for (const item of kept as NpmItem[]) {
          const dist = { ...(item.manifest.dist as Json), tarball: `${gate}/npm/${name}/-/${item.files[0]}` };
          versions.set(item.version, { ...item.manifest, dist });
        }
        const tags = distTags(isObject(doc["dist-tags"]) ? doc["dist-tags"] : {}, versions);
        const dates = Object.fromEntries(["created", "modified", ...versions.keys()].filter((k) => k in time).map((k) => [k, time[k]]));
        if (type === FULL) return JSON.stringify({ ...doc, "dist-tags": tags, versions: Object.fromEntries(versions), time: dates, readme: undefined });
        const slim = [...versions].map(([version, m]) => {
          const scripts = isObject(m.scripts) ? m.scripts : {};
          const installs = ["preinstall", "install", "postinstall"].some((s) => s in scripts);
          return [version, { ...Object.fromEntries(SLIM_FIELDS.filter((f) => f in m).map((f) => [f, m[f]])), ...(installs ? { hasInstallScript: true } : {}) }];
        });
        return JSON.stringify({ name, modified: time.modified, "dist-tags": tags, versions: Object.fromEntries(slim), time: dates });
      },
    };
  },
};

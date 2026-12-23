// Advisories and malware, from https://osv.dev (public, no token).
import type { Cache } from "./files";
import { type HttpOptions, request } from "./http";
import type { Lookup } from "./registries";
import { type Advisory, type Json, type Severity, asArray, asObject, asString, clean, isObject, messageOf, pool } from "./types";
import { compareVersions } from "./versions";

/** The documented maximum of queries in one batch. */
const BATCH = 1000;
const MAX_PAGES = 50;

/** CVSS 3.x base score, from the formula of the specification (first.org, section 7.1). */
export function cvss3(vector: string): number | undefined {
  if (!/^CVSS:3\.[01]\//.test(vector)) return undefined;
  const m = new Map(vector.split("/").slice(1).map((p) => p.split(":") as [string, string]));
  const weight = (metric: string, weights: Record<string, number>) => {
    const value = m.get(metric) ?? "";
    return Object.hasOwn(weights, value) ? weights[value]! : Number.NaN;
  };
  const changed = m.get("S") === "C";
  if (!changed && m.get("S") !== "U") return undefined;
  const impactOf = { H: 0.56, L: 0.22, N: 0 };
  const iss = 1 - (1 - weight("C", impactOf)) * (1 - weight("I", impactOf)) * (1 - weight("A", impactOf));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const exploitability =
    8.22 * weight("AV", { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }) * weight("AC", { L: 0.77, H: 0.44 }) * weight("PR", changed ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 }) * weight("UI", { N: 0.85, R: 0.62 });
  if (Number.isNaN(impact + exploitability)) return undefined;
  if (impact <= 0) return 0;
  // Rounded up to one decimal, on integers: 4.02 must not become 4.1 through a floating-point error.
  const raw = Math.round(Math.min(changed ? 1.08 * (impact + exploitability) : impact + exploitability, 10) * 100_000);
  return raw % 10_000 === 0 ? raw / 100_000 : (Math.floor(raw / 10_000) + 1) / 10;
}

const LEVELS: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MODERATE: "medium", MEDIUM: "medium", LOW: "low" };

/** The level its database gives, else the one of its CVSS 3 vector. CVSS 2 and 4 alone give null: not computed here. */
function severityOf(vuln: Json): Severity | null {
  const given = String(asObject(vuln.database_specific).severity).toUpperCase();
  if (Object.hasOwn(LEVELS, given)) return LEVELS[given]!;
  const vectors = [vuln, ...asArray(vuln.affected).map(asObject)].flatMap((v) => asArray(v.severity)).map(asObject);
  const score = vectors.map((s) => cvss3(asString(s.score) ?? "")).find((s) => s !== undefined);
  if (!score) return null;
  return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
}

/** CWE-506 "embedded malicious code" and its children: trojan, worm, trapdoor, logic bomb, spyware. */
const MALICIOUS = new Set(["CWE-506", "CWE-507", "CWE-508", "CWE-509", "CWE-510", "CWE-511", "CWE-512"]);

/** The fixed versions of the ranges holding this version; when none seems to, every fixed version above it. */
function fixedFor(vuln: Json, p: Lookup): string[] {
  const inside = new Set<string>();
  const above = new Set<string>();
  for (const affected of asArray(vuln.affected).map(asObject)) {
    const target = asObject(affected.package);
    if (target.ecosystem !== p.ecosystem || String(target.name).toLowerCase() !== p.name.toLowerCase()) continue;
    for (const range of asArray(affected.ranges).map(asObject)) {
      if (range.type === "GIT") continue;
      let introduced: string | undefined;
      for (const event of asArray(range.events).map(asObject)) {
        introduced = asString(event.introduced) ?? introduced;
        const fixed = asString(event.fixed);
        if (!fixed || compareVersions(fixed, p.version) <= 0) continue;
        above.add(clean(fixed, 128));
        if (introduced !== undefined && compareVersions(introduced, p.version) <= 0) inside.add(clean(fixed, 128));
      }
    }
  }
  return [...(inside.size > 0 ? inside : above)].sort(compareVersions);
}

/** Undefined for a withdrawn advisory. */
export function toAdvisory(vuln: Json, p: Lookup): Advisory | undefined {
  if (vuln.withdrawn) return undefined;
  const id = clean(String(vuln.id), 100);
  const aliases = asArray(vuln.aliases).filter((a): a is string => typeof a === "string").map((a) => clean(a, 100));
  const cwes = asArray(asObject(vuln.database_specific).cwe_ids);
  return {
    id,
    aliases,
    malware: [id, ...aliases].some((i) => i.startsWith("MAL-")) || cwes.some((c) => typeof c === "string" && MALICIOUS.has(c)),
    severity: severityOf(vuln),
    summary: clean(asString(vuln.summary) || asString(vuln.details) || "", 300),
    fixed: fixedFor(vuln, p),
  };
}

const object = (text: string): Json => {
  const value: unknown = JSON.parse(text);
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new SyntaxError("object expected");
  return value as Json;
};

interface Hit {
  id: string;
  modified?: string;
}

/** The ids of the advisories of each package, every page read. */
async function query(base: string, packages: Lookup[], http: HttpOptions): Promise<Map<string, Hit[]>> {
  const hits = new Map<string, Hit[]>(packages.map((p) => [p.key, []]));
  let pending: { p: Lookup; token?: string }[] = packages.map((p) => ({ p }));
  for (let page = 0; pending.length > 0; page++) {
    if (page === MAX_PAGES) throw new Error("too many pages");
    const queries = pending.map(({ p, token }) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version, ...(token ? { page_token: token } : {}) }));
    const answer = await request(`${base}/v1/querybatch`, object, http, { queries });
    if (!Array.isArray(answer.results)) throw new Error("missing results array");
    const results = answer.results;
    // Answers are matched by position: one missing would shift every other.
    if (results.length !== pending.length) throw new Error(`${results.length} answers for ${pending.length} queries`);
    pending = pending.flatMap(({ p }, i) => {
      const result = results[i];
      if (!isObject(result)) throw new Error("invalid result entry");
      if (result.vulns !== undefined) {
        if (!Array.isArray(result.vulns)) throw new Error("invalid vulns list");
        for (const raw of result.vulns) {
          if (!isObject(raw) || typeof raw.id !== "string" || raw.id === "") throw new Error("invalid vulnerability entry");
          hits.get(p.key)!.push({ id: raw.id, modified: typeof raw.modified === "string" && raw.modified !== "" ? raw.modified : undefined });
        }
      }
      if (result.next_page_token !== undefined && typeof result.next_page_token !== "string") throw new Error("invalid page token");
      return typeof result.next_page_token === "string" && result.next_page_token ? [{ p, token: result.next_page_token }] : [];
    });
  }
  return hits;
}

export async function advisories(base: string, packages: Lookup[], cache: Cache, http: HttpOptions): Promise<{ found: Map<string, Advisory[]>; failed: Set<string>; errors: string[] }> {
  const errors: string[] = [];
  /** Packages whose advisories are not all known. */
  const failed = new Set<string>();
  const hits = new Map<string, Hit[]>();
  for (let i = 0; i < packages.length; i += BATCH) {
    const batch = packages.slice(i, i + BATCH);
    try {
      for (const [key, list] of await query(base, batch, http)) hits.set(key, list);
    } catch (error) {
      for (const p of batch) failed.add(p.key);
      errors.push(`advisories of ${batch.length} packages not read: ${messageOf(error)}`);
    }
  }
  // An advisory never changes for a given modification date: kept without expiry.
  const wanted = new Map<string, Hit>();
  for (const h of [...hits.values()].flat()) {
    const prev = wanted.get(h.id);
    if (!prev || (!prev.modified && h.modified) || (prev.modified && h.modified && h.modified > prev.modified)) wanted.set(h.id, h);
  }
  const details = new Map<string, Json>();
  await pool([...wanted.values()], 8, async ({ id, modified }) => {
    try {
      if (!/^[A-Za-z0-9][A-Za-z0-9:._-]*$/.test(id)) throw new Error("invalid identifier");
      const key = modified ? `osv ${base} ${id} ${modified}` : undefined;
      const cached = key ? cache.get<unknown>(key, Infinity) : undefined;
      let vuln = isObject(cached) && cached.id === id ? cached : undefined;
      if (!vuln) {
        vuln = await request(`${base}/v1/vulns/${encodeURIComponent(id)}`, object, http);
        if (vuln.id !== id) throw new Error(`answer about ${String(vuln.id)}`);
        if (key) cache.set(key, vuln);
      }
      details.set(id, vuln);
    } catch (error) {
      errors.push(`advisory ${clean(id, 100)} not read: ${messageOf(error)}`);
    }
  });
  const found = new Map<string, Advisory[]>();
  for (const p of packages) {
    const list = (hits.get(p.key) ?? []).flatMap(({ id }) => {
      const vuln = details.get(id);
      if (!vuln) failed.add(p.key);
      // Known to exist, its text unread: listed all the same, next to the error.
      return (vuln ? toAdvisory(vuln, p) : { id: clean(id, 100), aliases: [], malware: id.startsWith("MAL-"), severity: null, summary: "", fixed: [] }) ?? [];
    });
    found.set(p.key, list.sort((a, b) => a.id.localeCompare(b.id)));
  }
  return { found, failed, errors };
}

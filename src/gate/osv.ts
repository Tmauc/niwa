// Which versions of a package are known as malware: the OSV API (https://google.github.io/osv.dev/),
// MAL- records and advisories with CWE-506 (embedded malicious code), with a dated cache on disk.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { type EcosystemName, normalizeName, sameVersion } from "../policy";
import { comparePep440 } from "./pep440";
import { fetchFrom, readText } from "./net";

export const OSV_URL = "https://api.osv.dev";
/** A verdict younger than this is used without asking again. */
const FRESH = 60 * 60 * 1000;
const MAX_PAGES = 20;

interface Range {
  type: string;
  events: Record<string, string>[];
}
export interface Malware {
  id: string;
  versions: string[];
  ranges: Range[];
}
interface Cached {
  ecosystem: string;
  name: string;
  at: number;
  malware: Malware[];
}

type Json = Record<string, unknown>;
const list = (v: unknown): unknown[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v : unexpected());
const object = (v: unknown): Json => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Json) : unexpected());
function unexpected(): never {
  throw new Error("OSV: unexpected answer");
}

/** The malware records of an OSV answer about one package; any surprise in its shape throws. */
export function malwareOf(vulns: unknown[], ecosystem: EcosystemName, name: string): Malware[] {
  const out: Malware[] = [];
  for (const raw of vulns) {
    const vuln = object(raw);
    if (typeof vuln.id !== "string") unexpected();
    const cwes = vuln.database_specific ? list(object(vuln.database_specific).cwe_ids) : [];
    const aliases = list(vuln.aliases);
    const isMalware = [vuln.id, ...aliases].some((id) => String(id).startsWith("MAL-")) || cwes.includes("CWE-506");
    if (!isMalware || vuln.withdrawn) continue;
    for (const entry of list(vuln.affected)) {
      const affected = object(entry);
      const pkg = object(affected.package);
      if (pkg.ecosystem !== ecosystem || normalizeName(ecosystem, String(pkg.name)) !== normalizeName(ecosystem, name)) continue;
      const ranges = list(affected.ranges).map((r) => ({ type: String(object(r).type), events: list(object(r).events).map((e) => object(e) as Record<string, string>) }));
      out.push({ id: vuln.id as string, versions: list(affected.versions).map(String), ranges });
    }
  }
  return out;
}

/** True when the record covers this version, and whenever that cannot be told. */
export function covers(malware: Malware, ecosystem: EcosystemName, version: string): boolean {
  const matches = (v: string) => {
    if (sameVersion(ecosystem, v, version)) return true;
    if (ecosystem === "PyPI") return false;
    try {
      return Bun.semver.order(v, version) === 0;
    } catch {
      return false;
    }
  };
  if (malware.versions.some(matches)) return true;
  // Git ranges name commits, not versions: they say something only with a list of versions.
  const ranges = malware.ranges.filter((r) => r.type !== "GIT");
  if (ranges.length === 0) return malware.versions.length === 0;
  return ranges.some(({ events }) => {
    const whole = events.length > 0 && events.every((e) => e.introduced === "0");
    if (whole) return true;
    try {
      let hit = false;
      const bound = (e: Record<string, string>) => e.introduced ?? e.fixed ?? e.last_affected ?? "";
      const cmp = ecosystem === "PyPI" ? comparePep440 : Bun.semver.order;
      const order = (a: string, b: string) => (a === "0" ? (b === "0" ? 0 : -1) : b === "0" ? 1 : cmp(a, b));
      // At the same bound, what starts there wins over what ends there.
      const rank = (e: Record<string, string>) => (e.introduced !== undefined ? 1 : 0);
      for (const e of events.filter((e) => bound(e) !== "").sort((a, b) => order(bound(a), bound(b)) || rank(a) - rank(b))) {
        if (e.introduced !== undefined && order(version, e.introduced) >= 0) hit = true;
        else if (e.fixed !== undefined && order(version, e.fixed) >= 0) hit = false;
        else if (e.last_affected !== undefined && order(version, e.last_affected) > 0) hit = false;
      }
      return hit;
    } catch {
      return true;
    }
  });
}

export interface OsvOptions {
  url?: string;
  dir: string;
  maxStaleHours: () => number;
  now?: () => number;
}

/** Returns the lookup: the malware records of a package, or null when nothing recent enough is known. */
export function openOsv({ url = OSV_URL, dir, maxStaleHours, now = Date.now }: OsvOptions) {
  const upstream = { base: url, fileOrigins: [] };
  const fileOf = (ecosystem: string, name: string) => join(dir, ecosystem, `${createHash("sha256").update(name).digest("hex")}.json`);

  const readCache = (ecosystem: EcosystemName, name: string): Cached | undefined => {
    try {
      const c = JSON.parse(readFileSync(fileOf(ecosystem, name), "utf8")) as Cached;
      if (typeof c.at !== "number" || !Number.isFinite(c.at) || !Array.isArray(c.malware)) return undefined;
      const age = now() - c.at;
      const shaped = c.malware.every(
        (m) =>
          typeof m?.id === "string" &&
          Array.isArray(m.versions) &&
          m.versions.every((v) => typeof v === "string") &&
          Array.isArray(m.ranges) &&
          m.ranges.every((r) => typeof r?.type === "string" && Array.isArray(r.events) && r.events.every((e) => typeof e === "object" && e !== null && !Array.isArray(e))),
      );
      // A date in the future would never expire: not believed.
      return c.ecosystem === ecosystem && c.name === name && shaped && age >= 0 && age <= maxStaleHours() * 3_600_000 ? c : undefined;
    } catch {
      return undefined;
    }
  };

  const query = async (ecosystem: EcosystemName, name: string): Promise<Malware[]> => {
    const vulns: unknown[] = [];
    let token: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const body = JSON.stringify({ package: { ecosystem, name }, ...(token ? { page_token: token } : {}) });
      const response = await fetchFrom(upstream, `${url}/v1/query`, { method: "POST", body, headersTimeout: 15_000 });
      const answer = object(JSON.parse(await readText(response, 64 * 1024 * 1024)));
      if (Object.keys(answer).some((k) => k !== "vulns" && k !== "next_page_token")) unexpected();
      vulns.push(...list(answer.vulns));
      if (answer.next_page_token === undefined || answer.next_page_token === null || answer.next_page_token === "") return malwareOf(vulns, ecosystem, name);
      if (typeof answer.next_page_token !== "string") unexpected();
      token = answer.next_page_token;
    }
    throw new Error("OSV: too many pages");
  };

  return async (ecosystem: EcosystemName, name: string): Promise<Malware[] | null> => {
    const cached = readCache(ecosystem, name);
    if (cached && now() - cached.at < FRESH) return cached.malware;
    let malware: Malware[];
    try {
      malware = await query(ecosystem, name).catch(() => query(ecosystem, name));
    } catch {
      return cached?.malware ?? null;
    }
    const file = fileOf(ecosystem, name);
    try {
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
      const temporary = `${file}.${process.pid}.${crypto.randomUUID()}`;
      writeFileSync(temporary, JSON.stringify({ ecosystem, name, at: now(), malware } satisfies Cached), { mode: 0o600 });
      renameSync(temporary, file);
    } catch {
      // The verdict just received stands without its cache.
    }
    return malware;
  };
}

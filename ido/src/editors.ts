// Public editor extension lists (VS Code control list + OSV VSCode export).
// Never reads installed extensions and never sends an extension name.
import type { Cache } from "./files";
import { type HttpOptions, request, requestBytes } from "./http";
import { DAY, type Endpoints } from "./registries";
import { type DeprecatedExtension, type EditorExtensionsFacts, type MaliciousExtension, asArray, asObject, asString, clean, isObject, messageOf } from "./types";
import { readZip } from "./zip";

const CONTROL_PATH = "/extensions/marketplace.json";
const OSV_ZIP_PATH = "/VSCode/all.zip";

const MAX_CONTROL_BYTES = 10 * 1024 * 1024;
const MAX_OSV_ZIP_BYTES = 20 * 1024 * 1024;
const MAX_ID_LENGTH = 200;
const MAX_VERSION_LENGTH = 128;
const MAX_VERSIONS_PER_ENTRY = 5_000;
const ZIP_LIMITS = {
  maxEntries: 10_000,
  maxEntryBytes: 5 * 1024 * 1024,
  maxTotalBytes: 50 * 1024 * 1024,
  maxNameBytes: 512,
};

const EXTENSION_ID = /^[a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9._-]*$/;
const utf8 = new TextDecoder("utf-8", { fatal: true });

export function normalizeExtensionId(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const id = raw.toLowerCase();
  if (id.length === 0 || id.length > MAX_ID_LENGTH || id.includes("..") || id.endsWith(".")) return undefined;
  return EXTENSION_ID.test(id) ? id : undefined;
}

const cleanVersions = (list: unknown[]): string[] => {
  if (list.length > MAX_VERSIONS_PER_ENTRY) throw new Error(`more than ${MAX_VERSIONS_PER_ENTRY} versions in one entry`);
  const out = new Set<string>();
  for (const item of list) {
    if (typeof item !== "string") continue;
    const v = clean(item, MAX_VERSION_LENGTH);
    if (v !== "") out.add(v);
  }
  return [...out].sort();
};

interface ControlData {
  malicious: MaliciousExtension[];
  deprecated: DeprecatedExtension[];
}

const isMaliciousEntry = (value: unknown): value is MaliciousExtension =>
  isObject(value) &&
  normalizeExtensionId(value.id) !== undefined &&
  (value.versions === null || (Array.isArray(value.versions) && value.versions.every((v) => typeof v === "string"))) &&
  (value.advisory === null || typeof value.advisory === "string");

const isDeprecatedEntry = (value: unknown): value is DeprecatedExtension =>
  isObject(value) && normalizeExtensionId(value.id) !== undefined && typeof value.message === "string";

const isControlData = (value: unknown): value is ControlData =>
  isObject(value) &&
  Array.isArray(value.malicious) &&
  value.malicious.length > 0 &&
  value.malicious.every(isMaliciousEntry) &&
  Array.isArray(value.deprecated) &&
  value.deprecated.length > 0 &&
  value.deprecated.every(isDeprecatedEntry);

const isOsvData = (value: unknown): value is MaliciousExtension[] =>
  Array.isArray(value) && value.every(isMaliciousEntry);

function mergeMalicious(into: Map<string, MaliciousExtension>, item: MaliciousExtension): void {
  const prev = into.get(item.id);
  if (!prev) {
    into.set(item.id, { id: item.id, versions: item.versions ? [...item.versions] : null, advisory: item.advisory });
    return;
  }
  const versions = prev.versions === null || item.versions === null ? null : [...new Set([...prev.versions, ...item.versions])].sort();
  const advisory = prev.advisory ?? item.advisory;
  into.set(item.id, { id: item.id, versions, advisory });
}

function parseControlList(doc: unknown): ControlData {
  if (!isObject(doc)) throw new Error("unexpected control list shape");
  if (!Array.isArray(doc.malicious) || doc.malicious.length === 0) throw new Error("malicious list is missing or empty");
  if (!isObject(doc.deprecated) || Object.keys(doc.deprecated).length === 0) throw new Error("deprecated list is missing or empty");

  const maliciousMap = new Map<string, MaliciousExtension>();
  for (const raw of doc.malicious) {
    let rawId: unknown;
    let rawVersions: string[] | null = null;
    let advisory: string | null = null;
    if (typeof raw === "string") {
      rawId = raw;
    } else if (isObject(raw)) {
      rawId = typeof raw.id === "string" ? raw.id : isObject(raw.id) ? raw.id.id : undefined;
      if (Array.isArray(raw.versions)) {
        const cleaned = cleanVersions(raw.versions);
        rawVersions = cleaned.length > 0 ? cleaned : null;
      } else if (typeof raw.version === "string" && raw.version.trim() !== "") {
        rawVersions = [clean(raw.version, MAX_VERSION_LENGTH)];
      }
      const rawAdvisory = asString(raw.advisory) ?? asString(raw.reason);
      if (rawAdvisory && rawAdvisory.trim() !== "") advisory = clean(rawAdvisory, 300);
    }
    const id = normalizeExtensionId(rawId);
    if (!id) continue;
    mergeMalicious(maliciousMap, { id, versions: rawVersions, advisory });
  }
  if (maliciousMap.size === 0) throw new Error("malicious list has no valid entries");

  const deprecatedMap = new Map<string, DeprecatedExtension>();
  for (const [rawId, rawValue] of Object.entries(doc.deprecated)) {
    const id = normalizeExtensionId(rawId);
    if (!id) continue;
    let message: string | undefined;
    if (rawValue === true) {
      message = "deprecated";
    } else if (rawValue === false) {
      continue;
    } else if (isObject(rawValue)) {
      const info = asString(rawValue.additionalInfo);
      const ext = asObject(rawValue.extension);
      const replacement = asString(ext.displayName) || asString(ext.id);
      if (info && info.trim() !== "") message = clean(info, 300);
      else if (replacement && replacement.trim() !== "") message = clean(`replaced by ${replacement}`, 300);
      else if (Array.isArray(rawValue.settings) && rawValue.settings.length > 0) message = "replaced by built-in setting";
      else message = "deprecated";
    }
    if (message !== undefined) deprecatedMap.set(id, { id, message });
  }
  if (deprecatedMap.size === 0) throw new Error("deprecated list has no valid entries");

  return {
    malicious: [...maliciousMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
    deprecated: [...deprecatedMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
  };
}

function parseOsvZip(bytes: Uint8Array): MaliciousExtension[] {
  const entries = readZip(bytes, ZIP_LIMITS);
  const jsonEntries = entries.filter((e) => e.name.endsWith(".json"));
  if (jsonEntries.length !== entries.length) throw new Error("OSV export contains unexpected non-JSON files");
  if (jsonEntries.length === 0) throw new Error("OSV export is empty");

  const maliciousMap = new Map<string, MaliciousExtension>();
  let about = false;
  for (const entry of jsonEntries) {
    let text: string;
    try {
      text = utf8.decode(entry.data);
    } catch {
      throw new Error("OSV export entry is not valid UTF-8");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new Error("OSV export entry is not valid JSON");
    }
    if (!isObject(parsed)) throw new Error("OSV export entry is not an object");
    const rawAdvisoryId = asString(parsed.id);
    if (!rawAdvisoryId || rawAdvisoryId.trim() === "") throw new Error("OSV export entry has no id");
    if (parsed.withdrawn) continue;
    const advisory = clean(rawAdvisoryId, 100);

    for (const affected of asArray(parsed.affected).map(asObject)) {
      const pkg = asObject(affected.package);
      const ecosystem = asString(pkg.ecosystem);
      if (ecosystem !== "VSCode" && !ecosystem?.startsWith("VSCode:")) continue;
      about = true;
      const id = normalizeExtensionId(pkg.name);
      if (!id) continue;

      let unbounded = false;
      for (const range of asArray(affected.ranges).map(asObject)) {
        const events = asArray(range.events).map(asObject);
        const hasZeroIntro = events.some((e) => e.introduced === "0");
        const hasBound = events.some((e) => e.fixed !== undefined || e.last_affected !== undefined);
        if (hasZeroIntro && !hasBound) unbounded = true;
      }

      const explicit = unbounded ? [] : cleanVersions(asArray(affected.versions));
      if (!unbounded && explicit.length === 0) continue;
      mergeMalicious(maliciousMap, { id, versions: unbounded ? null : explicit, advisory });
    }
  }
  // Valid, but of something else: no bad extension in there means nothing.
  if (!about) throw new Error("OSV export holds no VSCode extension");
  return [...maliciousMap.values()].sort((a, b) => a.id.localeCompare(b.id));
}

const parseJson = (text: string): unknown => JSON.parse(text);

export async function editorExtensions(
  endpoints: Endpoints,
  cache: Cache,
  http: HttpOptions,
): Promise<{ facts: EditorExtensionsFacts; errors: string[] }> {
  const controlUrl = `${endpoints.vscodeControl}${CONTROL_PATH}`;
  const osvUrl = `${endpoints.osvVscode}${OSV_ZIP_PATH}`;
  const controlHost = new URL(controlUrl).host;
  const osvHost = new URL(osvUrl).host;

  const [controlResult, osvResult] = await Promise.all([
    (async (): Promise<{ ok: true; data: ControlData } | { ok: false; error: string }> => {
      const key = `editor-control v1 ${controlUrl}`;
      const cached = cache.get<unknown>(key, DAY);
      if (isControlData(cached)) return { ok: true, data: cached };
      try {
        const raw = await request(controlUrl, parseJson, http, undefined, MAX_CONTROL_BYTES);
        const data = parseControlList(raw);
        cache.set(key, data);
        return { ok: true, data };
      } catch (error) {
        return { ok: false, error: `control list: ${messageOf(error)}` };
      }
    })(),
    (async (): Promise<{ ok: true; data: MaliciousExtension[] } | { ok: false; error: string }> => {
      const key = `editor-osv v1 ${osvUrl}`;
      const cached = cache.get<unknown>(key, DAY);
      if (isOsvData(cached)) return { ok: true, data: cached };
      try {
        const bytes = await requestBytes(osvUrl, http, MAX_OSV_ZIP_BYTES);
        const data = parseOsvZip(bytes);
        cache.set(key, data);
        return { ok: true, data };
      } catch (error) {
        return { ok: false, error: `OSV VSCode export: ${messageOf(error)}` };
      }
    })(),
  ]);

  const sources: string[] = [];
  const errors: string[] = [];
  const maliciousMap = new Map<string, MaliciousExtension>();
  let deprecated: DeprecatedExtension[] = [];

  if (controlResult.ok) {
    sources.push(controlHost);
    for (const item of controlResult.data.malicious) mergeMalicious(maliciousMap, item);
    deprecated = controlResult.data.deprecated;
  } else {
    errors.push(controlResult.error);
  }

  if (osvResult.ok) {
    sources.push(osvHost);
    for (const item of osvResult.data) mergeMalicious(maliciousMap, item);
  } else {
    errors.push(osvResult.error);
  }

  return {
    facts: {
      checkedAt: new Date().toISOString(),
      complete: errors.length === 0,
      sources: [...new Set(sources)],
      malicious: [...maliciousMap.values()].sort((a, b) => a.id.localeCompare(b.id)),
      deprecated,
    },
    errors,
  };
}

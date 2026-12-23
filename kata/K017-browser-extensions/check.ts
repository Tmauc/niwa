// K017 browser-extensions. Read-only, offline audit of extensions across Chrome, Chromium, Edge,
// Brave, Vivaldi, Arc, and Firefox on Linux, macOS, and Windows.
// Hard privacy boundary: reads ONLY extension manifests (plus _locales/*/messages.json to resolve
// __MSG_*__ names) and the extension settings section of profile Preferences / Secure Preferences
// (or Firefox extensions.json). Never opens cookies, history, logins, sessions, bookmarks, local
// storage, or any browser database; never prints account names, email addresses, or local paths.
import { accessSync, closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, parse } from "node:path";
import { type Env, type Json, type Outcome, asObject, envVar, finding, list, lstat, main, noLink, realPath, rel } from "../../src/kit";
import { clean } from "../../src/redact";
import { type Finding, fingerprint } from "../../src/run";
import { type ZipReader, openZip } from "./zip";

export type BrowserId = "chrome" | "chromium" | "edge" | "brave" | "vivaldi" | "arc" | "firefox";

export interface BrowserRoot {
  browser: BrowserId;
  dir: string;
}

const MAX_PREFS = 16 * 1024 * 1024;
const MAX_EXTENSIONS_JSON = 8 * 1024 * 1024;
const MAX_MANIFEST = 512 * 1024;
const MAX_LOCALE = 256 * 1024;

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const isString = (v: unknown): v is string => typeof v === "string";

// Chromium ManifestLocation enum (extensions/common/mojom/manifest.mojom).
const LOC_INTERNAL = 1;
const LOC_EXTERNAL_PREF = 2;
const LOC_EXTERNAL_REGISTRY = 3;
const LOC_UNPACKED = 4;
const LOC_COMPONENT = 5;
const LOC_EXTERNAL_PREF_DOWNLOAD = 6;
const LOC_EXTERNAL_POLICY_DOWNLOAD = 7;
const LOC_COMMAND_LINE = 8;
const LOC_EXTERNAL_POLICY = 9;
const LOC_EXTERNAL_COMPONENT = 10;

const COMPONENT_LOCATIONS = new Set([LOC_COMPONENT, LOC_EXTERNAL_COMPONENT]);
const POLICY_LOCATIONS = new Set([LOC_EXTERNAL_POLICY, LOC_EXTERNAL_POLICY_DOWNLOAD]);
const SIDELOAD_LOCATIONS = new Set([LOC_EXTERNAL_PREF, LOC_EXTERNAL_REGISTRY, LOC_EXTERNAL_PREF_DOWNLOAD]);

// Firefox locations considered built-in (bundled with Firefox itself).
const FIREFOX_BUILTIN_LOCATIONS = new Set(["app-builtin", "app-builtin-addons", "app-system-profile", "app-system-defaults", "app-system-addons"]);
const FIREFOX_EXTERNAL_LOCATIONS = new Set(["app-global", "app-system-user", "app-system-local", "app-system-share", "winreg-app-user", "winreg-app-global"]);

// Non-profile directories inside Chromium User Data / Firefox profile roots.
const CHROMIUM_SKIP_DIRS = new Set(["System Profile", "Guest Profile"]);
const FIREFOX_SKIP_DIRS = new Set(["Crash Reports", "Pending Pings"]);

const POWERFUL_PERMISSIONS: { name: string; label: string }[] = [
  { name: "webRequest", label: "read or intercept network requests" },
  { name: "webRequestBlocking", label: "read or intercept network requests" },
  { name: "webRequestAuthProvider", label: "read or intercept network requests" },
  { name: "cookies", label: "read and modify cookies (sessions)" },
  { name: "nativeMessaging", label: "talk to programs on this computer" },
  { name: "debugger", label: "attach the debugger to tabs and inspect or alter any page" },
  { name: "scripting", label: "inject scripts into pages" },
  { name: "proxy", label: "route browser traffic through another server" },
  { name: "management", label: "inspect, enable or disable other extensions" },
];

const POWERFUL_BY_NAME = new Map(POWERFUL_PERMISSIONS.map((p) => [p.name, p.label]));

const ALL_SITES_PATTERN = /^(?:<all_urls>|(?:\*|https?):\/\/\*(?:\/.*)?)$/i;
const MSG_PLACEHOLDER = /^__MSG_([A-Za-z0-9_@]+)__$/;
const SAFE_LOCALE = /^[A-Za-z0-9_-]{1,32}$/;
const SAFE_SEGMENT = (s: string) => s !== "" && s !== "." && s !== ".." && !s.includes("/") && !s.includes("\\") && !s.includes("\0");
const HAS_DOT_DOT = (p: string) => p.length > 32_767 || p.split(/[\\/]/).some((s) => s === "..");

/** Browser user data / Firefox profiles folders for the given OS. */
export function browserRoots(home: string, env: Env, platform: NodeJS.Platform = process.platform): BrowserRoot[] {
  const roots: BrowserRoot[] = [];
  if (platform === "darwin") {
    const appSupport = join(home, "Library", "Application Support");
    roots.push(
      { browser: "chrome", dir: join(appSupport, "Google", "Chrome") },
      { browser: "chromium", dir: join(appSupport, "Chromium") },
      { browser: "edge", dir: join(appSupport, "Microsoft Edge") },
      { browser: "brave", dir: join(appSupport, "BraveSoftware", "Brave-Browser") },
      { browser: "vivaldi", dir: join(appSupport, "Vivaldi") },
      { browser: "arc", dir: join(appSupport, "Arc", "User Data") },
      { browser: "firefox", dir: join(appSupport, "Firefox", "Profiles") },
    );
    return roots;
  }

  if (platform === "win32") {
    const localAppData = envVar(env, "LOCALAPPDATA", "win32") || join(home, "AppData", "Local");
    const appData = envVar(env, "APPDATA", "win32") || join(home, "AppData", "Roaming");
    roots.push(
      { browser: "chrome", dir: join(localAppData, "Google", "Chrome", "User Data") },
      { browser: "chromium", dir: join(localAppData, "Chromium", "User Data") },
      { browser: "edge", dir: join(localAppData, "Microsoft", "Edge", "User Data") },
      { browser: "brave", dir: join(localAppData, "BraveSoftware", "Brave-Browser", "User Data") },
      { browser: "vivaldi", dir: join(localAppData, "Vivaldi", "User Data") },
      { browser: "firefox", dir: join(appData, "Mozilla", "Firefox", "Profiles") },
    );
    const pkgDir = join(localAppData, "Packages");
    for (const e of list(pkgDir) ?? []) {
      if (!e.isDirectory() || e.isSymbolicLink()) continue;
      if (e.name.startsWith("TheBrowserCompany.Arc_")) {
        roots.push({ browser: "arc", dir: join(pkgDir, e.name, "LocalCache", "Local", "Arc", "User Data") });
      }
    }
    return roots;
  }

  const xdgConfig = env.XDG_CONFIG_HOME && isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : join(home, ".config");
  const flatpak = join(home, ".var", "app");
  roots.push(
    { browser: "chrome", dir: join(xdgConfig, "google-chrome") },
    { browser: "chrome", dir: join(flatpak, "com.google.Chrome", "config", "google-chrome") },
    { browser: "chromium", dir: join(xdgConfig, "chromium") },
    { browser: "chromium", dir: join(home, "snap", "chromium", "common", "chromium") },
    { browser: "chromium", dir: join(flatpak, "org.chromium.Chromium", "config", "chromium") },
    { browser: "edge", dir: join(xdgConfig, "microsoft-edge") },
    { browser: "edge", dir: join(flatpak, "com.microsoft.Edge", "config", "microsoft-edge") },
    { browser: "brave", dir: join(xdgConfig, "BraveSoftware", "Brave-Browser") },
    { browser: "brave", dir: join(flatpak, "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser") },
    { browser: "vivaldi", dir: join(xdgConfig, "vivaldi") },
    { browser: "vivaldi", dir: join(flatpak, "com.vivaldi.Vivaldi", "config", "vivaldi") },
    { browser: "firefox", dir: join(home, ".mozilla", "firefox") },
    { browser: "firefox", dir: join(home, "snap", "firefox", "common", ".mozilla", "firefox") },
    { browser: "firefox", dir: join(flatpak, "org.mozilla.firefox", ".mozilla", "firefox") },
  );
  return roots;
}

// ---------- Safe bounded reader (no symlinks, non-blocking) ----------

type ReadResult =
  | { ok: true; text: string }
  | { ok: false; missing: true }
  | { ok: false; missing: false; reason: string };

function readNoFollow(file: string, max: number): ReadResult {
  let fd: number;
  try {
    noLink(file);
    const flags = constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ? constants.O_NOFOLLOW : 0);
    fd = openSync(file, flags);
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === "ENOENT" || code === "ENOTDIR") return { ok: false, missing: true };
    if (code === "ELOOP") return { ok: false, missing: false, reason: "symbolic link refused" };
    return { ok: false, missing: false, reason: `unreadable (${code ?? (error as Error).message})` };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return { ok: false, missing: false, reason: "not a regular file" };
    if (st.size > max) {
      const unit = max >= 1024 * 1024 ? `${Math.round(max / 1024 / 1024)} MB` : `${Math.round(max / 1024)} KB`;
      return { ok: false, missing: false, reason: `over ${unit}` };
    }
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, max + 1));
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, max + 1 - total), null);
      if (n === 0) break;
      total += n;
      if (total > max) {
        const unit = max >= 1024 * 1024 ? `${Math.round(max / 1024 / 1024)} MB` : `${Math.round(max / 1024)} KB`;
        return { ok: false, missing: false, reason: `over ${unit}` };
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch (error) {
    return { ok: false, missing: false, reason: `unreadable (${(error as Error).message})` };
  } finally {
    closeSync(fd);
  }
}

type JsonResult =
  | { ok: true; value: Json }
  | { ok: false; missing: true }
  | { ok: false; missing: false; reason: string };

function readJsonObj(file: string, max: number): JsonResult {
  const res = readNoFollow(file, max);
  if (!res.ok) return res;
  const text = res.text.replace(/^\uFEFF/, "");
  if (text.trim() === "") return { ok: false, missing: false, reason: "invalid JSON" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, missing: false, reason: "invalid JSON" };
  }
  if (!isObject(parsed)) return { ok: false, missing: false, reason: "JSON object expected" };
  return { ok: true, value: parsed };
}

// ---------- Manifest parsing & locale name resolution ----------

interface ParsedManifest {
  name: string | undefined;
  manifestVersion: number | undefined;
  allSites: boolean;
  powerful: { name: string; label: string }[];
  updateUrl: string | undefined;
}

function lookupLocaleMessage(doc: Json, key: string): string | undefined {
  const lower = key.toLowerCase();
  for (const [k, v] of Object.entries(doc)) {
    if (k.toLowerCase() === lower && isObject(v) && isString(v.message)) {
      return v.message;
    }
  }
  return undefined;
}

function candidateLocales(defaultLocale: unknown): string[] {
  const out: string[] = [];
  if (isString(defaultLocale) && SAFE_LOCALE.test(defaultLocale)) out.push(defaultLocale);
  for (const fallback of ["en", "en_US", "en-US"]) {
    if (!out.includes(fallback)) out.push(fallback);
  }
  return out;
}

function resolveNameFromDir(extDir: string, rawName: string, defaultLocale: unknown, issues: string[]): string | undefined {
  const match = MSG_PLACEHOLDER.exec(rawName);
  if (!match) return clean(rawName, 80) || undefined;
  const key = match[1]!;
  const localesDir = join(extDir, "_locales");
  const stLocales = lstat(localesDir);
  if (stLocales?.isSymbolicLink()) issues.push("_locales: symbolic link refused");
  if (!stLocales?.isDirectory()) return undefined;
  for (const loc of candidateLocales(defaultLocale)) {
    const locDir = join(localesDir, loc);
    const stLoc = lstat(locDir);
    if (stLoc?.isSymbolicLink()) issues.push("locale: symbolic link refused");
    if (!stLoc?.isDirectory()) continue;
    const msgFile = join(locDir, "messages.json");
    const res = readJsonObj(msgFile, MAX_LOCALE);
    if (!res.ok) {
      if (!res.missing) issues.push(`messages.json: ${res.reason}`);
      continue;
    }
    const resolved = lookupLocaleMessage(res.value, key);
    if (resolved) return clean(resolved, 80) || undefined;
  }
  return undefined;
}

function resolveNameFromZip(zip: ZipReader, rawName: string, defaultLocale: unknown, issues: string[]): string | undefined {
  const match = MSG_PLACEHOLDER.exec(rawName);
  if (!match) return clean(rawName, 80) || undefined;
  const key = match[1]!;
  for (const loc of candidateLocales(defaultLocale)) {
    const entry = zip.readText(`_locales/${loc}/messages.json`, MAX_LOCALE, true);
    if (!entry.ok) {
      issues.push(entry.error);
      continue;
    }
    if (entry.text === undefined) continue;
    try {
      const parsed = JSON.parse(entry.text.replace(/^\uFEFF/, ""));
      if (!isObject(parsed)) {
        issues.push("messages.json: JSON object expected");
        continue;
      }
      const resolved = lookupLocaleMessage(parsed, key);
      if (resolved) return clean(resolved, 80) || undefined;
    } catch {
      issues.push("messages.json: invalid JSON");
    }
  }
  return undefined;
}

function parseManifestObject(obj: Json, name: string | undefined, issues: string[]): ParsedManifest {
  const mv = typeof obj.manifest_version === "number" && Number.isInteger(obj.manifest_version) ? obj.manifest_version : undefined;
  if (mv === undefined) issues.push("invalid manifest_version");
  const perms = Array.isArray(obj.permissions) ? obj.permissions.filter(isString) : [];
  const hostPerms = Array.isArray(obj.host_permissions) ? obj.host_permissions.filter(isString) : [];
  const csMatches: string[] = [];
  if (Array.isArray(obj.content_scripts)) {
    for (const cs of obj.content_scripts) {
      if (isObject(cs) && Array.isArray(cs.matches)) {
        for (const m of cs.matches) if (isString(m)) csMatches.push(m);
      }
    }
  }
  const allSites = [...perms, ...hostPerms, ...csMatches].some((p) => ALL_SITES_PATTERN.test(p.trim()));
  const seenLabels = new Set<string>();
  const powerful: { name: string; label: string }[] = [];
  for (const p of perms) {
    const label = POWERFUL_BY_NAME.get(p);
    if (label && !seenLabels.has(label)) {
      seenLabels.add(label);
      powerful.push({ name: p, label });
    }
  }
  return { name, manifestVersion: mv, allSites, powerful, updateUrl: isString(obj.update_url) ? obj.update_url : undefined };
}

function readManifestFromDir(extDir: string): { ok: true; manifest: ParsedManifest; issues: string[] } | { ok: false; reason: string } {
  const file = join(extDir, "manifest.json");
  const res = readJsonObj(file, MAX_MANIFEST);
  if (!res.ok) return { ok: false, reason: res.missing ? "manifest missing" : res.reason };
  const rawName = isString(res.value.name) ? res.value.name : undefined;
  const issues: string[] = [];
  const name = rawName ? resolveNameFromDir(extDir, rawName, res.value.default_locale, issues) : undefined;
  return { ok: true, issues, manifest: parseManifestObject(res.value, name, issues) };
}

function readManifestFromXpi(xpiFile: string): { ok: true; manifest: ParsedManifest; issues: string[] } | { ok: false; reason: string } {
  const opened = openZip(xpiFile);
  if (!opened.ok) return { ok: false, reason: opened.error };
  try {
    const entry = opened.reader.readText("manifest.json", MAX_MANIFEST, false);
    if (!entry.ok) return { ok: false, reason: entry.error };
    if (!entry.text) return { ok: false, reason: "manifest.json missing in archive" };
    let parsed: unknown;
    try {
      parsed = JSON.parse(entry.text.replace(/^\uFEFF/, ""));
    } catch {
      return { ok: false, reason: "invalid JSON in manifest.json" };
    }
    if (!isObject(parsed)) return { ok: false, reason: "manifest.json: JSON object expected" };
    const rawName = isString(parsed.name) ? parsed.name : undefined;
    const issues: string[] = [];
    const name = rawName ? resolveNameFromZip(opened.reader, rawName, parsed.default_locale, issues) : undefined;
    return { ok: true, issues, manifest: parseManifestObject(parsed, name, issues) };
  } finally {
    opened.reader.close();
  }
}

// ---------- Finding builders ----------

function extLabel(id: string, name: string | undefined): string {
  return name ? `"${name}" (${id})` : id;
}

function findingId(browser: BrowserId, rawId: string): string {
  return clean(`${browser}:${rawId.toLowerCase()}`, 180);
}

function broadAccessFinding(browser: BrowserId, profileRel: string, extId: string, manifest: ParsedManifest): Finding {
  const fid = findingId(browser, extId);
  const label = extLabel(fid, manifest.name);
  const canDo = manifest.powerful.map((p) => p.label).join(", ");
  const permNames = manifest.powerful.map((p) => p.name).join(", ");
  return finding(
    "EXT-BROAD-ACCESS",
    "medium",
    `${browser} extension ${label} is enabled with access to all sites and can ${canDo} (${permNames}). Password managers and ad blockers legitimately need these rights; if you trust it, add an ignore for id "${fid}", otherwise disable or remove it.`,
    profileRel,
    fid,
  );
}

function sideloadedFinding(browser: BrowserId, profileRel: string, extId: string, name: string | undefined, why: string): Finding {
  const fid = findingId(browser, extId);
  const label = extLabel(fid, name);
  return finding(
    "EXT-SIDELOADED",
    "medium",
    `${browser} extension ${label} is ${why}${why === FROM_STORE ? "" : ", bypassing normal store review and automatic updates"}. Confirm you installed and trust it, or remove it (ignore id "${fid}" to accept).`,
    profileRel,
    fid,
  );
}

function policyForcedFinding(browser: BrowserId, profileRel: string, extId: string, name: string | undefined): Finding {
  const fid = findingId(browser, extId);
  const label = extLabel(fid, name);
  return finding(
    "EXT-POLICY-FORCED",
    "medium",
    `${browser} extension ${label} is forced by a policy and cannot be removed normally from the browser. Confirm your organization or you put that policy in place (ignore id "${fid}" to accept).`,
    profileRel,
    fid,
  );
}

function unsupportedManifestFinding(browser: BrowserId, profileRel: string, extId: string, manifest: ParsedManifest): Finding {
  const fid = findingId(browser, extId);
  const label = extLabel(fid, manifest.name);
  const mv = manifest.manifestVersion ?? "?";
  return finding(
    "EXT-UNSUPPORTED-MV2",
    "low",
    `${browser} extension ${label} uses Manifest V${mv}, which is too old to be supported by ${browser} and may stop receiving security updates. Replace it with a Manifest V3 version or remove it (ignore id "${fid}" to accept).`,
    profileRel,
    fid,
  );
}

function emitExtensionFindings(
  browser: BrowserId,
  profileRel: string,
  extId: string,
  opts: {
    enabled: boolean;
    policyForced: boolean;
    sideloadReason: string | undefined;
    manifest: ParsedManifest | undefined;
    fallbackName?: string;
  },
  out: Finding[],
): void {
  const name = opts.manifest?.name ?? opts.fallbackName;
  if (opts.policyForced) {
    out.push(policyForcedFinding(browser, profileRel, extId, name));
  }
  if (!opts.enabled) return;
  if (opts.sideloadReason) {
    out.push(sideloadedFinding(browser, profileRel, extId, name, opts.sideloadReason));
  }
  if (opts.manifest) {
    if (opts.manifest.allSites && opts.manifest.powerful.length > 0) {
      out.push(broadAccessFinding(browser, profileRel, extId, opts.manifest));
    }
    const minSupported = browser === "firefox" ? 2 : 3;
    if (opts.manifest.manifestVersion !== undefined && opts.manifest.manifestVersion < minSupported) {
      out.push(unsupportedManifestFinding(browser, profileRel, extId, opts.manifest));
    }
  }
}

const privateLabel = (path: string) => fingerprint({ path });

function rootLabel(home: string, dir: string): string {
  const path = rel(home, dir);
  return isAbsolute(path) ? `browser-root-${privateLabel(path)}` : path;
}

function profileLabel(home: string, dir: string): string {
  const root = rootLabel(home, dirname(dir));
  const name = basename(dir);
  const standard = /^(?:Default|Profile \d+|[a-z0-9]{8}\.default(?:-release|-esr)?)$/i.test(name);
  return `${root}/${standard ? name : `profile-${privateLabel(name)}`}`;
}

// ---------- Chromium profiles ----------

interface ChromiumExtPref {
  location?: number;
  state?: number;
  disableReasons?: boolean;
  fromWebstore?: boolean;
  byDefault?: boolean;
  path?: string;
  manifestVersion?: string;
  updateUrl?: string;
}

function isDisabledByReasons(val: unknown): boolean {
  if (typeof val === "number") return val > 0;
  if (Array.isArray(val)) return val.some((x) => typeof x === "number" && x > 0);
  return false;
}

/** Extracts ONLY the extension settings keys needed from Preferences / Secure Preferences. */
function extractExtensionSettings(doc: Json, file: string, errors: string[]): Map<string, ChromiumExtPref> {
  const result = new Map<string, ChromiumExtPref>();
  const extObj = asObject(doc.extensions);
  if ((doc.extensions !== undefined && !isObject(doc.extensions)) || (extObj.settings !== undefined && !isObject(extObj.settings))) {
    errors.push(`${file}: invalid extensions.settings`);
    return result;
  }
  const settings = asObject(extObj.settings);
  for (const [id, raw] of Object.entries(settings)) {
    if (!SAFE_SEGMENT(id) || !isObject(raw)) {
      errors.push(`${file}: invalid extension entry`);
      continue;
    }
    const manifestObj = asObject(raw.manifest);
    result.set(id, {
      location: typeof raw.location === "number" ? raw.location : undefined,
      state: typeof raw.state === "number" ? raw.state : undefined,
      disableReasons: raw.disable_reasons === undefined ? undefined : isDisabledByReasons(raw.disable_reasons),
      fromWebstore: typeof raw.from_webstore === "boolean" ? raw.from_webstore : undefined,
      byDefault: raw.was_installed_by_default === true,
      path: isString(raw.path) ? raw.path : undefined,
      manifestVersion: isString(manifestObj.version) ? manifestObj.version : undefined,
      updateUrl: isString(manifestObj.update_url) ? manifestObj.update_url : undefined,
    });
  }
  return result;
}

function compareVersions(a: string, b: string): number {
  const pa = a.split(/[_.-]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s));
  const pb = b.split(/[_.-]/).map((s) => (/^\d+$/.test(s) ? Number(s) : s));
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va === vb) continue;
    if (typeof va === "number" && typeof vb === "number") return va - vb;
    return String(va).localeCompare(String(vb));
  }
  return 0;
}

function linkedParent(path: string): boolean {
  const root = parse(path).root;
  let dir = root;
  for (const part of dirname(path).slice(root.length).split(/[\\/]/)) {
    dir = join(dir, part);
    // macOS redirects the system temporary roots into /private.
    if (process.platform === "darwin" && (dir === "/tmp" || dir === "/var")) continue;
    if (lstat(dir)?.isSymbolicLink()) return true;
  }
  return false;
}

function findChromiumManifestDir(profileDir: string, extId: string, pref: ChromiumExtPref): { dir?: string; error?: string } {
  const extRoot = join(profileDir, "Extensions");
  if (pref.location === LOC_UNPACKED || pref.location === LOC_COMMAND_LINE) {
    if (!pref.path || !isAbsolute(pref.path) || HAS_DOT_DOT(pref.path)) {
      return { error: "manifest path missing or refused" };
    }
    if (linkedParent(pref.path)) return { error: "symbolic link refused" };
    const st = lstat(pref.path);
    if (!st) return { error: "manifest folder missing" };
    if (st.isSymbolicLink()) return { error: "symbolic link refused" };
    if (!st.isDirectory()) return { error: "manifest folder is not a directory" };
    return { dir: pref.path };
  }

  const extRootStat = lstat(extRoot);
  if (extRootStat?.isSymbolicLink()) return { error: "Extensions: symbolic link refused" };

  // Prefer relative path recorded by Chromium under Extensions/<id>/<version>.
  if (pref.path && !isAbsolute(pref.path) && !HAS_DOT_DOT(pref.path)) {
    const parts = pref.path.split(/[\\/]/, 3);
    if (parts.length !== 2 || parts[0] !== extId || !parts.every(SAFE_SEGMENT)) return { error: "manifest path refused" };
    if (lstat(join(extRoot, extId))?.isSymbolicLink()) return { error: "symbolic link refused" };
    const candidate = join(extRoot, ...parts);
    const st = lstat(candidate);
    if (st?.isSymbolicLink()) return { error: "symbolic link refused" };
    return st?.isDirectory() ? { dir: candidate } : { error: "manifest folder missing" };
  }

  const idDir = join(extRoot, extId);
  const idStat = lstat(idDir);
  if (idStat?.isSymbolicLink()) return { error: "symbolic link refused" };
  if (!idStat?.isDirectory()) return { error: "manifest folder missing" };

  if (pref.manifestVersion && SAFE_SEGMENT(pref.manifestVersion)) {
    const vDir = join(idDir, pref.manifestVersion);
    const vStat = lstat(vDir);
    if (vStat?.isSymbolicLink()) return { error: "symbolic link refused" };
    if (vStat?.isDirectory()) return { dir: vDir };
  }

  const versions = (list(idDir) ?? [])
    .filter((e) => !e.isSymbolicLink() && e.isDirectory() && SAFE_SEGMENT(e.name))
    .map((e) => e.name)
    .filter((name) => !pref.manifestVersion || name.replace(/_\d+$/, "") === pref.manifestVersion)
    .sort((a, b) => compareVersions(b, a));
  if (versions.length === 0) return { error: "manifest folder missing" };
  return { dir: join(idDir, versions[0]!) };
}

const FROM_STORE = "added by another program on this computer, from the official store";

function isOfficialStoreUpdateUrl(browser: BrowserId, url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") return false;
    if (parsed.hostname === "clients2.google.com" && parsed.pathname === "/service/update2/crx") return true;
    return browser === "edge" && parsed.hostname === "edge.microsoft.com" && parsed.pathname === "/extensionwebstorebase/v1/crx";
  } catch {
    return false;
  }
}

function sideloadReasonChromium(browser: BrowserId, pref: ChromiumExtPref, manifestUpdateUrl?: string): string | undefined {
  if (pref.location === LOC_UNPACKED) return "loaded unpacked (developer mode)";
  if (pref.location === LOC_COMMAND_LINE) return "loaded from the command line";
  if (pref.location === LOC_EXTERNAL_PREF_DOWNLOAD && pref.fromWebstore) {
    const badUpdateUrl = [manifestUpdateUrl, pref.updateUrl].some((u) => u !== undefined && u.trim() !== "" && !isOfficialStoreUpdateUrl(browser, u));
    if (badUpdateUrl) return "sideloaded from an external source";
    // The browser itself brings a few of these, such as Google Docs Offline.
    return pref.byDefault ? undefined : FROM_STORE;
  }
  if (pref.location !== undefined && SIDELOAD_LOCATIONS.has(pref.location)) return "sideloaded from an external source";
  if (pref.location === LOC_INTERNAL && pref.fromWebstore === false) return "not installed from the official store";
  return undefined;
}

function checkChromiumProfile(
  browser: BrowserId,
  profileDir: string,
  home: string,
  findings: Finding[],
  errors: string[],
): void {
  const profileRel = profileLabel(home, profileDir);
  const prefsFile = join(profileDir, "Preferences");
  const securePrefsFile = join(profileDir, "Secure Preferences");
  const extDir = join(profileDir, "Extensions");

  const prefsRes = readJsonObj(prefsFile, MAX_PREFS);
  const secureRes = readJsonObj(securePrefsFile, MAX_PREFS);
  const hasExtDir = lstat(extDir) !== undefined;

  if (!prefsRes.ok && !prefsRes.missing) errors.push(`${profileRel}/Preferences: ${prefsRes.reason}`);
  if (!secureRes.ok && !secureRes.missing) errors.push(`${profileRel}/Secure Preferences: ${secureRes.reason}`);

  if ((!prefsRes.ok && prefsRes.missing) && (!secureRes.ok && secureRes.missing)) {
    if (hasExtDir) {
      const extStat = lstat(extDir);
      if (extStat?.isSymbolicLink()) errors.push(`${profileRel}/Extensions: symbolic link refused`);
      else errors.push(`${profileRel}/Preferences: missing (cannot determine enabled extensions)`);
    }
    return;
  }

  const merged = new Map<string, ChromiumExtPref>();
  if (prefsRes.ok) {
    for (const [id, pref] of extractExtensionSettings(prefsRes.value, `${profileRel}/Preferences`, errors)) merged.set(id, pref);
  }
  if (secureRes.ok) {
    // Secure Preferences wins per field over Preferences on the same extension ID.
    for (const [id, sec] of extractExtensionSettings(secureRes.value, `${profileRel}/Secure Preferences`, errors)) {
      const prev = merged.get(id);
      if (!prev) merged.set(id, sec);
      else {
        merged.set(id, {
          location: sec.location ?? prev.location,
          state: sec.state ?? prev.state,
          disableReasons: sec.disableReasons ?? prev.disableReasons,
          fromWebstore: sec.fromWebstore ?? prev.fromWebstore,
          byDefault: sec.byDefault,
          path: sec.path ?? prev.path,
          manifestVersion: sec.manifestVersion ?? prev.manifestVersion,
          updateUrl: sec.updateUrl ?? prev.updateUrl,
        });
      }
    }
  }

  const extStat = lstat(extDir);
  if (extStat?.isSymbolicLink()) {
    errors.push(`${profileRel}/Extensions: symbolic link refused`);
  }

  for (const [extId, pref] of merged) {
    // Skip empty/tombstoned preference stubs left after uninstall or external-prompt cleanup.
    if (pref.location === undefined && pref.state === undefined && pref.path === undefined && pref.manifestVersion === undefined) continue;
    if (pref.location !== undefined && COMPONENT_LOCATIONS.has(pref.location)) continue;
    const policyForced = pref.location !== undefined && POLICY_LOCATIONS.has(pref.location);
    const disabled = pref.state === 0 || pref.disableReasons;
    const enabled = !disabled;

    if (!enabled) {
      if (policyForced) findings.push(policyForcedFinding(browser, profileRel, extId, undefined));
      continue;
    }

    const located = findChromiumManifestDir(profileDir, extId, pref);
    let manifest: ParsedManifest | undefined;
    if (located.dir) {
      const read = readManifestFromDir(located.dir);
      if (read.ok) {
        manifest = read.manifest;
        for (const issue of read.issues) errors.push(`${profileRel} (${findingId(browser, extId)}): ${issue}`);
      } else errors.push(`${profileRel} (${findingId(browser, extId)}): ${read.reason}`);
    } else if (located.error) {
      errors.push(`${profileRel} (${findingId(browser, extId)}): ${located.error}`);
    }

    const sideloadReason = policyForced ? undefined : sideloadReasonChromium(browser, pref, manifest?.updateUrl);
    emitExtensionFindings(browser, profileRel, extId, { enabled, policyForced, sideloadReason, manifest }, findings);
  }
}

// ---------- Firefox profiles ----------

function isAmoUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && parsed.hostname === "addons.mozilla.org";
  } catch {
    return false;
  }
}

function isMozillaUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") return false;
    const host = parsed.hostname.toLowerCase();
    return host === "mozilla.org" || host.endsWith(".mozilla.org") || host.endsWith(".mozilla.net") || host.endsWith(".mozilla.com");
  } catch {
    return false;
  }
}

function isUnpackedFirefox(addon: Json): boolean {
  if (isString(addon.rootURI) && addon.rootURI.startsWith("file://") && !addon.rootURI.toLowerCase().includes(".xpi")) {
    return true;
  }
  if (isString(addon.path) && addon.path.trim() !== "" && !addon.path.toLowerCase().endsWith(".xpi")) {
    return true;
  }
  return false;
}

function sideloadReasonFirefox(addon: Json): string | undefined {
  const loc = isString(addon.location) ? addon.location : "";
  if (isUnpackedFirefox(addon)) return "loaded unpacked (developer mode)";
  if (FIREFOX_EXTERNAL_LOCATIONS.has(loc)) return "sideloaded from an external source";
  if (addon.signedState === 0 || addon.signedState === -1) return "not signed by Mozilla";
  const hasSource = isString(addon.sourceURI) && addon.sourceURI.trim() !== "";
  // 3 (system) and 4 (privileged): keys only Mozilla has, for the parts of Firefox it updates as add-ons.
  if (addon.signedState === 3 || addon.signedState === 4) {
    return hasSource && !isMozillaUrl(addon.sourceURI as string) ? "not installed from addons.mozilla.org" : undefined;
  }
  if (hasSource && !isAmoUrl(addon.sourceURI as string)) {
    return "not installed from addons.mozilla.org";
  }
  return undefined;
}

function readFirefoxManifest(profileDir: string, addon: Json, extId: string): { ok: true; manifest: ParsedManifest; issues: string[] } | { ok: false; reason: string } {
  const extDir = join(profileDir, "extensions");
  const extDirStat = lstat(extDir);
  if (extDirStat?.isSymbolicLink()) return { ok: false, reason: "extensions: symbolic link refused" };

  const candidates: string[] = [];
  if (SAFE_SEGMENT(extId)) {
    candidates.push(join(extDir, `${extId}.xpi`), join(extDir, extId));
  }
  if (isString(addon.path) && isAbsolute(addon.path) && !HAS_DOT_DOT(addon.path)) {
    if (linkedParent(addon.path)) return { ok: false, reason: "symbolic link refused" };
    candidates.push(addon.path);
  }

  for (const candidate of candidates) {
    const st = lstat(candidate);
    if (!st) continue;
    if (st.isSymbolicLink()) return { ok: false, reason: "symbolic link refused" };
    if (st.isFile() && candidate.toLowerCase().endsWith(".xpi")) {
      return readManifestFromXpi(candidate);
    }
    if (st.isDirectory()) {
      return readManifestFromDir(candidate);
    }
  }
  return { ok: false, reason: "manifest missing" };
}

function checkFirefoxProfile(profileDir: string, home: string, findings: Finding[], errors: string[]): void {
  const profileRel = profileLabel(home, profileDir);
  const extJsonFile = join(profileDir, "extensions.json");
  const res = readJsonObj(extJsonFile, MAX_EXTENSIONS_JSON);
  if (!res.ok) {
    if (!res.missing) errors.push(`${profileRel}/extensions.json: ${res.reason}`);
    else if (lstat(join(profileDir, "extensions")) !== undefined) {
      errors.push(`${profileRel}/extensions.json: missing (cannot determine enabled extensions)`);
    }
    return;
  }

  const addons = res.value.addons;
  if (!Array.isArray(addons)) {
    errors.push(`${profileRel}/extensions.json: addons array expected`);
    return;
  }

  for (const raw of addons) {
    if (!isObject(raw)) {
      errors.push(`${profileRel}/extensions.json: invalid add-on entry`);
      continue;
    }
    const type = isString(raw.type) ? raw.type : "extension";
    if (type !== "extension") continue;
    const loc = isString(raw.location) ? raw.location : "";
    if (FIREFOX_BUILTIN_LOCATIONS.has(loc)) continue;
    const extId = isString(raw.id) ? raw.id.trim() : "";
    if (!SAFE_SEGMENT(extId)) {
      errors.push(`${profileRel}/extensions.json: invalid extension ID`);
      continue;
    }

    const policyForced = loc === "app-policy";
    const enabled =
      typeof raw.active === "boolean"
        ? raw.active
        : !(raw.userDisabled === true || raw.appDisabled === true);

    if (!enabled) {
      if (policyForced) findings.push(policyForcedFinding("firefox", profileRel, extId, undefined));
      continue;
    }

    const sideloadReason = policyForced ? undefined : sideloadReasonFirefox(raw);
    const defaultLocaleObj = asObject(raw.defaultLocale);
    const fallbackName = isString(defaultLocaleObj.name) ? clean(defaultLocaleObj.name, 80) || undefined : undefined;

    const read = readFirefoxManifest(profileDir, raw, extId);
    let manifest: ParsedManifest | undefined;
    if (read.ok) {
      manifest = read.manifest;
      for (const issue of read.issues) errors.push(`${profileRel} (${findingId("firefox", extId)}): ${issue}`);
    } else errors.push(`${profileRel} (${findingId("firefox", extId)}): ${read.reason}`);

    emitExtensionFindings("firefox", profileRel, extId, { enabled, policyForced, sideloadReason, manifest, fallbackName }, findings);
  }
}

// ---------- Profile discovery & entry point ----------

function isChromiumProfileDir(dir: string): boolean {
  return (
    lstat(join(dir, "Preferences")) !== undefined ||
    lstat(join(dir, "Secure Preferences")) !== undefined ||
    lstat(join(dir, "Extensions")) !== undefined
  );
}

function isFirefoxProfileDir(dir: string): boolean {
  return lstat(join(dir, "extensions.json")) !== undefined || lstat(join(dir, "extensions")) !== undefined;
}

/** Browser extensions across Chrome, Chromium, Edge, Brave, Vivaldi, Arc, and Firefox (machine scope). */
export function check(home: string, env: Env = process.env, platform: NodeJS.Platform = process.platform): Outcome {
  const roots = browserRoots(home, env, platform);
  const findings: Finding[] = [];
  const errors: string[] = [];
  const seenRoots = new Set<string>();

  for (const { browser, dir } of roots) {
    const st = lstat(dir);
    if (!st) continue;
    if (st.isSymbolicLink()) {
      errors.push(`${rootLabel(home, dir)}: symbolic link refused`);
      continue;
    }
    if (!st.isDirectory()) continue;

    const real = realPath(dir);
    if (seenRoots.has(real)) continue;
    seenRoots.add(real);

    const entries = list(dir);
    if (!entries) {
      errors.push(`${rootLabel(home, dir)}: unreadable directory`);
      continue;
    }

    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory() && (browser === "firefox" || /^(?:Default|Profile \d+)$/.test(e.name))) {
        try {
          accessSync(full, constants.X_OK);
        } catch {
          errors.push(`${profileLabel(home, full)}: inaccessible directory`);
          continue;
        }
      }
      if (browser === "firefox") {
        if (FIREFOX_SKIP_DIRS.has(e.name)) continue;
        if (e.isSymbolicLink()) {
          errors.push(`${profileLabel(home, full)}: symbolic link refused`);
          continue;
        }
        if (!e.isDirectory() || !isFirefoxProfileDir(full)) continue;
        checkFirefoxProfile(full, home, findings, errors);
      } else {
        if (CHROMIUM_SKIP_DIRS.has(e.name)) continue;
        if (e.isSymbolicLink()) {
          if (e.name === "Default" || /^Profile \d+$/.test(e.name)) {
            errors.push(`${profileLabel(home, full)}: symbolic link refused`);
          }
          continue;
        }
        if (!e.isDirectory() || !isChromiumProfileDir(full)) continue;
        checkChromiumProfile(browser, full, home, findings, errors);
      }
    }
  }

  if (errors.length === 0) return findings;
  return { findings, covered: [], error: errors.join("; ") };
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

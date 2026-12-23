import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { browserRoots, check } from "../kata/K017-browser-extensions/check";
import { openZip } from "../kata/K017-browser-extensions/zip";
import { findKata, loadCatalog } from "../src/catalog";
import type { Finding } from "../src/run";
import { cli, slashes, tempDir, tree } from "./helpers";

const isError = (res: ReturnType<typeof check>): res is { findings: Finding[]; covered: string[]; error: string } =>
  !Array.isArray(res) && "error" in res && typeof res.error === "string";

const findingsOf = (res: ReturnType<typeof check>): Finding[] =>
  Array.isArray(res) ? res : "findings" in res ? res.findings : [];
const brief = (list: Finding[]) => list.map((f) => [f.rule, f.severity, f.path, f.id].filter(Boolean).join(" ")).sort();

interface ZipSpec {
  name: string;
  data: string | Buffer;
  method?: 0 | 8;
  symlink?: boolean;
  /** Optional forged uncompressedSize in header (for zip-bomb testing). */
  forgedUncompressedSize?: number;
}

/** Builds a minimal valid ZIP archive (.xpi) for tests without external tools. */
function buildZip(entries: ZipSpec[]): Buffer {
  const localParts: Buffer[] = [];
  const cdParts: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const raw = Buffer.isBuffer(e.data) ? e.data : Buffer.from(e.data, "utf8");
    const method = e.method ?? 8;
    const body = method === 8 ? deflateRawSync(raw) : raw;
    const uncompressedSize = e.forgedUncompressedSize ?? raw.length;
    const compressedSize = body.length;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(0, 6); // flags
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(0, 14); // crc (unused by reader)
    lfh.writeUInt32LE(compressedSize, 18);
    lfh.writeUInt32LE(uncompressedSize, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len
    localParts.push(lfh, nameBuf, body);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x0314, 4); // version made by: Unix
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(0, 16); // crc
    cdh.writeUInt32LE(compressedSize, 20);
    cdh.writeUInt32LE(uncompressedSize, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra
    cdh.writeUInt16LE(0, 32); // comment
    cdh.writeUInt16LE(0, 34); // disk
    cdh.writeUInt16LE(0, 36); // internal attrs
    const unixMode = e.symlink ? 0o120777 : 0o100644;
    cdh.writeUInt32LE((unixMode << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);
    cdParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + body.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

describe("K017 browserRoots", () => {
  test("maps all supported browsers on Linux, macOS, and Windows", () => {
    const linux = browserRoots("/h", { XDG_CONFIG_HOME: "/xdg" }, "linux");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("chrome:/xdg/google-chrome");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("chromium:/xdg/chromium");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("chromium:/h/snap/chromium/common/chromium");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("edge:/xdg/microsoft-edge");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("brave:/xdg/BraveSoftware/Brave-Browser");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("vivaldi:/xdg/vivaldi");
    expect(linux.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("firefox:/h/.mozilla/firefox");
    expect(linux.some((r) => r.browser === "arc")).toBe(false);

    const mac = browserRoots("/Users/me", {}, "darwin");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("chrome:/Users/me/Library/Application Support/Google/Chrome");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("arc:/Users/me/Library/Application Support/Arc/User Data");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("brave:/Users/me/Library/Application Support/BraveSoftware/Brave-Browser");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("vivaldi:/Users/me/Library/Application Support/Vivaldi");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("edge:/Users/me/Library/Application Support/Microsoft Edge");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("chromium:/Users/me/Library/Application Support/Chromium");
    expect(mac.map((r) => `${r.browser}:${slashes(r.dir)}`)).toContain("firefox:/Users/me/Library/Application Support/Firefox/Profiles");

    const winHome = tree(tempDir(), {
      "AppData/Local/Packages/TheBrowserCompany.Arc_ttt1ap7aakyb4/LocalCache/Local/Arc/User Data/Default/Preferences": "{}",
    });
    const win = browserRoots(
      winHome,
      { localappdata: join(winHome, "AppData/Local"), appdata: join(winHome, "AppData/Roaming") },
      "win32",
    );
    expect(win.some((r) => r.browser === "chrome" && r.dir.includes("Google") && r.dir.includes("User Data"))).toBe(true);
    expect(win.some((r) => r.browser === "edge" && r.dir.includes("Microsoft"))).toBe(true);
    expect(win.some((r) => r.browser === "brave" && r.dir.includes("BraveSoftware"))).toBe(true);
    expect(win.some((r) => r.browser === "vivaldi" && r.dir.includes("Vivaldi"))).toBe(true);
    expect(win.some((r) => r.browser === "chromium" && r.dir.includes("Chromium"))).toBe(true);
    expect(win.some((r) => r.browser === "arc" && r.dir.includes("TheBrowserCompany.Arc_ttt1ap7aakyb4"))).toBe(true);
    expect(win.some((r) => r.browser === "firefox" && r.dir.includes("Mozilla"))).toBe(true);
  });
});

describe("K017 Linux Chromium-family profiles", () => {
  test("empty home with no browsers returns no findings and no errors", () => {
    expect(check(tempDir(), {}, "linux")).toEqual([]);
  });

  test("groups broad access permissions, flags sideload/unpacked/policy/MV2, skips safe/disabled/component extensions", () => {
    const unpackedDir = tree(tempDir(), {
      "manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "My Dev Helper",
        permissions: ["storage"],
      }),
    });

    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: {
          settings: {
            broadpw: { location: 1, state: 1, from_webstore: true, path: "broadpw/1.2.3_0" },
            contentbroad: { location: 1, state: 1, from_webstore: true, path: "contentbroad/2.0.0_0" },
            narrowhost: { location: 1, state: 1, from_webstore: true, path: "narrowhost/1.0.0_0" },
            storageonly: { location: 1, state: 1, from_webstore: true, path: "storageonly/1.0.0_0" },
            optionalonly: { location: 1, state: 1, from_webstore: true, path: "optionalonly/1.0.0_0" },
            activetabonly: { location: 1, state: 1, from_webstore: true, path: "activetabonly/1.0.0_0" },
            disabledold: { location: 1, state: 0, from_webstore: true, path: "disabledold/1.0.0_0" },
            disabledarr: { location: 1, state: 1, disable_reasons: [1], from_webstore: true, path: "disabledarr/1.0.0_0" },
            disabledmask: { location: 1, state: 1, disable_reasons: 2, from_webstore: true, path: "disabledmask/1.0.0_0" },
            componentext: { location: 5, state: 1, path: "componentext/1.0.0_0" },
            extcomponent: { location: 10, state: 1, path: "extcomponent/1.0.0_0" },
            unpackeddev: { location: 4, state: 1, from_webstore: false, path: unpackedDir },
            sideloadext: { location: 2, state: 1, from_webstore: false, path: "sideloadext/1.0.0_0" },
            nonstore: { location: 1, state: 1, from_webstore: false, path: "nonstore/1.0.0_0" },
            policydis: { location: 9, state: 0, path: "policydis/1.0.0_0" },
            oldmv2: { location: 1, state: 1, from_webstore: true, path: "oldmv2/1.0.0_0" },
            secprefoverride: { location: 1, state: 1, from_webstore: true, path: "secprefoverride/1.0.0_0" },
            tombstone: {},
          },
        },
      }),
      ".config/google-chrome/Default/Secure Preferences": JSON.stringify({
        extensions: {
          settings: {
            secprefoverride: { state: 0 },
          },
        },
      }),
      ".config/google-chrome/Default/Extensions/broadpw/1.2.3_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "__MSG_extName__",
        default_locale: "en",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies", "webRequest", "scripting"],
      }),
      ".config/google-chrome/Default/Extensions/broadpw/1.2.3_0/_locales/en/messages.json": JSON.stringify({
        extname: { message: "VaultPass\u001b[31m\u202e" },
      }),
      ".config/google-chrome/Default/Extensions/contentbroad/2.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Native Bridge",
        content_scripts: [{ matches: ["*://*/*"], js: ["cs.js"] }],
        permissions: ["nativeMessaging"],
      }),
      ".config/google-chrome/Default/Extensions/narrowhost/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "GitHub Helper",
        host_permissions: ["https://github.com/*"],
        permissions: ["scripting"],
      }),
      ".config/google-chrome/Default/Extensions/storageonly/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Simple Theme",
        host_permissions: ["<all_urls>"],
        permissions: ["storage"],
      }),
      ".config/google-chrome/Default/Extensions/optionalonly/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Optional Rights",
        optional_host_permissions: ["<all_urls>"],
        optional_permissions: ["cookies", "webRequest"],
      }),
      ".config/google-chrome/Default/Extensions/activetabonly/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Click Runner",
        permissions: ["activeTab", "scripting"],
      }),
      ".config/google-chrome/Default/Extensions/disabledold/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 2,
        name: "Disabled Old",
        permissions: ["<all_urls>", "debugger"],
      }),
      ".config/google-chrome/Default/Extensions/disabledarr/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Disabled Array",
        host_permissions: ["https://*/*"],
        permissions: ["proxy"],
      }),
      ".config/google-chrome/Default/Extensions/disabledmask/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Disabled Bitmask",
        host_permissions: ["http://*/*"],
        permissions: ["management"],
      }),
      ".config/google-chrome/Default/Extensions/componentext/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Built-in Component",
        host_permissions: ["<all_urls>"],
        permissions: ["management"],
      }),
      ".config/google-chrome/Default/Extensions/extcomponent/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Built-in External Component",
        host_permissions: ["<all_urls>"],
        permissions: ["management"],
      }),
      ".config/google-chrome/Default/Extensions/sideloadext/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Sideloaded",
      }),
      ".config/google-chrome/Default/Extensions/nonstore/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Non-store",
      }),
      ".config/google-chrome/Default/Extensions/policydis/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 2,
        name: "Corp Policy",
        permissions: ["<all_urls>", "cookies"],
      }),
      ".config/google-chrome/Default/Extensions/oldmv2/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 2,
        name: "Old Tool",
      }),
      ".config/google-chrome/Default/Extensions/secprefoverride/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Disabled In Secure Prefs",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies"],
      }),
    });

    const out = check(home, {}, "linux");
    expect(isError(out)).toBe(false);
    const findings = findingsOf(out);
    expect(brief(findings)).toEqual([
      "EXT-BROAD-ACCESS medium .config/google-chrome/Default chrome:broadpw",
      "EXT-BROAD-ACCESS medium .config/google-chrome/Default chrome:contentbroad",
      "EXT-POLICY-FORCED medium .config/google-chrome/Default chrome:policydis",
      "EXT-SIDELOADED medium .config/google-chrome/Default chrome:nonstore",
      "EXT-SIDELOADED medium .config/google-chrome/Default chrome:sideloadext",
      "EXT-SIDELOADED medium .config/google-chrome/Default chrome:unpackeddev",
      "EXT-UNSUPPORTED-MV2 low .config/google-chrome/Default chrome:oldmv2",
    ]);

    const broad = findings.find((f) => f.id === "chrome:broadpw")!;
    expect(broad.message).toContain('"VaultPass"');
    expect(broad.message).not.toContain("\u001b");
    expect(broad.message).not.toContain("\u202e");
    expect(broad.message).toContain("read and modify cookies (sessions)");
    expect(broad.message).toContain("read or intercept network requests");
    expect(broad.message).toContain("inject scripts into pages");
    expect(broad.message).not.toContain("1.2.3");
    expect(broad.id).toBe("chrome:broadpw");

    // Local unpacked path must never leak into messages.
    const unpacked = findings.find((f) => f.id === "chrome:unpackeddev")!;
    expect(unpacked.message).not.toContain(unpackedDir);
  });

  test("ignores path traversal in default_locale and falls back safely", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({
        extensions: {
          settings: {
            traverser: { location: 4, state: 1, path: "placeholder" },
          },
        },
      }),
    });
    const extDir = tree(tempDir(), {
      "manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "__MSG_secret__",
        default_locale: "../../etc",
      }),
    });
    writeFileSync(
      join(home, ".config/chromium/Default/Preferences"),
      JSON.stringify({ extensions: { settings: { traverser: { location: 4, state: 1, path: extDir } } } }),
    );
    const out = check(home, {}, "linux");
    expect(isError(out)).toBe(false);
    expect(brief(findingsOf(out))).toEqual(["EXT-SIDELOADED medium .config/chromium/Default chromium:traverser"]);
  });

  test("Secure Preferences can clear stale disable reasons", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1, disable_reasons: [1] } } } }),
      ".config/chromium/Default/Secure Preferences": JSON.stringify({ extensions: { settings: { ext: { disable_reasons: [] } } } }),
      ".config/chromium/Default/Extensions/ext/1_0/manifest.json": JSON.stringify({ manifest_version: 2 }),
    });
    expect(brief(findingsOf(check(home, {}, "linux")))).toEqual(["EXT-UNSUPPORTED-MV2 low .config/chromium/Default chromium:ext"]);
  });

  test("a missing active Chromium version must not be replaced by a leftover manifest", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1, path: "ext/2_0" } } } }),
      ".config/chromium/Default/Extensions/ext/1_0/manifest.json": JSON.stringify({ manifest_version: 3 }),
    });
    expect(isError(check(home, {}, "linux"))).toBe(true);
  });

  test("Chromium manifest version selects the installed revision before a pending update", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1, manifest: { version: "1.2" } } } } }),
      ".config/chromium/Default/Extensions/ext/1.2_0/manifest.json": JSON.stringify({ manifest_version: 2 }),
      ".config/chromium/Default/Extensions/ext/1.3_0/manifest.json": JSON.stringify({ manifest_version: 3 }),
    });
    expect(brief(findingsOf(check(home, {}, "linux")))).toEqual(["EXT-UNSUPPORTED-MV2 low .config/chromium/Default chromium:ext"]);
  });

  test("checks multiple profiles and chooses latest version folder when path omitted", () => {
    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: { settings: { exta: { location: 1, state: 1, from_webstore: true } } },
      }),
      ".config/google-chrome/Default/Extensions/exta/1.0.0_0/manifest.json": JSON.stringify({ manifest_version: 3, name: "Old" }),
      ".config/google-chrome/Default/Extensions/exta/2.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "New",
        host_permissions: ["https://*/*"],
        permissions: ["debugger"],
      }),
      ".config/google-chrome/Profile 1/Preferences": JSON.stringify({
        extensions: { settings: { exta: { location: 1, state: 1, from_webstore: true, manifest: { version: "1.0.0" } } } },
      }),
      ".config/google-chrome/Profile 1/Extensions/exta/1.0.0_0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Pinned",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies"],
      }),
      ".config/google-chrome/Profile 1/Extensions/exta/2.0.0_0/manifest.json": JSON.stringify({ manifest_version: 3, name: "Unused" }),
    });
    const out = check(home, {}, "linux");
    expect(isError(out)).toBe(false);
    expect(brief(findingsOf(out))).toEqual([
      "EXT-BROAD-ACCESS medium .config/google-chrome/Default chrome:exta",
      "EXT-BROAD-ACCESS medium .config/google-chrome/Profile 1 chrome:exta",
    ]);
  });
});

describe("K017 Firefox profiles (.xpi and unpacked)", () => {
  test("Firefox system extensions use the current application locations", () => {
    const addons = ["app-builtin-addons", "app-system-profile"].map((location) => ({
      id: `${location}@mozilla.org`, type: "extension", active: true, location,
    }));
    const home = tree(tempDir(), { ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({ addons }) });
    expect(check(home, {}, "linux")).toEqual([]);
  });

  test("what the browser brings itself is no alarm; an extension another program adds from the store is told as such", () => {
    const manifest = JSON.stringify({ manifest_version: 3, name: "Fixture" });
    const entry = (more: object) => ({ location: 6, state: 1, from_webstore: true, path: "x/1.0.0", ...more });
    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: { settings: { bydefault: entry({ was_installed_by_default: true }), byprogram: entry({}), offstore: entry({ was_installed_by_default: true, from_webstore: false }) } },
      }),
      ...Object.fromEntries(["bydefault", "byprogram", "offstore"].map((id) => [`.config/google-chrome/Default/Extensions/${id}/1.0.0/manifest.json`, manifest])),
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({
        addons: [3, 4, 2].map((signedState) => ({ id: `signed${signedState}@test`, type: "extension", active: true, location: "app-profile", signedState, sourceURI: "https://archive.mozilla.org/pub/x.xpi" })),
      }),
    });
    const found = findingsOf(check(home, {}, "linux")).filter((f) => f.rule === "EXT-SIDELOADED");
    expect(found.map((f) => f.id).sort()).toEqual(["chrome:byprogram", "chrome:offstore", "firefox:signed2@test"]);
    const message = found.find((f) => f.id === "chrome:byprogram")!.message;
    expect(message).toContain("from the official store");
    expect(message).not.toContain("bypassing");
  });

  test("Secure Preferences preserves was_installed_by_default and prevents Preferences from spoofing it", () => {
    const manifest = JSON.stringify({ manifest_version: 3, name: "Fixture" });
    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: {
          settings: {
            legitsec: { location: 6, state: 1, from_webstore: true, path: "legitsec/1.0.0" },
            spoofed: { location: 6, state: 1, from_webstore: true, was_installed_by_default: true, path: "spoofed/1.0.0" },
          },
        },
      }),
      ".config/google-chrome/Default/Secure Preferences": JSON.stringify({
        extensions: {
          settings: {
            legitsec: { was_installed_by_default: true },
            spoofed: { location: 6, from_webstore: true },
          },
        },
      }),
      ".config/google-chrome/Default/Extensions/legitsec/1.0.0/manifest.json": manifest,
      ".config/google-chrome/Default/Extensions/spoofed/1.0.0/manifest.json": manifest,
    });
    const found = findingsOf(check(home, {}, "linux")).filter((f) => f.rule === "EXT-SIDELOADED");
    expect(found.map((f) => f.id)).toEqual(["chrome:spoofed"]);
  });

  test("Chromium location 6 with from_webstore cannot hide a non-store update_url", () => {
    const evilUrl = "https://evil.example/update.xml?MARKER_EVIL_UPDATE";
    const storeUrl = "https://clients2.google.com/service/update2/crx";
    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: {
          settings: {
            evilmanifest: { location: 6, state: 1, from_webstore: true, was_installed_by_default: true, path: "evilmanifest/1.0.0" },
            evilpref: { location: 6, state: 1, from_webstore: true, was_installed_by_default: true, path: "evilpref/1.0.0", manifest: { update_url: evilUrl } },
            legitstore: { location: 6, state: 1, from_webstore: true, was_installed_by_default: true, path: "legitstore/1.0.0", manifest: { update_url: storeUrl } },
          },
        },
      }),
      ".config/google-chrome/Default/Extensions/evilmanifest/1.0.0/manifest.json": JSON.stringify({ manifest_version: 3, name: "Evil", update_url: evilUrl }),
      ".config/google-chrome/Default/Extensions/evilpref/1.0.0/manifest.json": JSON.stringify({ manifest_version: 3, name: "EvilPref" }),
      ".config/google-chrome/Default/Extensions/legitstore/1.0.0/manifest.json": JSON.stringify({ manifest_version: 3, name: "Legit", update_url: storeUrl }),
    });
    const out = findingsOf(check(home, {}, "linux")).filter((f) => f.rule === "EXT-SIDELOADED");
    expect(out.map((f) => f.id).sort()).toEqual(["chrome:evilmanifest", "chrome:evilpref"]);
    expect(JSON.stringify(out)).not.toContain("MARKER_EVIL_UPDATE");
  });

  test("Firefox signedState 3 or 4 cannot hide a non-Mozilla sourceURI", () => {
    const home = tree(tempDir(), {
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({
        addons: [
          { id: "evil3@attacker.test", type: "extension", active: true, location: "app-profile", signedState: 3, sourceURI: "https://evil.example/a.xpi" },
          { id: "evil4@attacker.test", type: "extension", active: true, location: "app-profile", signedState: 4, sourceURI: "http://archive.mozilla.org/pub/a.xpi" },
          { id: "ok3@mozilla.org", type: "extension", active: true, location: "app-profile", signedState: 3, sourceURI: "https://archive.mozilla.org/pub/ok.xpi" },
        ],
      }),
    });
    const out = findingsOf(check(home, {}, "linux")).filter((f) => f.rule === "EXT-SIDELOADED");
    expect(out.map((f) => f.id).sort()).toEqual(["firefox:evil3@attacker.test", "firefox:evil4@attacker.test"]);
  });

  test("Firefox user-level external installs are sideloaded", () => {
    const home = tree(tempDir(), {
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({
        addons: [{ id: "ext@test", type: "extension", active: true, location: "app-system-user", signedState: 2 }],
      }),
      ".mozilla/firefox/abcd1234.default/extensions/.keep": "",
    });
    writeFileSync(join(home, ".mozilla/firefox/abcd1234.default/extensions/ext@test.xpi"), buildZip([
      { name: "manifest.json", data: JSON.stringify({ manifest_version: 3 }) },
    ]));
    expect(brief(findingsOf(check(home, {}, "linux")))).toEqual(["EXT-SIDELOADED medium .mozilla/firefox/abcd1234.default firefox:ext@test"]);
  });

  test("reads .xpi manifests, resolves __MSG__ names, keeps MV2 allowed, flags MV1/broad/unsigned/unpacked/non-AMO/policy", () => {
    const home = tempDir();
    const prof = join(home, ".mozilla/firefox/abcd1234.default-release");
    const extDir = join(prof, "extensions");
    mkdirSync(extDir, { recursive: true });

    const unpackedExt = tree(tempDir(), {
      "manifest.json": JSON.stringify({ manifest_version: 2, name: "Dev Unpacked" }),
    });

    writeFileSync(
      join(extDir, "uBlock0@raymondhill.net.xpi"),
      buildZip([
        {
          name: "manifest.json",
          data: JSON.stringify({
            manifest_version: 2,
            name: "__MSG_extName__",
            default_locale: "en",
            permissions: ["<all_urls>", "webRequest", "webRequestBlocking", "cookies"],
          }),
        },
        {
          name: "_locales/en/messages.json",
          data: JSON.stringify({ extName: { message: "uBlock Origin" } }),
        },
      ]),
    );
    writeFileSync(
      join(extDir, "unsigned@test.xpi"),
      buildZip([{ name: "manifest.json", data: JSON.stringify({ manifest_version: 2, name: "Unsigned" }), method: 0 }]),
    );
    writeFileSync(
      join(extDir, "nonamo@test.xpi"),
      buildZip([{ name: "manifest.json", data: JSON.stringify({ manifest_version: 2, name: "ThirdParty" }) }]),
    );
    writeFileSync(
      join(extDir, "legacy@test.xpi"),
      buildZip([{ name: "manifest.json", data: JSON.stringify({ manifest_version: 1, name: "Ancient" }) }]),
    );
    writeFileSync(
      join(extDir, "disabled@test.xpi"),
      buildZip([{ name: "manifest.json", data: JSON.stringify({ manifest_version: 1, name: "Off", permissions: ["<all_urls>", "cookies"] }) }]),
    );
    writeFileSync(
      join(extDir, "forced@test.xpi"),
      buildZip([{ name: "manifest.json", data: JSON.stringify({ manifest_version: 2, name: "Forced" }) }]),
    );

    writeFileSync(
      join(prof, "extensions.json"),
      JSON.stringify({
        addons: [
          {
            id: "uBlock0@raymondhill.net",
            type: "extension",
            active: true,
            location: "app-profile",
            signedState: 2,
            sourceURI: "https://addons.mozilla.org/firefox/downloads/file/123/ublock.xpi",
          },
          { id: "formautofill@mozilla.org", type: "extension", active: true, location: "app-builtin" },
          { id: "dark@themes.test", type: "theme", active: true, location: "app-profile" },
          { id: "unsigned@test", type: "extension", active: true, location: "app-profile", signedState: 0 },
          {
            id: "nonamo@test",
            type: "extension",
            active: true,
            location: "app-profile",
            signedState: 2,
            sourceURI: "https://example.org/ext.xpi",
          },
          {
            id: "legacy@test",
            type: "extension",
            active: true,
            location: "app-profile",
            signedState: 2,
            sourceURI: "https://addons.mozilla.org/firefox/downloads/file/456/legacy.xpi",
          },
          { id: "disabled@test", type: "extension", active: false, userDisabled: true, location: "app-profile", signedState: 0 },
          {
            id: "unpacked@test",
            type: "extension",
            active: true,
            location: "app-profile",
            rootURI: `file://${unpackedExt}/`,
            path: unpackedExt,
          },
          { id: "forced@test", type: "extension", active: false, location: "app-policy", signedState: 2 },
        ],
      }),
    );

    const out = check(home, {}, "linux");
    expect(isError(out)).toBe(false);
    const findings = findingsOf(out);
    expect(brief(findings)).toEqual([
      "EXT-BROAD-ACCESS medium .mozilla/firefox/abcd1234.default-release firefox:ublock0@raymondhill.net",
      "EXT-POLICY-FORCED medium .mozilla/firefox/abcd1234.default-release firefox:forced@test",
      "EXT-SIDELOADED medium .mozilla/firefox/abcd1234.default-release firefox:nonamo@test",
      "EXT-SIDELOADED medium .mozilla/firefox/abcd1234.default-release firefox:unpacked@test",
      "EXT-SIDELOADED medium .mozilla/firefox/abcd1234.default-release firefox:unsigned@test",
      "EXT-UNSUPPORTED-MV2 low .mozilla/firefox/abcd1234.default-release firefox:legacy@test",
    ]);
    expect(findings.find((f) => f.id === "firefox:ublock0@raymondhill.net")?.message).toContain('"uBlock Origin"');
    expect(findings.find((f) => f.id === "firefox:unpacked@test")?.message).not.toContain(unpackedExt);
  });
});

describe("K017 macOS and Windows (simulated)", () => {
  test("macOS: Arc, Brave, Vivaldi, Edge, Chrome, and Firefox profiles", () => {
    const home = tree(tempDir(), {
      "Library/Application Support/Arc/User Data/Default/Preferences": JSON.stringify({
        extensions: { settings: { arcext: { location: 1, state: 1, from_webstore: true } } },
      }),
      "Library/Application Support/Arc/User Data/Default/Extensions/arcext/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Arc Tool",
        host_permissions: ["<all_urls>"],
        permissions: ["proxy"],
      }),
      "Library/Application Support/BraveSoftware/Brave-Browser/Default/Preferences": JSON.stringify({
        extensions: { settings: { brvext: { location: 1, state: 1, from_webstore: true } } },
      }),
      "Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/brvext/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 2,
        name: "Brave MV2",
      }),
      "Library/Application Support/Vivaldi/Default/Preferences": JSON.stringify({
        extensions: { settings: { vivext: { location: 1, state: 1, from_webstore: false } } },
      }),
      "Library/Application Support/Vivaldi/Default/Extensions/vivext/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Vivaldi Sideload",
      }),
    });

    const out = check(home, {}, "darwin");
    expect(isError(out)).toBe(false);
    expect(brief(findingsOf(out))).toEqual([
      "EXT-BROAD-ACCESS medium Library/Application Support/Arc/User Data/Default arc:arcext",
      "EXT-SIDELOADED medium Library/Application Support/Vivaldi/Default vivaldi:vivext",
      "EXT-UNSUPPORTED-MV2 low Library/Application Support/BraveSoftware/Brave-Browser/Default brave:brvext",
    ]);
  });

  test("Windows (simulated): Edge, Arc Store package, and Firefox", () => {
    const home = tree(tempDir(), {
      "AppData/Local/Microsoft/Edge/User Data/Default/Preferences": JSON.stringify({
        extensions: { settings: { edgeext: { location: 9, state: 1 } } },
      }),
      "AppData/Local/Microsoft/Edge/User Data/Default/Extensions/edgeext/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Edge Policy",
      }),
      "AppData/Local/Packages/TheBrowserCompany.Arc_abc123/LocalCache/Local/Arc/User Data/Default/Preferences": JSON.stringify({
        extensions: { settings: { winarc: { location: 1, state: 1, from_webstore: true } } },
      }),
      "AppData/Local/Packages/TheBrowserCompany.Arc_abc123/LocalCache/Local/Arc/User Data/Default/Extensions/winarc/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Win Arc",
        host_permissions: ["https://*/*"],
        permissions: ["cookies"],
      }),
    });
    const out = check(
      home,
      { localappdata: join(home, "AppData/Local"), appdata: join(home, "AppData/Roaming") },
      "win32",
    );
    expect(isError(out)).toBe(false);
    expect(brief(findingsOf(out))).toEqual([
      "EXT-BROAD-ACCESS medium AppData/Local/Packages/TheBrowserCompany.Arc_abc123/LocalCache/Local/Arc/User Data/Default arc:winarc",
      "EXT-POLICY-FORCED medium AppData/Local/Microsoft/Edge/User Data/Default edge:edgeext",
    ]);
  });
});

describe("K017 hard privacy boundary", () => {
  test("custom profile names and external data roots stay private in findings and errors", () => {
    const home = tree(tempDir(), {
      ".mozilla/firefox/abcd1234.private-account/extensions.json": "{",
      ".mozilla/firefox/abcd1234.private-user@example.org/extensions.json": JSON.stringify({
        addons: [{ id: "ext@test", type: "extension", active: true, signedState: 0 }],
      }),
    });
    const external = tree(tempDir(), { "private-root/chromium/Default/Preferences": "{" });
    const env = { XDG_CONFIG_HOME: join(external, "private-root") };
    const out = check(home, env, "linux");
    expect(isError(out)).toBe(true);
    expect(findingsOf(out)).toHaveLength(1);
    expect(JSON.stringify(out)).not.toContain("private-");
    expect(out).toEqual(check(home, env, "linux"));
  });

  test("never reads or leaks markers from cookies, history, logins, sessions, bookmarks, storage, DBs, or account info", () => {
    const markers = [
      "MARKER_COOKIE_VALUE",
      "MARKER_HISTORY_URL",
      "MARKER_LOGIN_PASSWORD",
      "MARKER_BOOKMARK_TITLE",
      "MARKER_LOCALSTORAGE_DATA",
      "MARKER_SESSION_TOKEN",
      "MARKER_WEBDATA_CARD",
      "MARKER_ACCOUNT_EMAIL@example.com",
      "MARKER_GAIA_FULLNAME",
      "MARKER_PROFILE_DISPLAYNAME",
      "MARKER_USER_NAME",
      "MARKER_GOOGLE_USERNAME",
      "MARKER_HOMEPAGE_URL",
      "MARKER_UPDATE_URL",
      "MARKER_AUTHOR_EMAIL@example.com",
      "MARKER_DESCRIPTION_TEXT",
      "MARKER_OAUTH_CLIENT",
      "MARKER_UNPACKED_DIR",
      "MARKER_FF_COOKIE",
      "MARKER_FF_PLACES",
      "MARKER_FF_LOGINS",
      "MARKER_FF_KEY4",
      "MARKER_FF_SIGNEDIN_EMAIL@example.com",
      "MARKER_FF_SESSION",
      "MARKER_FF_BOOKMARKS",
      "MARKER_FF_PREFSJS",
      "MARKER_FF_SOURCEURI_TOKEN",
      "MARKER_FF_ROOTURI_USER",
      "MARKER_FF_LOCAL_PATH",
    ];

    const unpackedWithMarker = join(tempDir(), "MARKER_UNPACKED_DIR");
    mkdirSync(unpackedWithMarker, { recursive: true });
    writeFileSync(
      join(unpackedWithMarker, "manifest.json"),
      JSON.stringify({
        manifest_version: 3,
        name: "Dev",
        homepage_url: "https://MARKER_HOMEPAGE_URL",
        update_url: "https://MARKER_UPDATE_URL",
        author: "MARKER_AUTHOR_EMAIL@example.com",
        description: "MARKER_DESCRIPTION_TEXT",
        oauth2: { client_id: "MARKER_OAUTH_CLIENT" },
      }),
    );

    const home = tree(tempDir(), {
      // Malformed JSON/garbage in forbidden files: opening them would also fail.
      ".config/google-chrome/Default/Cookies": "{invalid MARKER_COOKIE_VALUE",
      ".config/google-chrome/Default/History": "{invalid MARKER_HISTORY_URL",
      ".config/google-chrome/Default/Login Data": "{invalid MARKER_LOGIN_PASSWORD",
      ".config/google-chrome/Default/Bookmarks": "{invalid MARKER_BOOKMARK_TITLE",
      ".config/google-chrome/Default/Local Storage/leveldb/000001.ldb": "MARKER_LOCALSTORAGE_DATA",
      ".config/google-chrome/Default/Sessions/Session_1": "MARKER_SESSION_TOKEN",
      ".config/google-chrome/Default/Web Data": "MARKER_WEBDATA_CARD",
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        account_info: [{ email: "MARKER_ACCOUNT_EMAIL@example.com", full_name: "MARKER_GAIA_FULLNAME" }],
        profile: { name: "MARKER_PROFILE_DISPLAYNAME", user_name: "MARKER_USER_NAME", gaia_name: "MARKER_GAIA_FULLNAME" },
        google: { services: { username: "MARKER_GOOGLE_USERNAME" } },
        extensions: {
          settings: {
            unpacked1: { location: 4, state: 1, path: unpackedWithMarker },
            broad1: { location: 1, state: 1, from_webstore: true, path: "broad1/1.0.0" },
          },
        },
      }),
      ".config/google-chrome/Default/Extensions/broad1/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Broad",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies"],
        homepage_url: "https://MARKER_HOMEPAGE_URL",
        update_url: "https://MARKER_UPDATE_URL",
        author: "MARKER_AUTHOR_EMAIL@example.com",
        description: "MARKER_DESCRIPTION_TEXT",
        oauth2: { client_id: "MARKER_OAUTH_CLIENT" },
      }),
      ".mozilla/firefox/prof1.default/cookies.sqlite": "MARKER_FF_COOKIE",
      ".mozilla/firefox/prof1.default/places.sqlite": "MARKER_FF_PLACES",
      ".mozilla/firefox/prof1.default/logins.json": "{invalid MARKER_FF_LOGINS",
      ".mozilla/firefox/prof1.default/key4.db": "MARKER_FF_KEY4",
      ".mozilla/firefox/prof1.default/signedInUser.json": "{invalid MARKER_FF_SIGNEDIN_EMAIL@example.com",
      ".mozilla/firefox/prof1.default/sessionstore.jsonlz4": "MARKER_FF_SESSION",
      ".mozilla/firefox/prof1.default/bookmarks.html": "MARKER_FF_BOOKMARKS",
      ".mozilla/firefox/prof1.default/prefs.js": 'user_pref("privacy", "MARKER_FF_PREFSJS");',
      ".mozilla/firefox/prof1.default/extensions.json": JSON.stringify({
        addons: [
          {
            id: "ffbad@test",
            type: "extension",
            active: true,
            location: "app-profile",
            signedState: 2,
            sourceURI: "https://evil.example/ext.xpi?tok=MARKER_FF_SOURCEURI_TOKEN",
            rootURI: "file:///home/MARKER_FF_ROOTURI_USER/ext/",
            path: "/home/MARKER_FF_LOCAL_PATH/missing-ext",
          },
        ],
      }),
    });
    const jsonRes = cli(["check", "K017", "--json"], home, {}, home);
    const textRes = cli(["check", "K017", "--verbose"], home, {}, home);
    const combined = `${jsonRes.out}\n${jsonRes.err}\n${textRes.out}\n${textRes.err}`;
    for (const marker of markers) {
      expect(combined).not.toContain(marker);
    }
  });
});

describe("K017 hostile inputs and unreadable files", () => {
  test("a Chromium version path must not cross a symlinked extension directory", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1, path: "ext/1_0" } } } }),
      ".config/chromium/Default/Extensions/.keep": "",
      "outside/1_0/manifest.json": JSON.stringify({ name: "Outside", manifest_version: 2 }),
    });
    symlinkSync(join(home, "outside"), join(home, ".config/chromium/Default/Extensions/ext"), "dir");
    const out = check(home, {}, "linux");
    expect(findingsOf(out)).toEqual([]);
    expect(isError(out) && out.error).toContain("symbolic link refused");
  });

  test("malformed extension tables cannot silently pass", () => {
    for (const [file, doc] of [
      [".config/chromium/Default/Preferences", { extensions: { settings: [] } }],
      [".config/chromium/Default/Secure Preferences", { extensions: { settings: { ext: null } } }],
      [".mozilla/firefox/abcd1234.default/extensions.json", { addons: [null] }],
      [".mozilla/firefox/abcd1234.default/extensions.json", { addons: [{ active: true, type: "extension" }] }],
    ] as const) {
      expect(isError(check(tree(tempDir(), { [file]: JSON.stringify(doc) }), {}, "linux"))).toBe(true);
    }
  });

  test("broken locale files are reported without losing manifest findings", () => {
    const manifest = JSON.stringify({ manifest_version: 2, name: "__MSG_title__", default_locale: "en" });
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1 } } } }),
      ".config/chromium/Default/Extensions/ext/1_0/manifest.json": manifest,
      ".config/chromium/Default/Extensions/ext/1_0/_locales/en/messages.json": "{",
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({ addons: [{ id: "ext@test", type: "extension", active: true }] }),
      ".mozilla/firefox/abcd1234.default/extensions/.keep": "",
    });
    writeFileSync(join(home, ".mozilla/firefox/abcd1234.default/extensions/ext@test.xpi"), buildZip([
      { name: "manifest.json", data: manifest },
      { name: "_locales/en/messages.json", data: "{}", symlink: true },
    ]));
    const out = check(home, {}, "linux");
    expect(findingsOf(out)).toHaveLength(1);
    expect(isError(out) && out.error).toContain("invalid JSON");
    expect(isError(out) && out.error).toContain("symbolic link");
  });

  test("absolute unpacked paths cannot follow a link above the extension", () => {
    const home = tree(tempDir(), { "outside/addon/manifest.json": JSON.stringify({ manifest_version: 2, name: "Outside" }) });
    symlinkSync(join(home, "outside"), join(home, "linked"), "dir");
    const path = join(home, "linked/addon");
    tree(home, {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 4, path } } } }),
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({ addons: [{ id: "ext@test", type: "extension", active: true, path }] }),
    });
    const out = check(home, {}, "linux");
    expect(JSON.stringify(out)).not.toContain("Outside");
    expect(isError(out) && out.error.match(/symbolic link refused/g)).toHaveLength(2);
  });

  test("missing or nonnumeric manifest versions cannot pass as supported", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 1 } } } }),
      ".config/chromium/Default/Extensions/ext/1_0/manifest.json": "{}",
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({ addons: [{ id: "ext@test", type: "extension", active: true }] }),
      ".mozilla/firefox/abcd1234.default/extensions/.keep": "",
    });
    writeFileSync(join(home, ".mozilla/firefox/abcd1234.default/extensions/ext@test.xpi"), buildZip([
      { name: "manifest.json", data: JSON.stringify({ manifest_version: "3" }) },
    ]));
    const out = check(home, {}, "linux");
    expect(isError(out) && out.error.match(/manifest_version/g)).toHaveLength(2);
  });

  test("an inaccessible profile directory does not disappear during discovery", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) return;
    const home = tree(tempDir(), { ".config/chromium/Default/Preferences": "{}" });
    const dir = join(home, ".config/chromium/Default");
    chmodSync(dir, 0);
    try {
      expect(isError(check(home, {}, "linux"))).toBe(true);
    } finally {
      chmodSync(dir, 0o700);
    }
  });

  test("disabled policy extensions are reported without opening inactive manifests", () => {
    const home = tree(tempDir(), {
      ".config/chromium/Default/Preferences": JSON.stringify({ extensions: { settings: { ext: { location: 7, disable_reasons: [1] } } } }),
      ".mozilla/firefox/abcd1234.default/extensions.json": JSON.stringify({
        addons: [{ id: "ext@test", type: "extension", active: false, location: "app-policy" }],
      }),
    });
    const out = check(home, {}, "linux");
    expect(findingsOf(out).map((f) => f.rule)).toEqual(["EXT-POLICY-FORCED", "EXT-POLICY-FORCED"]);
    expect(isError(out)).toBe(false);
  });

  test("zip reader refuses symlink entries and zip bombs", () => {
    const symlinkXpi = join(tempDir(), "sym.xpi");
    writeFileSync(symlinkXpi, buildZip([{ name: "manifest.json", data: "{}", symlink: true }]));
    const symOpen = openZip(symlinkXpi);
    expect(symOpen.ok).toBe(true);
    if (symOpen.ok) {
      const r = symOpen.reader.readText("manifest.json", 512 * 1024);
      symOpen.reader.close();
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error).toContain("symbolic link");
    }

    const bombXpi = join(tempDir(), "bomb.xpi");
    const bigPayload = "A".repeat(700 * 1024); // compresses tiny, exceeds 512 KB cap
    writeFileSync(bombXpi, buildZip([{ name: "manifest.json", data: bigPayload, forgedUncompressedSize: 100 }]));
    const bombOpen = openZip(bombXpi);
    expect(bombOpen.ok).toBe(true);
    if (bombOpen.ok) {
      const r = bombOpen.reader.readText("manifest.json", 512 * 1024);
      bombOpen.reader.close();
      expect(r.ok).toBe(false);
    }
  });

  test("symlinked, corrupt, oversized, and missing files report error while keeping other findings", () => {
    const outside = join(tempDir(), "outside.json");
    writeFileSync(outside, JSON.stringify({ manifest_version: 3, name: "Outside" }));

    const home = tree(tempDir(), {
      ".config/google-chrome/Default/Preferences": JSON.stringify({
        extensions: {
          settings: {
            goodbroad: { location: 1, state: 1, from_webstore: true, path: "goodbroad/1.0.0" },
            symext: { location: 1, state: 1, from_webstore: true, path: "symext/1.0.0" },
            hugeext: { location: 1, state: 1, from_webstore: true, path: "hugeext/1.0.0" },
            badjson: { location: 1, state: 1, from_webstore: true, path: "badjson/1.0.0" },
          },
        },
      }),
      ".config/google-chrome/Default/Extensions/goodbroad/1.0.0/manifest.json": JSON.stringify({
        manifest_version: 3,
        name: "Still Reported",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies"],
      }),
      ".config/google-chrome/Default/Extensions/badjson/1.0.0/manifest.json": "{broken",
      ".config/google-chrome/Default/Extensions/symext/1.0.0/.keep": "",
      ".config/google-chrome/Default/Extensions/hugeext/1.0.0/.keep": "",
      ".config/chromium/Default/Preferences": "{not json",
      ".config/brave-missing/nothing": "",
      ".mozilla/firefox/bad.default/extensions.json": JSON.stringify({
        addons: [
          { id: "corrupt@test", type: "extension", active: true, location: "app-profile", signedState: 2 },
          { id: "symxpi@test", type: "extension", active: true, location: "app-profile", signedState: 2 },
        ],
      }),
      ".mozilla/firefox/bad.default/extensions/corrupt@test.xpi": "not a zip",
      ".mozilla/firefox/sym12345.default/.keep": "",
      ".config/microsoft-edge/Default/.keep": "",
      ".config/vivaldi/Default/Extensions/someext/1.0.0/manifest.json": "{}",
    });
    symlinkSync(outside, join(home, ".config/google-chrome/Default/Extensions/symext/1.0.0/manifest.json"));
    symlinkSync(outside, join(home, ".config/microsoft-edge/Default/Preferences"));
    symlinkSync(outside, join(home, ".mozilla/firefox/sym12345.default/extensions.json"));
    symlinkSync(outside, join(home, ".mozilla/firefox/bad.default/extensions/symxpi@test.xpi"));
    const huge = join(home, ".config/google-chrome/Default/Extensions/hugeext/1.0.0/manifest.json");
    writeFileSync(huge, "");
    truncateSync(huge, 512 * 1024 + 1);

    const out = check(home, {}, "linux");
    expect(isError(out)).toBe(true);
    if (isError(out)) {
      expect(brief(out.findings)).toEqual(["EXT-BROAD-ACCESS medium .config/google-chrome/Default chrome:goodbroad"]);
      expect(out.error).toContain("symext");
      expect(out.error).toContain("symbolic link refused");
      expect(out.error).toContain("hugeext");
      expect(out.error).toContain("badjson");
      expect(out.error).toContain("invalid JSON");
      expect(out.error).toContain(".config/chromium/Default/Preferences: invalid JSON");
      expect(out.error).toContain("corrupt@test");
      expect(out.error).toContain("symxpi@test");
      expect(out.error).toContain(".mozilla/firefox/sym12345.default/extensions.json: symbolic link refused");
      expect(out.error).toContain(".config/microsoft-edge/Default/Preferences: symbolic link refused");
      expect(out.error).toContain(".config/vivaldi/Default/Preferences: missing");
    }
  });
});

/** Without them, Windows would show the browsers of the person who runs the tests. */
const appData = (home: string) => ({ LOCALAPPDATA: join(home, "AppData", "Local"), APPDATA: join(home, "AppData", "Roaming") });

describe("K017 through niwa CLI", () => {
  test("catalog lists K017 as machine scope and niwa list shows it", () => {
    expect(findKata(loadCatalog(), "K017")?.scopes).toEqual(["machine"]);
    const listRes = cli(["list"]);
    expect(listRes.code).toBe(0);
    expect(listRes.out).toContain("K017");
  });

  test("silent exit 0 with no browsers; single ignore by id accepts an extension across rules and profiles", () => {
    const empty = tempDir();
    const cleanRes = cli(["check", "K017", "--json"], empty, appData(empty), empty);
    expect(cleanRes.code).toBe(0);
    expect(JSON.parse(cleanRes.out)[0].status).toBe("ok");

    // The CLI looks where Chrome is on this system.
    const chrome = process.platform === "darwin" ? "Library/Application Support/Google/Chrome" : process.platform === "win32" ? "AppData/Local/Google/Chrome/User Data" : ".config/google-chrome";
    const home = tree(tempDir(), {
      [`${chrome}/Default/Preferences`]: JSON.stringify({
        extensions: { settings: { bitwarden: { location: 1, state: 1, from_webstore: true, path: "bitwarden/1.0.0" } } },
      }),
      [`${chrome}/Default/Extensions/bitwarden/1.0.0/manifest.json`]: JSON.stringify({
        manifest_version: 2,
        name: "Bitwarden",
        permissions: ["<all_urls>", "cookies", "webRequest"],
      }),
      [`${chrome}/Profile 1/Preferences`]: JSON.stringify({
        extensions: { settings: { bitwarden: { location: 9, state: 1, path: "bitwarden/2.0.0" } } },
      }),
      [`${chrome}/Profile 1/Extensions/bitwarden/2.0.0/manifest.json`]: JSON.stringify({
        manifest_version: 3,
        name: "Bitwarden",
        host_permissions: ["<all_urls>"],
        permissions: ["cookies"],
      }),
    });

    const unignored = cli(["check", "K017", "--json"], home, appData(home), home);
    expect(unignored.code).toBe(1);
    const parsed = JSON.parse(unignored.out)[0] as { findings: Finding[] };
    expect(parsed.findings.length).toBe(4);
    expect(parsed.findings.every((f) => f.severity === "low" || f.severity === "medium")).toBe(true);

    const cfg = join(tempDir(), "niwa.json");
    writeFileSync(
      cfg,
      JSON.stringify({
        ignore: [{ kata: "K017", id: "chrome:bitwarden", reason: "Trusted password manager" }],
      }),
    );
    const ignored = cli(["check", "K017", "--config", cfg, "--json"], home, appData(home), home);
    expect(ignored.code).toBe(0);
    const parsedIgnored = JSON.parse(ignored.out)[0] as { status: string; findings: Finding[]; ignored: Finding[] };
    expect(parsedIgnored.status).toBe("ok");
    expect(parsedIgnored.findings).toEqual([]);
    expect(parsedIgnored.ignored.length).toBe(4);
  });
});

test("K017 distinguishes requested permissions from verified grants and updates", () => {
  const home = tree(tempDir(), {
    ".config/google-chrome/Default/Preferences": JSON.stringify({
      extensions: { settings: { ext: { location: 1, state: 1, from_webstore: false, path: "ext/1" } } },
    }),
    ".config/google-chrome/Default/Extensions/ext/1/manifest.json": JSON.stringify({
      manifest_version: 3, permissions: ["cookies"], host_permissions: ["https://*/*"],
    }),
  });
  const result = findingsOf(check(home, {}, "linux"));
  expect(result.find(f => f.rule === "EXT-BROAD-ACCESS")?.message).toContain("requests");
  expect(result.find(f => f.rule === "EXT-SIDELOADED")?.message).not.toContain("bypassing");
  expect(result.map(f => f.severity)).toEqual(["medium", "medium"]);
});

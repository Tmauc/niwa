import { afterEach, describe, expect, test } from "bun:test";
import { readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { normalizeExtensionId } from "../src/editors";
import { readZip } from "../src/zip";
import { type Handler, cli, npmLock, packument, repo, tempDir, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());
const start = (handler?: Handler) => {
  const w = world(handler);
  stop = w.stop;
  return w;
};

interface ZipSpec {
  name: string;
  data: Uint8Array | string;
  method?: 0 | 8 | 12;
  flags?: number;
  crcOverride?: number;
  localCompressedOverride?: number;
  localNameOverride?: string;
  uncompressedOverride?: number;
  zip64Marker?: boolean;
  diskNumber?: number;
  overlap?: boolean;
  dataDescriptor?: boolean;
}

const enc = new TextEncoder();

function buildZip(entries: ZipSpec[], options: { totalEntriesOverride?: number; eocdCorrupt?: boolean; trailingGarbage?: Uint8Array } = {}): Uint8Array {
  const locals: Uint8Array[] = [];
  const cds: Uint8Array[] = [];
  let offset = 0;
  let firstLocalOffset = 0;

  for (let i = 0; i < entries.length; i++) {
    const spec = entries[i]!;
    const raw = typeof spec.data === "string" ? enc.encode(spec.data) : spec.data;
    const method = spec.method ?? 8;
    const compressed = method === 8 ? new Uint8Array(deflateRawSync(raw)) : raw;
    const crc = spec.crcOverride ?? (Bun.hash.crc32(raw) >>> 0);
    const uncompressed = spec.uncompressedOverride ?? raw.byteLength;
    const flags = (spec.flags ?? 0) | (spec.dataDescriptor ? 0x0008 : 0);
    const nameBytes = enc.encode(spec.name);
    const localNameBytes = enc.encode(spec.localNameOverride ?? spec.name);

    const localOffset = spec.overlap && i > 0 ? firstLocalOffset : offset;
    if (!spec.overlap || i === 0) {
      const localHeader = Buffer.alloc(30 + localNameBytes.byteLength);
      localHeader.writeUInt32LE(0x04034b50, 0);
      localHeader.writeUInt16LE(20, 4);
      localHeader.writeUInt16LE(flags, 6);
      localHeader.writeUInt16LE(method, 8);
      localHeader.writeUInt32LE(spec.dataDescriptor ? 0 : crc, 14);
      localHeader.writeUInt32LE(spec.dataDescriptor ? 0 : (spec.localCompressedOverride ?? compressed.byteLength), 18);
      localHeader.writeUInt32LE(spec.dataDescriptor ? 0 : uncompressed, 22);
      localHeader.writeUInt16LE(localNameBytes.byteLength, 26);
      localHeader.writeUInt16LE(0, 28);
      localHeader.set(localNameBytes, 30);

      locals.push(localHeader, compressed);
      if (i === 0) firstLocalOffset = localOffset;
      offset += localHeader.byteLength + compressed.byteLength;
      if (spec.dataDescriptor) {
        const desc = Buffer.alloc(16);
        desc.writeUInt32LE(0x08074b50, 0);
        desc.writeUInt32LE(crc, 4);
        desc.writeUInt32LE(compressed.byteLength, 8);
        desc.writeUInt32LE(uncompressed, 12);
        locals.push(desc);
        offset += desc.byteLength;
      }
    }

    const cd = Buffer.alloc(46 + nameBytes.byteLength);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(flags, 8);
    cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(spec.zip64Marker ? 0xffffffff : compressed.byteLength, 20);
    cd.writeUInt32LE(spec.zip64Marker ? 0xffffffff : uncompressed, 24);
    cd.writeUInt16LE(nameBytes.byteLength, 28);
    cd.writeUInt16LE(0, 30);
    cd.writeUInt16LE(0, 32);
    cd.writeUInt16LE(0, 34);
    cd.writeUInt16LE(0, 36);
    cd.writeUInt32LE(0, 38);
    cd.writeUInt32LE(localOffset, 42);
    cd.set(nameBytes, 46);
    cds.push(cd);
  }

  const cdOffset = offset;
  const cdBytes = Buffer.concat(cds);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(options.eocdCorrupt ? 0x00000000 : 0x06054b50, 0);
  eocd.writeUInt16LE(entries[0]?.diskNumber ?? 0, 4);
  eocd.writeUInt16LE(0, 6);
  const count = options.totalEntriesOverride ?? entries.length;
  eocd.writeUInt16LE(count, 8);
  eocd.writeUInt16LE(count, 10);
  eocd.writeUInt32LE(cdBytes.byteLength, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return new Uint8Array(Buffer.concat([...locals, cdBytes, eocd, ...(options.trailingGarbage ? [options.trailingGarbage] : [])]));
}

function buildOverlappingZip(): Uint8Array {
  // Embed entry b's local header inside entry a's stored payload so both have valid names and CRCs yet overlap.
  const bName = enc.encode("b.json");
  const bData = enc.encode("ok");
  const bCrc = Bun.hash.crc32(bData) >>> 0;
  const bLocal = Buffer.alloc(30 + bName.byteLength + bData.byteLength);
  bLocal.writeUInt32LE(0x04034b50, 0);
  bLocal.writeUInt16LE(20, 4);
  bLocal.writeUInt16LE(0, 8);
  bLocal.writeUInt32LE(bCrc, 14);
  bLocal.writeUInt32LE(bData.byteLength, 18);
  bLocal.writeUInt32LE(bData.byteLength, 22);
  bLocal.writeUInt16LE(bName.byteLength, 26);
  bLocal.set(bName, 30);
  bLocal.set(bData, 30 + bName.byteLength);

  const aName = enc.encode("a.json");
  const aData = new Uint8Array(bLocal);
  const aCrc = Bun.hash.crc32(aData) >>> 0;
  const aLocal = Buffer.alloc(30 + aName.byteLength + aData.byteLength);
  aLocal.writeUInt32LE(0x04034b50, 0);
  aLocal.writeUInt16LE(20, 4);
  aLocal.writeUInt16LE(0, 8);
  aLocal.writeUInt32LE(aCrc, 14);
  aLocal.writeUInt32LE(aData.byteLength, 18);
  aLocal.writeUInt32LE(aData.byteLength, 22);
  aLocal.writeUInt16LE(aName.byteLength, 26);
  aLocal.set(aName, 30);
  aLocal.set(aData, 30 + aName.byteLength);

  const makeCd = (nameBytes: Uint8Array, crc: number, size: number, localOffset: number) => {
    const cd = Buffer.alloc(46 + nameBytes.byteLength);
    cd.writeUInt32LE(0x02014b50, 0);
    cd.writeUInt16LE(20, 4);
    cd.writeUInt16LE(20, 6);
    cd.writeUInt16LE(0, 8);
    cd.writeUInt32LE(crc, 16);
    cd.writeUInt32LE(size, 20);
    cd.writeUInt32LE(size, 24);
    cd.writeUInt16LE(nameBytes.byteLength, 28);
    cd.writeUInt32LE(localOffset, 42);
    cd.set(nameBytes, 46);
    return cd;
  };
  const cdBytes = Buffer.concat([
    makeCd(aName, aCrc, aData.byteLength, 0),
    makeCd(bName, bCrc, bData.byteLength, 30 + aName.byteLength),
  ]);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(2, 8);
  eocd.writeUInt16LE(2, 10);
  eocd.writeUInt32LE(cdBytes.byteLength, 12);
  eocd.writeUInt32LE(aLocal.byteLength, 16);
  return new Uint8Array(Buffer.concat([aLocal, cdBytes, eocd]));
}

const LIMITS = { maxEntries: 10, maxEntryBytes: 1024, maxTotalBytes: 2048, maxNameBytes: 128 };
const CONTROL_PATH = "/extensions/marketplace.json";
const OSV_ZIP_PATH = "/VSCode/all.zip";

const CONTROL_FIXTURE = {
  malicious: [
    { id: { id: "Evil.One" } },
    { id: "Evil.Two", versions: ["1.0.0", "1.0.1"] },
    { id: "Evil.Three", version: "2.0.0", reason: "token stealer\u001b[31m\nline" },
    "Evil.Four",
    { id: "not-an-id" },
    { id: "../evil.ext" },
    { id: "bad..ext" },
    { id: "evil.a\nb" },
    { id: `${"a".repeat(210)}.ext` },
  ],
  deprecated: {
    "Old.One": true,
    "Old.False": false,
    "Old.Info": { additionalInfo: "Use something else\u202e!" },
    "Old.Repl": { extension: { displayName: "Better Ext" } },
    "Old.Setting": { settings: ["editor.foo"] },
    "Old.Blank": {},
    "no-dot": true,
  },
};

const OSV_FILES: Record<string, Record<string, unknown>> = {
  "MAL-2026-0001.json": {
    id: "MAL-2026-0001",
    affected: [
      {
        package: { ecosystem: "VSCode", name: "Evil.Two" },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }],
        versions: ["1.0.2"],
      },
    ],
  },
  "MAL-2026-0002.json": {
    id: "MAL-2026-0002",
    affected: [
      {
        package: { ecosystem: "VSCode", name: "Osv.Bounded" },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.0" }] }],
        versions: ["1.1.0", "1.0.0"],
      },
    ],
  },
  "MAL-2026-0003.json": {
    id: "MAL-2026-0003",
    affected: [
      {
        package: { ecosystem: "VSCode", name: "Osv.LastAffected" },
        ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "0.9.0" }] }],
        versions: ["0.9.0"],
      },
    ],
  },
  "MAL-2026-0004.json": {
    id: "MAL-2026-0004",
    withdrawn: "2026-05-01T00:00:00Z",
    affected: [{ package: { ecosystem: "VSCode", name: "Osv.Withdrawn" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }],
  },
  "MAL-2026-0005.json": {
    id: "MAL-2026-0005",
    affected: [
      { package: { ecosystem: "npm", name: "evil.npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] },
      { package: { ecosystem: "VSCode", name: "no-dot" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] },
    ],
  },
  "MAL-2026-0006.json": {
    id: "MAL-2026-0006\u001b[31m",
    affected: [
      {
        package: { ecosystem: "VSCode", name: "Evil.Three" },
        versions: ["2.1.0", "2.0.0\n"],
      },
    ],
  },
  "MAL-2026-0007.json": {
    id: "MAL-2026-0007",
    affected: [
      {
        package: { ecosystem: "VSCode:https://open-vsx.org", name: "OpenVsx.Malware" },
        versions: ["1.2.3"],
      },
    ],
  },
};

const osvZip = (files: Record<string, Record<string, unknown>> = OSV_FILES) =>
  buildZip(Object.entries(files).map(([name, doc]) => ({ name, data: JSON.stringify(doc) })));

const healthyEditors = (control: unknown = CONTROL_FIXTURE, zip: Uint8Array = osvZip()): Handler => (_, path) => {
  if (path === CONTROL_PATH) return Response.json(control);
  if (path === OSV_ZIP_PATH) return new Response(zip, { headers: { "content-type": "application/zip" } });
  if (path === "/good") return packument(["1.0.0"]);
  return undefined;
};

describe("strict zip reader", () => {
  test("reads stored, deflate, data-descriptor entries and skips directories", () => {
    const zip = buildZip([
      { name: "dir/", data: new Uint8Array(0), method: 0 },
      { name: "compressed/", data: new Uint8Array(0), method: 8 },
      { name: "a.json", data: '{"ok":true}', method: 0 },
      { name: "b.json", data: "hello world".repeat(10), method: 8 },
      { name: "c.json", data: "with descriptor", method: 8, dataDescriptor: true },
      { name: "empty.json", data: "", method: 8 },
    ]);
    const entries = readZip(zip, LIMITS);
    expect(entries.map((e) => [e.name, new TextDecoder().decode(e.data)])).toEqual([
      ["a.json", '{"ok":true}'],
      ["b.json", "hello world".repeat(10)],
      ["c.json", "with descriptor"],
      ["empty.json", ""],
    ]);
  });

  test("rejects hostile and malformed archives", () => {
    const bigPayload = "A".repeat(1500);
    const bad: [string, Uint8Array, string][] = [
      ["too small", new Uint8Array(10), "too small"],
      ["missing eocd", buildZip([{ name: "a.json", data: "x" }], { eocdCorrupt: true }), "end of central directory"],
      ["trailing garbage", buildZip([{ name: "a.json", data: "x" }], { trailingGarbage: new Uint8Array([1, 2, 3]) }), "end of central directory"],
      ["multi-disk", buildZip([{ name: "a.json", data: "x", diskNumber: 1 }]), "multi-disk"],
      ["zip64 marker", buildZip([{ name: "a.json", data: "x", zip64Marker: true }]), "ZIP64"],
      ["encrypted", buildZip([{ name: "a.json", data: "x", flags: 1 }]), "encrypted"],
      ["unsupported method", buildZip([{ name: "a.json", data: "x", method: 12 }]), "compression method"],
      ["duplicate name", buildZip([{ name: "a.json", data: "x" }, { name: "a.json", data: "y" }]), "duplicate"],
      ["path traversal", buildZip([{ name: "../evil.json", data: "x" }]), "unsafe entry name"],
      ["absolute path", buildZip([{ name: "/evil.json", data: "x" }]), "unsafe entry name"],
      ["backslash", buildZip([{ name: "a\\b.json", data: "x" }]), "unsafe entry name"],
      ["control char", buildZip([{ name: "a\nb.json", data: "x" }]), "unsafe entry name"],
      ["name too long", buildZip([{ name: `${"a".repeat(130)}.json`, data: "x" }]), "name length"],
      ["overlapping entries", buildOverlappingZip(), "overlapping"],
      ["crc mismatch", buildZip([{ name: "a.json", data: "x", crcOverride: 0xdeadbeef }]), "CRC-32"],
      ["local metadata mismatch", buildZip([{ name: "a.json", data: "x", localCompressedOverride: 999 }]), "metadata mismatch"],
      ["local name mismatch", buildZip([{ name: "a.json", data: "x", localNameOverride: "b.json" }]), "name mismatch"],
      ["too many entries", buildZip(Array.from({ length: 11 }, (_, i) => ({ name: `f${i}.json`, data: "x" }))), "more than 10"],
      ["entry too large", buildZip([{ name: "big.json", data: bigPayload }]), "exceeds uncompressed"],
      ["total too large", buildZip([{ name: "a.json", data: "A".repeat(900) }, { name: "b.json", data: "B".repeat(900) }, { name: "c.json", data: "C".repeat(900) }]), "total uncompressed"],
      ["lying uncompressed size (zip bomb)", buildZip([{ name: "bomb.json", data: "A".repeat(1500), uncompressedOverride: 10 }]), "exceeds uncompressed"],
    ];
    for (const [label, zip, expected] of bad) {
      expect(() => readZip(zip, LIMITS), label).toThrow(expected);
    }
  });
});

test("normalizeExtensionId enforces lowercase publisher.name", () => {
  expect(normalizeExtensionId("Evil.Ext_1-a.b")).toBe("evil.ext_1-a.b");
  for (const bad of ["", "no-dot", ".lead", "trail.", "a..b", "a/b.c", "a\\b.c", "a.b c", "a.b\n", 123, null, `${"a".repeat(201)}.b`]) {
    expect(normalizeExtensionId(bad)).toBeUndefined();
  }
});

describe("ido collect --editors", () => {
  test("without --editors: no request and no editorExtensions field", async () => {
    const w = start(healthyEditors());
    const r = await cli(["collect", "--path", repo({ "package-lock.json": npmLock({ good: "1.0.0" }) })], w.outside);
    expect(r.code).toBe(0);
    expect("editorExtensions" in r.facts!).toBe(false);
    expect(w.requests.some((q) => q.includes(CONTROL_PATH) || q.includes(OSV_ZIP_PATH))).toBe(false);
  });

  test("works alone, merges both sources, sanitizes text, and caches for 24h", async () => {
    const w = start(healthyEditors());
    const cache = tempDir();
    const first = await cli(["collect", "--editors"], w.outside, { XDG_CACHE_HOME: cache });
    expect(first.code).toBe(0);
    expect(first.facts!.complete).toBe(true);
    expect(first.facts!.repos).toEqual([]);
    expect(first.facts!.packages).toEqual({});
    expect(first.facts!.errors).toEqual([]);
    const ext = first.facts!.editorExtensions!;
    expect(ext.complete).toBe(true);
    expect(ext.sources).toEqual([new URL(w.base).host]);
    expect(Number.isNaN(Date.parse(ext.checkedAt))).toBe(false);
    expect(ext.malicious).toEqual([
      { id: "evil.four", versions: null, advisory: null },
      { id: "evil.one", versions: null, advisory: null },
      { id: "evil.three", versions: ["2.0.0", "2.1.0"], advisory: "token stealer line" },
      { id: "evil.two", versions: null, advisory: "MAL-2026-0001" },
      { id: "openvsx.malware", versions: ["1.2.3"], advisory: "MAL-2026-0007" },
      { id: "osv.bounded", versions: ["1.0.0", "1.1.0"], advisory: "MAL-2026-0002" },
      { id: "osv.lastaffected", versions: ["0.9.0"], advisory: "MAL-2026-0003" },
    ]);
    expect(ext.deprecated).toEqual([
      { id: "old.blank", message: "deprecated" },
      { id: "old.info", message: "Use something else !" },
      { id: "old.one", message: "deprecated" },
      { id: "old.repl", message: "replaced by Better Ext" },
      { id: "old.setting", message: "replaced by built-in setting" },
    ]);
    expect(first.out).toContain("editor extensions: 7 malicious, 5 deprecated (complete)");

    // Second run uses disk cache with zero HTTP requests.
    const before = w.requests.length;
    const second = await cli(["collect", "--editors"], w.outside, { XDG_CACHE_HOME: cache });
    expect(second.code).toBe(0);
    expect(w.requests.length).toBe(before);

    // Damaged cache falls back to refetching cleanly.
    for (const f of readdirSync(join(cache, "ido"))) writeFileSync(join(cache, "ido", f), "{");
    const third = await cli(["collect", "--editors"], w.outside, { XDG_CACHE_HOME: cache });
    expect(third.code).toBe(0);
    expect(w.requests.length).toBe(before + 2);
  });

  test("combines with --path and keeps healthy repos complete when an editor source fails", async () => {
    const w = start((_, path) => {
      if (path === CONTROL_PATH) return new Response("boom", { status: 500 });
      if (path === OSV_ZIP_PATH) return new Response(osvZip(), { headers: { "content-type": "application/zip" } });
      if (path === "/good") return packument(["1.0.0"]);
      return undefined;
    });
    const r = await cli(["collect", "--editors", "--path", repo({ "package-lock.json": npmLock({ good: "1.0.0" }) })], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.complete).toBe(false);
    expect(r.facts!.repos[0]!.complete).toBe(true);
    expect(r.facts!.editorExtensions!.complete).toBe(false);
    expect(r.facts!.editorExtensions!.malicious.map((m) => m.id)).toContain("osv.bounded");
    expect(r.facts!.editorExtensions!.deprecated).toEqual([]);
    expect(r.facts!.errors).toEqual([{ scope: "editor-extensions", message: expect.stringContaining("control list") }]);
  });

  test("control list versions: null beats OSV explicit versions", async () => {
    const control = {
      malicious: [{ id: "Evil.Two" }],
      deprecated: { "Old.One": true },
    };
    const w = start(healthyEditors(control, osvZip()));
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(0);
    expect(r.facts!.editorExtensions!.malicious.find((m) => m.id === "evil.two")).toEqual({
      id: "evil.two",
      versions: null,
      advisory: "MAL-2026-0001",
    });
  });

  test("retries transient 429 on editor endpoints", async () => {
    let controlHits = 0;
    const w = start((request, path, body) => {
      if (path === CONTROL_PATH && ++controlHits === 1) return new Response("", { status: 429, headers: { "retry-after": "0" } });
      return healthyEditors()(request, path, body);
    });
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(0);
    expect(controlHits).toBe(2);
  });

  test.each([
    ["empty malicious list", { malicious: [], deprecated: { "old.one": true } }],
    ["empty deprecated map", { malicious: [{ id: "evil.one" }], deprecated: {} }],
    ["only invalid malicious ids", { malicious: [{ id: "invalid" }], deprecated: { "old.one": true } }],
    ["only invalid deprecated ids", { malicious: [{ id: "evil.one" }], deprecated: { invalid: true } }],
    ["array shape", []],
  ])("control list bad shape (%s) is an error, keeping OSV results", async (_, bad) => {
    const w = start(healthyEditors(bad, osvZip()));
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.complete).toBe(false);
    expect(r.facts!.editorExtensions!.complete).toBe(false);
    expect(r.facts!.editorExtensions!.malicious.some((m) => m.id === "evil.two")).toBe(true);
    expect(r.facts!.errors[0]!.scope).toBe("editor-extensions");
  });

  test.each([
    ["empty zip", buildZip([])],
    ["unexpected non-json entry", buildZip([{ name: "index.html", data: "<html>nope</html>" }])],
    ["invalid json", buildZip([{ name: "a.json", data: "{" }])],
    ["missing id", buildZip([{ name: "a.json", data: JSON.stringify({ affected: [] }) }])],
    ["corrupt zip bytes", enc.encode("not a zip at all")],
  ])("OSV bad export (%s) is an error, keeping control list results", async (_, zip) => {
    const w = start(healthyEditors(CONTROL_FIXTURE, zip));
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.complete).toBe(false);
    expect(r.facts!.editorExtensions!.complete).toBe(false);
    expect(r.facts!.editorExtensions!.malicious.some((m) => m.id === "evil.one")).toBe(true);
    expect(r.facts!.editorExtensions!.deprecated.length).toBeGreaterThan(0);
    expect(r.facts!.errors[0]!.scope).toBe("editor-extensions");
  });

  test("both sources failing gives empty sources and exit 3", async () => {
    const w = start((_, path) => {
      if (path === CONTROL_PATH) return Response.redirect("https://example.org/", 302);
      if (path === OSV_ZIP_PATH) return new Response("nope", { status: 503 });
      return undefined;
    });
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.complete).toBe(false);
    expect(r.facts!.editorExtensions).toMatchObject({ complete: false, sources: [], malicious: [], deprecated: [] });
    expect(r.facts!.errors.map((e) => e.scope)).toEqual(["editor-extensions", "editor-extensions"]);
  });

  test("oversized control list response is rejected", async () => {
    const w = start((request, path, body) => {
      if (path === CONTROL_PATH) return new Response(new Uint8Array(10 * 1024 * 1024 + 1));
      return healthyEditors()(request, path, body);
    });
    const r = await cli(["collect", "--editors"], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.errors[0]).toMatchObject({ scope: "editor-extensions", message: expect.stringContaining("larger than") });
  });
});

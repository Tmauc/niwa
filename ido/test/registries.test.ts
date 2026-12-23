import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { Cache } from "../src/files";
import { cvss3 } from "../src/osv";
import { type Lookup, registryFacts } from "../src/registries";
import type { Ecosystem } from "../src/types";
import { compareVersions, isStable, majorOf } from "../src/versions";
import { tempDir, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());

/** The facts of one package, from the documents a registry would serve (path to body). */
async function facts(ecosystem: Ecosystem, name: string, version: string, documents: (base: string) => Record<string, unknown>) {
  const w = world((_, path) => {
    const all = documents(w.base);
    const body = Object.hasOwn(all, path) ? all[path] : undefined;
    return body === undefined ? undefined : typeof body === "string" ? new Response(body) : Response.json(body);
  });
  stop = w.stop;
  const p: Lookup = { key: `${ecosystem}|${name}|${version}`, ecosystem, name, version };
  const { found, errors } = await registryFacts([p], w.outside.endpoints, new Cache(join(tempDir(), "c")), w.outside.http);
  expect(errors).toEqual([]);
  return { ...found.get(p.key)!, requests: w.requests };
}
const D = "2020-01-01T00:00:00.000Z";
const E = "2021-01-01T00:00:00.000Z";
const F = "2022-01-01T00:00:00.000Z";

describe("registries", () => {
  test("npm: date, deprecation, first and newest stable version of each newer major", async () => {
    const time = { created: D, modified: F, "1.0.0": D, "1.5.0": E, "2.0.0-rc.1": E, "2.0.0": E, "2.1.0": F, "2.10.0": F, "2.11.0": F, "3.0.0": F };
    const versions = { "1.0.0": { deprecated: "use\u001b[31m two\n" }, "1.5.0": {}, "2.0.0-rc.1": {}, "2.0.0": {}, "2.1.0": {}, "2.10.0": {}, "3.0.0": { deprecated: "" } };
    const r = await facts("npm", "@s/a", "1.0.0", () => ({ "/@s%2fa": { versions, time } }));
    expect(r).toMatchObject({ publishedAt: D, deprecated: "use two", withdrawn: false });
    // 2.11.0 was unpublished; 1.5.0 is not a newer major.
    expect(r.newer).toEqual([{ version: "2.0.0", publishedAt: E }, { version: "2.10.0", publishedAt: F }, { version: "3.0.0", publishedAt: F }]);
    expect(r.unsupported).toBeUndefined();
  });
  test("npm: an unpublished version, with or without its date left", async () => {
    const doc = { "/a": { versions: { "1.0.0": {} }, time: { "1.0.0": D, "0.9.0": D } } };
    expect(await facts("npm", "a", "0.9.0", () => doc)).toMatchObject({ withdrawn: true, publishedAt: D });
    expect(await facts("npm", "a", "0.8.0", () => doc)).toMatchObject({ withdrawn: true, publishedAt: null });
  });
  test("npm: names of Object.prototype are not versions", async () => {
    const r = await facts("npm", "constructor", "1.0.0", () => ({ "/constructor": '{"versions":{"1.0.0":{},"__proto__":{"deprecated":"x"}},"time":{"1.0.0":"garbage"}}' }));
    expect(r).toMatchObject({ publishedAt: null, deprecated: null, withdrawn: false, newer: [] });
  });
  test("PyPI: the first file dates the version, yanked when every file is", async () => {
    const file = (upload_time_iso_8601: string, yanked = false) => ({ upload_time_iso_8601, yanked });
    const releases = { "1.0": [file(E), file(D)], "1.1": [file(D, true)], "2.0rc1": [file(E)], "2.0": [file(E)], "2.0.post1": [file(F)], "3.0": [] };
    const doc = () => ({ "/pypi/a/json": { releases } });
    expect(await facts("PyPI", "a", "1.0", doc)).toMatchObject({ publishedAt: D, withdrawn: false, newer: [{ version: "2.0", publishedAt: E }, { version: "2.0.post1", publishedAt: F }], unsupported: ["deprecated"] });
    expect(await facts("PyPI", "a", "1.1", doc)).toMatchObject({ withdrawn: true });
  });
  test("crates.io: the index, one or several lines, folders by length", async () => {
    const line = (name: string, vers: string, pubtime: string, yanked = false) => JSON.stringify({ name, vers, pubtime, yanked });
    expect(await facts("crates.io", "Serde", "1.0.0", () => ({ "/crates/se/rd/serde": `${line("serde", "1.0.0", D, true)}\n${line("serde", "2.0.0", E)}\n` }))).toMatchObject({ publishedAt: D, withdrawn: true, newer: [{ version: "2.0.0", publishedAt: E }] });
    expect(await facts("crates.io", "abc", "1.0.0", () => ({ "/crates/3/a/abc": `${line("abc", "1.0.0", D)}\n` }))).toMatchObject({ publishedAt: D });
    expect(await facts("crates.io", "ab", "1.0.0", () => ({ "/crates/2/ab": `${line("ab", "1.0.0", D)}\n` }))).toMatchObject({ publishedAt: D });
  });
  test("RubyGems: one version per platform, a yanked one is absent", async () => {
    const doc = () => ({ "/api/v1/versions/a.json": [{ number: "1.0", platform: "ruby", created_at: E }, { number: "1.0", platform: "java", created_at: D }, { number: "2.0.pre1", created_at: E }] });
    expect(await facts("RubyGems", "a", "1.0", doc)).toMatchObject({ publishedAt: D, withdrawn: false, newer: [] });
    expect(await facts("RubyGems", "a", "0.9", doc)).toMatchObject({ withdrawn: true });
  });
  test("Packagist: minified document, publication date and not the commit's, abandoned", async () => {
    const list = [{ version: "v2.0.0", time: D, "published-time": F, abandoned: "b/new" }, { version: "v1.0.0", "published-time": E }, { version: "v0.9.0", "published-time": "__unset", abandoned: "__unset" }];
    const doc = () => ({ "/p2/a/b.json": { minified: "composer/2.0", packages: { "a/b": list } } });
    expect(await facts("Packagist", "a/b", "v1.0.0", doc)).toMatchObject({ publishedAt: E, deprecated: "abandoned, replaced by b/new", newer: [{ version: "v2.0.0", publishedAt: F }] });
    expect(await facts("Packagist", "a/b", "v0.9.0", doc)).toMatchObject({ publishedAt: null, deprecated: null });
  });
  test("NuGet: inline and linked pages, unlisted versions, deprecation", async () => {
    const item = (version: string, published: string, more = {}) => ({ catalogEntry: { version, published, listed: true, ...more } });
    const doc = (base: string) => ({
      "/v3/registration5-gz-semver2/a.b/index.json": { items: [{ items: [item("1.0.0", D, { deprecation: { reasons: ["Legacy"] } }), item("1.1.0", "1900-01-01T00:00:00Z", { listed: false })] }, { "@id": `${base}/page2.json` }] },
      "/page2.json": { items: [item("2.0.0", E)] },
    });
    expect(await facts("NuGet", "A.B", "1.0.0", doc)).toMatchObject({ publishedAt: D, deprecated: "Legacy", newer: [{ version: "2.0.0", publishedAt: E }] });
    expect(await facts("NuGet", "A.B", "1.1.0", doc)).toMatchObject({ publishedAt: null, withdrawn: true });
  });
  test("NuGet: a page on another host is not followed", async () => {
    const w = world((_, path) => (path.endsWith("/index.json") ? Response.json({ items: [{ "@id": "http://127.0.0.2:1/x" }] }) : undefined));
    stop = w.stop;
    const p: Lookup = { key: "NuGet|a|1.0.0", ecosystem: "NuGet", name: "a", version: "1.0.0" };
    const { errors, failed } = await registryFacts([p], w.outside.endpoints, new Cache(tempDir()), w.outside.http);
    expect(errors).toEqual([{ scope: "package:NuGet|a|1.0.0", message: "unexpected answer" }]);
    expect([...failed]).toEqual([p.key]);
  });
  test("Pub: discontinued and retracted", async () => {
    const doc = () => ({ "/api/packages/a": { isDiscontinued: true, replacedBy: "b", versions: [{ version: "1.0.0", published: D, retracted: true }] } });
    expect(await facts("Pub", "a", "1.0.0", doc)).toMatchObject({ publishedAt: D, withdrawn: true, deprecated: "discontinued, replaced by b" });
  });
});

test("versions are ordered in every ecosystem", () => {
  for (const list of [
    ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.10.0", "2.0.0"],
    ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1!0.1".replace("1!0", "2")],
    ["v1.0.0-RC1", "v1.0.0", "v1.0.0-p1", "v1.2.0"],
    ["v0.0.0-20200101000000-abcdefabcdef", "v0.0.0-20210101000000-abcdefabcdef", "v0.1.0"],
  ])
    expect(list.toReversed().sort(compareVersions)).toEqual(list);
  expect(compareVersions("1.0", "1.0.0")).toBe(0);
  expect(compareVersions("v1.0.0", "1.0.0+incompatible")).toBe(0);
  expect(["1.0.0", "v2", "1.0.post1", "1.0-p2"].every(isStable)).toBe(true);
  expect(["1.0.0-rc.1", "1.0b2", "1.0.pre1", "dev-main", ""].some(isStable)).toBe(false);
  expect(majorOf("v12.3.4")).toBe(12);
});

test("CVSS 3 base scores match the ones published by NVD", () => {
  for (const [vector, score] of [
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8],
    ["AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10],
    ["AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9],
    ["AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2],
    ["AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3],
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0],
  ] as const)
    expect(cvss3(`CVSS:3.1/${vector}`)).toBe(score);
  for (const bad of ["CVSS:4.0/AV:N/AC:L/AT:N", "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N", "7.5", ""]) expect(cvss3(bad)).toBeUndefined();
});

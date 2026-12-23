import { describe, expect, test } from "bun:test";
import { indexPath } from "../src/gate/crates";
import { versionOf } from "../src/gate/pypi";
import { type World, daysAgo, world } from "./helpers";

const file = (w: World, filename: string, days: number | null, extra: object = {}) => ({
  filename, url: `${w.origin}/packages/${filename}`, hashes: { sha256: "ab" }, "requires-python": ">=3.8", "core-metadata": { sha256: "cd" }, yanked: false,
  ...(days === null ? {} : { "upload-time": daysAgo(days) }), ...extra,
});

function pythonWorld() {
  const w = world();
  const files = [
    file(w, "my_pkg-1.0-py3-none-any.whl", 100),
    file(w, "my_pkg-1.0-cp313-cp313-linux_x86_64.whl", 1), // added yesterday to an old release
    file(w, "my-pkg-1.1.tar.gz", 90, { yanked: "broken" }),
    file(w, "my_pkg-1.2.tar.gz", 80),
    file(w, "my_pkg-1.3.tar.gz", 2),
    file(w, "my_pkg-1.4.tar.gz", null),
    file(w, "my_pkg-1.0-py3.egg", 100),
  ];
  for (const f of files) w.files.set(`/packages/${f.filename}`, new Uint8Array([1, 2, 3]));
  w.files.set("/packages/my_pkg-1.2.tar.gz.metadata", new Uint8Array([4]));
  w.state.respond = (request, path) => {
    if (path !== "/simple/my-pkg/") return undefined;
    expect(request.headers.get("accept")).toContain("simple.v1+json");
    return Response.json({ meta: { "api-version": "1.4" }, name: "my-pkg", files, versions: ["1.0", "1.1", "1.2", "1.3", "1.4"] });
  };
  return w;
}

describe("PyPI", () => {
  test("JSON and HTML pages list the same allowed files, by the age of each file", async () => {
    using w = pythonWorld();
    const json = (await (await w.get("/pypi/simple/My.Pkg/", { headers: { accept: "application/vnd.pypi.simple.v1+json, text/html;q=0.1" } })).json()) as { files: { filename: string; url: string }[]; versions: string[] };
    expect(json.files.map((f) => f.filename)).toEqual(["my_pkg-1.0-py3-none-any.whl", "my_pkg-1.2.tar.gz"]);
    expect(json.files[1]!.url).toBe(`${w.url}/pypi/files/my-pkg/packages/my_pkg-1.2.tar.gz`);
    expect(json.versions).toEqual(["1.0", "1.2"]);
    const html = await w.get("/pypi/simple/my-pkg/", { headers: { accept: "text/html" } });
    expect(html.headers.get("content-type")).toContain("text/html");
    const page = await html.text();
    expect([...page.matchAll(/>([^<]+)<\/a>/g)].map((m) => m[1])).toEqual(json.files.map((f) => f.filename));
    expect(page).toContain("my_pkg-1.2.tar.gz#sha256=ab");
    expect(page).toContain('data-requires-python="&#62;=3.8"');
    expect(w.decisions().map((d) => d.rule).sort()).toEqual(["too-fresh", "unknown-date", "withdrawn"]);
  });

  test("files: allowed ones and their metadata pass, the others are refused by direct URL", async () => {
    using w = pythonWorld();
    const status = async (f: string) => (await w.get(`/pypi/files/my-pkg/packages/${f}`)).status;
    expect(await status("my_pkg-1.2.tar.gz")).toBe(200);
    expect(await status("my_pkg-1.2.tar.gz.metadata")).toBe(200);
    for (const f of ["my_pkg-1.0-cp313-cp313-linux_x86_64.whl", "my-pkg-1.1.tar.gz", "my_pkg-1.3.tar.gz", "my_pkg-1.4.tar.gz", "my_pkg-1.0-py3.egg", "other-1.0.tar.gz"]) expect([f, await status(f)]).toEqual([f, 403]);
  });

  test("malware is found whatever the spelling of the version", async () => {
    using w = pythonWorld();
    w.state.vulns["my-pkg"] = [{ id: "MAL-1", affected: [{ package: { ecosystem: "PyPI", name: "my-pkg" }, versions: ["1.2.0"] }] }];
    const r = await w.get("/pypi/files/my-pkg/packages/my_pkg-1.2.tar.gz");
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("MAL-1");
  });

  test("version read from a file name", () => {
    expect(versionOf("my_pkg-1.0-1-py3-none-any.whl", "my-pkg")).toBe("1.0");
    expect(versionOf("my-pkg-1.0rc1.zip", "my-pkg")).toBe("1.0rc1");
    expect(versionOf("my-pkg-2-1.0.tar.gz", "my-pkg-2")).toBe("1.0");
    for (const odd of ["other-1.0.tar.gz", "my_pkg-latest.tar.gz", "my_pkg-1.0.exe", "my_pkg.whl", "../my_pkg-1.0.zip"]) expect(versionOf(odd, "my-pkg")).toBeNull();
  });
});

describe("crates.io", () => {
  test("index lines filtered, downloads judged, download address on the gate", async () => {
    using w = world({}, { crates: true });
    const line = (vers: string, days: number | null, yanked = false) => JSON.stringify({ name: "abcd", vers, deps: [], cksum: "00", features: {}, yanked, ...(days === null ? {} : { pubtime: daysAgo(days) }) });
    const allowed = line("1.0.0", 100);
    w.state.respond = (_, path) => (path === "/ab/cd/abcd" ? new Response([allowed, line("1.1.0", 50, true), line("1.2.0", 1), line("1.3.0", null)].join("\n")) : undefined);
    w.files.set("/crates/abcd/1.0.0/download", new Uint8Array([1]));
    expect(await (await w.get("/crates/ab/cd/abcd")).text()).toBe(`${allowed}\n`);
    expect(await (await w.get("/crates/config.json")).json()).toEqual({ dl: `${w.url}/crates/dl/{crate}/{version}/download` });
    expect((await w.get("/crates/dl/abcd/1.0.0/download")).status).toBe(200);
    for (const v of ["1.1.0", "1.2.0", "1.3.0", "9.0.0"]) expect((await w.get(`/crates/dl/abcd/${v}/download`)).status).toBe(403);
    expect((await w.get("/crates/zz/zz/abcd")).status).toBe(404);
  });

  test("index paths", () => {
    expect(["a", "ab", "abc", "Serde"].map(indexPath)).toEqual(["1/a", "2/ab", "3/a/abc", "se/rd/serde"]);
  });
});

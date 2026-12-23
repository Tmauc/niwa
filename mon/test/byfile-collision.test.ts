import { expect, test } from "bun:test";
import { daysAgo, world } from "./helpers";

test("npm: colliding canonical filename never lets a later entry override a refusal or serve another version's tarball", async () => {
  using w = world();
  w.add("pkg", { "1.0.0": {}, "1.0.0+b1": {} }, { latest: "1.0.0" });
  w.state.vulns.pkg = [{ id: "MAL-1", affected: [{ package: { ecosystem: "npm", name: "pkg" }, versions: ["1.0.0"] }] }];
  const r = await w.get("/npm/pkg/-/pkg-1.0.0.tgz");
  expect(r.status).toBe(403);
  expect(w.seen.filter((s) => s.path.endsWith(".tgz"))).toEqual([]);
});

test("PyPI: duplicate file.url where the first entry is yanked/fresh stays refused, and filename must match url basename", async () => {
  using w = world();
  const u = `${w.origin}/packages/my_pkg-1.0-py3-none-any.whl`;
  w.files.set("/packages/my_pkg-1.0-py3-none-any.whl", new Uint8Array([9]));
  w.state.respond = (_, path) => {
    if (path !== "/simple/my-pkg/") return undefined;
    return Response.json({
      meta: { "api-version": "1.4" },
      name: "my-pkg",
      files: [
        { filename: "my_pkg-1.0-py3-none-any.whl", url: u, yanked: "malware", "upload-time": daysAgo(1) },
        { filename: "my_pkg-1.0-py3-none-any.whl", url: u, yanked: false, "upload-time": daysAgo(100) },
      ],
    });
  };
  expect((await w.get("/pypi/files/my-pkg/packages/my_pkg-1.0-py3-none-any.whl")).status).toBe(403);

  w.files.set("/packages/my_pkg-2.0-py3-none-any.whl", new Uint8Array([8]));
  w.state.respond = (_, path) => {
    if (path !== "/simple/my-pkg2/") return undefined;
    return Response.json({
      meta: { "api-version": "1.4" },
      name: "my-pkg2",
      files: [
        { filename: "my_pkg2-2.0-py3-none-any.whl", url: `${w.origin}/packages/my_pkg-2.0-py3-none-any.whl`, yanked: false, "upload-time": daysAgo(1) },
        { filename: "my_pkg2-1.0-py3-none-any.whl", url: `${w.origin}/packages/my_pkg-2.0-py3-none-any.whl`, yanked: false, "upload-time": daysAgo(100) },
      ],
    });
  };
  expect((await w.get("/pypi/files/my-pkg2/packages/my_pkg-2.0-py3-none-any.whl")).status).toBe(403);
});

test("crates.io: duplicate index line where the first is yanked stays refused", async () => {
  using w = world({}, { crates: true });
  const l1 = JSON.stringify({ name: "abcd", vers: "1.0.0", deps: [], cksum: "00", features: {}, yanked: true, pubtime: daysAgo(100) });
  const l2 = JSON.stringify({ name: "abcd", vers: "1.0.0", deps: [], cksum: "00", features: {}, yanked: false, pubtime: daysAgo(100) });
  w.state.respond = (_, path) => (path === "/ab/cd/abcd" ? new Response(`${l1}\n${l2}\n`) : undefined);
  w.files.set("/crates/abcd/1.0.0/download", new Uint8Array([1]));
  expect((await w.get("/crates/dl/abcd/1.0.0/download")).status).toBe(403);
});

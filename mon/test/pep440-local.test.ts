import { expect, test } from "bun:test";
import { canonicalVersion } from "../src/gate/pep440";
import { daysAgo, world } from "./helpers";

test("PEP 440 normalizes leading zeros in numeric local version segments", async () => {
  expect(canonicalVersion("1.0+01")).toBe(canonicalVersion("1.0+1"));
  expect(canonicalVersion("1.0+a.01")).toBe(canonicalVersion("1.0+a.1"));

  using w = world();
  w.files.set("/packages/my_pkg-1.0+01-py3-none-any.whl", new Uint8Array([1, 2]));
  w.state.respond = (_, path) => {
    if (path !== "/simple/my-pkg/") return undefined;
    return Response.json({
      meta: { "api-version": "1.4" },
      name: "my-pkg",
      files: [{ filename: "my_pkg-1.0+01-py3-none-any.whl", url: `${w.origin}/packages/my_pkg-1.0+01-py3-none-any.whl`, yanked: false, "upload-time": daysAgo(100) }],
    });
  };
  w.state.vulns["my-pkg"] = [{ id: "MAL-LOCAL", affected: [{ package: { ecosystem: "PyPI", name: "my-pkg" }, versions: ["1.0+1"] }] }];
  const r = await w.get("/pypi/files/my-pkg/packages/my_pkg-1.0%2B01-py3-none-any.whl");
  expect(r.status).toBe(403);
  expect(await r.text()).toContain("MAL-LOCAL");
});

import { expect, test } from "bun:test";
import { type Malware, covers } from "../src/gate/osv";
import { daysAgo, world } from "./helpers";

test("PyPI OSV range is enforced even when a partial versions list is also present", async () => {
  const malware: Malware = {
    id: "MAL-PYPI-RANGE",
    versions: ["1.0"],
    ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "1.0" }, { fixed: "2.0" }] }],
  };
  expect(covers(malware, "PyPI", "1.5")).toBe(true);
  expect(covers(malware, "PyPI", "2.0a1")).toBe(true);
  expect(covers(malware, "PyPI", "0.9")).toBe(false);
  expect(covers(malware, "PyPI", "2.0")).toBe(false);
  expect(covers(malware, "PyPI", "3.0")).toBe(false);

  using w = world();
  w.files.set("/packages/my_pkg-1.5-py3-none-any.whl", new Uint8Array([1, 2]));
  w.state.respond = (_, path) => {
    if (path !== "/simple/my-pkg/") return undefined;
    return Response.json({
      meta: { "api-version": "1.4" },
      name: "my-pkg",
      files: [{ filename: "my_pkg-1.5-py3-none-any.whl", url: `${w.origin}/packages/my_pkg-1.5-py3-none-any.whl`, yanked: false, "upload-time": daysAgo(100) }],
    });
  };
  w.state.vulns["my-pkg"] = [{ id: "MAL-PYPI-RANGE", affected: [{ package: { ecosystem: "PyPI", name: "my-pkg" }, versions: ["1.0"], ranges: malware.ranges }] }];
  const r = await w.get("/pypi/files/my-pkg/packages/my_pkg-1.5-py3-none-any.whl");
  expect(r.status).toBe(403);
  expect(await r.text()).toContain("MAL-PYPI-RANGE");
});

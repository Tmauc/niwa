import { expect, test } from "bun:test";
import { daysAgo, world } from "./helpers";

test("PyPI PEP 658 .metadata suffix is inserted into the URL pathname before any query string", async () => {
  using w = world();
  w.files.set("/packages/my_pkg-1.0-py3-none-any.whl.metadata", new Uint8Array([1, 2]));
  w.state.respond = (_, path) => {
    if (path !== "/simple/my-pkg/") return undefined;
    return Response.json({
      meta: { "api-version": "1.4" },
      name: "my-pkg",
      files: [{ filename: "my_pkg-1.0-py3-none-any.whl", url: `${w.origin}/packages/my_pkg-1.0-py3-none-any.whl?sig=abc`, yanked: false, "upload-time": daysAgo(100) }],
    });
  };
  const r = await w.get("/pypi/files/my-pkg/packages/my_pkg-1.0-py3-none-any.whl.metadata");
  expect(r.status).toBe(200);
});

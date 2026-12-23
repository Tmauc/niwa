import { expect, test } from "bun:test";
import { join } from "node:path";
import { world } from "./helpers";

test("missing authorizationFile fails closed with 403 without leaking its path", async () => {
  using w = world();
  const secretPath = join(w.dir, "missing-secret-token");
  w.setPolicy({ private: [{ ecosystem: "npm", name: "@acme/*", upstream: w.origin, authorizationFile: secretPath }] });
  const r = await w.get("/npm/@acme/app");
  expect(r.status).toBe(403);
  const body = await r.text();
  expect(body).toContain("bad-policy");
  expect(body).not.toContain(secretPath);
});

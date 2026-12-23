import { expect, test } from "bun:test";
import { world } from "./helpers";

test("in-memory gate cache is not reused when the system clock moves back", async () => {
  using w = world();
  let t = Date.now();
  w.state.now = () => t;
  w.add("pkg", { "1.0.0": {} }, { latest: "1.0.0" });
  expect((await w.get("/npm/pkg")).status).toBe(200);
  expect(w.seen).toHaveLength(1);

  w.state.vulns.pkg = [{ id: "MAL-NEW", affected: [{ package: { ecosystem: "npm", name: "pkg" }, versions: ["1.0.0"] }] }];
  t -= 3_600_000;
  expect((await w.get("/npm/pkg")).status).toBe(403);
  expect(w.seen).toHaveLength(2);
});

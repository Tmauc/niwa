import { expect, test } from "bun:test";
import { type Malware, covers } from "../src/gate/osv";
import { world } from "./helpers";

test("npm and crates.io versions equal under SemVer (build metadata, v/= prefix) match OSV malware versions", async () => {
  const npmMal = { id: "MAL-1", versions: ["1.0.0"], ranges: [] };
  expect(covers(npmMal, "npm", "1.0.0+evil")).toBe(true);
  expect(covers(npmMal, "npm", "v1.0.0")).toBe(true);
  expect(covers(npmMal, "npm", "=1.0.0")).toBe(true);
  expect(covers(npmMal, "crates.io", "1.0.0+meta")).toBe(true);
  expect(covers(npmMal, "npm", "1.0.1")).toBe(false);

  using w = world();
  w.add("left", { "1.0.0": {}, "v1.0.0": {}, "1.0.0+evil": {} }, { latest: "1.0.0" });
  w.state.vulns.left = [{ id: "MAL-1", affected: [{ package: { ecosystem: "npm", name: "left" }, versions: ["1.0.0"] }] }];
  const r = await w.get("/npm/left");
  expect(r.status).toBe(403);
});

test("same-bound events process fixed/last_affected before introduced (fail-closed)", () => {
  const reintro: Malware = {
    id: "MAL-2",
    versions: [],
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { introduced: "1.0.0" }, { fixed: "1.0.0" }] }],
  };
  expect(covers(reintro, "npm", "1.0.0")).toBe(true);
});

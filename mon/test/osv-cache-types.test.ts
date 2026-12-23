import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { world } from "./helpers";

test("corrupted OSV cache with string timestamp or non-string versions is rejected", async () => {
  using w = world();
  w.add("pkg", { "1.0.0": {} }, { latest: "1.0.0" });
  expect((await w.get("/npm/pkg")).status).toBe(200);
  const cacheFile = join(w.dir, "osv", "npm", `${createHash("sha256").update("pkg").digest("hex")}.json`);
  w.state.osvDown = true;

  for (const [i, bad] of [
    { ecosystem: "npm", name: "pkg", at: String(Date.now()), malware: [] },
    { ecosystem: "npm", name: "pkg", at: Date.now(), malware: [{ id: "MAL-1", versions: [123], ranges: [] }] },
    { ecosystem: "npm", name: "pkg", at: Date.now(), malware: [{ id: "MAL-1", versions: [], ranges: [{ type: 123, events: [] }] }] },
  ].entries()) {
    writeFileSync(cacheFile, JSON.stringify(bad));
    w.setPolicy({ minReleaseAgeDays: 8 + i });
    expect((await w.get("/npm/pkg")).status).toBe(403);
  }
});

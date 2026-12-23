import { expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyLog } from "../src/log";
import { tempDir } from "./helpers";

test("verifyLog reports JSON primitives as problems instead of throwing TypeError", () => {
  for (const line of ["null", "123", '"text"', "[]", "true"]) {
    const dir = tempDir();
    writeFileSync(join(dir, "decisions.jsonl"), `${line}\n`);
    const result = verifyLog(dir);
    expect(result.ok).toBe(false);
    expect(result.problems.length).toBeGreaterThan(0);
  }
});

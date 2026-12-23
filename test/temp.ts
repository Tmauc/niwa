import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const made: string[] = [];

/** A folder of a test, removed when the whole run ends (test/cleanup.ts): one run makes thousands of them. */
export function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  made.push(dir);
  return dir;
}

export function removeTempDirs(): void {
  for (const dir of made.splice(0)) {
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // A test closed a folder inside (mode 000). What still resists stays: a leftover never fails a run.
      if (process.platform !== "win32") spawnSync("chmod", ["-R", "u+rwX", dir]);
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* left there */ }
    }
  }
}

// A script run without `bun test` (mon/test/real.ts, niwa/test/scale.ts) has no afterAll; `bun test` never fires "exit".
process.on("exit", removeTempDirs);

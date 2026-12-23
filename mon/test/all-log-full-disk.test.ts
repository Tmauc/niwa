// A disk that fills in the middle of a line, for real: a small memory file system.
import { expect, test } from "bun:test";
import { join } from "node:path";

const script = `
import { appendFileSync, rmSync, statSync, truncateSync } from "node:fs";
import { openLog, verifyLog } from ${JSON.stringify(join(import.meta.dir, "..", "src", "log.ts"))};
const log = openLog("/mnt/mon"), line = { action: "observe", ecosystem: "agent", name: "x", versions: [], rule: "r", detail: "d".repeat(1500) };
log(line);
try { for (;;) appendFileSync("/mnt/fill", Buffer.alloc(4096)); } catch {}
truncateSync("/mnt/fill", statSync("/mnt/fill").size - 8192);
let failed = 0;
for (let i = 0; i < 20; i++) try { log(line); } catch { failed++; }
rmSync("/mnt/fill");
log(line);
console.log(JSON.stringify({ failed: failed > 0, problems: verifyLog("/mnt/mon").problems }));
`;

test.skipIf(process.platform !== "linux" || !Bun.which("bwrap"))("the log goes on once the disk has room again, its chain intact", () => {
  const run = Bun.spawnSync(["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--size", "400000", "--tmpfs", "/mnt", process.execPath, "-e", script]);
  expect(run.stderr.toString()).toBe("");
  expect(JSON.parse(run.stdout.toString())).toEqual({ failed: true, problems: [] });
}, 20_000);

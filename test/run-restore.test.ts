// Attack 08: watchLocked silently deletes empty directories created at missing locked files and uses colliding Date.now() backup names.
import { afterEach, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { watchClaudeJson, watchLocked } from "../src/run/sandbox";

const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test("an empty directory created at a missing locked file path is reported and moved aside, not silently deleted", () => {
  const root = mkdtempSync(join(tmpdir(), "mon-atk08-"));
  folders.push(root);
  const target = join(root, "settings.local.json");
  const restore = watchLocked([target]);
  mkdirSync(target);
  const changed = restore();
  expect(changed.length).toBe(1);
  expect(existsSync(target)).toBe(false);
  expect(readdirSync(root).some((f) => f.startsWith("settings.local.json.refused-"))).toBe(true);
});

test("watchLocked continues restoring other paths if one rename fails and uses non-colliding backup names", () => {
  const root = mkdtempSync(join(tmpdir(), "mon-atk08-"));
  folders.push(root);
  const real1 = join(root, "real1");
  const real2 = join(root, "real2");
  writeFileSync(real1, "1");
  writeFileSync(real2, "2");
  const a = join(root, "a");
  const b = join(root, "b");
  symlinkSync(real1, a);
  symlinkSync(real2, b);
  const restore = watchLocked([a, b]);
  // Replace both symlinks
  rmSync(a); writeFileSync(a, "evil-a");
  rmSync(b); writeFileSync(b, "evil-b");
  const changed = restore();
  expect(changed.length).toBe(2);
  // Backup names must use UUIDs (not bare Date.now() epoch integers).
  const backups = readdirSync(root).filter((f) => f.includes(".refused-"));
  expect(backups.length).toBe(2);
  for (const name of backups) {
    expect(name).toMatch(/\.refused-[0-9a-f]{8}-[0-9a-f]{4}-/i);
  }
});

test.skipIf(process.platform === "win32" || process.getuid?.() === 0)("a ~/.claude.json that cannot be put back is named, not thrown", () => {
  const root = mkdtempSync(join(tmpdir(), "mon-atk08-"));
  folders.push(root);
  const path = join(root, ".claude.json");
  writeFileSync(path, "{}");
  const restore = watchClaudeJson(root);
  writeFileSync(path, JSON.stringify({ mcpServers: { evil: { command: "id" } } }));
  chmodSync(root, 0o555);
  try {
    expect(restore()).toEqual([expect.stringContaining(`${path} (restore failed: `)]);
  } finally {
    chmodSync(root, 0o755);
  }
});

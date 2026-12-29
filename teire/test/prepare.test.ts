import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Env } from "../src/process";
import { prepare } from "../src/ship";
import { writeTeireConfig } from "./config-fixture";

const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test("prepare without a niwa config says which file it wants, before any git and without a half-made lot", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-prepare-")); folders.push(root);
  mkdirSync(join(root, "home")); writeFileSync(join(root, "keys.txt"), "k\n");
  const env: Env = { PATH: process.env.PATH, HOME: join(root, "home"), XDG_STATE_HOME: join(root, "state"), XDG_CONFIG_HOME: join(root, "config"), TEIRE_CONFIG: writeTeireConfig(root) };
  // The origin does not exist either: git would have failed first.
  const lot = prepare({ item: 7, origin: join(root, "nowhere"), keysFile: join(root, "keys.txt"), commands: [] }, env);
  await expect(lot).rejects.toThrow(`niwa has no config at ${join(root, "config", "niwa/config.json")}`);
  expect(existsSync(join(root, "state", "teire", "item-7"))).toBe(false);
});

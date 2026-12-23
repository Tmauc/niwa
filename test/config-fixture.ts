import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { findOnPath } from "../src/config";

export const TEST_NIWA = process.env.TEIRE_TEST_NIWA || findOnPath("niwa") || "";
export const HAS_NIWA = Boolean(TEST_NIWA && existsSync(TEST_NIWA));
export const TEST_OWNER = "octocat";
export const TEST_OWNER_LOWER = "octocat";

/** Writes a temporary caller config for teire inside `dir` and returns its path. */
export function writeTeireConfig(dir: string, overrides: Record<string, unknown> = {}, name = "teire.json"): string {
  const file = join(dir, name);
  const config: Record<string, unknown> = { owner: TEST_OWNER, ...(TEST_NIWA ? { niwa: TEST_NIWA } : {}), ...overrides };
  writeFileSync(file, JSON.stringify(config));
  return file;
}

/** Builds a synthetic token-shaped string at runtime so no literal token appears in source. */
export function fakeGithubToken(suffix = "x".repeat(36)): string {
  return ["gh", "p_"].join("") + suffix;
}

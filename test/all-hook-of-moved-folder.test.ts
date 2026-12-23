// mon's folder moved, or Bun updated, since mon install --agents: the old hook refuses every call of Claude Code.
import { expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { agentConfigs, installAgents, uninstallAgents } from "../src/guard/install";
import { tempDir } from "./helpers";

function installedElsewhere() {
  const HOME = tempDir();
  const env = { HOME, XDG_STATE_HOME: join(HOME, "state") };
  const old = "/somewhere/it's old/mon";
  const files = agentConfigs(process.platform, process.execPath, old, env).map((s) => s.path);
  for (const file of files) { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, '{"theme":"dark"}'); }
  expect(installAgents(false, env, old)).toBe(0);
  // Edited since, as agents do: the backup alone no longer says what to put back.
  for (const file of files) writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, "utf8")), theme: "light" }));
  return { env, files };
}

test("mon uninstall from the new folder removes the hook of the old one", () => {
  const { env, files } = installedElsewhere();
  expect(uninstallAgents(false, env, "/new/mon")).toBe(0);
  for (const file of files) expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ theme: "light" });
});

test("mon install --agents from the new folder replaces the hook, never adds a second one", () => {
  const { env, files } = installedElsewhere();
  expect(installAgents(false, env, "/new/mon")).toBe(0);
  for (const file of files) {
    expect(readFileSync(file, "utf8")).not.toContain("somewhere");
    expect(readFileSync(file, "utf8")).toContain("/new/mon/src/index.ts");
  }
});

// mon's folder moved, or Bun updated, since mon install --agents: the old hook refuses every call of Claude Code.
import { expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { agentConfigs, installAgents, uninstallAgents } from "../src/guard/install";
import { tempDir } from "./helpers";

const oldRoot = process.platform === "win32" ? "C:\\somewhere\\it's old\\mon" : "/somewhere/it's old/mon";
const newRoot = process.platform === "win32" ? "D:\\new\\mon" : "/new/mon";

function installedElsewhere() {
  const HOME = tempDir();
  const env = { HOME, XDG_STATE_HOME: join(HOME, "state") };
  const files = agentConfigs(process.platform, process.execPath, oldRoot, env).map((s) => s.path);
  for (const file of files) { mkdirSync(dirname(file), { recursive: true }); writeFileSync(file, '{"theme":"dark"}'); }
  expect(installAgents(false, env, oldRoot)).toBe(0);
  // Edited since, as agents do: the backup alone no longer says what to put back.
  for (const file of files) writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, "utf8")), theme: "light" }));
  return { env, files };
}

test("mon uninstall from the new folder removes the hook of the old one", () => {
  const { env, files } = installedElsewhere();
  expect(uninstallAgents(false, env, newRoot)).toBe(0);
  for (const file of files) expect(JSON.parse(readFileSync(file, "utf8"))).toEqual({ theme: "light" });
});

test("mon install --agents from the new folder replaces the hook, never adds a second one", () => {
  const { env, files } = installedElsewhere();
  expect(installAgents(false, env, newRoot)).toBe(0);
  const expectedEntry = join(newRoot, "src", "index.ts");
  for (const file of files) {
    const raw = readFileSync(file, "utf8");
    expect(raw).not.toContain("somewhere");
    const parsed = JSON.parse(raw) as Record<string, { PreToolUse: { hooks: { command: string; args?: string[] }[] }[] }>;
    const handler = (parsed.hooks ?? parsed["mon-agent-guard"])!.PreToolUse[0]!.hooks[0]!;
    expect(handler.args ?? handler.command).toContain(expectedEntry);
  }
});

test("agentConfigs normalizes Windows paths and recognizes moved Windows hooks with spaces and apostrophes", () => {
  const env = { USERPROFILE: "C:\\Users\\me" };
  const oldSpecs = agentConfigs("win32", "C:\\bun\\bun.exe", "C:/somewhere/it's old/mon", env);
  const newSpecs = agentConfigs("win32", "C:\\bun\\bun.exe", "D:/new/mon", env);
  for (let i = 0; i < oldSpecs.length; i++) {
    const installed = oldSpecs[i]!.merge({ theme: "dark" });
    const replaced = newSpecs[i]!.merge(installed);
    const raw = JSON.stringify(replaced);
    expect(raw).not.toContain("somewhere");
    expect(JSON.parse(raw)).toEqual(newSpecs[i]!.merge({ theme: "dark" }));
    const handler = newSpecs[i]!.find(replaced)!;
    const ref = (handler.args ?? handler.command) as string | string[];
    expect(ref).toContain("D:\\new\\mon\\src\\index.ts");
    expect(ref).toContain("--cwd=D:\\new\\mon");
  }
});

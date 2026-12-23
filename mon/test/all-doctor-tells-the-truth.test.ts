// mon doctor must fail when the agents' hook does, and say when the guard blocks nothing.
import { expect, test } from "bun:test";
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { agentConfigs, installAgents, probeAgentHooks } from "../src/guard/install";
import { childEnv, tempDir } from "./helpers";

const root = join(import.meta.dir, "..");
function installed(policy?: string) {
  const HOME = tempDir();
  const env = childEnv({ HOME, PATH: "/usr/bin:/bin" });
  if (policy) { mkdirSync(join(HOME, ".config/mon"), { recursive: true }); writeFileSync(join(HOME, ".config/mon/policy.json"), policy); }
  expect(installAgents(false, env, root)).toBe(0);
  return { HOME, env, specs: agentConfigs(process.platform, process.execPath, root, env) };
}
const doctor = (env: Record<string, string>) => { const { ok, lines, mode } = probeAgentHooks(env, root); return { ok, text: [...lines, mode].join("\n") }; };

test("the mode is said: observe blocks nothing, enforce does", () => {
  const observe = doctor(installed().env);
  expect(observe.ok).toBe(true);
  expect(observe.text).toContain("NONE is blocked");
  const enforce = doctor(installed('{"guard":{"mode":"enforce"}}').env);
  expect(enforce.ok).toBe(true);
  expect(enforce.text).toContain("guard mode: enforce");
});

test.skipIf(process.platform === "win32")("a Bun that is gone since the install is a problem, for each agent", () => {
  const { HOME, env, specs } = installed();
  const bun = join(HOME, "bun-old");
  for (const spec of agentConfigs(process.platform, bun, root, env)) writeFileSync(spec.path, JSON.stringify(spec.merge({})));
  copyFileSync(process.execPath, bun);
  expect(doctor(env).ok).toBe(true);
  rmSync(bun);
  const r = doctor(env);
  expect(r.ok).toBe(false);
  for (const { agent } of specs) expect(r.text).toContain(`✗ hook ${agent}`);
  expect(r.text).toContain("Run mon install --agents");
});

test("a hook gone from the settings since the install is a problem; never installed is not", () => {
  const { env, specs } = installed();
  writeFileSync(specs[0]!.path, "{}");
  const r = doctor(env);
  expect(r.ok).toBe(false);
  expect(r.text).toContain("✗ hook claude: gone from");
  const clean = tempDir();
  mkdirSync(dirname(join(clean, ".claude/x")), { recursive: true });
  expect(doctor({ HOME: clean, PATH: "/usr/bin:/bin" }).ok).toBe(true);
});

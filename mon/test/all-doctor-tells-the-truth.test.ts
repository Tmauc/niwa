// mon doctor must fail when the agents' hook does, and say when the guard blocks nothing.
import { expect, test } from "bun:test";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { agentConfigs, installAgents, probeAgentHooks } from "../src/guard/install";
import { bypasses } from "../src/doctor";
import { normalizeEvent } from "../src/guard/events";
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

test("nothing is green that guards nothing: a narrow matcher, unreadable settings, a broken policy, no hook at all", () => {
  const narrow = installed(), file = narrow.specs[0]!.path;
  const settings = JSON.parse(readFileSync(file, "utf8")) as { hooks: { PreToolUse: { matcher?: string }[] } };
  settings.hooks.PreToolUse[0]!.matcher = "Read";
  writeFileSync(file, JSON.stringify(settings));
  expect(doctor(narrow.env)).toMatchObject({ ok: false, text: expect.stringContaining("✗ hook claude: in") });
  writeFileSync(file, "{CORRUPTED");
  expect(doctor(narrow.env)).toMatchObject({ ok: false, text: expect.stringMatching(/✗ hook claude: .* is not readable/) });

  const broken = installed();
  mkdirSync(join(broken.HOME, ".config/mon"), { recursive: true });
  writeFileSync(join(broken.HOME, ".config/mon/policy.json"), "{");
  expect(doctor(broken.env).ok).toBe(false);

  const none = doctor(childEnv({ HOME: tempDir(), PATH: "/usr/bin:/bin" }));
  expect(none.text).not.toContain("✓ hook");
  expect(none.text).toContain("- hook claude: works, but is not registered");
});

test("a command whose arguments cannot be read is an error, not a call without a command", () => {
  const event = (args: unknown[]) => normalizeEvent("claude", { hook_event_name: "PreToolUse", tool_name: "mcp__x__exec", cwd: "/tmp", tool_input: { command: "rm", args } });
  expect(event(["-rf", 123])).toEqual({ error: "invalid command arguments" });
  expect(event(["-rf", "/x"])).toMatchObject({ command: "'rm' '-rf' '/x'" });
});

test("doctor --repo sees the direct addresses of Yarn 2 and later, and of pnpm", () => {
  const found = (file: string, text: string) => bypasses({ [file]: text }, "http://127.0.0.1:4874").map((b) => b.what).join();
  expect(found("yarn.lock", '  resolution: "foo@https://evil.example/foo.tgz"')).toContain("evil.example");
  expect(found("yarn.lock", '  resolution: "foo@npm:1.0.0::__archiveUrl=https%3A%2F%2Fevil.example%2Ffoo.tgz"')).toContain("evil.example");
  expect(found("yarn.lock", '  resolution: "foo@npm:1.0.0::__archiveUrl=https%3A%zz"')).toContain("1 package file");
  expect(found("yarn.lock", '  resolution: "@acme/foo@npm:1.0.0"')).toBe("");
  expect(found("pnpm-lock.yaml", '    resolution: {url: "https://evil.example/foo.tgz"}')).toContain("evil.example");
});

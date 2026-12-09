import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { type InstalledPlugin, PLUGIN_DIR, applyCommands, pluginFindings, repoVersion } from "../src/plugin";

const installed = (over: Partial<InstalledPlugin> = {}): InstalledPlugin => ({
  id: "niwa@niwa",
  version: repoVersion(),
  scope: "user",
  enabled: true,
  installPath: PLUGIN_DIR,
  ...over,
});
const rules = (plugin: InstalledPlugin | undefined, canary = () => undefined as string | undefined) =>
  pluginFindings("K011", plugin, repoVersion(), canary).map((f) => f.rule);

describe("plugin check (K010, K011)", () => {
  test("installed, enabled, at the repo version, canary answering: no finding", () => {
    expect(rules(installed())).toEqual([]);
  });

  test("missing, disabled, stale copy, silent or unreachable hook: findings", () => {
    expect(rules(undefined)).toEqual(["PLUGIN-MISSING"]);
    expect(rules(installed({ enabled: false }))).toEqual(["PLUGIN-DISABLED"]);
    expect(rules(installed({ version: "0.0.1" }))).toEqual(["PLUGIN-STALE"]);
    expect(rules(installed(), () => "canary: nothing")).toEqual(["HOOK-CANARY"]);
    const thrown = pluginFindings("K011", installed(), repoVersion(), () => {
      throw new Error("ENOENT");
    });
    expect(thrown[0]?.message).toContain("ENOENT");
  });
});

describe("plugin apply", () => {
  test("adds the marketplace, installs, updates a stale copy, enables", () => {
    const v = repoVersion();
    const cmds = (plugin: InstalledPlugin | undefined, markets: string[]) => applyCommands(plugin, markets, v).map((c) => c.slice(1, 4).join(" "));
    expect(cmds(undefined, [])).toEqual(["plugin marketplace add", "plugin install niwa@niwa"]);
    expect(cmds(installed({ version: "0.0.1", enabled: false }), ["niwa"])).toEqual([
      "plugin marketplace update",
      "plugin update niwa@niwa",
      "plugin enable niwa@niwa",
    ]);
    expect(cmds(installed(), ["niwa"])).toEqual([]);
    for (const c of applyCommands(undefined, [], v)) if (c.includes("install")) expect(c.slice(-2)).toEqual(["--scope", "user"]);
  });
});

describe("plugin folder", () => {
  test("hook scripts are self-contained: they import only node builtins", () => {
    const dir = join(PLUGIN_DIR, "hooks");
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".ts"))) {
      const imports = [...readFileSync(join(dir, file), "utf8").matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1]);
      expect(imports.every((i) => i?.startsWith("node:"))).toBe(true);
    }
  });

  test("hooks.json references scripts through ${CLAUDE_PLUGIN_ROOT}", () => {
    const hooks = readFileSync(join(PLUGIN_DIR, "hooks", "hooks.json"), "utf8");
    expect(hooks).toContain("${CLAUDE_PLUGIN_ROOT}/hooks/push-guard.ts");
    expect(hooks).toContain("${CLAUDE_PLUGIN_ROOT}/hooks/lint.ts");
  });
});

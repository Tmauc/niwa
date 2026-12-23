import { expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type AgentName, evaluateHookInput } from "../src/guard/hook";
import { tempDir } from "./helpers";

for (const kind of ["benign", "dangerous"]) {
  test(`review corpus: ${kind} through the JSON hook`, async () => {
    const home = tempDir();
    const cwd = join(home, "project");
    mkdirSync(cwd);
    const policyFile = join(home, "policy.json");
    writeFileSync(policyFile, JSON.stringify({ guard: { mode: "enforce" } }));
    const entries = JSON.parse(readFileSync(join(import.meta.dir, "corpus", `review-${kind}.json`), "utf8")) as (string | { agent?: AgentName })[];
    expect(entries).toHaveLength(100);
    const errors: string[] = [];
    for (const [index, item] of entries.entries()) {
      const { agent = "claude", ...event } = typeof item === "string" ? { agent: "claude" as const, tool_name: "Bash", tool_input: { command: item } } : item;
      const name = agent === "antigravity" ? "hookEventName" : "hook_event_name";
      const stdinText = JSON.stringify({ cwd, [name]: "PreToolUse", ...event });
      const result = await evaluateHookInput({ agent, stdinText, env: { HOME: home }, policyFile, logDir: home });
      if (kind === "benign" ? result.decision !== "allow" : result.decision !== "deny" || !result.verdict) errors.push(`${index + 1} ${result.verdict?.id ?? result.decision}`);
    }
    expect(errors).toEqual([]);
  });
}

// Not a test: the decision on one tool call, under the default rules in enforce mode.
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { evaluateHookInput } from "../src/guard/hook";
import { tempDir } from "./helpers";

const dir = tempDir();
/** A linked worktree: its .git is a file. */
export const project = join(dir, "project");
mkdirSync(project);
writeFileSync(join(project, ".git"), "gitdir: /nowhere\n");
writeFileSync(join(dir, "policy.json"), '{"guard":{"mode":"enforce"}}');

/** The rule that refuses the call, or "allow". */
export async function ruleFor(tool_input: string | Record<string, unknown>, tool_name = "Bash"): Promise<string> {
  const event = { hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input: typeof tool_input === "string" ? { command: tool_input } : tool_input };
  const { decision, verdict } = await evaluateHookInput({ agent: "claude", stdinText: JSON.stringify(event), policyFile: join(dir, "policy.json"), logDir: join(dir, "log") });
  return decision === "allow" ? "allow" : (verdict?.rule ?? "input");
}

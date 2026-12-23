// Not a test: replays through the guard, without running any, the tool calls Claude Code really made on this machine.
// An invented corpus misses the false alarms of real work. Usage: bun test/replay.ts [how many refusals to show per rule]
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { evaluateHookInput } from "../src/guard/hook";
import { redactSecrets } from "../src/log";

const show = Number(process.argv[2] ?? 5);
const dir = mkdtempSync(join(tmpdir(), "mon-replay-"));
writeFileSync(join(dir, "policy.json"), '{"guard":{"mode":"enforce"}}');
const seen = new Set<string>(), refused: Record<string, string[]> = {};
for await (const file of new Bun.Glob("**/*.jsonl").scan({ cwd: join(homedir(), ".claude", "projects"), absolute: true })) {
  for (const line of (await Bun.file(file).text()).split("\n")) {
    if (!line.includes('"tool_use"')) continue;
    let entry: { cwd?: string; message?: { content?: unknown } };
    try { entry = JSON.parse(line); } catch { continue; }
    if (!Array.isArray(entry.message?.content)) continue;
    for (const call of entry.message.content as { type?: string; name?: string; input?: Record<string, unknown> }[]) {
      if (call?.type !== "tool_use") continue;
      const stdinText = JSON.stringify({ hook_event_name: "PreToolUse", cwd: entry.cwd ?? dir, tool_name: call.name, tool_input: call.input });
      if (seen.has(stdinText)) continue;
      seen.add(stdinText);
      const { decision, reason, verdict } = await evaluateHookInput({ agent: "claude", stdinText, policyFile: join(dir, "policy.json"), logDir: dir });
      if (decision === "deny") (refused[verdict?.rule ?? "input"] ??= []).push(`${redactSecrets(reason ?? "").slice(0, 110)} <= ${redactSecrets(String(call.input?.command ?? call.input?.file_path ?? call.name)).replace(/\s+/g, " ").slice(0, 120)}`);
    }
  }
}
rmSync(dir, { recursive: true, force: true });
const total = Object.values(refused).flat().length;
console.log(`${seen.size} calls, ${total} refused (${((100 * total) / Math.max(1, seen.size)).toFixed(1)} %)`);
for (const [rule, list] of Object.entries(refused)) console.log([`${rule}: ${list.length}`, ...list.slice(0, show).map((l) => `  ${l}`)].join("\n"));

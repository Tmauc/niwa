import { Database } from "bun:sqlite";
import { expect, test } from "bun:test";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { verifyLog } from "../src/log";
import { tempDir } from "./helpers";

const root = join(import.meta.dir, "..");

function runtime() {
  const HOME = tempDir();
  const env = { HOME, XDG_CONFIG_HOME: join(HOME, "config"), XDG_STATE_HOME: join(HOME, "state"), PATH: "/usr/bin:/bin" };
  const log = join(env.XDG_STATE_HOME, "mon");
  const config = join(env.XDG_CONFIG_HOME, "mon");
  mkdirSync(config, { recursive: true });
  const mode = (mode: string) => writeFileSync(join(config, "policy.json"), JSON.stringify({ guard: { mode, maxInputBytes: 4096 } }));
  const dangerous = JSON.stringify({ hookEventName: "PreToolUse", toolCall: { name: "run_command", args: { CommandLine: "git stash clear" } }, cwd: HOME });
  const invoke = async (input: string | null = dangerous) => {
    const proc = Bun.spawn([process.execPath, "--no-env-file", join(root, "src/index.ts"), "hook", "antigravity"], {
      cwd: root, env, stdin: "pipe", stdout: "pipe", stderr: "pipe", timeout: 4000,
    });
    const output = new Response(proc.stdout).text();
    if (input === null) proc.stdin.write("{");
    else { proc.stdin.write(input); proc.stdin.end(); }
    const code = await proc.exited;
    expect(code).toBe(0);
    return JSON.parse(await output).decision;
  };
  mode("enforce");
  return { log, mode, invoke };
}

test("stalled stdin gets an explicit response within the host deadline", async () => {
  const { mode, invoke } = runtime();
  expect(await invoke(null)).toBe("deny");
  mode("observe");
  expect(await invoke(null)).toBe("allow");
}, 10000);

test("policy changes apply on the next invocation even with an unwritable log", async () => {
  const { log, mode, invoke } = runtime();
  mkdirSync(log, { recursive: true });
  mkdirSync(join(log, "decisions.jsonl"));
  for (const [value, expected] of [["observe", "allow"], ["enforce", "deny"]] as const) {
    mode(value);
    for (const input of ["{", "x".repeat(16384), undefined]) expect(await invoke(input)).toBe(expected);
  }
});

test("an external SQLite writer cannot hold the hook until the agent times out", async () => {
  const { log, mode, invoke } = runtime();
  mkdirSync(log, { recursive: true });
  const lock = new Database(join(log, "decisions.lock"), { create: true });
  try {
    lock.run("BEGIN IMMEDIATE");
    expect(await invoke()).toBe("deny");
    mode("observe");
    expect(await invoke()).toBe("allow");
  } finally { lock.close(); }
}, 10000);

test("50 simultaneous hook requests keep their decisions and one valid log chain", async () => {
  const { log, invoke } = runtime();
  const results = await Promise.all(Array.from({ length: 50 }, () => invoke()));
  expect(results.every((r) => r === "deny")).toBe(true);
  expect(readFileSync(join(log, "decisions.jsonl"), "utf8").trim().split("\n")).toHaveLength(50);
  expect(verifyLog(log).ok).toBe(true);
}, 15000);

test("PowerShell invocation operator always advances and respects policy", async () => {
  const { mode, invoke } = runtime();
  const input = JSON.stringify({ hookEventName: "PreToolUse", toolCall: { name: "powershell", args: { command: "& git stash clear" } }, cwd: root });
  expect(await invoke(input)).toBe("deny");
  mode("observe");
  expect(await invoke(input)).toBe("allow");
}, 10000);

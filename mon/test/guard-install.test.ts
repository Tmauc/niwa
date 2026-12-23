import { expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { agentConfigs, commandInvocation, installAgents, uninstallAgents } from "../src/guard/install";
import { childEnv, tempDir } from "./helpers";

const root = join(import.meta.dir, "..");
const read = (file: string) => readFileSync(file, "utf8");
function fixture() {
  const HOME = tempDir();
  const env = childEnv({ HOME, XDG_CONFIG_HOME: join(HOME, "config"), XDG_STATE_HOME: join(HOME, "state"), PATH: "/usr/bin:/bin" });
  const specs = agentConfigs(process.platform, process.execPath, root, env);
  for (const spec of specs) mkdirSync(dirname(spec.path), { recursive: true });
  const claude = specs[0]!.path;
  return { HOME, env, specs, claude };
}

test("actual installed commands start Bun in mon from an untrusted repository", () => {
  const { HOME, env, specs } = fixture();
  const repo = join(HOME, "untrusted repo");
  mkdirSync(repo);
  mkdirSync(join(env.XDG_CONFIG_HOME, "mon"), { recursive: true });
  writeFileSync(join(env.XDG_CONFIG_HOME, "mon/policy.json"), '{"guard":{"mode":"enforce"}}');
  writeFileSync(join(repo, "policy.json"), '{"guard":{"mode":"observe"}}');
  writeFileSync(join(repo, ".env"), "XDG_CONFIG_HOME=./other\n");
  writeFileSync(join(repo, "bunfig.toml"), 'preload = ["./unexpected.ts"]');
  writeFileSync(join(repo, "unexpected.ts"), 'throw new Error("untrusted preload")');
  writeFileSync(join(repo, "tsconfig.json"), '{"compilerOptions":{"paths":{"*":["./unexpected.ts"]}}}');
  expect(installAgents(false, env, root)).toBe(0);
  for (const spec of specs) {
    const json = JSON.parse(read(spec.path));
    const handler = (json.hooks ?? json["mon-agent-guard"]).PreToolUse[0].hooks[0];
    const inv = commandInvocation(handler, process.platform, env.ComSpec);
    const event = spec.agent === "antigravity"
      ? { hookEventName: "PreToolUse", toolCall: { name: "view_file", args: { AbsolutePath: ".env.local" } } }
      : { hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: ".env.local" } };
    const proc = spawnSync(inv.argv[0]!, inv.argv.slice(1), {
      cwd: repo,
      env,
      input: Buffer.from(JSON.stringify({ cwd: repo, ...event })),
      timeout: 5000,
      windowsVerbatimArguments: inv.windowsVerbatimArguments,
    });
    expect(proc.error).toBeUndefined();
    expect(proc.status).toBe(0);
    const out = JSON.parse(proc.stdout.toString());
    expect(out.decision ?? out.hookSpecificOutput?.permissionDecision).toBe("deny");
    expect(out.reason ?? out.hookSpecificOutput?.permissionDecisionReason).toContain("mon:secrets");
    expect(handler.args ?? handler.command).toContain(`--cwd=${root}`);
  }
});

test("commandInvocation formats direct args, POSIX sh, and Windows cmd.exe invocations", () => {
  expect(commandInvocation({ command: "/opt/bun", args: ["--no-env-file", "x"] }, "linux")).toEqual({
    argv: ["/opt/bun", "--no-env-file", "x"],
  });
  expect(commandInvocation({ command: "'bun' 'hook' 'codex'" }, "darwin")).toEqual({
    argv: ["/bin/sh", "-c", "'bun' 'hook' 'codex'"],
  });
  expect(commandInvocation({ command: '"C:\\bun\\bun.exe" "hook" "codex"' }, "win32", "C:\\Windows\\System32\\cmd.exe")).toEqual({
    argv: ["C:\\Windows\\System32\\cmd.exe", "/d", "/s", "/c", '""C:\\bun\\bun.exe" "hook" "codex""'],
    windowsVerbatimArguments: true,
  });
});

test("matcher groups, unrelated index.ts hooks, comments and linked settings survive reinstall and uninstall", () => {
  const { HOME, env, claude, specs } = fixture();
  const linked = join(HOME, "dotfiles.json");
  const groups = [{ matcher: "Read", hooks: [] }, { hooks: [{ type: "command", command: "bun /other/src/index.ts hook claude" }, { type: "prompt", prompt: "check" }] }];
  const original = '\uFEFF{\r\n\t"hooks" : ' + JSON.stringify({ PreToolUse: groups, Stop: [] }) + '\r\n}';
  writeFileSync(linked, original);
  symlinkSync(linked, claude);
  writeFileSync(specs[1]!.path, '{\n// preserve me\n"hooks": {"PreToolUse": []},\n}');
  expect(installAgents(false, env, root)).toBe(0);
  expect(read(specs[1]!.path)).toContain("// preserve me");
  expect(lstatSync(claude).isSymbolicLink()).toBe(true);
  const updated = JSON.parse(read(linked).replace(/^\uFEFF/, ""));
  expect(updated.hooks.PreToolUse.slice(0, -1)).toEqual(groups);
  updated.theme = "dark";
  writeFileSync(linked, JSON.stringify(updated));
  expect(installAgents(false, env, root)).toBe(0);
  expect(uninstallAgents(false, env, root)).toBe(0);
  expect(JSON.parse(read(linked))).toEqual({ hooks: { PreToolUse: groups, Stop: [] }, theme: "dark" });
  expect(lstatSync(claude).isSymbolicLink()).toBe(true);
  expect(read(specs[1]!.path)).toBe('{\n// preserve me\n"hooks": {"PreToolUse": []},\n}');
});

test("unsupported shapes, broken links and name collisions stay untouched", () => {
  const { env, specs, claude } = fixture();
  symlinkSync("absent", claude);
  const bad = '{"hooks":{"PreToolUse":{"unexpected":true}}}';
  const collision = '{"mon-agent-guard":{"PostToolUse":[]}}';
  writeFileSync(specs[1]!.path, bad);
  writeFileSync(specs[2]!.path, collision);
  expect(installAgents(false, env, root)).toBe(1);
  expect(lstatSync(claude).isSymbolicLink()).toBe(true);
  expect(read(specs[1]!.path)).toBe(bad);
  expect(read(specs[2]!.path)).toBe(collision);
});

test("a missing backup never causes deletion of existing settings", () => {
  const { env, claude } = fixture();
  writeFileSync(claude, '{"keep":true}');
  expect(installAgents(false, env, root)).toBe(0);
  rmSync(join(env.XDG_STATE_HOME, "mon/backup"), { recursive: true });
  uninstallAgents(false, env, root);
  expect(JSON.parse(read(claude))).toEqual({ keep: true });
});

test("two simultaneous installs share the original backup and restore exact input", async () => {
  const { env, claude } = fixture();
  const original = '{\r\n\t"hooks" : {"Stop":[]}\r\n}';
  writeFileSync(claude, original);
  const install = () => Bun.spawn([process.execPath, "--no-env-file", join(root, "src/index.ts"), "install", "--agents"], {
    cwd: root, env, stdout: "ignore", stderr: "pipe", timeout: 5000,
  }).exited;
  expect(await Promise.all([install(), install()])).toEqual([0, 0]);
  expect(JSON.parse(read(claude)).hooks.PreToolUse).toHaveLength(1);
  expect(uninstallAgents(false, env, root)).toBe(0);
  expect(read(claude)).toBe(original);
  expect(existsSync(join(env.XDG_STATE_HOME, "mon/agents-install.json"))).toBe(false);
});

test("failed uninstall keeps recovery data and a retry preserves later hooks", () => {
  const { env, specs, claude } = fixture();
  const original = '{"theme":"light"}';
  writeFileSync(claude, original);
  expect(installAgents(false, env, root)).toBe(0);
  const installed = read(claude);
  writeFileSync(claude, "{");
  const path = specs[2]!.path;
  const agy = JSON.parse(read(path));
  agy["mon-agent-guard"].PostToolUse = [{ hooks: [{ type: "command", command: "echo keep" }] }];
  writeFileSync(path, JSON.stringify(agy));
  expect(uninstallAgents(false, env, root)).toBe(1);
  expect(read(claude)).toBe("{");
  expect(existsSync(join(env.XDG_STATE_HOME, "mon/agents-install.json"))).toBe(true);
  writeFileSync(claude, installed);
  expect(uninstallAgents(false, env, root)).toBe(0);
  expect(read(claude)).toBe(original);
  expect(JSON.parse(read(path))["mon-agent-guard"]).toEqual({ PostToolUse: agy["mon-agent-guard"].PostToolUse });
});

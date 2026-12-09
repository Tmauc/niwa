// The niwa Claude Code plugin (folder plugin/) delivers the hooks of the "claude" kata.
// Shared by their check and apply scripts.
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Finding } from "./run";

export const PLUGIN_ID = "niwa@niwa";
export const REPO_ROOT = join(import.meta.dir, "..");
export const PLUGIN_DIR = join(REPO_ROOT, "plugin");

export interface InstalledPlugin {
  id: string;
  version: string;
  scope: string;
  enabled: boolean;
  installPath: string;
}

export const repoVersion = (): string =>
  (JSON.parse(readFileSync(join(PLUGIN_DIR, ".claude-plugin", "plugin.json"), "utf8")) as { version: string }).version;

/** Runs the claude CLI; a failure throws, which makes the calling check an error, never a pass. */
function claude(args: string[]): string {
  const proc = Bun.spawnSync(["claude", ...args], { stdout: "pipe", stderr: "pipe", timeout: 30_000 });
  if (proc.exitCode !== 0) throw new Error(`claude ${args.join(" ")}: ${proc.stderr.toString().trim() || `exit ${proc.exitCode}`}`);
  return proc.stdout.toString();
}

/** The niwa plugin installed in user scope, as Claude Code reports it. */
export function installedPlugin(): InstalledPlugin | undefined {
  const plugins = JSON.parse(claude(["plugin", "list", "--json"])) as InstalledPlugin[];
  return plugins.find((p) => p.id === PLUGIN_ID && p.scope === "user");
}

export const knownMarketplaces = (): string[] =>
  (JSON.parse(claude(["plugin", "marketplace", "list", "--json"])) as { name: string }[]).map((m) => m.name);

export interface HookRun {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** Runs the first command a plugin's hooks.json declares for an event, as Claude Code would. */
export function runHook(pluginRoot: string, event: string, input: object, env: Record<string, string> = {}): HookRun {
  const config = JSON.parse(readFileSync(join(pluginRoot, "hooks", "hooks.json"), "utf8")) as {
    hooks: Record<string, { hooks: { command: string }[] }[]>;
  };
  const command = config.hooks[event]?.[0]?.hooks[0]?.command;
  if (!command) throw new Error(`no ${event} hook in ${pluginRoot}`);
  const proc = Bun.spawnSync(["sh", "-c", command], {
    stdin: Buffer.from(JSON.stringify(input)),
    env: { ...process.env, CLAUDE_PLUGIN_ROOT: pluginRoot, ...env },
    timeout: 30_000,
  });
  return { code: proc.exitCode, stdout: proc.stdout.toString(), stderr: proc.stderr.toString() };
}

/** Canary: what a known Bash command gets from the installed K011 hook. Undefined when right. */
export function canaryK011(pluginRoot: string): string | undefined {
  const ask = (command: string) => {
    const out = runHook(pluginRoot, "PreToolUse", { hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } }).stdout;
    return out.includes('"permissionDecision":"ask"') ? "ask" : out.trim() || "nothing";
  };
  const push = ask("git push origin main");
  if (push !== "ask") return `canary: "git push" should ask for the go-ahead, the hook answered ${push}`;
  const status = ask("git status");
  if (status !== "nothing") return `canary: "git status" should pass without a question, the hook answered ${status}`;
  return undefined;
}

/** Canary: a fake ESLint that always fails must be reported at Stop for a file noted at PostToolUse. */
export function canaryK010(pluginRoot: string): string | undefined {
  const root = mkdtempSync(join(tmpdir(), "niwa-canary-"));
  try {
    const bin = join(root, "project", "node_modules", ".bin", "eslint");
    mkdirSync(join(root, "project", "node_modules", ".bin"), { recursive: true });
    writeFileSync(bin, "#!/bin/sh\necho niwa-canary-eslint\nexit 1\n");
    chmodSync(bin, 0o755);
    writeFileSync(join(root, "project", "eslint.config.js"), "export default [];\n");
    const file = join(root, "project", "a.ts");
    writeFileSync(file, "export {};\n");
    const env = { TMPDIR: root };
    const session = { session_id: "canary" };
    runHook(pluginRoot, "PostToolUse", { ...session, hook_event_name: "PostToolUse", tool_name: "Write", tool_input: { file_path: file } }, env);
    const stop = runHook(pluginRoot, "Stop", { ...session, hook_event_name: "Stop", stop_hook_active: false }, env);
    if (stop.code === 2 && stop.stderr.includes("niwa-canary-eslint")) return undefined;
    return `canary: an ESLint error should block the Stop (code 2), the hook answered code ${stop.code} ${stop.stderr.trim().slice(0, 200)}`;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

/** Findings for a "claude" kata: plugin installed, enabled, at the repo's version, and its hook answering. */
export function pluginFindings(kata: string, plugin: InstalledPlugin | undefined, expected: string, canary: (root: string) => string | undefined): Finding[] {
  if (!plugin) return [{ rule: "PLUGIN-MISSING", message: `plugin ${PLUGIN_ID} not installed in user scope: niwa apply ${kata}` }];
  const findings: Finding[] = [];
  if (!plugin.enabled) findings.push({ rule: "PLUGIN-DISABLED", message: `plugin ${PLUGIN_ID} disabled: niwa apply ${kata}` });
  if (plugin.version !== expected) {
    findings.push({ rule: "PLUGIN-STALE", message: `installed copy at ${plugin.version}, repository at ${expected}: niwa apply ${kata}` });
  }
  let failure: string | undefined;
  try {
    failure = canary(plugin.installPath);
  } catch (error) {
    failure = `canary: installed hook unreachable (${(error as Error).message})`;
  }
  if (failure) findings.push({ rule: "HOOK-CANARY", message: failure });
  return findings;
}

/** claude CLI commands that install or update the plugin, from the current state. */
export function applyCommands(plugin: InstalledPlugin | undefined, marketplaces: string[], expected: string): string[][] {
  const commands: string[][] = [];
  const user = ["--scope", "user"];
  if (!marketplaces.includes("niwa")) commands.push(["claude", "plugin", "marketplace", "add", REPO_ROOT, ...user]);
  if (!plugin) return [...commands, ["claude", "plugin", "install", PLUGIN_ID, ...user]];
  if (plugin.version !== expected) commands.push(["claude", "plugin", "marketplace", "update", "niwa"], ["claude", "plugin", "update", PLUGIN_ID, ...user]);
  if (!plugin.enabled) commands.push(["claude", "plugin", "enable", PLUGIN_ID, ...user]);
  return commands;
}

/** Entry point of the check scripts of K010 and K011. */
export function mainCheck(kata: string, canary: (root: string) => string | undefined): void {
  console.log(JSON.stringify(pluginFindings(kata, installedPlugin(), repoVersion(), canary)));
}

/** Entry point of their apply script: prints the commands, runs them unless --dry-run. */
export function mainApply(dryRun: boolean): number {
  const commands = applyCommands(installedPlugin(), knownMarketplaces(), repoVersion());
  if (commands.length === 0) {
    console.log(`${PLUGIN_ID}: already installed, enabled and up to date.`);
    return 0;
  }
  for (const command of commands) {
    console.log(`${dryRun ? "(simulation) " : ""}${command.join(" ")}`);
    if (dryRun) continue;
    const code = Bun.spawnSync(command, { stdout: "inherit", stderr: "inherit" }).exitCode;
    if (code !== 0) return code ?? 1;
  }
  if (!dryRun) console.log("Restart Claude Code to load the hooks.");
  return 0;
}

if (import.meta.main) process.exit(mainApply(process.argv.includes("--dry-run")));

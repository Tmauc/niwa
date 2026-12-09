// niwa K010: `lint.ts note` (PostToolUse) records each edited file; `lint.ts stop` (Stop) runs
// ESLint once on them at the end of the turn. Self-contained: Claude Code runs it from its plugin cache.
import { appendFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const LINTED = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/;
const CONFIGS = [
  ...["js", "mjs", "cjs", "ts", "mts", "cts"].map((ext) => `eslint.config.${ext}`),
  ...["", ".js", ".cjs", ".json", ".yml", ".yaml"].map((ext) => `.eslintrc${ext}`),
];
const MAX_LINES = 60;
const MAX_BYTES = 8_000; // a single huge line (minified file) must not flood the agent either

interface HookInput {
  session_id?: unknown;
  stop_hook_active?: unknown;
  tool_input?: { file_path?: unknown };
}

/** One list of edited files per session, in the temp folder. */
export const dirtyList = (sessionId: unknown) => join(tmpdir(), `niwa-k010-${String(sessionId).replace(/[^\w-]/g, "_")}.txt`);

export function note(input: HookInput): void {
  const file = input.tool_input?.file_path;
  if (typeof file === "string" && LINTED.test(file)) appendFileSync(dirtyList(input.session_id), `${file}\n`);
}

function upward<T>(start: string, found: (dir: string) => T | undefined): T | undefined {
  for (let dir = start; ; dir = dirname(dir)) {
    const result = found(dir);
    if (result !== undefined) return result;
    if (dirname(dir) === dir) return undefined;
  }
}

/** Folder of the nearest ESLint config above a file. */
export const configDir = (file: string) => upward(dirname(file), (dir) => (CONFIGS.some((c) => existsSync(join(dir, c))) ? dir : undefined));

/** Nearest node_modules/.bin/eslint at or above a folder. */
export const eslintBin = (dir: string) => upward(dir, (d) => (existsSync(join(d, "node_modules", ".bin", "eslint")) ? join(d, "node_modules", ".bin", "eslint") : undefined));

/** Exit code and message for Claude Code at Stop: 2 hands the ESLint errors back to the agent, 0 stays silent. */
export function stop(input: HookInput): { code: number; message?: string } {
  // Claude is already continuing because of a Stop hook: let it stop; the list waits for the next turn.
  if (input.stop_hook_active === true) return { code: 0 };
  const list = dirtyList(input.session_id);
  if (!existsSync(list)) return { code: 0 };
  const files = [...new Set(readFileSync(list, "utf8").split("\n"))].filter((f) => f && existsSync(f));
  rmSync(list, { force: true });

  const groups = new Map<string, string[]>();
  for (const file of files) {
    const dir = configDir(file);
    if (dir) groups.set(dir, [...(groups.get(dir) ?? []), file]);
  }
  const reports: string[] = [];
  for (const [dir, group] of groups) {
    const bin = eslintBin(dir);
    if (!bin) continue;
    const proc = Bun.spawnSync([bin, "--quiet", ...group], { cwd: dir, timeout: 90_000 });
    // 0 = clean; 2 = ESLint itself failed (config, crash): not the agent's edit, stay silent.
    if (proc.exitCode !== 1) continue;
    const output = (proc.stdout.toString() || proc.stderr.toString()).trim();
    reports.push(output || `ESLint failed (code 1) without printing anything, in ${dir}.`);
  }
  if (reports.length === 0) return { code: 0 };
  return { code: 2, message: `niwa K010: ESLint reports errors in files edited during this turn.\n${truncate(reports.join("\n\n"))}` };
}

/** At most MAX_LINES lines and MAX_BYTES bytes, with a note of what was cut. */
export function truncate(text: string): string {
  const lines = text.split("\n");
  let shown = lines.slice(0, MAX_LINES).join("\n");
  const bytes = Buffer.from(shown);
  if (bytes.length > MAX_BYTES) shown = `${bytes.subarray(0, MAX_BYTES).toString()}…`;
  return lines.length > MAX_LINES ? `${shown}\n… ${lines.length - MAX_LINES} more lines` : shown;
}

if (import.meta.main) {
  const input = ((await Bun.stdin.json().catch(() => null)) ?? {}) as HookInput;
  if (process.argv[2] === "note") {
    note(input);
  } else {
    const { code, message } = stop(input);
    if (message) console.error(message);
    process.exit(code);
  }
}

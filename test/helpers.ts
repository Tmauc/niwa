import { chmodSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export const tempDir = () => mkdtempSync(join(tmpdir(), "niwa-test-"));

/** Writes files under root; an entry whose content starts with #! is made executable. */
export function tree(root: string, files: Record<string, string>): string {
  for (const [path, content] of Object.entries(files)) {
    const full = join(root, path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
    if (content.startsWith("#!")) chmodSync(full, 0o755);
  }
  return root;
}

const CLI = join(import.meta.dir, "..", "src", "index.ts");

/** Runs the niwa CLI with a simulated, empty HOME (no user config, no agent config read, no agent folder variable). */
export function cli(args: string[], cwd = process.cwd(), env: Record<string, string> = {}, home = tempDir()) {
  const { NIWA_CONFIG, XDG_CONFIG_HOME, CLAUDE_CONFIG_DIR, CODEX_HOME, ...rest } = process.env;
  const proc = Bun.spawnSync([process.execPath, CLI, ...args], { cwd, env: { ...rest, HOME: home, ...env } });
  return { code: proc.exitCode, out: proc.stdout.toString(), err: proc.stderr.toString() };
}

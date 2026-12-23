import { generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";

export const WINDOWS = process.platform === "win32";

/** On Windows, the real path: the temporary folder of a CI runner comes under its 8.3 name (RUNNER~1), which no result holds. */
export const tempDir = () => {
  const dir = mkdtempSync(join(tmpdir(), "niwa-test-"));
  return WINDOWS ? realpathSync.native(dir) : dir;
};

/** A path with / on every OS: what a git config reads (a \ there escapes), and what a test compares. */
export const slashes = (path: string) => path.split(sep).join("/");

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
  const { NIWA_CONFIG, XDG_CONFIG_HOME, XDG_STATE_HOME, CLAUDE_CONFIG_DIR, CODEX_HOME, ...rest } = process.env;
  const proc = Bun.spawnSync([process.execPath, CLI, ...args], { cwd, env: { ...rest, HOME: home, USERPROFILE: home, ...env } }); // USERPROFILE: the home folder on Windows
  return { code: proc.exitCode, out: proc.stdout.toString(), err: proc.stderr.toString() };
}

/** No user or system git config, a fixed identity: test repositories behave the same on every machine. */
export const GIT_ENV = {
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "t",
  GIT_AUTHOR_EMAIL: "t@example.org",
  GIT_COMMITTER_NAME: "t",
  GIT_COMMITTER_EMAIL: "t@example.org",
};
export const gitEnv = { ...process.env, ...GIT_ENV };

/** Runs git in dir (test setup), throws on failure. Auto-maintenance is off so background locks never race snapshots. */
export function git(dir: string, ...args: string[]): string {
  const proc = Bun.spawnSync(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-C", dir, ...args], { env: gitEnv });
  if (proc.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${proc.stderr.toString()}`);
  return proc.stdout.toString().trim();
}

/** A repository on branch main with the files committed (none: no commit), and an optional origin. */
export function repo(files: Record<string, string> = {}, origin?: string, dir = tempDir()): string {
  mkdirSync(dir, { recursive: true });
  git(dir, "init", "-q", "-b", "main");
  tree(dir, files);
  if (Object.keys(files).length > 0) {
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "init");
  }
  if (origin) git(dir, "remote", "add", "origin", origin);
  return dir;
}

/** Made on each run: no private key, even a false one, in the repository. */
export const PRIVATE_KEY = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string;

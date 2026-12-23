import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { envValue, findOnPath, resolveLauncher } from "../src/config";
import { findBwrap, resolveSpawn, type Env } from "../src/process";

const rawNiwa = envValue(process.env, "TEIRE_TEST_NIWA") || join(import.meta.dir, "..", "..", "niwa", "niwa");
export const TEST_NIWA = rawNiwa ? resolveLauncher(rawNiwa) : "";
export const HAS_NIWA = Boolean(TEST_NIWA && existsSync(TEST_NIWA));
export const HAS_SANDBOX = (process.platform === "linux" && findBwrap(process.env) !== null) || process.platform === "darwin";
export const HAS_GITLEAKS = Boolean(findOnPath("gitleaks"));
export const TEST_OWNER = "octocat";
export const TEST_OWNER_LOWER = "octocat";

const shQuote = (s: string) => `'${s.replaceAll("'", "'\\''")}'`;

/**
 * Writes a cross-platform fake CLI named `name` inside `dir`:
 * `<name>.ts` (Bun script), `<name>` (POSIX shell launcher) and `<name>.cmd` (suite-format batch
 * launcher executed directly via Bun on Windows without cmd.exe). Returns the platform launcher path.
 */
export function writeFakeTool(dir: string, name: string, tsCode: string): string {
  const tsFile = join(dir, `${name}.ts`);
  const shFile = join(dir, name);
  const cmdFile = join(dir, `${name}.cmd`);
  writeFileSync(tsFile, tsCode);
  writeFileSync(shFile, `#!/bin/sh\nexec ${shQuote(process.execPath)} --no-env-file ${shQuote(tsFile)} "$@"\n`);
  if (process.platform !== "win32") chmodSync(shFile, 0o755);
  writeFileSync(
    cmdFile,
    `@echo off\r\nsetlocal\r\nbun --no-env-file "%~dp0${name}.ts" %*\r\nset "code=%ERRORLEVEL%"\r\nexit /b %code%\r\n`,
  );
  return process.platform === "win32" ? cmdFile : shFile;
}

/**
 * Writes a cross-platform `git` pass-through wrapper inside `dir` that records and skips `push` calls.
 * Uses a direct sh exec on POSIX to avoid spawning a Bun runtime on every git invocation.
 */
export function writeFakeGit(dir: string, opts: { logFile?: string; pushPrefix?: string } = {}): string {
  const realGit = Bun.which("git") ?? "git";
  if (process.platform !== "win32") {
    const shFile = join(dir, "git");
    const logLine = opts.logFile
      ? `printf '%s\\n' "${opts.pushPrefix ?? "$PWD "}$*" >> ${shQuote(opts.logFile)}; `
      : "";
    writeFileSync(shFile, `#!/bin/sh\ncase " $* " in *" push "*) ${logLine}exit 0;; esac\nexec ${shQuote(realGit)} "$@"\n`);
    chmodSync(shFile, 0o755);
    return shFile;
  }
  const logCode = opts.logFile
    ? `appendFileSync(${JSON.stringify(opts.logFile)}, ${opts.pushPrefix !== undefined ? JSON.stringify(opts.pushPrefix) : 'process.cwd() + " "'} + args.join(" ") + "\\n"); `
    : "";
  return writeFakeTool(dir, "git", `
import { appendFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
const args = process.argv.slice(2);
if (args.includes("push")) { ${logCode}process.exit(0); }
const r = spawnSync(${JSON.stringify(realGit)}, args, { stdio: "inherit" });
process.exit(r.status ?? 1);
`);
}

/** Runs a tool synchronously, resolving suite `.cmd` launchers directly to Bun on Windows. */
export function spawnToolSync(argv: string[], opts: { cwd?: string; env?: Env } = {}): { status: number | null; stdout: string; stderr: string } {
  const cwd = opts.cwd ?? process.cwd();
  const env = opts.env ?? process.env;
  const prepared = resolveSpawn(argv, cwd, env);
  if ("refused" in prepared) throw new Error(prepared.refused);
  const r = spawnSync(prepared.argv[0]!, prepared.argv.slice(1), {
    cwd: prepared.cwd,
    env: prepared.env as Record<string, string>,
    encoding: "utf8",
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/** Writes a temporary caller config for teire inside `dir` and returns its path. */
export function writeTeireConfig(dir: string, overrides: Record<string, unknown> = {}, name = "teire.json"): string {
  const file = join(dir, name);
  // Never the real ido, which teire would find next to it: a test opens no connection.
  const ido = overrides.ido ?? writeFakeTool(dir, "ido-offline", "process.exit(0);\n");
  const config: Record<string, unknown> = { owner: TEST_OWNER, ...(TEST_NIWA ? { niwa: TEST_NIWA } : {}), ...overrides, ido };
  writeFileSync(file, JSON.stringify(config));
  return file;
}

/** Builds a synthetic token-shaped string at runtime so no literal token appears in source. */
export function fakeGithubToken(suffix = "x".repeat(36)): string {
  return ["gh", "p_"].join("") + suffix;
}

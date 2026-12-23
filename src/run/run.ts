// mon run: a command in the sandbox of sandbox.ts, its package managers pointed at the gate when it answers.
import { existsSync, lstatSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { gateAnswers } from "../doctor";
import { variables } from "../env";
import { home, loadPolicy, policyPath } from "../policy";
import { AGENTS, type Env, SandboxError, bwrapArgs, cleanEnv, clearPlaceholder, lockedOf, placeholderPaths, projectOf, watchClaudeJson, watchLocked } from "./sandbox";

/** Refuse cleanly on platforms without the Linux bubblewrap sandbox. */
export function assertSandboxPlatform(platform: NodeJS.Platform): void {
  if (platform !== "linux") throw new SandboxError(`mon run: not available on ${platform} yet, the command was not run`);
}

export async function runSandboxed(argv: string[], cwd: string, env: Env): Promise<number> {
  const at = argv.indexOf("--");
  const command = at < 0 ? [] : argv.slice(at + 1);
  const { values } = parseArgs({
    args: at < 0 ? argv : argv.slice(0, at),
    options: { read: { type: "string", multiple: true }, write: { type: "string", multiple: true }, env: { type: "string", multiple: true }, offline: { type: "boolean", default: false } },
  });
  if (command.length === 0) throw new SandboxError("mon run: nothing to run (mon run -- <command>)");
  // Never run it unprotected instead: the caller believes it is.
  assertSandboxPlatform(process.platform);
  const bwrap = Bun.which("bwrap", { PATH: "/usr/bin:/bin" });
  if (!bwrap) throw new SandboxError("mon run: bubblewrap is missing (apt install bubblewrap), the command was not run");
  const given = (paths: string[] | undefined) => (paths ?? []).map((p) => {
    const path = resolve(cwd, p);
    if (!existsSync(path)) throw new SandboxError(`mon run: ${path} does not exist`);
    return realpathSync(path);
  });
  const h = realpathSync(home(env));
  const name = basename(command[0]!);
  const agent = Object.hasOwn(AGENTS, name) ? name : undefined;
  const tty = Boolean(process.stdin.isTTY);
  const injection = existsSync("/proc/sys/dev/tty/legacy_tiocsti") ? readFileSync("/proc/sys/dev/tty/legacy_tiocsti", "utf8").trim() !== "0" : true;
  if (tty && injection) console.error("mon run: this kernel lets a program type in your terminal; the command gets none (sysctl dev.tty.legacy_tiocsti=0 to allow it)");
  const project = projectOf(cwd, h);
  // The sandbox needs something to mount over .git/commondir, and the git of the person outside sees it too: "." says what
  // git does without the file, where an empty one makes every git command of the project fail, during the run and after a crash.
  const commondir = join(project, ".git", "commondir");
  const placed = lstatSync(join(project, ".git"), { throwIfNoEntry: false })?.isDirectory() === true && !lstatSync(commondir, { throwIfNoEntry: false });
  if (placed) writeFileSync(commondir, ".\n", { flag: "wx", mode: 0o644 });
  try {
    // The hook in the agent's settings runs mon: absent, Claude Code refuses every tool call, Codex drops the guard. Not
    // the state folder, since mon uninstall obeys what is written there: decisions made inside are not kept.
    const guard = agent ? [resolve(import.meta.dir, ".."), resolve(import.meta.dir, "../../bunfig.toml"), process.execPath, policyPath()].filter((p) => existsSync(p)) : [];
    const args = bwrapArgs({ home: h, project, agent, read: [...guard, ...given(values.read)], write: given(values.write), network: !values.offline, terminal: tty && !injection });
    const { port } = loadPolicy();
    const gate = !values.offline && (await gateAnswers(port));
    if (!gate && !values.offline) console.error("mon run: the package gate does not answer, packages come straight from their registries (mon serve)");
    const inner = { ...cleanEnv(env, values.env ?? []), ...(gate ? Object.fromEntries(variables(port).map(([k, v]) => [k, v])) : {}), HOME: h, TMPDIR: "/tmp", MON_SANDBOX: "1" };
    const locked = lockedOf({ home: h, project, agent });
    const restore = watchLocked(locked, placeholderPaths(locked));
    const restoreClaude = agent === "claude" ? watchClaudeJson(h) : () => [];
    const proc = Bun.spawn([bwrap, ...args, ...command], { cwd: project, env: inner as Record<string, string>, stdin: "inherit", stdout: "inherit", stderr: "inherit" });
    // Ctrl-C reaches the command through the terminal; a signal sent to mon alone is passed on.
    for (const signal of ["SIGTERM", "SIGHUP"] as const) process.on(signal, () => proc.kill(signal));
    process.on("SIGINT", () => {});
    const code = await proc.exited;
    const changed = [...restore(), ...restoreClaude()];
    for (const path of changed) console.error(`mon run: the command changed what runs outside the sandbox, put back: ${path}`);
    return changed.length > 0 && code === 0 ? 1 : code;
  } finally {
    if (placed) clearPlaceholder(commondir);
  }
}

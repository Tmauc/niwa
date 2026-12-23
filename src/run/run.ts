// mon run: a command in the sandbox (Linux bubblewrap or macOS Seatbelt), its package managers pointed at the gate when it answers.
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { gateAnswers } from "../doctor";
import { variables } from "../env";
import { home, loadPolicy, policyPath } from "../policy";
import { AGENTS, type Env, SandboxError, bwrapArgs, cleanEnv, clearPlaceholder, lockedOf, placeholderPaths, projectOf, watchClaudeJson, watchLocked } from "./sandbox";
import { SANDBOX_EXEC, detectNestedSandboxEnv, explainNestedSandbox, seatbeltArgsForPlan } from "./seatbelt";

/** Refuse cleanly on platforms without a supported sandbox (Linux bubblewrap or macOS Seatbelt). */
export function assertSandboxPlatform(platform: NodeJS.Platform): void {
  if (platform !== "linux" && platform !== "darwin") throw new SandboxError(`mon run: not available on ${platform} yet, the command was not run`);
}

function assertMacosSandboxUsable(env: Env): void {
  const nested = detectNestedSandboxEnv(env);
  if (nested) throw new SandboxError(nested);
  if (!existsSync(SANDBOX_EXEC)) throw new SandboxError(`mon run: ${SANDBOX_EXEC} is missing, the command was not run`);
  // A profile that allows everything may be nested: only one that denies something tells.
  const probe = Bun.spawnSync([SANDBOX_EXEC, "-p", '(version 1)(allow default)(deny file-write* (literal "/mon-probe"))', "/usr/bin/true"], { stdout: "ignore", stderr: "pipe" });
  if (probe.exitCode !== 0) {
    const stderr = probe.stderr.toString("utf8");
    const reason = explainNestedSandbox(probe.exitCode, stderr);
    throw new SandboxError(reason ?? `mon run: ${SANDBOX_EXEC} failed (exit ${probe.exitCode}): ${stderr.trim() || "unknown error"}`);
  }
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
  const macos = process.platform === "darwin";
  const launcher = macos ? SANDBOX_EXEC : Bun.which("bwrap", { PATH: "/usr/bin:/bin" });
  if (macos) assertMacosSandboxUsable(env);
  else if (!launcher) throw new SandboxError("mon run: bubblewrap is missing (apt install bubblewrap), the command was not run");
  const given = (paths: string[] | undefined) => (paths ?? []).map((p) => {
    const path = resolve(cwd, p);
    if (!existsSync(path)) throw new SandboxError(`mon run: ${path} does not exist`);
    return realpathSync(path);
  });
  const h = realpathSync(home(env));
  const name = basename(command[0]!);
  const agent = Object.hasOwn(AGENTS, name) ? name : undefined;
  const tty = Boolean(process.stdin.isTTY);
  const injection = !macos && (existsSync("/proc/sys/dev/tty/legacy_tiocsti") ? readFileSync("/proc/sys/dev/tty/legacy_tiocsti", "utf8").trim() !== "0" : true);
  if (!macos && tty && injection) console.error("mon run: this kernel lets a program type in your terminal; the command gets none (sysctl dev.tty.legacy_tiocsti=0 to allow it)");
  if (macos && (agent === "claude" || agent === "codex")) {
    console.error(`mon run: macOS Seatbelt cannot be nested; disable ${agent}'s own sandbox inside mon run (it is already sandboxed here)`);
  }
  const project = projectOf(cwd, h);
  // The Linux sandbox needs something to mount over .git/commondir, and the git of the person outside sees it too: "." says what
  // git does without the file, where an empty one makes every git command of the project fail, during the run and after a crash.
  const commondir = join(project, ".git", "commondir");
  const placed = !macos && lstatSync(join(project, ".git"), { throwIfNoEntry: false })?.isDirectory() === true && !lstatSync(commondir, { throwIfNoEntry: false });
  if (placed) writeFileSync(commondir, ".\n", { flag: "wx", mode: 0o644 });
  const runTmp = macos ? realpathSync(mkdtempSync(join(realpathSync(tmpdir()), "mon-run-"))) : undefined;
  try {
    // The hook in the agent's settings runs mon: absent, Claude Code refuses every tool call, Codex drops the guard. Not
    // the state folder, since mon uninstall obeys what is written there: decisions made inside are not kept.
    const guard = agent ? [resolve(import.meta.dir, ".."), resolve(import.meta.dir, "../../bunfig.toml"), process.execPath, policyPath()].filter((p) => existsSync(p)) : [];
    const plan = { home: h, project, agent, read: [...guard, ...given(values.read)], write: given(values.write), network: !values.offline, terminal: tty && !injection };
    const { args, locked, placeholders } = macos
      ? (() => {
          const name = tty ? Bun.spawnSync(["/usr/bin/tty"], { stdin: "inherit" }).stdout.toString().trim() : "";
          const built = seatbeltArgsForPlan({ ...plan, tmpDir: runTmp!, tty: /^\/dev\/ttys\d+$/.test(name) ? name : undefined });
          return { args: built.args, locked: built.locked, placeholders: new Set<string>() };
        })()
      : (() => {
          const lockedPaths = lockedOf({ home: h, project, agent });
          return { args: bwrapArgs(plan), locked: lockedPaths, placeholders: placeholderPaths(lockedPaths) };
        })();
    const { port } = loadPolicy();
    const gate = !values.offline && (await gateAnswers(port));
    if (!gate && !values.offline) console.error("mon run: the package gate does not answer, packages come straight from their registries (mon serve)");
    const inner = { ...cleanEnv(env, values.env ?? []), ...(gate ? Object.fromEntries(variables(port).map(([k, v]) => [k, v])) : {}), HOME: h, TMPDIR: runTmp ?? "/tmp", MON_SANDBOX: "1" };
    const restore = watchLocked(locked, placeholders);
    const restoreClaude = agent === "claude" ? watchClaudeJson(h) : () => [];
    const proc = Bun.spawn([launcher!, ...args, ...command], { cwd: project, env: inner as Record<string, string>, stdin: "inherit", stdout: "inherit", stderr: "inherit" });
    // Ctrl-C reaches the command through the terminal; a signal sent to mon alone is passed on.
    for (const signal of ["SIGTERM", "SIGHUP", "SIGQUIT"] as const) process.on(signal, () => proc.kill(signal));
    process.on("SIGINT", () => {});
    const code = await proc.exited;
    const changed = [...restore(), ...restoreClaude()];
    for (const path of changed) console.error(`mon run: the command changed what runs outside the sandbox, put back: ${path}`);
    return changed.length > 0 && code === 0 ? 1 : code;
  } finally {
    if (placed) clearPlaceholder(commondir);
    if (runTmp) {
      // A folder the command left without write permission cannot be emptied.
      Bun.spawnSync(["/bin/chmod", "-R", "u+rwx", runTmp], { stderr: "ignore" });
      rmSync(runTmp, { recursive: true, force: true });
    }
  }
}

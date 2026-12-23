// mon hook <claude|codex|antigravity>: reads a PreToolUse JSON event on stdin, evaluates the
// guard rules, logs decisions to the chained decision log (secrets redacted), and prints the
// agent-specific allow/deny response. Never crashes silently: unexpected errors turn into a deny
// (or log in observe mode) using the exact protocol that actually blocks on each agent.
import { existsSync, lstatSync, readFileSync, readlinkSync, realpathSync } from "node:fs";
import { dirname, join, posix, resolve, win32 } from "node:path";
import { DEFAULT_GUARD_POLICY, type GuardMode, type GuardPolicy, PolicyError, home, loadPolicy, policyPath, stateDir } from "../policy";
import { normalizeEvent } from "./events";
import { type GuardContext, type GuardVerdict, evaluateCommand, evaluateFileTool } from "./rules";

export const AGENTS = ["claude", "codex", "antigravity"] as const;
export type AgentName = (typeof AGENTS)[number];

export interface NormalizedEvent {
  agent: AgentName;
  eventName: string;
  toolName: string;
  cwd: string;
  /** Shell command when the tool executes a shell command. */
  command?: string;
  shellHint?: "posix" | "powershell" | "cmd";
  /** File operation when the tool reads or writes files. */
  fileOp?: { kind: "read" | "write"; paths: string[] };
}

export interface HookDecision {
  decision: "allow" | "deny";
  /** Log action recorded (undefined when allowed with no finding). */
  logged?: "refuse" | "observe";
  verdict?: GuardVerdict;
  reason?: string;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function stripWinExtended(value: string): string {
  return value.replace(/^\\\\\?\\UNC\\/i, "\\\\").replace(/^\\\\\?\\(?=[A-Za-z]:[\\/])/, "");
}

/** Resolve symlinks before folding `..`, including missing leaves and dangling links. Pure when `ops` is injected. */
export function resolvePhysicalPath(
  path: string,
  ops: { isLink: (p: string) => boolean; readLink: (p: string) => string },
  platform: NodeJS.Platform = process.platform,
): string {
  const isWin = platform === "win32";
  const lib = isWin ? win32 : posix;
  const clean = (s: string) => (isWin ? stripWinExtended(s) : s);
  const splitParts = (s: string) => {
    const normalized = clean(s);
    const root = lib.parse(normalized).root;
    return normalized.slice(root.length).split(isWin ? /[\\/]+/ : "/").reverse();
  };
  const start = clean(path);
  const pending = splitParts(start);
  let current = lib.parse(start).root;
  let links = 0;
  let steps = 0;
  while (pending.length) {
    if (++steps > 512) throw new Error("path depth limit");
    const part = pending.pop()!;
    if (!part || part === ".") continue;
    if (part === "..") { current = lib.dirname(current); continue; }
    const next = lib.join(current, part);
    try {
      if (ops.isLink(next)) {
        if (++links > 40) throw new Error("link depth limit");
        const target = clean(ops.readLink(next));
        const targetRoot = lib.parse(target).root;
        if (isWin && targetRoot === "\\" && /^[A-Za-z]:/.test(current)) current = current.slice(0, 2) + "\\";
        else if (targetRoot) current = targetRoot;
        pending.push(...splitParts(target));
        continue;
      }
    } catch (error) {
      // Not there, below a file (.git of a worktree), in a folder this user cannot open, or no path at all: no link to follow.
      if (!["ENOENT", "ENOTDIR", "EACCES", "ENAMETOOLONG"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error;
    }
    current = next;
  }
  return current;
}

// realpath alone cannot handle a not-yet-created leaf or a dangling link.
function physicalPath(path: string): string {
  return resolvePhysicalPath(path, {
    isLink: (p) => lstatSync(p).isSymbolicLink(),
    readLink: (p) => readlinkSync(p),
  });
}

function gitMetadata(path: string): string | undefined {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.size > 4096) return;
  return readFileSync(path, "utf8").trim();
}

/** Never run git status here. A repository can configure executable clean filters. */
export function detectGitState(cwd: string): { repoRoot?: string; branch?: string; gitDir?: string } {
  let dir = resolve(cwd);
  for (let i = 0; i < 32; i++) {
    const dotGit = join(dir, ".git");
    if (existsSync(dotGit)) {
      try {
        const pointer = gitMetadata(dotGit);
        const target = pointer && /^gitdir:\s*(.+)$/.exec(pointer)?.[1];
        const gitDir = target ? resolve(dir, target) : dotGit;
        if (!lstatSync(gitDir).isDirectory()) return { repoRoot: dir };
        const head = gitMetadata(join(gitDir, "HEAD"));
        const branch = head && /^ref:\s*refs\/heads\/(.+)$/.exec(head)?.[1];
        return { repoRoot: dir, gitDir, ...(branch ? { branch } : {}) };
      } catch {
        return { repoRoot: dir };
      }
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return {};
}

/** Read guard policy, preserving best-effort mode when policy.json is invalid. */
function loadGuardPolicy(file: string): { policy: GuardPolicy } | { error: string; mode: GuardMode } {
  try {
    return { policy: loadPolicy(file).guard };
  } catch (error) {
    const message = error instanceof PolicyError ? error.message : `${file}: ${(error as Error).message}`;
    let mode: GuardMode = "enforce";
    try {
      const raw = JSON.parse(readFileSync(file, "utf8")) as unknown;
      if (isObj(raw) && isObj(raw.guard) && (raw.guard.mode === "observe" || raw.guard.mode === "enforce")) {
        mode = raw.guard.mode;
      }
    } catch {
      // Unreadable or syntax-broken JSON: fail closed so a broken enforce policy never opens the gate.
    }
    return { error: message, mode };
  }
}

/** Format the exact JSON response required by each agent's PreToolUse contract. */
export function formatHookResponse(agent: AgentName, decision: HookDecision): { stdout: string; exitCode: number } {
  if (agent === "antigravity") {
    // Antigravity user/workspace hooks fail open on non-zero exit codes: always exit 0 with explicit JSON.
    const body = decision.decision === "deny" ? { decision: "deny", reason: decision.reason ?? "Blocked by mon agent guard." } : { decision: "allow" };
    return { stdout: JSON.stringify(body), exitCode: 0 };
  }
  // Claude Code & Codex CLI both accept hookSpecificOutput.permissionDecision: "deny" with exit 0.
  // Never emit continue / stopReason / suppressOutput / permissionDecision: "ask" (unsupported in Codex PreToolUse).
  if (decision.decision === "deny") {
    return {
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: "deny",
          permissionDecisionReason: decision.reason ?? "Blocked by mon agent guard.",
        },
      }),
      exitCode: 0,
    };
  }
  return { stdout: "{}", exitCode: 0 };
}

/** Read at most `maxBytes + 1` from stdin so hostile payloads cannot exhaust memory. */
async function readBoundedStdin(stream: NodeJS.ReadableStream, maxBytes: number): Promise<{ text: string; tooLarge: boolean }> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) return { text: "", tooLarge: true };
    chunks.push(buf);
  }
  return { text: Buffer.concat(chunks).toString("utf8"), tooLarge: false };
}

export interface RunHookOptions {
  agent: AgentName;
  stdinText?: string;
  tooLarge?: boolean;
  timedOut?: boolean;
  env?: Record<string, string | undefined>;
  policyFile?: string;
  logDir?: string;
  monRoot?: string;
  isDirty?: (dir: string) => boolean | undefined;
}

/** Evaluate one hook invocation and log findings without writing the protocol response. */
export async function evaluateHookInput(opts: RunHookOptions, snapshot?: ReturnType<typeof loadGuardPolicy>): Promise<HookDecision> {
  const env = opts.env ?? process.env;
  const pFile = opts.policyFile ?? policyPath(env);
  const lDir = opts.logDir ?? stateDir(env);
  const monRoot = opts.monRoot ?? resolve(import.meta.dir, "..", "..");

  const loaded = snapshot ?? loadGuardPolicy(pFile);
  const enforce = ("error" in loaded ? loaded.mode : loaded.policy.mode) === "enforce";
  const report = async (rule: string, reason: string, detail = reason, target: string = opts.agent, verdict?: GuardVerdict): Promise<HookDecision> => {
    const action = enforce ? "refuse" : "observe";
    const result: HookDecision = { decision: enforce ? "deny" : "allow", reason: reason.slice(0, 1200), verdict };
    try {
      const { openLog } = await import("../log");
      openLog(lDir, { busyMs: 1000 })({ action, ecosystem: "agent", name: target, versions: [], rule, detail });
      result.logged = action;
    } catch {
      console.error("mon: could not append the guard decision log");
    }
    return result;
  };

  if ("error" in loaded) {
    return report("policy-error", `mon: invalid policy file ${pFile} — fix it before running tools (${loaded.error})`);
  }
  const policy = loaded.policy;
  if (opts.timedOut) return report("input-timeout", "[mon:input-timeout] Hook input did not finish in time.");
  if (opts.tooLarge || Buffer.byteLength(opts.stdinText ?? "") > policy.maxInputBytes) {
    return report("input-too-large", `[mon:input-too-large] Hook input exceeds ${policy.maxInputBytes} bytes limit.`);
  }

  let raw: unknown;
  try {
    raw = JSON.parse(opts.stdinText ?? "");
  } catch {
    return report("invalid-input", "[mon:invalid-input] Hook received unreadable JSON on stdin.");
  }

  const event = normalizeEvent(opts.agent, raw);
  if ("error" in event) return report("invalid-input", `[mon:invalid-input] ${event.error}`);

  const git = detectGitState(event.cwd);
  const claude = env.CLAUDE_CONFIG_DIR || join(home(env), ".claude");
  const codex = env.CODEX_HOME || join(home(env), ".codex");
  const protectedPaths = [
    monRoot, pFile, join(lDir, "decisions.jsonl"), join(claude, "settings.json"), join(claude, "settings.local.json"),
    join(codex, "hooks.json"), join(codex, "config.toml"), join(home(env), ".gemini/config/hooks.json"),
  ];
  // A dotfiles manager can make the protected name itself a symlink.
  for (const path of protectedPaths.slice()) {
    try {
      const target = realpathSync(path);
      if (target !== path) protectedPaths.push(target);
    } catch { /* Missing settings are still protected by name. */ }
  }
  let remainingPaths = 2048;
  const ctx: GuardContext = {
    cwd: event.cwd,
    home: home(env),
    ...(git.repoRoot ? { repoRoot: git.repoRoot } : {}),
    ...(git.branch ? { currentBranch: git.branch } : {}),
    branchOf: (dir) => detectGitState(dir).branch,
    repoRootOf: (dir) => detectGitState(dir).repoRoot,
    isDirty: opts.isDirty,
    platform: process.platform,
    policy,
    monPaths: protectedPaths,
    physicalPath(path) {
      if (--remainingPaths < 0) throw new Error("path count limit");
      return physicalPath(path);
    },
    ...(event.shellHint ? { shell: event.shellHint } : {}),
  };

  let verdict: GuardVerdict | null = null;
  try {
    if (event.command !== undefined) verdict = evaluateCommand(event.command, ctx);
    if (event.fileOp && !verdict) verdict = evaluateFileTool(event.fileOp.kind, event.fileOp.paths, ctx);
  } catch {
    verdict = { rule: "unparseable", id: "invalid-input", reason: "Cannot safely inspect this tool call." };
  }

  if (!verdict) return { decision: "allow" };

  const subject = event.command ?? event.fileOp?.paths.join(", ") ?? event.toolName;
  const reason = `[mon:${verdict.rule}] ${verdict.reason.slice(0, 1000)}`;
  const detail = `${verdict.id} (${event.toolName}): ${subject.slice(0, 400)}`;
  return report(`guard:${verdict.rule}`, reason, detail, `${opts.agent}:${event.toolName}`, verdict);
}

/** CLI entry point for `mon hook <agent>`. Wraps everything so crashes never silently pass. */
export async function runHook(agent: AgentName): Promise<number> {
  let mode: GuardMode = "enforce";
  let timer: ReturnType<typeof setTimeout> | undefined;
  let result: HookDecision;
  try {
    const loaded = loadGuardPolicy(policyPath());
    mode = "error" in loaded ? loaded.mode : loaded.policy.mode;
    const maxBytes = "error" in loaded ? DEFAULT_GUARD_POLICY.maxInputBytes : loaded.policy.maxInputBytes;
    const input = await Promise.race([
      readBoundedStdin(process.stdin, maxBytes),
      new Promise<null>((done) => { timer = setTimeout(() => done(null), 1500); }),
    ]);
    result = await evaluateHookInput(input
      ? { agent, stdinText: input.text, tooLarge: input.tooLarge }
      : { agent, timedOut: true }, loaded);
  } catch {
    result = { decision: mode === "observe" ? "allow" : "deny", reason: "[mon:internal-error] Cannot evaluate the tool call." };
  } finally {
    clearTimeout(timer);
  }
  const out = formatHookResponse(agent, result);
  process.stdout.write(`${out.stdout}\n`);
  return out.exitCode;
}

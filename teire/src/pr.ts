// Dependabot pull requests: no worker, no fix. The PR head is checked out in a throwaway worktree and
// the repo's own install, lint, typecheck, test and build run there. The verdict goes on a card;
// the owner merges on GitHub himself.
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "./config";
import { buildLinuxSandboxArgv, envValue, execute, findBwrap, nullDevice, privateMode, redact, reducedEnv, SAFE_GIT, safeGitEnv, safeGitOptions, type Env } from "./process";
import { startRegistryProxy, type ProxyOptions } from "./proxy";
import { ownerRepo } from "./ship";

const SCRIPTS = ["lint", "typecheck", "test", "build"] as const;

export const INSTALL = /^(?:(?:pnpm|bun|npm) (?:install|ci)|uv (?:sync|venv|pip install))(?:\s+[^&|;\n]*)?$/;
/** A script made to succeed, or that ran nothing, proves nothing. */
export const HOLLOW_SCRIPT = /^\s*(?:echo|true|exit 0|:)(?:\s|$)|(?:\|\||;)\s*(?:true|exit 0|:|echo\b.*)\s*$/;
export const HOLLOW_OUTPUT = /No tasks were executed|No test files found|no tests? (?:found|specified|ran)|collected 0 items|\bRan 0 tests\b|^\s*0 passing\b|^\s*Tests\s+0 passed/im;

/** Whether a command that succeeded says something of the change: not an install, a script made to succeed, nor a run of no test. */
export const proves = (command: string, scripts: Record<string, string>, output: string): boolean =>
  !INSTALL.test(command) && !HOLLOW_SCRIPT.test(scripts[command.split(" run ")[1] ?? ""] ?? "") && !HOLLOW_OUTPUT.test(output);

/** Commands the repo itself defines, in order: frozen install first, then the scripts it has. */
export function planCommands(dir: { has: (file: string) => boolean; scripts: Record<string, string> }): string[] {
  const js = dir.has("pnpm-lock.yaml") ? "pnpm" : dir.has("bun.lock") || dir.has("bun.lockb") ? "bun" : dir.has("package-lock.json") ? "npm" : null;
  if (js) {
    const install = js === "npm" ? "npm ci" : `${js} install --frozen-lockfile`;
    const named = SCRIPTS.filter(s => dir.scripts[s]);
    // Many repositories have a single "check" that runs them all.
    return [install, ...(named.length || !dir.scripts.check ? named : ["check"]).map(s => `${js} run ${s}`)];
  }
  const pytest = dir.has("tests") || dir.has("pytest.ini");
  if (dir.has("uv.lock")) return ["uv sync --frozen", ...(pytest ? ["uv run pytest -q"] : [])];
  if (dir.has("requirements.txt")) {
    const reqs = ["requirements.txt", "requirements-dev.txt"].filter(f => dir.has(f)).map(f => `-r ${f}`).join(" ");
    return ["uv venv -q .venv", `uv pip install -q ${reqs}`, ...(pytest ? [".venv/bin/python -m pytest -q"] : [])];
  }
  return [];
}

export interface PrStep { command: string; exit: number | null; timedOut: boolean; durationMs: number; tail: string;
  /** The first run failed and the second did not: a test timed on a loaded machine, or an unstable one. */
  retried?: true }
export interface PrReceipt {
  version: 1; repo: string; pr: number; head: string; checkedAt: string;
  verdict: "pass" | "fail" | "no-check" | "blocked"; steps: PrStep[]; blocked?: string;
}

export interface Sandbox {
  prefix: string[];
  runEnv: Env;
  runHome: string;
  runTmp: string;
  blocked?: string;
  close: () => void;
}

/** Reason a network-isolated PR sandbox cannot start here, or null when Linux bwrap is present. */
export function sandboxBlockReason(env: Env, platform: NodeJS.Platform = process.platform): string | null {
  if (platform !== "linux") return "network isolation is only implemented on Linux: the PR's code never runs with the host network";
  if (!findBwrap(env)) return "bubblewrap (bwrap) is not installed: the PR's code never runs unsandboxed";
  return null;
}

/** Creates the isolated HOME/TMPDIR, registry proxy socket and bwrap prefix shared by pr-check and bump. */
export async function createSandbox(params: {
  parent: string; writable: string[]; env: Env; secrets?: string[]; proxyOptions?: ProxyOptions;
}): Promise<Sandbox> {
  const runHome = join(params.parent, "home"), runTmp = join(params.parent, "tmp");
  mkdirSync(runHome, { recursive: true, mode: 0o700 }); mkdirSync(runTmp, { recursive: true, mode: 0o700 });
  const cache = join(runHome, ".cache");
  const runEnv: Env = {
    ...(params.env.PATH ? { PATH: params.env.PATH } : {}), ...(params.env.LANG ? { LANG: params.env.LANG } : {}), HOME: runHome, TMPDIR: runTmp, CI: "1",
    XDG_CONFIG_HOME: join(runHome, ".config"), XDG_CACHE_HOME: cache, XDG_DATA_HOME: join(runHome, ".local/share"),
    // Package manager stores and caches would otherwise point into the real home, which is read-only here.
    npm_config_store_dir: join(cache, "pnpm-store"), pnpm_config_store_dir: join(cache, "pnpm-store"),
    npm_config_cache: join(cache, "npm"),
    UV_CACHE_DIR: join(cache, "uv"), BUN_INSTALL_CACHE_DIR: join(cache, "bun"),
  };
  const homes = [...new Set([params.env.HOME, homedir()].filter((h): h is string => Boolean(h)))];
  const blockReason = sandboxBlockReason(params.env);
  if (blockReason) return { prefix: [], runEnv, runHome, runTmp, blocked: blockReason, close: () => {} };
  const bwrap = findBwrap(params.env)!;
  const socket = join(params.parent, "proxy.sock");
  const proxy = await startRegistryProxy(socket, params.proxyOptions);
  const prefix = prSandboxArgv({ bwrap, homes, writable: [...params.writable, runHome, runTmp], socket, gits: await throwawayGit(params.parent, params.writable, params.env) });
  const probe = await execute([...prefix, "/bin/true"], params.parent, runEnv, 30_000);
  if (probe.code !== 0) {
    proxy.close();
    return { prefix: [], runEnv, runHome, runTmp, blocked: `network isolation is unavailable: ${redact(probe.stderr.trim().slice(-300), params.secrets ?? [])}`, close: () => {} };
  }
  return { prefix, runEnv, runHome, runTmp, close: () => proxy.close() };
}

/**
 * A linked worktree points to the git folder of its repository, which the sandbox hides: `git config` in an install script or
 * `git ls-files` in a test would fail. Each one gets a throwaway git folder there instead: one commit, no remote, no history.
 */
export async function throwawayGit(parent: string, dirs: string[], env: Env): Promise<[string, string][]> {
  const out: [string, string][] = [];
  for (const [i, dir] of dirs.entries()) {
    const file = join(dir, ".git");
    if (!lstatSync(file, { throwIfNoEntry: false })?.isFile()) continue;
    const target = /^gitdir: (\/.+)$/m.exec(readFileSync(file, "utf8"))?.[1], copy = join(parent, `git-${i}`);
    if (!target) continue;
    const git = (...args: string[]) => execute(["git", ...SAFE_GIT, "--git-dir", copy, ...args], parent, safeGitEnv(env), 120_000);
    const steps = [["init", "--quiet", "--bare"], ["fetch", "--quiet", "--no-tags", "--depth=1", `file://${dir}`, "HEAD"], ["update-ref", "--no-deref", "HEAD", "FETCH_HEAD"],
      ["config", "core.bare", "false"], ["--work-tree", dir, "read-tree", "HEAD"]];
    let ok = true;
    for (const step of steps) ok = ok && (await git(...step)).code === 0;
    rmSync(join(copy, "FETCH_HEAD"), { force: true });
    // Without it the checks run as before: what needs git fails on both sides and proves nothing.
    if (ok) out.push([copy, target]);
  }
  return out;
}

/** argv prefix running a command with no network but the registry proxy listening on `socket`. */
export function prSandboxArgv(params: { bwrap: string; homes: string[]; writable: string[]; socket: string; gits?: [string, string][] }): string[] {
  // Bound under /run so neither Bun nor the forwarder depends on what the masked homes still show.
  const argv = buildLinuxSandboxArgv({ homes: params.homes, writable: params.writable, writableBinds: params.gits, binds: [
    [process.execPath, "/run/teire/bun"], [join(import.meta.dir, "forward.ts"), "/run/teire/forward.ts"], [params.socket, "/run/teire/proxy.sock"],
  ] });
  argv[0] = params.bwrap;
  return [...argv, "/run/teire/bun", "--no-env-file", "/run/teire/forward.ts", "/run/teire/proxy.sock"];
}

/**
 * git environment that authenticates github.com with GH_TOKEN through GIT_CONFIG_* variables, so the
 * token never appears in a URL, an argument list or a log. Without GH_TOKEN, only public repos work.
 */
export function githubAuthEnv(env: Env, platform: NodeJS.Platform = process.platform): Env {
  const out: Env = { ...reducedEnv(env, platform), GIT_CONFIG_GLOBAL: nullDevice(platform), GIT_CONFIG_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0" };
  const ghToken = envValue(env, "GH_TOKEN", platform);
  if (ghToken) Object.assign(out, {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${ghToken}`).toString("base64")}`,
  });
  return out;
}

/**
 * The PR head comes either from a local checkout (`origin`) or, with `repo`, straight from GitHub into a
 * throwaway folder: no clone has to live on the machine.
 */
export async function prCheck(p: { origin?: string; repo?: string; pr: number; commands: string[]; out: string; timeoutMs: number }, env: Env): Promise<PrReceipt> {
  const { config } = loadConfig(env);
  const owner = config.owner;
  const earlyBlock = sandboxBlockReason(env);
  if (earlyBlock) {
    const repo = p.repo ? (/^[A-Za-z0-9._-]+$/.test(p.repo) ? p.repo : null) : null;
    if (p.repo && !repo) throw new Error("--repo must be one of the owner's repository names");
    const receipt: PrReceipt = { version: 1, repo: repo ?? p.origin?.split(/[\\/]/).filter(Boolean).pop() ?? "", pr: p.pr, head: "", checkedAt: new Date().toISOString(), verdict: "blocked", steps: [], blocked: earlyBlock };
    writeFileSync(p.out, JSON.stringify(receipt, null, 2) + "\n", { mode: privateMode(false) });
    return receipt;
  }
  const secrets = env.GH_TOKEN ? [env.GH_TOKEN, Buffer.from(`x-access-token:${env.GH_TOKEN}`).toString("base64")] : [];
  const localGitEnv = safeGitEnv(env);
  let gitOptions: string[] = [...SAFE_GIT];
  const git = async (args: string[], cwd: string, e = localGitEnv, opts = gitOptions) => {
    const r = await execute(["git", ...opts, ...args], cwd, e, 300_000);
    if (r.code !== 0) throw new Error(`git ${args[0]} failed: ${redact((r.stderr || r.stdout).trim().slice(-300), secrets)}`);
    return r.stdout.trim();
  };
  const parent = mkdtempSync(join(tmpdir(), `teire-pr-${p.pr}-`));
  const dir = join(parent, "repo");
  let blocked: string | undefined, proven = false;
  const ref = `refs/teire/pr-${p.pr}`;
  let repo: string | null, head: string;
  const steps: PrStep[] = [];
  let sandbox: Sandbox | undefined;
  try {
    if (p.repo) {
      repo = /^[A-Za-z0-9._-]+$/.test(p.repo) ? p.repo : null;
      if (!repo) throw new Error("--repo must be one of the owner's repository names");
      await git(["init", "--quiet", dir], parent);
      await git(["fetch", "--quiet", "--depth=1", `https://github.com/${owner}/${repo}.git`, `+refs/pull/${p.pr}/head:${ref}`], dir, githubAuthEnv(env));
      await git(["checkout", "--quiet", "--detach", ref], dir);
      head = await git(["rev-parse", "HEAD"], dir);
    } else {
      const origin = p.origin!;
      gitOptions = await safeGitOptions(origin, localGitEnv);
      repo = ownerRepo(await git(["remote", "get-url", "origin"], origin), owner);
      if (!repo) throw new Error(`origin is not one of ${owner}'s GitHub repositories`);
      await git(["fetch", "--quiet", "origin", `+refs/pull/${p.pr}/head:${ref}`], origin);
      head = await git(["rev-parse", ref], origin);
      await git(["worktree", "add", "--no-checkout", "--quiet", "--detach", dir, head], origin);
      const wtOptions = await safeGitOptions(dir, localGitEnv);
      await git(["checkout", "--quiet", "--detach", head], dir, localGitEnv, wtOptions);
    }
    const pkg = join(dir, "package.json");
    const scripts = existsSync(pkg) ? (JSON.parse(readFileSync(pkg, "utf8")).scripts ?? {}) : {};
    const commands = p.commands.length ? p.commands : planCommands({ has: f => existsSync(join(dir, f)), scripts });
    // The PR's code runs sandboxed: no token in its environment, an empty temporary HOME, the real
    // homes' credentials unreadable, writes confined to the checkout, no network but the package registries.
    sandbox = await createSandbox({ parent, writable: [dir], env, secrets });
    blocked = sandbox.blocked;
    for (const command of blocked ? [] : commands) {
      const { prefix, runEnv } = sandbox, run = () => execute([...prefix, "/bin/sh", "-c", command], dir, runEnv, p.timeoutMs);
      let r = await run();
      const again = r.code !== 0 && !r.timedOut;
      if (again) r = await run();
      steps.push({ command, exit: r.code, timedOut: r.timedOut, durationMs: r.durationMs, tail: redact((r.stdout + r.stderr).slice(-1500), secrets), ...(again && r.code === 0 ? { retried: true } : {}) });
      if (r.code !== 0) break;
      proven ||= proves(command, scripts, `${r.stdout}\n${r.stderr}`);
    }
  } finally {
    sandbox?.close();
    if (p.origin) {
      await execute(["git", ...gitOptions, "worktree", "remove", "--force", dir], p.origin, localGitEnv, 60_000);
      await execute(["git", ...gitOptions, "update-ref", "-d", ref], p.origin, localGitEnv, 10_000);
    }
    rmSync(parent, { recursive: true, force: true });
  }
  const verdict = blocked ? "blocked" : steps.some(s => s.exit !== 0) ? "fail" : proven ? "pass" : "no-check";
  const receipt: PrReceipt = { version: 1, repo: repo!, pr: p.pr, head: head!, checkedAt: new Date().toISOString(), verdict, steps, ...(blocked ? { blocked } : {}) };
  writeFileSync(p.out, JSON.stringify(receipt, null, 2) + "\n", { mode: privateMode(false) });
  return receipt;
}

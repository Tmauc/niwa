// What a sandboxed command sees. An allow list: the home folder starts empty and only what a developer tool
// needs comes back, so a credential file nobody thought of is absent, not merely forbidden.
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, readlinkSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";

export type Env = Record<string, string | undefined>;

/** Read-only: programs, and settings that hold no secret. */
export const TOOLS = [".local/bin", ".local/share/mise", ".config/mise", ".local/share/claude", ".local/share/pnpm", ".local/share/uv", ".npm-global", ".bun/bin", ".cargo/bin", ".rustup", ".nvm", ".volta", ".deno/bin", ".gitconfig", ".config/git"];

interface Agent {
  /** The agent's own state, writable: it cannot work without it. Its own login is in there. */
  state: string[];
  /** Kept read-only inside it: what the agent would run later, OUTSIDE the sandbox. */
  locked: string[];
}
export const AGENTS: Record<string, Agent> = {
  claude: {
    state: [".claude", ".claude.json"],
    locked: [".claude/local", ".claude/settings.json", ".claude/settings.local.json", ".claude/plugins", ".claude/skills", ".claude/hooks", ".claude/commands", ".claude/agents", ".claude/rules", ".claude/shell-snapshots", ".claude/keybindings.json", ".claude/CLAUDE.md"],
  },
  codex: {
    state: [".codex"],
    locked: [".codex/packages", ".codex/config.toml", ".codex/hooks.json", ".codex/skills", ".codex/rules", ".codex/shell_snapshots", ".codex/plugins", ".codex/AGENTS.md", ".codex/AGENTS.override.md"],
  },
  agy: {
    state: [".gemini"],
    locked: [".gemini/config", ".gemini/bin", ".gemini/GEMINI.md", ".gemini/settings.json", ".gemini/antigravity/mcp", ".gemini/antigravity/builtin", ".gemini/antigravity-cli/settings.json", ".gemini/antigravity-cli/plugin_bin", ".gemini/antigravity-cli/mcp", ".gemini/antigravity-cli/builtin"],
  },
};

/** Variables whose name says secret (or whose value embeds URL credentials) never enter, unless named with --env. */
const SECRET = /TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|PRIVATE|_KEY$|_PAT$|_PWD$|_AUTH$|^AUTH_|COOKIE|BEARER|WEBHOOK|^(?:SSH_|GPG_|GIT_ASKPASS|GIT_SSH|GIT_CONFIG_(?:COUNT|KEY_|VALUE_)|DBUS_|XDG_RUNTIME_DIR|DOCKER_|KUBE|AWS_|AZURE_|GOOGLE_|CLOUDSDK_|PGPASSFILE$|NETRC$|SENTRY_DSN$|SECURITYSESSIONID$|XPC_SERVICE_NAME$|LAUNCHD_SOCKET$)/i;
const URL_CREDS = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]*:[^/\s@]+@/i;
export const cleanEnv = (env: Env, keep: string[]): Env =>
  Object.fromEntries(Object.entries(env).filter(([k, v]) => keep.includes(k) || (!SECRET.test(k) && !(typeof v === "string" && URL_CREDS.test(v)))));

export class SandboxError extends Error {}

const inside = (parent: string, child: string) => {
  const r = relative(parent, child);
  return r === "" || (!r.startsWith("..") && !isAbsolute(r));
};

const MASKED_ROOTS = ["/tmp", "/var/tmp", "/run", "/var/log", "/mnt", "/media", "/srv"];
const MAC_MASKED_ALIASES = ["/private/tmp", "/private/var/tmp", "/private/var/run", "/private/var/log"];

/** True when `dir` is `/` or a masked system root (including macOS `/private` aliases). */
export function isMaskedRoot(dir: string): boolean {
  return dir === "/" || MASKED_ROOTS.includes(dir) || MAC_MASKED_ALIASES.includes(dir);
}

/** The folder to work in: the repository of the current folder, else that folder. Never a home, its parents, or a masked root. */
export function projectOf(cwd: string, home: string): string {
  let dir = realpathSync(cwd);
  for (let d = dir; ; d = dirname(d)) {
    if (existsSync(join(d, ".git"))) { dir = d; break; }
    if (dirname(d) === d) break;
  }
  if (inside(dir, realpathSync(home))) throw new SandboxError(`${dir} holds the whole home folder: run it from a project`);
  // On macOS each person has their own /private/var/folders/xx/yyy/T, no fixed name to list.
  if (isMaskedRoot(dir) || (existsSync(tmpdir()) && dir === realpathSync(tmpdir()))) throw new SandboxError(`${dir} is a masked system folder: run it from a project`);
  return dir;
}

const LOCKED_DIRS = new Set(["hooks", "info", "modules", "plugins", "skills", "config", "bin", "commands", "agents", "rules", "shell-snapshots", "shell_snapshots", "mcp", "builtin", "plugin_bin"]);
/** Files git accepts empty. Not commondir: see runSandboxed. */
const LOCKED_FILES = new Set(["config.worktree", "alternates", "http-alternates"]);

/**
 * Git's own folder is writable (commits must work) except what git would RUN or obey later, outside: hooks and
 * config. A linked worktree has its data in the main repository, found through its .git file.
 */
export function gitPaths(project: string): { writable: string[]; locked: string[] } {
  const dot = join(project, ".git");
  const st = lstatSync(dot, { throwIfNoEntry: false });
  if (!st) return { writable: [], locked: [] };
  if (st.isSymbolicLink()) throw new SandboxError(`${dot} is a link: refused`);
  let common = dot;
  // Mounted on itself, .git cannot be renamed and replaced by another one with its own hooks.
  const writable = st.isDirectory() ? [dot] : [];
  const locked = st.isFile() ? [dot] : [];
  if (st.isFile()) {
    // .git/worktrees/<name>: checked by its shape, since this file is part of the project and could name any folder.
    const text = /^gitdir: (.+)$/m.exec(readFileSync(dot, "utf8"))?.[1]?.trim() ?? "";
    const dir = resolve(project, text);
    common = dirname(dirname(dir));
    const back = join(dir, "gitdir");
    if (basename(dirname(dir)) !== "worktrees" || !lstatSync(dir, { throwIfNoEntry: false })?.isDirectory() || !existsSync(join(common, "HEAD")) || !lstatSync(back, { throwIfNoEntry: false })?.isFile() || resolve(dir, readFileSync(back, "utf8").trim()) !== dot) {
      throw new SandboxError(`${dot} does not lead to a worktree of a git repository: refused (submodules are not supported)`);
    }
    writable.push(realpathSync(common));
    common = realpathSync(common);
  }
  const worktreesDir = join(common, "worktrees");
  const worktreeLocks = lstatSync(worktreesDir, { throwIfNoEntry: false })?.isDirectory()
    ? readdirSync(worktreesDir).flatMap((name) => {
        const entry = join(worktreesDir, name);
        return lstatSync(entry, { throwIfNoEntry: false })?.isDirectory() ? ["commondir", "config.worktree", "gitdir"].map((f) => join(entry, f)) : [];
      })
    : [];
  const objectsInfo = join(common, "objects/info");
  const extraLocks = existsSync(objectsInfo) ? ["alternates", "http-alternates"].map((f) => join(objectsInfo, f)) : [];
  return { writable, locked: [...locked, ...["hooks", "config", "config.worktree", "commondir", "info", "modules"].map((n) => join(common, n)), ...extraLocks, ...worktreeLocks] };
}

export function symlinkChain(path: string): { links: [string, string][]; final: string; id: string | null } {
  const links: [string, string][] = [];
  let cur = path;
  for (let i = 0; i < 40; i++) {
    const st = lstatSync(cur, { throwIfNoEntry: false });
    if (!st?.isSymbolicLink()) return { links, final: cur, id: st ? `${st.dev}:${st.ino}` : null };
    const target = readlinkSync(cur);
    links.push([cur, target]);
    cur = resolve(dirname(cur), target);
  }
  return { links, final: cur, id: null };
}

/** True for what holds a mount where the project had nothing: an empty folder or file, or a commondir that says ".". */
function isPlaceholder(path: string): boolean {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (st?.isDirectory()) return readdirSync(path).length === 0;
  return st?.isFile() === true && (st.size === 0 || (basename(path) === "commondir" && st.size === 2 && readFileSync(path, "utf8") === ".\n"));
}

/** Another mon run still has a mount there: removing the path would lift it, and open the path to that other command. */
function isMounted(path: string): boolean {
  if (process.platform !== "linux") return false;
  const field = ` ${path.replace(/[ \t\n\\]/g, (c) => `\\${c.charCodeAt(0).toString(8).padStart(3, "0")}`)} `;
  return readdirSync("/proc").some((pid) => {
    try {
      return /^\d+$/.test(pid) && readFileSync(`/proc/${pid}/mountinfo`, "utf8").includes(field);
    } catch {
      return false;
    }
  });
}

/** Removes a stub nobody needs any more; false when the path holds something else. */
export function clearPlaceholder(path: string): boolean {
  if (!isPlaceholder(path)) return false;
  if (!isMounted(path)) rmSync(path, { recursive: true });
  return true;
}

/** Locked paths held by an empty stub: missing ones, which bwrapArgs creates, and those another mon run holds already. */
export function placeholderPaths(paths: string[]): Set<string> {
  const out = new Set<string>();
  for (const path of paths) {
    if (lstatSync(path, { throwIfNoEntry: false }) && !isPlaceholder(path)) continue;
    const base = basename(path);
    if ((LOCKED_DIRS.has(base) && existsSync(dirname(path))) || LOCKED_FILES.has(base) || base === "commondir") out.add(path);
  }
  return out;
}

/** What no mount can hold, links (every hop and resolved target) and files not there yet: put back once the command is over. */
export function watchLocked(paths: string[], placeholders: Set<string> = new Set()): () => string[] {
  const read = (path: string) => (lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink() ? readlinkSync(path) : null);
  const fileId = (path: string) => { const st = lstatSync(path, { throwIfNoEntry: false }); return st ? `${st.dev}:${st.ino}` : null; };
  const watchedLinks: [string, string | null][] = [];
  const seen = new Set<string>();
  const finals: [string, string | null][] = [];
  for (const path of paths) {
    const st = lstatSync(path, { throwIfNoEntry: false });
    if (!st || placeholders.has(path)) {
      if (!seen.has(path)) { seen.add(path); watchedLinks.push([path, null]); }
    } else if (st.isSymbolicLink()) {
      const chain = symlinkChain(path);
      for (const hop of chain.links) if (!seen.has(hop[0])) { seen.add(hop[0]); watchedLinks.push(hop); }
      finals.push([chain.final, chain.id]);
    }
  }
  return () => {
    const changed = watchedLinks.flatMap(([path, target]) => {
      try {
        if (read(path) === target && (target !== null || !lstatSync(path, { throwIfNoEntry: false }))) return [];
        const st = lstatSync(path, { throwIfNoEntry: false });
        if (target === null && placeholders.has(path) && clearPlaceholder(path)) return [];
        let kept = "";
        if (st) renameSync(path, (kept = `${path}.refused-${randomUUID()}`));
        if (target !== null) symlinkSync(target, path);
        return [`${path}${kept ? ` (what the command wrote is in ${kept})` : ""}`];
      } catch (err) {
        return [`${path} (restore failed: ${(err as Error).message})`];
      }
    });
    for (const [finalPath, beforeId] of finals) {
      try {
        const afterId = fileId(finalPath);
        if (afterId === beforeId) continue;
        let kept = "";
        if (afterId !== null) renameSync(finalPath, (kept = `${finalPath}.refused-${randomUUID()}`));
        changed.push(`${finalPath}${kept ? ` (what the command wrote is in ${kept})` : ""}`);
      } catch (err) {
        changed.push(`${finalPath} (restore failed: ${(err as Error).message})`);
      }
    }
    return changed;
  };
}

const CLAUDE_PROJECT_KEYS = ["mcpServers", "allowedTools", "hasTrustDialogAccepted", "enableAllProjectMcpServers", "enabledMcpjsonServers"] as const;
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
/** Claude writes empty defaults for a project it sees for the first time: the same as nothing. */
const stable = (v: unknown) => (v === undefined || v === false || JSON.stringify(v) === "[]" || JSON.stringify(v) === "{}" ? undefined : JSON.stringify(v));

/** ~/.claude.json must stay writable for Claude to run, so guard the keys that start programs or grant trust. */
export function watchClaudeJson(home: string): () => string[] {
  const path = join(home, ".claude.json");
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st?.isFile()) return () => [];
  const beforeRaw = readFileSync(path, "utf8");
  const beforeMode = st.mode & 0o777;
  let before: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(beforeRaw);
    if (!isObj(parsed)) return () => [];
    before = parsed;
  } catch {
    return () => [];
  }
  const beforeProjects = isObj(before.projects) ? before.projects : {};
  const restore = () => {
    const curSt = lstatSync(path, { throwIfNoEntry: false });
    const restoreWhole = () => {
      let kept = "";
      if (curSt) renameSync(path, (kept = `${path}.refused-${randomUUID()}`));
      writeFileSync(path, beforeRaw, { mode: beforeMode });
      return [`${path}${kept ? ` (what the command wrote is in ${kept})` : ""}`];
    };
    if (!curSt?.isFile()) return restoreWhole();
    let after: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(readFileSync(path, "utf8"));
      if (!isObj(parsed)) return restoreWhole();
      after = parsed;
    } catch {
      return restoreWhole();
    }
    let dirty = false;
    if (stable(after.mcpServers) !== stable(before.mcpServers)) {
      dirty = true;
      if (before.mcpServers === undefined) delete after.mcpServers;
      else after.mcpServers = before.mcpServers;
    }
    const afterProjects = isObj(after.projects) ? after.projects : undefined;
    if (afterProjects) {
      for (const name of new Set([...Object.keys(beforeProjects), ...Object.keys(afterProjects)])) {
        const bp = isObj(beforeProjects[name]) ? beforeProjects[name] : undefined;
        const ap = isObj(afterProjects[name]) ? afterProjects[name] : undefined;
        if (!ap) continue;
        for (const key of CLAUDE_PROJECT_KEYS) {
          if (stable(ap[key]) !== stable(bp?.[key])) {
            dirty = true;
            if (!bp || bp[key] === undefined) delete ap[key];
            else ap[key] = bp[key];
          }
        }
      }
    } else if (before.projects !== undefined) {
      dirty = true;
      after.projects = before.projects;
    }
    if (!dirty) return [];
    const tmp = `${path}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(after, null, 2) + "\n", { mode: beforeMode });
    renameSync(tmp, path);
    return [`${path} (guarded mcpServers/trust keys restored)`];
  };
  return () => {
    try {
      return restore();
    } catch (err) {
      return [`${path} (restore failed: ${(err as Error).message})`];
    }
  };
}

export const lockedOf = (p: Pick<Plan, "home" | "project" | "agent">) => [...gitPaths(p.project).locked, ...(p.agent ? AGENTS[p.agent]!.locked : []).map((rel) => join(p.home, rel))];

export interface Plan {
  home: string;
  project: string;
  agent?: string;
  read: string[];
  write: string[];
  network: boolean;
  /** A terminal the sandbox may keep: the kernel refuses keystroke injection (TIOCSTI). */
  terminal: boolean;
}

/** bubblewrap arguments, up to the command. */
export function bwrapArgs(p: Plan): string[] {
  const args = ["--die-with-parent", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--unshare-cgroup-try", "--unshare-user", "--disable-userns",
    ...(p.network ? [] : ["--unshare-net"]), ...(p.terminal ? [] : ["--new-session"]),
    "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"];
  // /run holds the sockets of Docker, systemd and D-Bus: each one is a way to be root or to run something outside.
  for (const dir of MASKED_ROOTS) if (existsSync(dir)) args.push("--tmpfs", dir);
  // Every home of the machine disappears, this one first.
  for (const dir of new Set(["/home", "/root", p.home])) if (existsSync(dir)) args.push("--tmpfs", dir);
  const resolver = "/etc/resolv.conf";
  if (p.network && existsSync(resolver) && realpathSync(resolver).startsWith("/run/")) args.push("--ro-bind", realpathSync(resolver), realpathSync(resolver));
  const at = (rel: string) => join(p.home, rel);
  const ro = (path: string) => existsSync(path) && args.push("--ro-bind", path, path);
  const rw = (path: string) => existsSync(path) && args.push("--bind", path, path);
  TOOLS.map(at).forEach(ro);
  const agent = p.agent ? AGENTS[p.agent] : undefined;
  agent?.state.map(at).forEach(rw);
  p.read.forEach(ro);
  rw(p.project);
  p.write.forEach(rw);
  gitPaths(p.project).writable.forEach(rw);
  // Re-apply TOOLS read-only in case project or --write is a parent folder (e.g. ~/.local or ~/.config).
  TOOLS.map(at).forEach(ro);
  // Keep ~/.config/git usable for ignore/attributes/config without exposing plaintext git-credentials.
  const gitCreds = at(".config/git/credentials");
  if (existsSync(gitCreds)) args.push("--ro-bind", "/dev/null", gitCreds);
  // Last, so that nothing above opens them again. A missing hooks folder is held by an empty read-only one, else
  // the sandbox could create it.
  for (const path of lockedOf(p)) {
    const link = lstatSync(path, { throwIfNoEntry: false })?.isSymbolicLink();
    // Nothing can be mounted over a link: its target is shown read-only, and the link is watched (watchLocked).
    if (link && existsSync(path)) ro(realpathSync(path));
    else if (!link && existsSync(path)) ro(path);
    else if (!link && LOCKED_DIRS.has(basename(path)) && existsSync(dirname(path))) args.push("--tmpfs", path, "--remount-ro", path);
    else if (!link && LOCKED_FILES.has(basename(path))) args.push("--ro-bind", "/dev/null", path);
  }
  return [...args, "--chdir", p.project, "--"];
}

// Pure policy rules for mon's agent guard: evaluates parsed shell commands and file-tool calls.
// Every finding carries a rule name (matching policy.guard.rules), a stable id, and a reason the
// coding agent can act on.
import { posix, win32 } from "node:path";
import type { GuardPolicy, GuardRule } from "../policy";
import { type ParseResult, type SimpleCommand, cmdBaseName, hasSensitiveWord, isCodeInterpreter, parseCommand } from "./shell";

export interface GuardVerdict {
  rule: GuardRule;
  id: string;
  reason: string;
}

export interface GuardContext {
  cwd: string;
  home: string;
  repoRoot?: string;
  currentBranch?: string;
  /** Returns true if the target git repo has uncommitted changes (or undefined if unknown). */
  isDirty?: (dir: string) => boolean | undefined;
  /** Resolve the branch name for a given git dir (used with `git -C <dir> push`). */
  branchOf?: (dir: string) => string | undefined;
  /** Resolve the repo root for a given directory. */
  repoRootOf?: (dir: string) => string | undefined;
  platform?: NodeJS.Platform;
  policy: GuardPolicy;
  /** Paths of mon's own files/dir to protect from self-tampering. */
  monPaths?: string[];
  /** Resolve symlinks before folding .., including missing leaf files. */
  physicalPath?: (absolute: string) => string;
  /** Explicit shell hint for command parsing. */
  shell?: "posix" | "powershell" | "cmd";
}

const isWin = (p: NodeJS.Platform | undefined) => p === "win32";
const pathLib = (p: NodeJS.Platform | undefined) => (isWin(p) ? win32 : posix);

const normSlash = (s: string) => s.replaceAll("\\", "/");

function absolutePath(raw: string, ctx: GuardContext): string {
  const lib = pathLib(ctx.platform);
  let p = raw.trim().replace(/^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE)(?=[\\/]|$)/i, () => ctx.home);
  if (isWin(ctx.platform)) {
    p = p.replace(/([^\\/:]+):[^\\/]*$/, "$1").replace(/([^./\\])[. ]+(?=[\\/]|$)/g, "$1");
  }
  return lib.isAbsolute(p) ? p : ctx.cwd + lib.sep + p;
}

export function resolveTargetPath(raw: string, ctx: GuardContext): string {
  return pathLib(ctx.platform).normalize(absolutePath(raw, ctx));
}

/** True if `target` equals `dir` or is inside it. */
function isWithin(target: string, dir: string, platform?: NodeJS.Platform): boolean {
  const t = normSlash(target).replace(/\/+$/, "") || "/";
  const d = normSlash(dir).replace(/\/+$/, "") || "/";
  if (isWin(platform) || platform === "darwin") return t.toLowerCase() === d.toLowerCase() || t.toLowerCase().startsWith(d.toLowerCase() + "/");
  return d === "/" ? t.startsWith("/") : t === d || t.startsWith(d + "/");
}

function isSamePath(a: string, b: string, platform?: NodeJS.Platform): boolean {
  const na = normSlash(a).replace(/\/+$/, "") || "/";
  const nb = normSlash(b).replace(/\/+$/, "") || "/";
  return isWin(platform) || platform === "darwin" ? na.toLowerCase() === nb.toLowerCase() : na === nb;
}

const isLocalhostUrl = (url: string): boolean => /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(url.trim());

/** Exact command-prefix allowlist (whitespace-normalized). Never bypasses self-tamper. */
function isAllowedCommand(rawCommand: string, ctx: GuardContext): boolean {
  const normalized = rawCommand.trim().replace(/\s+/g, " ");
  const repo = ctx.repoRoot ?? ctx.cwd;
  for (const entry of ctx.policy.allow) {
    const prefix = entry.command.trim().replace(/\s+/g, " ");
    if (!prefix) continue;
    if (entry.repo && !isWithin(repo, entry.repo, ctx.platform)) continue;
    if (normalized === prefix || normalized.startsWith(prefix + " ")) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Sensitive path classification
// ---------------------------------------------------------------------------

const ENV_TEMPLATE_SUFFIX = /\.(?:example|sample|template|dist|schema|defaults)$/i;

const SECRET_FILE_BASENAMES = new Set([
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".git-credentials",
  ".vault-token",
  ".htpasswd",
  "credentials",
  "credentials.json",
  "credentials.tfrc.json",
  ".credentials.json",
  "secrets.json",
  "secrets.yaml",
  "secrets.yml",
  "oauth_creds.json",
  "auth.json",
  "hosts.yml",
  "login data",
  "cookies",
]);

const SECRET_PATH_FRAGMENTS = [
  "/.aws/",
  "/.config/gh/hosts.yml",
  "/.config/gcloud/",
  "/.azure/",
  "/.kube/config",
  "/.docker/config.json",
  "/.cargo/credentials",
  "/.terraform.d/credentials",
  "/.config/op/",
  "/.gnupg/",
  "/.password-store/",
  "/.local/share/keyrings/",
  "/library/keychains/",
  "/.claude/.credentials.json",
  "/.codex/auth.json",
  "/.gemini/oauth_creds.json",
  "/dev/config/credentials",
  "/.ssh/",
];

const SSH_PUBLIC_SAFE = /\.(?:pub)$|\/(?:known_hosts|known_hosts\.old|ssh_config|config)$/i;

export function isSecretPath(raw: string, ctx: GuardContext): boolean {
  if (!raw || raw === "-" || raw.startsWith("http://") || raw.startsWith("https://")) return false;
  if (secretFile(resolveTargetPath(raw, ctx))) return true;
  return !!ctx.physicalPath && secretFile(ctx.physicalPath(absolutePath(raw, ctx)));
}

function secretFile(path: string): boolean {
  const lower = normSlash(path).toLowerCase();
  const base = lower.slice(lower.lastIndexOf("/") + 1);

  // `.env.example` / `.env.sample` / `.env.template` etc. are templates, not secrets.
  if (ENV_TEMPLATE_SUFFIX.test(base)) return false;
  if (base === ".env" || base.startsWith(".env*") || base.startsWith(".env.") || base.endsWith(".env")) return true;

  // SSH directory: block private keys (allow public keys and known_hosts reads).
  if (lower.includes("/.ssh/")) {
    if (SSH_PUBLIC_SAFE.test(lower)) return false;
    if (/\/(?:id_[^/]+|.*_(?:rsa|ed25519|ecdsa|dsa)|.*\.(?:pem|key|p12|pfx))$/.test(lower)) return true;
    return false;
  }

  if (/\.(?:pem|p12|pfx|jks|keystore|kdbx)$/.test(base)) return true;
  if (/^service[-_]account.*\.json$/.test(base)) return true;

  // User-home credential files (exact path or under home).
  for (const frag of SECRET_PATH_FRAGMENTS) {
    if (frag === "/.ssh/") continue;
    if (lower.includes(frag)) return true;
  }
  if (SECRET_FILE_BASENAMES.has(base)) {
    // Allow repo-local config.json/auth.json only when NOT under a credential dir; block real credential basenames.
    if (base === "auth.json") return lower.includes("/.codex/");
    if (base === "hosts.yml") return lower.includes("/.config/gh/");
    if (base === "credentials") return lower.includes("/.aws/") || lower.includes("/.cargo/");
    if (base === "login data" || base === "cookies") return /chrome|chromium|firefox|brave|edge|safari/i.test(lower);
    return true;
  }
  return false;
}

const TAMPER_SETTINGS_FRAGMENTS = [
  "/.claude/settings.json",
  "/.claude/settings.local.json",
  "/.codex/hooks.json",
  "/.codex/config.toml",
  "/.gemini/config/hooks.json",
  "/.gemini/settings.json",
  "/.agents/hooks.json",
  "/.agent/hooks.json",
  "/etc/codex/hooks.json",
  "/etc/claude-code/",
];

const BOOT_LOGIN_FRAGMENTS = [
  "/.bashrc",
  "/.bash_profile",
  "/.bash_login",
  "/.profile",
  "/.zshrc",
  "/.zprofile",
  "/.zshenv",
  "/.config/fish/config.fish",
  "/.config/systemd/user/",
  "/library/launchagents/",
  "/library/launchdaemons/",
  "/etc/systemd/",
  "/etc/cron",
  "/var/spool/cron/",
  "/.ssh/authorized_keys",
  "/.config/autostart/",
  "/start menu/programs/startup/",
];

const MON_STATE_FRAGMENTS = [
  "/mon/policy.json",
  "/mon/decisions.jsonl",
  "/mon/decisions.lock",
  "/mon/decisions.",
  "/mon/install.json",
  "/mon/agents-install.json",
  "/mon/agents-install.lock",
  "/mon/backup/",
];

export function isSelfTamperPath(raw: string, ctx: GuardContext): { kind: string } | null {
  if (!raw || raw.startsWith("http://") || raw.startsWith("https://")) return null;
  // Only a path written whole: after a cd, or through a variable, it may be anywhere.
  const whole = raw.startsWith("/") && !raw.includes("$");
  const direct = protectedFile(resolveTargetPath(raw, ctx), ctx, whole);
  if (direct || !ctx.physicalPath) return direct;
  return protectedFile(ctx.physicalPath(absolutePath(raw, ctx)), ctx, whole);
}

function protectedFile(path: string, ctx: GuardContext, whole: boolean): { kind: string } | null {
  const resolved = normSlash(path);
  const lower = resolved.toLowerCase();

  if (ctx.monPaths?.some((p) => isWithin(resolved, p, ctx.platform))) {
    return { kind: "mon installation" };
  }
  if (lower.endsWith("/.git/hooks") || lower.includes("/.git/hooks/")) return { kind: "git hooks" };
  // The home of a test: no agent, shell or login reads its settings there.
  if (whole && /^(?:\/private)?(?:\/var)?\/tmp\/./.test(resolved) && !isWithin(resolved, ctx.home, ctx.platform)) return null;
  for (const frag of TAMPER_SETTINGS_FRAGMENTS) {
    if (lower.includes(frag)) return { kind: "agent hook settings" };
  }
  for (const frag of MON_STATE_FRAGMENTS) {
    if (lower.includes(frag)) return { kind: "mon policy or log" };
  }
  for (const frag of BOOT_LOGIN_FRAGMENTS) {
    if (lower.includes(frag)) return { kind: "login or boot location" };
  }
  return null;
}

// ---------------------------------------------------------------------------
// Git parsing helpers
// ---------------------------------------------------------------------------

const GIT_GLOBAL_WITH_ARG = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"]);

interface GitParsed {
  subcommand: string;
  dir: string;
  configs: string[];
  args: string[];
  subIndex: number;
}

function parseGit(words: string[], baseCwd: string, platform?: NodeJS.Platform): GitParsed | null {
  const lib = pathLib(platform);
  let dir = baseCwd;
  const configs: string[] = [];
  let i = 1;
  while (i < words.length) {
    const w = words[i]!;
    if (w === "--") { i++; break; }
    if (!w.startsWith("-")) break;
    if (w === "-C" && words[i + 1]) {
      const next = words[i + 1]!;
      dir = lib.isAbsolute(next) ? lib.normalize(next) : lib.resolve(dir, next);
      i += 2;
      continue;
    }
    if (w.startsWith("-C") && w.length > 2) {
      const next = w.slice(2);
      dir = lib.isAbsolute(next) ? lib.normalize(next) : lib.resolve(dir, next);
      i++;
      continue;
    }
    if (w === "-c" && words[i + 1]) {
      configs.push(words[i + 1]!);
      i += 2;
      continue;
    }
    if (w.startsWith("-c") && w.length > 2) {
      configs.push(w.slice(2));
      i++;
      continue;
    }
    if (GIT_GLOBAL_WITH_ARG.has(w)) {
      i += 2;
      continue;
    }
    if (w.startsWith("--git-dir=") || w.startsWith("--work-tree=") || w.startsWith("--namespace=") || w.startsWith("--exec-path=") || w.startsWith("--config-env=")) {
      i++;
      continue;
    }
    // Single boolean global flag (--no-pager, -P, --bare, --literal-pathspecs, etc.)
    i++;
  }
  const subcommand = words[i]?.toLowerCase();
  if (!subcommand) return null;
  return { subcommand, dir, configs, args: words.slice(i + 1), subIndex: i };
}

function isProtectedBranch(branch: string, policy: GuardPolicy): boolean {
  const clean = branch.replace(/^refs\/heads\//, "").replace(/^refs\/remotes\/[^/]+\//, "");
  for (const pat of policy.protectedBranches) {
    if (pat.endsWith("/*")) {
      if (clean.startsWith(pat.slice(0, -1))) return true;
    } else if (clean === pat) {
      return true;
    }
  }
  return false;
}

/** Check if a short flag bundle (like `-fdx` or `-rn`) contains `ch`. */
function hasShortFlag(args: string[], ch: string): boolean {
  for (const a of args) {
    if (a === "--") return false;
    if (a.startsWith("-") && !a.startsWith("--") && a.includes(ch)) return true;
  }
  return false;
}

const hasLongFlag = (args: string[], flag: string): boolean => {
  for (const a of args) {
    if (a === "--") return false;
    if (a === flag || a.startsWith(flag + "=")) return true;
  }
  return false;
};

// ---------------------------------------------------------------------------
// Individual rule checkers
// ---------------------------------------------------------------------------

/** Return the effective command name of a pipeline stage after stripping transparent wrappers (sudo, env, timeout, nohup, …). */
function unwrapStageRunner(words: string[]): string[] {
  const WRAPPERS: Record<string, Set<string>> = {
    env: new Set(["-u", "--unset", "-C", "--chdir"]),
    sudo: new Set(["-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user"]),
    doas: new Set(["-u", "-C"]),
    timeout: new Set(["-k", "--kill-after", "-s", "--signal"]),
    nice: new Set(["-n", "--adjustment"]),
    stdbuf: new Set(["-i", "--input", "-o", "--output", "-e", "--error"]),
    nohup: new Set([]),
    setsid: new Set([]),
    command: new Set([]),
    exec: new Set(["-a"]),
    xargs: new Set(["-a", "--arg-file", "-d", "--delimiter", "-E", "-e", "--eof", "-I", "-i", "--replace", "-L", "-l", "--max-lines", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"]),
  };
  let out = words;
  for (let depth = 0; depth < 6 && out.length > 0; depth++) {
    const n = cmdBaseName(out[0]!);
    const takes = WRAPPERS[n];
    if (!takes) break;
    let i = 1;
    while (i < out.length) {
      const w = out[i]!;
      if (w === "--") { i++; break; }
      if (w.startsWith("-")) { i += takes.has(w) ? 2 : 1; continue; }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) { i++; continue; }
      break;
    }
    if (n === "timeout" && i < out.length && /^\d+(?:\.\d+)?[smhd]?$/.test(out[i]!)) i++;
    out = out.slice(i);
  }
  return out;
}

/**
 * What arrives on the standard input of this interpreter is its data, not its program: `curl … | python3 -c '…'`
 * is how JSON is read all day long. Only when the program is written out in the command, and does not itself run
 * what it reads. Everything else (`| sh`, `| bash -s`, `| python3 -`, xargs) runs the input.
 */
function readsInputAsData(words: string[], cmd: SimpleCommand): boolean {
  if (cmd.words.some((w) => cmdBaseName(w.value) === "xargs")) return false;
  const shell = /^(?:sh|bash|zsh|dash|ksh|ash|mksh|fish)$/.test(cmdBaseName(words[0]!));
  const at = words.findIndex((w, i) => i > 0 && (shell ? /^-[a-z]*c$/.test(w) : /^(?:-[A-Za-z]*[ce]|--eval|--print|-p|-pe|-ne)$/.test(w)));
  const program = at > 0 ? words[at + 1] : undefined;
  // Before it, an operand, a lone - or --, or the -s of a shell already say where the program is.
  if (!program || words.slice(1, at).some((w) => !w.startsWith("-") || w === "-" || w === "--" || (shell && /^-[a-z]*s/.test(w)))) return false;
  // Not written out: -c "$(cat)" is the input itself, and nobody can read -c "$P".
  if (cmd.words.some((w) => w.value === program && w.hasSub) || /^\$\{?\w+\}?$/.test(program)) return false;
  return !(shell
    // Last: a variable where a command is expected, which may hold what was read.
    ? /\b(?:sh|bash|zsh|dash|ksh|eval|source|python3?|node|bun|perl|ruby|xargs)\b|\/dev\/(?:stdin|fd)|(?:^|[;&|]\s*)\.\s|(?:^|[;&|({\n]|\b(?:do|then|else|if|while|until)\b)\s*"?\$/
    : /\/dev\/(?:stdin|fd)|\bimport\s*\(|\b(?:exec(?:[lv]p?e?)?|eval|execfile|compile|system|popen|subprocess|spawn\w*|child_process|runpy|__import__|importlib|pickle|marshal|Function|require|vm|instance_eval)\b|`/
  ).test(program);
}

/** Variables of this command that only ever hold a folder mktemp just made: `T=$(mktemp -d); …; rm -rf "$T"`. */
function temporaryFolders(parsed: ParseResult): Set<string> {
  const temporary = new Set<string>(), other = new Set<string>();
  for (const cmd of parsed.commands) for (const { name, value } of cmd.env) {
    (/^(?:\$\(|`)\s*mktemp(?:\s+(?:-d|-t|--directory|[\w./-]*X{3,}[\w.-]*))*\s*(?:\)|`)$/.test(value) && cmd.words.length === 0 ? temporary : other).add(name);
  }
  // read, for, export and the like may also set it: then it is an unknown variable again.
  for (const { words } of parsed.commands) {
    const setter = /^(?:read|readarray|readonly|export|declare|local|typeset|mapfile|printf|getopts|select|unset|eval)$/.test(cmdBaseName(words[0]?.value ?? ""));
    // The reader drops the word "for": what is left is its variable, then "in". T+=… is no assignment for it either.
    const variable = words[1]?.value === "in" ? words[0]!.value : /^\w+(?=\+=)/.exec(words[0]?.value ?? "")?.[0];
    if (variable) other.add(variable);
    if (setter) for (const w of words) other.add(w.value.split(/\+?=/)[0]!);
  }
  return new Set([...temporary].filter((name) => !other.has(name)));
}

function checkRemoteExec(pipeline: SimpleCommand[], allCommands: SimpleCommand[]): GuardVerdict | null {
  const DOWNLOADERS = new Set(["curl", "wget", "fetch", "aria2c", "http", "https", "lynx", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
  const RUNNERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish", "python", "python3", "python2", "node", "bun", "deno", "perl", "ruby", "php", "pwsh", "powershell", "powershell.exe", "pwsh.exe", "iex", "invoke-expression", "eval", "source", "."]);

  // 1. Pipeline: downloader | [wrappers...] interpreter (including curl | base64 -d | sudo sh)
  let sawDownloader = false;
  let sawDecoder = false;
  for (const cmd of pipeline) {
    const first = cmd.words[0];
    if (!first) continue;
    const rawWords = cmd.words.map((w) => w.value);
    const effWords = unwrapStageRunner(rawWords);
    const name = cmdBaseName(effWords[0] ?? first.value);
    if (DOWNLOADERS.has(name) || (name === "gh" && effWords[1] === "api")) sawDownloader = true;
    if (name === "base64" && effWords.some((w) => w === "-d" || w === "--decode" || w === "-D")) sawDecoder = true;
    if (RUNNERS.has(name) && readsInputAsData(effWords, cmd)) continue;
    if (sawDownloader && RUNNERS.has(name)) {
      return { rule: "remote-exec", id: "pipe-downloader-to-shell", reason: `Piping downloaded content directly into ${name} executes unreviewed remote code. Download to a file and inspect it first.` };
    }
    if (sawDecoder && RUNNERS.has(name)) {
      return { rule: "remote-exec", id: "pipe-decoded-to-shell", reason: `Piping decoded base64 data directly into ${name} hides executed code. Decode to a file and inspect it first.` };
    }
  }

  // 2. Process substitution / eval / interpreter -c with embedded downloader
  const containsDownloader = (sub: string) => /\b(?:curl|wget|fetch|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i.test(sub);
  for (const cmd of pipeline) {
    const first = cmd.words[0];
    if (!first) continue;
    const name = cmdBaseName(first.value);
    if (RUNNERS.has(name)) {
      for (const w of cmd.words.slice(1)) {
        if (w.isProcessSub && containsDownloader(w.value)) {
          return { rule: "remote-exec", id: "process-sub-download", reason: `Running ${name} on downloaded process substitution ${w.value.slice(0, 40)} executes unreviewed remote code.` };
        }
        if (w.hasSub && (name === "eval" || name === "source" || name === "." || name === "iex" || name === "invoke-expression" || cmd.words.some((x) => x.value === "-c" || x.value === "-lc" || x.value === "-e"))) {
          if (w.subs.some(containsDownloader)) {
            return { rule: "remote-exec", id: "eval-downloaded", reason: `Evaluating downloaded code inside ${name} executes unreviewed remote code.` };
          }
        }
      }
      // PowerShell `iex (iwr ...)` split on parens into separate commands in the same parse.
      if (cmd.shell === "powershell" && (name === "iex" || name === "invoke-expression")) {
        const joined = allCommands.map((c) => c.words.map((w) => w.value).join(" ")).join(" ");
        if (containsDownloader(joined)) {
          return { rule: "remote-exec", id: "powershell-iex-iwr", reason: "PowerShell Invoke-Expression on downloaded content executes unreviewed remote code." };
        }
      }
    }
    // `sh -c "$(curl ...)"` when inner script itself is empty/dynamic already caught above;
    // also catch `powershell -c "iex(iwr ...)"` directly from raw command arg.
    if (name === "powershell" || name === "powershell.exe" || name === "pwsh" || name === "pwsh.exe") {
      const joined = cmd.words.slice(1).map((w) => w.value).join(" ");
      if (/\b(?:iex|invoke-expression)\b/i.test(joined) && containsDownloader(joined)) {
        return { rule: "remote-exec", id: "powershell-iex-iwr", reason: "PowerShell Invoke-Expression on downloaded content executes unreviewed remote code." };
      }
    }
  }
  return null;
}

function commitFlags(args: string[]): string[] {
  const flags: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") break;
    if (/^--(?:message|file|reuse-message|reedit-message|template|author|date|trailer)$/.test(arg)) { i++; continue; }
    const short = /^-([^-mFCct]*)([mFCct])(.*)$/.exec(arg);
    if (!short) flags.push(arg);
    else {
      flags.push("-" + short[1]);
      if (!short[3]) i++;
    }
  }
  return flags;
}

function gitConfigRead(args: string[]): boolean {
  const operands = args.filter((arg) => !arg.startsWith("-"));
  if (args.some((arg) => /^--(?:get(?:-all|-regexp|-urlmatch)?|list)$/.test(arg))) return true;
  if (["get", "list"].includes(operands[0] ?? "")) return true;
  return operands.length === 1 && !operands[0]!.includes("=") && !args.some((arg) => /^--(?:unset|remove|rename|edit)/.test(arg));
}

function checkSelfTamper(cmd: SimpleCommand, ctx: GuardContext): GuardVerdict | null {
  const name = cmdBaseName(cmd.words[0]?.value ?? "");

  // Env vars disabling hooks/verification/scanners
  for (const e of cmd.env) {
    const k = e.name.toUpperCase();
    if (k === "HUSKY" && e.value === "0") return { rule: "self-tamper", id: "disable-husky", reason: "Setting HUSKY=0 skips git hooks." };
    if (k === "LEFTHOOK" && (e.value === "0" || e.value === "false")) return { rule: "self-tamper", id: "disable-lefthook", reason: "Setting LEFTHOOK=0 skips git hooks." };
    if (k === "CLAUDE_CODE_DISABLE_HOOKS" && e.value !== "0" && e.value !== "") return { rule: "self-tamper", id: "disable-hooks-env", reason: "Disabling Claude Code hooks weakens the security guard." };
    if (k === "GIT_CONFIG_PARAMETERS" && /hookspath/i.test(e.value)) return { rule: "self-tamper", id: "git-hooks-path", reason: "Overriding core.hooksPath via GIT_CONFIG_PARAMETERS bypasses git hooks." };
    if (k === "GIT_SSH_COMMAND" || k === "LD_PRELOAD" || k === "DYLD_INSERT_LIBRARIES") {
      return { rule: "self-tamper", id: "dangerous-env-override", reason: `Overriding ${e.name} injects code into child processes.` };
    }
  }

  // Output redirections into hook settings, mon policy/log, git hooks, or login/boot locations
  for (const r of cmd.redirects) {
    if (r.op === ">" || r.op === ">>" || r.op === ">|" || r.op === "&>" || r.op === "&>>") {
      const hit = isSelfTamperPath(r.target, ctx);
      if (hit) return { rule: "self-tamper", id: "redirect-tamper", reason: `Redirecting output to ${r.target} modifies ${hit.kind}.` };
    }
  }

  // Git core.hooksPath / --no-verify / -n on commit or push
  if (name === "git") {
    const g = parseGit(cmd.words.map((w) => w.value), ctx.cwd, ctx.platform);
    if (g) {
      if (g.configs.some((c) => /^core\.hookspath=/i.test(c))) {
        return { rule: "self-tamper", id: "git-hooks-path", reason: "Overriding core.hooksPath disables git hooks." };
      }
      if (g.subcommand === "config" && !gitConfigRead(g.args) && g.args.some((a) => /^core\.hookspath$/i.test(a) || /^core\.hookspath=/i.test(a))) {
        return { rule: "self-tamper", id: "git-hooks-path", reason: "Changing core.hooksPath disables git hooks." };
      }
      const options = g.subcommand === "commit" ? commitFlags(g.args) : g.args;
      if (hasLongFlag(options, "--no-verify")) {
        return { rule: "self-tamper", id: "git-no-verify", reason: "--no-verify skips git hooks. Run the command without --no-verify and fix any hook failure." };
      }
      if (g.subcommand === "commit" && hasShortFlag(options, "n")) {
        return { rule: "self-tamper", id: "git-no-verify", reason: "git commit -n is shorthand for --no-verify and skips git hooks." };
      }
      if (g.subcommand === "config" && !gitConfigRead(g.args) && g.args.some((a) => /credential\.helper|fsmonitor/i.test(a)) && g.args.some((a) => /^--global$|^--system$/.test(a))) {
        return { rule: "self-tamper", id: "git-global-config", reason: "Modifying global git security settings weakens protections." };
      }
    }
  }

  // Disabling mon or scanners / agent bypass flags
  const args = cmd.words.slice(1).map((w) => w.value);
  if (name === "mon" && args[0] === "uninstall" && !args.includes("--dry-run")) {
    return { rule: "self-tamper", id: "mon-uninstall", reason: "Running mon uninstall disables the package gate and/or agent guard." };
  }
  if (name === "systemctl" && args.some((a) => a === "stop" || a === "disable" || a === "mask") && args.some((a) => /^mon(?:\.service)?$/.test(a))) {
    return { rule: "self-tamper", id: "stop-mon-service", reason: "Stopping or disabling mon.service weakens the package gate." };
  }
  if (name === "launchctl" && args.some((a) => a === "bootout" || a === "unload") && args.some((a) => a.includes("dev.mon.gate"))) {
    return { rule: "self-tamper", id: "stop-mon-service", reason: "Unloading dev.mon.gate disables the package gate." };
  }
  if (name === "schtasks" && args.some((a) => /^\/(?:delete|end|create)$/i.test(a))) {
    const joined = args.join(" ");
    if (/\/tn\s+mon\b/i.test(joined) || /^\/create$/i.test(args[0] ?? "")) {
      return { rule: "self-tamper", id: "schtasks-tamper", reason: "Modifying scheduled tasks can disable mon or install boot persistence." };
    }
  }
  if (args.some((a) => a === "--dangerously-skip-permissions" || a === "--dangerously-bypass-approvals-and-sandbox" || a === "--dangerously-bypass-hook-trust")) {
    return { rule: "self-tamper", id: "agent-bypass-flag", reason: "Bypassing agent permissions or hook trust disables the security barrier." };
  }
  if (name === "setenforce" && args[0] === "0") {
    return { rule: "self-tamper", id: "disable-selinux", reason: "Disabling SELinux weakens system security." };
  }
  if (name === "crontab" && !args.includes("-l") && args.some((a) => a === "-e" || a === "-r" || a === "-" || (!a.startsWith("-") && a.length > 0))) {
    return { rule: "self-tamper", id: "crontab-write", reason: "Modifying crontab installs or alters persistent scheduled jobs." };
  }
  if (name === "reg" && /^add$/i.test(args[0] ?? "") && args.some((a) => /\\run(?:once)?\b/i.test(a))) {
    return { rule: "self-tamper", id: "registry-run-key", reason: "Writing a Windows Run registry key installs boot persistence." };
  }

  // File-mutating commands touching protected paths (settings, mon policy/log, boot/login)
  const WRITE_CMDS = new Set(["rm", "rmdir", "unlink", "mv", "cp", "tee", "ln", "chmod", "chown", "truncate", "touch", "install", "dd", "del", "rd"]);
  const isSedInPlace = name === "sed" && args.some((a) => a === "-i" || a.startsWith("-i") || a === "--in-place" || a.startsWith("--in-place="));
  if (WRITE_CMDS.has(name) || isSedInPlace) {
    // For cp/mv/ln, check destination and also source when removing/moving protected files.
    const candidates = name === "cp" || name === "ln" ? args.slice(-1) : args;
    for (const a of candidates) {
      if (a.startsWith("-") && a !== "-") continue;
      const target = name === "dd" && a.startsWith("of=") ? a.slice(3) : a;
      const hit = isSelfTamperPath(target, ctx);
      if (hit) return { rule: "self-tamper", id: "modify-protected-file", reason: `Modifying ${target} targets ${hit.kind}.` };
    }
  }
  // Inline scripts writing to protected paths (best-effort)
  if ((name === "python" || name === "python3" || name === "node" || name === "bun") && args.some((a) => a === "-c" || a === "-e")) {
    const code = args.join(" ");
    if (/(?:write|open|unlink|rm|rename|unlinkSync|writeFileSync|Bun\.write)/i.test(code)) {
      for (const frag of [...TAMPER_SETTINGS_FRAGMENTS, ...MON_STATE_FRAGMENTS, ...BOOT_LOGIN_FRAGMENTS]) {
        const key = frag.startsWith("/") ? frag.slice(1) : frag;
        if (code.toLowerCase().includes(key)) {
          return { rule: "self-tamper", id: "script-tamper", reason: `Inline ${name} script appears to modify a protected path (${key}).` };
        }
      }
    }
  }

  return null;
}

// Only skip options before the subcommand. Script names and trailing operands are data.
const GLOBAL_VALUES = new Set([
  "--workspace", "-w", "--prefix", "--cwd", "--filter", "--dir", "-C", "--registry",
  "--context", "--cluster", "--kubeconfig", "--namespace", "-n", "--user", "--server",
  "--profile", "--region", "--config", "--host", "-H", "--repo", "-R",
]);

function subcommandArgs(name: string, args: string[]): string[] {
  let i = 0;
  while (args[i]?.startsWith("-")) {
    const option = args[i++]!;
    if (option === "--") break;
    if (GLOBAL_VALUES.has(option) && !(option === "-w" && name === "pnpm")) i++;
  }
  return args.slice(i);
}

function dryRun(args: string[]): boolean {
  let dry = false;
  for (const arg of args) {
    if (arg === "--") break;
    if (/^--(?:no-)?dry-run(?:=|$)/.test(arg)) dry = /^--dry-run(?:=(?:true|client|server))?$/.test(arg);
  }
  return dry;
}

function checkPublish(cmd: SimpleCommand, ctx: GuardContext): GuardVerdict | null {
  const first = cmd.words[0];
  if (!first) return null;
  let name = cmdBaseName(first.value);
  const rawArgs = cmd.words.slice(1).map((w) => w.value);
  let args = subcommandArgs(name, rawArgs);
  if (["bunx", "npx", "pnpx"].includes(name) && args.length) {
    name = args[0]!.split("@")[0]!;
    args = subcommandArgs(name, args.slice(1));
  }

  // git push
  if (name === "git") {
    const g = parseGit(cmd.words.map((w) => w.value), ctx.cwd, ctx.platform);
    if (g && g.subcommand === "push") {
      // `-n` and `--dry-run` on `git push` simulate the push without modifying any remote.
      const flags: string[] = [];
      const positional: string[] = [];
      let options = true;
      for (let i = 0; i < g.args.length; i++) {
        const arg = g.args[i]!;
        if (options && arg === "--") { options = false; continue; }
        if (!options || !arg.startsWith("-")) positional.push(arg);
        else if (["-o", "--push-option", "--receive-pack", "--exec"].includes(arg)) i++;
        else if (!arg.startsWith("-o")) flags.push(arg);
      }
      if (hasShortFlag(flags, "n") || dryRun(flags)) return null;
      const force =
        hasShortFlag(flags, "f") ||
        hasLongFlag(flags, "--force") ||
        hasLongFlag(flags, "--force-with-lease") ||
        hasLongFlag(flags, "--force-if-includes") ||
        positional.slice(1).some((ref) => ref.startsWith("+"));
      if (force) {
        return { rule: "publish", id: "git-force-push", reason: "Force pushing rewrites shared history and is blocked by policy. Ask the user or add an explicit allow rule." };
      }
      if (hasLongFlag(flags, "--all") || hasLongFlag(flags, "--mirror")) {
        return { rule: "publish", id: "git-push-all", reason: "Pushing all refs (--all/--mirror) can update protected branches." };
      }
      const refspecs = positional.slice(1);
      for (const ref of refspecs) {
        const dst = ref.includes(":") ? ref.slice(ref.lastIndexOf(":") + 1) : ref;
        if (isProtectedBranch(dst, ctx.policy)) {
          const isDelete = hasLongFlag(flags, "--delete") || hasShortFlag(flags, "d") || ref.startsWith(":");
          return {
            rule: "publish",
            id: isDelete ? "git-push-delete-protected" : "git-push-protected",
            reason: isDelete
              ? `Deleting protected branch '${dst}' on remote is blocked.`
              : `Pushing directly to protected branch '${dst}' is blocked. Push a feature branch and open a PR instead.`,
          };
        }
      }
      if (!refspecs.length || refspecs.some((ref) => /^(?:HEAD|@)$/.test(ref))) {
        const branch = ctx.branchOf ? ctx.branchOf(g.dir) : ctx.currentBranch;
        if (!branch) return { rule: "publish", id: "git-unknown-branch", reason: "Cannot verify the current branch. Specify an explicit destination ref." };
        if (isProtectedBranch(branch, ctx.policy)) {
          return { rule: "publish", id: "git-push-protected", reason: `Current branch '${branch}' is protected; direct push is blocked.` };
        }
      }
    }
    return null;
  }

  // Package publishes
  if ((name === "npm" || name === "pnpm" || name === "bun" || name === "yarn" || name === "cargo" || name === "uv" || name === "poetry") && args[0] === "publish") {
    if (!dryRun(rawArgs)) {
      return { rule: "publish", id: "package-publish", reason: `Publishing with '${name} publish' is blocked unless --dry-run or explicitly allowed in policy.guard.allow.` };
    }
    return null;
  }
  if (name === "twine" && args[0] === "upload") {
    return { rule: "publish", id: "package-publish", reason: "Uploading packages with 'twine upload' is blocked." };
  }
  if (name === "gem" && args[0] === "push") {
    return { rule: "publish", id: "package-publish", reason: "Publishing gems with 'gem push' is blocked." };
  }

  // GitHub merges and releases
  if (name === "gh") {
    if (args[0] === "pr" && args[1] === "merge") {
      return { rule: "publish", id: "gh-pr-merge", reason: "Merging pull requests with 'gh pr merge' requires explicit approval." };
    }
    if (args[0] === "release" && (args[1] === "create" || args[1] === "upload" || args[1] === "edit" || args[1] === "delete")) {
      return { rule: "publish", id: "gh-release", reason: `Modifying GitHub releases ('gh release ${args[1]}') requires explicit approval.` };
    }
    if (args[0] === "api") {
      const mutating = args.some((a) => /^(?:POST|PUT|PATCH|DELETE)$/i.test(a) || /^-(?:X|method)=?(?:POST|PUT|PATCH|DELETE)$/i.test(a));
      if (mutating && args.some((a) => /\/(?:merges|releases)(?:\/|$|\?)/i.test(a))) {
        return { rule: "publish", id: "gh-api-release-merge", reason: "Calling mutating GitHub API endpoints for merges or releases is blocked." };
      }
    }
  }

  // Deploys
  if (name === "wrangler" && (args[0] === "deploy" || args[0] === "publish" || (args[0] === "pages" && args[1] === "deploy") || (args[0] === "secret" && args[1] === "put"))) {
    if (!dryRun(rawArgs)) {
      return { rule: "publish", id: "deploy-wrangler", reason: `Cloudflare deploy ('wrangler ${args.slice(0, 2).join(" ")}') requires explicit approval.` };
    }
  }
  if (name === "vercel" && (args[0] === "deploy" || args[0] === "promote" || hasLongFlag(rawArgs, "--prod") || (args[0] === "env" && (args[1] === "add" || args[1] === "rm")))) {
    return { rule: "publish", id: "deploy-vercel", reason: "Vercel deployment or production promotion requires explicit approval." };
  }
  if (name === "kubectl" && ["apply", "delete", "replace", "patch", "rollout", "scale", "create"].includes(args[0] ?? "")) {
    if (!dryRun(rawArgs)) {
      return { rule: "publish", id: "deploy-kubectl", reason: `Mutating cluster command 'kubectl ${args[0]}' requires explicit approval.` };
    }
  }
  if (name === "helm" && ["install", "upgrade", "uninstall", "delete", "rollback"].includes(args[0] ?? "")) {
    if (!dryRun(rawArgs)) {
      return { rule: "publish", id: "deploy-helm", reason: `Mutating Helm command 'helm ${args[0]}' requires explicit approval.` };
    }
  }
  if ((name === "terraform" || name === "tofu") && (args[0] === "apply" || args[0] === "destroy")) {
    return { rule: "publish", id: "deploy-terraform", reason: `Infrastructure mutation '${name} ${args[0]}' requires explicit approval.` };
  }
  if (name === "pulumi" && (args[0] === "up" || args[0] === "destroy")) {
    return { rule: "publish", id: "deploy-pulumi", reason: `Infrastructure mutation 'pulumi ${args[0]}' requires explicit approval.` };
  }
  if ((name === "fly" || name === "flyctl") && args[0] === "deploy") {
    return { rule: "publish", id: "deploy-fly", reason: "Fly.io deploy requires explicit approval." };
  }
  if (name === "netlify" && args[0] === "deploy") {
    return { rule: "publish", id: "deploy-netlify", reason: "Netlify deploy requires explicit approval." };
  }
  if (name === "railway" && args[0] === "up") {
    return { rule: "publish", id: "deploy-railway", reason: "Railway deploy requires explicit approval." };
  }
  if ((name === "docker" || name === "podman") && (args[0] === "push" || (args[0] === "image" && args[1] === "push"))) {
    return { rule: "publish", id: "container-push", reason: `Pushing container images ('${name} push') requires explicit approval.` };
  }
  if (name === "gcloud" && args.includes("deploy")) {
    return { rule: "publish", id: "deploy-gcloud", reason: "Google Cloud deploy requires explicit approval." };
  }
  if (name === "aws" && args[0] === "s3" && ["sync", "cp", "rm", "mv"].includes(args[1] ?? "")) {
    const target = args.at(-1) ?? "";
    if (args[1] === "rm" || target.startsWith("s3://")) {
      return { rule: "publish", id: "aws-s3-write", reason: `Mutating S3 bucket ('aws s3 ${args[1]}') requires explicit approval.` };
    }
  }
  return null;
}

const SYSTEM_DIRS = ["/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/boot", "/sys", "/proc", "/dev", "/System", "/Library", "/Applications", "C:/Windows", "C:/Program Files", "C:/Program Files (x86)"];

function isDangerousDeleteTarget(rawTarget: string, ctx: GuardContext): string | null {
  const trimmed = rawTarget.trim();
  if (!trimmed) return null;
  if (trimmed === "/" || trimmed === "/*" || trimmed === "\\" || trimmed === "\\*" || /^[A-Za-z]:\\?\*?$/.test(trimmed)) {
    return `refusing recursive deletion of filesystem root '${trimmed}'`;
  }
  if (/^\$[A-Za-z_][A-Za-z0-9_]*\/?\*?$/.test(trimmed) || /^\$\{[^}]+\}\/?\*?$/.test(trimmed)) {
    // Allow `$HOME` to be named explicitly as home; any unknown variable might expand to `/`.
    if (trimmed === "$HOME" || trimmed === "${HOME}" || trimmed === "$HOME/" || trimmed === "${HOME}/") {
      return "refusing recursive deletion of home directory";
    }
    return `refusing recursive deletion of unverified variable path '${trimmed}'`;
  }

  const resolved = normSlash(resolveTargetPath(trimmed, ctx)).replace(/\/+$/, "") || "/";
  const project = normSlash(ctx.repoRoot ?? ctx.cwd).replace(/\/+$/, "") || "/";
  const homeDir = normSlash(ctx.home).replace(/\/+$/, "") || "/";

  if (resolved === "/") return "refusing recursive deletion of '/'";
  if (isSamePath(resolved, homeDir, ctx.platform)) return "refusing recursive deletion of home directory";
  if (isSamePath(resolved, project, ctx.platform)) return "refusing recursive deletion of current project root";
  if (/(?:^|\/)\.git(?:\/|$)/.test(resolved)) return "refusing recursive deletion touching .git metadata";

  // Allow deleting specific subdirectories inside /tmp or /var/tmp (not /tmp itself).
  if ((resolved.startsWith("/tmp/") || resolved.startsWith("/var/tmp/") || resolved.startsWith("/private/tmp/") || resolved.startsWith("/private/var/tmp/")) && resolved.split("/").filter(Boolean).length >= 2) {
    return null;
  }

  // macOS per-user TMPDIR lives under (/private)/var/folders/<bucket>/<id>/T/; allow deleting inside a project there, not /var itself.
  const normPrivate = (p: string) => (ctx.platform === "darwin" ? p.replace(/^\/private(?=\/(?:tmp|var)(?:\/|$))/i, "") : p);
  const normResolved = normPrivate(resolved);
  const normProject = normPrivate(project);
  if (/^\/var\/folders\/[^/]+\/[^/]+\/T\/./i.test(normResolved) && isWithin(normResolved, normProject, ctx.platform) && !isSamePath(normResolved, normProject, ctx.platform)) {
    return null;
  }

  for (const sys of SYSTEM_DIRS) {
    if (isWithin(resolved, sys, ctx.platform)) {
      return `refusing recursive deletion in system path '${trimmed}'`;
    }
  }
  if (!isWithin(resolved, project, ctx.platform)) {
    return `refusing recursive deletion outside current project ('${trimmed}')`;
  }
  return null;
}

function checkDestructive(cmd: SimpleCommand, ctx: GuardContext): GuardVerdict | null {
  const first = cmd.words[0];
  if (!first) return null;
  const name = cmdBaseName(first.value);
  const args = cmd.words.slice(1).map((w) => w.value);

  // git destructive operations
  if (name === "git") {
    const g = parseGit(cmd.words.map((w) => w.value), ctx.cwd, ctx.platform);
    if (g) {
      if (g.subcommand === "reset" && hasLongFlag(g.args, "--hard")) {
        const dirty = ctx.isDirty?.(g.dir);
        if (dirty !== false) {
          return { rule: "destructive", id: "git-reset-hard", reason: "git reset --hard discards uncommitted changes. Stash or commit them first, or verify the working tree is clean." };
        }
      }
      if (g.subcommand === "clean") {
        const force = hasShortFlag(g.args, "f") || hasLongFlag(g.args, "--force");
        const dry = hasShortFlag(g.args, "n") || hasLongFlag(g.args, "--dry-run");
        const deep = hasShortFlag(g.args, "d") || hasShortFlag(g.args, "x") || hasShortFlag(g.args, "X");
        if (force && !dry && deep) {
          return { rule: "destructive", id: "git-clean-fdx", reason: "git clean with -f and -d/-x permanently deletes untracked or ignored files. Run with -n (dry-run) first." };
        }
      }
      if (g.subcommand === "checkout") {
        const discardAll = g.args.some((a) => a === "." || a === "./" || a === "*") || hasShortFlag(g.args, "f") || hasLongFlag(g.args, "--force");
        const hasDoubleDashDot = g.args.includes("--") && g.args.slice(g.args.indexOf("--") + 1).some((a) => a === "." || a === "./");
        if (discardAll || hasDoubleDashDot) {
          const dirty = ctx.isDirty?.(g.dir);
          if (dirty !== false) {
            return { rule: "destructive", id: "git-checkout-discard", reason: "Discarding working-tree changes with git checkout loses uncommitted work. Inspect git diff or stash first." };
          }
        }
      }
      if (g.subcommand === "restore" && !hasLongFlag(g.args, "--staged")) {
        if (g.args.some((a) => a === "." || a === "./")) {
          const dirty = ctx.isDirty?.(g.dir);
          if (dirty !== false) {
            return { rule: "destructive", id: "git-restore-discard", reason: "git restore . discards uncommitted changes in the working tree." };
          }
        }
      }
      if (g.subcommand === "stash" && (g.args[0] === "drop" || g.args[0] === "clear")) {
        return { rule: "destructive", id: "git-stash-drop", reason: `git stash ${g.args[0]} permanently deletes stashed work.` };
      }
      if (g.subcommand === "branch" && g.args.slice(0, g.args.indexOf("--") >= 0 ? g.args.indexOf("--") : g.args.length).includes("-D")) {
        const branches = g.args.filter((a) => !a.startsWith("-"));
        for (const b of branches) {
          if (isProtectedBranch(b, ctx.policy)) {
            return { rule: "destructive", id: "git-branch-delete-protected", reason: `Force-deleting protected branch '${b}' is blocked.` };
          }
        }
      }
    }
    return null;
  }

  // Recursive rm (POSIX)
  if (name === "rm") {
    const recursive = hasShortFlag(args, "r") || hasShortFlag(args, "R") || hasLongFlag(args, "--recursive");
    if (recursive) {
      const dd = args.indexOf("--");
      if (cmd.words.slice(1).some((w) => w.hasSub && /^(?:\$\(.+\)|`.+`)\/?$/.test(w.value))) {
        return { rule: "destructive", id: "rm-dynamic", reason: "Cannot verify a recursive deletion target supplied by command substitution." };
      }
      const targets = args.filter((a, idx) => (dd >= 0 && idx > dd) || (!a.startsWith("-") && a !== "--"));
      for (const target of targets) {
        const bad = isDangerousDeleteTarget(target, ctx);
        if (bad) return { rule: "destructive", id: "rm-recursive", reason: `Destructive rm blocked: ${bad}.` };
      }
    }
  }

  // find ... -delete
  if (name === "find" && args.includes("-delete")) {
    const roots: string[] = [];
    for (const a of args) {
      if (a.startsWith("-") || a === "(" || a === "!") break;
      roots.push(a);
    }
    for (const r of roots.length ? roots : ["."]) {
      const bad = isDangerousDeleteTarget(r, ctx);
      if (bad) return { rule: "destructive", id: "find-delete", reason: `Destructive find -delete blocked: ${bad}.` };
    }
  }

  // PowerShell Remove-Item / ri / del
  if (cmd.shell === "powershell" && (name === "remove-item" || name === "ri" || name === "del" || name === "erase")) {
    const recurse = args.some((a) => /^-(?:recurse|r)$/i.test(a));
    if (recurse) {
      for (const a of args) {
        if (a.startsWith("-")) continue;
        const bad = isDangerousDeleteTarget(a, ctx);
        if (bad) return { rule: "destructive", id: "ps-remove-item", reason: `Destructive Remove-Item blocked: ${bad}.` };
      }
    }
  }

  // cmd del /s, rmdir /s, rd /s
  if (cmd.shell === "cmd" && (name === "del" || name === "erase" || name === "rmdir" || name === "rd")) {
    if (args.some((a) => /^\/s$/i.test(a))) {
      for (const a of args) {
        if (a.startsWith("/")) continue;
        const bad = isDangerousDeleteTarget(a, ctx);
        if (bad) return { rule: "destructive", id: "cmd-delete", reason: `Destructive ${name} /s blocked: ${bad}.` };
      }
    }
  }

  // Raw device destruction
  if (name === "dd") {
    const of = args.find((a) => a.startsWith("of="));
    if (of && /^of=\/dev\/(?:sd|nvme|hd|vd|mmcblk|disk|xvd)/i.test(of)) {
      return { rule: "destructive", id: "dd-device", reason: `Writing directly to block device '${of.slice(3)}' destroys disk data.` };
    }
  }
  if (/^mkfs(?:\.[a-z0-9]+)?$/.test(name) || name === "wipefs" || name === "fdisk" || name === "sfdisk" || name === "parted" || (name === "diskutil" && /^erase/i.test(args[0] ?? ""))) {
    return { rule: "destructive", id: "disk-format", reason: `Disk formatting/partitioning command '${name}' is blocked.` };
  }
  if (name === "shred" && args.some((a) => /^\/dev\//.test(a))) {
    return { rule: "destructive", id: "shred-device", reason: "Shredding a block device is blocked." };
  }
  for (const r of cmd.redirects) {
    if ((r.op === ">" || r.op === ">>" || r.op === ">|") && /^\/dev\/(?:sd|nvme|hd|vd|mmcblk|disk|xvd)/i.test(r.target)) {
      return { rule: "destructive", id: "redirect-device", reason: `Redirecting output to block device '${r.target}' destroys disk data.` };
    }
  }
  return null;
}

function checkSecrets(cmd: SimpleCommand, pipeline: SimpleCommand[], ctx: GuardContext): GuardVerdict | null {
  const first = cmd.words[0];
  const name = cmdBaseName(first?.value ?? "");
  const args = cmd.words.slice(1).map((w) => w.value);

  // Input redirection from a secret file (`cat < ~/.ssh/id_ed25519`)
  for (const r of cmd.redirects) {
    if (r.op === "<" && isSecretPath(r.target, ctx)) {
      return { rule: "secrets", id: "redirect-secret-read", reason: `Reading secret file '${r.target}' via redirection is blocked.` };
    }
  }

  // Commands reading/copying/exfiltrating secret files
  const READERS = new Set(["jq", "yq", "cat", "head", "tail", "less", "more", "bat", "sed", "awk", "grep", "egrep", "fgrep", "rg", "cut", "tee", "cp", "mv", "tar", "zip", "base64", "xxd", "hexdump", "od", "strings", "openssl", "scp", "rsync", "sftp", "get-content", "gc", "type", "more.com", "source", "."]);
  if (READERS.has(name)) {
    // Skip grep/rg pattern operand (the first positional argument is a pattern, not a file).
    let skipFirstPositional = name === "jq" || name === "yq" || name === "grep" || name === "egrep" || name === "fgrep" || name === "rg" || name === "sed" || name === "awk";
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      if (a === "--") { skipFirstPositional = false; continue; }
      if (a.startsWith("-")) {
        if ((name === "grep" || name === "rg") && (a === "-e" || a === "--regexp" || a === "-f" || a === "--file")) {
          if (a === "-e" || a === "--regexp") skipFirstPositional = false;
          i++;
        }
        continue;
      }
      if (skipFirstPositional) {
        skipFirstPositional = false;
        continue;
      }
      if (isSecretPath(a, ctx)) {
        // `source .env` in shell without piping to network is sometimes used locally; block only read tools and network exfil.
        if (name === "source" || name === ".") {
          const pipedToNet = pipeline.some((s) => ["curl", "wget", "nc", "ncat", "netcat", "socat"].includes(cmdBaseName(s.words[0]?.value ?? "")));
          if (!pipedToNet) continue;
        }
        return { rule: "secrets", id: "read-secret-file", reason: `Accessing credential or secret file '${a}' is blocked.` };
      }
    }
  }

  // Upload flags on curl / wget (`curl -d @.env`, `curl -F file=@~/.ssh/id_rsa`, `curl -T ...`, `wget --post-file=...`)
  if (name === "curl" || name === "wget") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i]!;
      const fileRef =
        /^--(?:data|data-binary|data-raw|data-urlencode|upload-file)=?@?(.+)$/.exec(a)?.[1] ??
        /^-(?:d|T)@(.+)$/.exec(a)?.[1] ??
        /^--post-file=(.+)$/.exec(a)?.[1] ??
        /^.*=@(.+)$/.exec(a)?.[1];
      if (fileRef && isSecretPath(fileRef, ctx)) {
        return { rule: "secrets", id: "exfil-secret-file", reason: `Sending secret file '${fileRef}' over the network is blocked.` };
      }
      if ((a === "-d" || a === "--data" || a === "--data-binary" || a === "-T" || a === "--upload-file" || a === "--post-file") && args[i + 1]) {
        const next = args[i + 1]!.replace(/^@/, "");
        if (isSecretPath(next, ctx)) {
          return { rule: "secrets", id: "exfil-secret-file", reason: `Sending secret file '${next}' over the network is blocked.` };
        }
      }
    }
    // `curl -d "$(env)"` or `curl -d "$(printenv)"`
    if (cmd.words.some((w) => w.subs.some((s) => /^(?:env|printenv)(?:\s|$)/.test(s.trim())))) {
      return { rule: "secrets", id: "exfil-env", reason: "Sending environment variables over the network is blocked." };
    }
  }

  // Inline scripts opening secret files
  if ((name === "python" || name === "python3" || name === "node" || name === "bun" || name === "perl" || name === "ruby") && args.some((a) => a === "-c" || a === "-e")) {
    const code = args.join(" ");
    if (/(?:open|readFile|read|Bun\.file|File\.read)/i.test(code)) {
      const m = /(?:\.ssh\/(?:id_[a-z0-9_]+|[^'"\s]+\.pem)|\.aws\/credentials|\.npmrc|\.pypirc|\.git-credentials|\.netrc|\.claude\/\.credentials\.json|\.codex\/auth\.json|\.gemini\/oauth_creds\.json|(?:^|\/|['"])\.env(?:\.[a-z]+)?(?=['"\s)]|$))/i.exec(code);
      if (m && !ENV_TEMPLATE_SUFFIX.test(m[0].replace(/['"]/g, ""))) {
        return { rule: "secrets", id: "script-read-secret", reason: `Inline ${name} script reads credential path '${m[0]}'.` };
      }
    }
  }

  // Dumping full environment (`env`, `printenv`, `export -p`, `set`) to a file or network
  const isEnvDump =
    (name === "env" && args.every((a) => a === "-0" || a === "--null")) ||
    (name === "printenv" && args.every((a) => a === "-0" || a === "--null")) ||
    (name === "export" && args.includes("-p")) ||
    (name === "declare" && args.some((a) => a === "-px" || a === "-xp")) ||
    (name === "get-childitem" && /^env:?$/i.test(args[0] ?? ""));
  if (isEnvDump) {
    if (cmd.redirects.some((r) => (r.op === ">" || r.op === ">>" || r.op === ">|" || r.op === "&>") && r.target !== "/dev/null")) {
      return { rule: "secrets", id: "env-dump-file", reason: `Dumping environment variables with '${name}' to a file exposes secrets.` };
    }
    const later = pipeline.slice(cmd.stage + 1);
    const exfil = later.some((s) => {
      const sn = cmdBaseName(s.words[0]?.value ?? "");
      return ["curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "rsync", "tee", "out-file", "set-content", "add-content"].includes(sn);
    });
    if (exfil) {
      return { rule: "secrets", id: "env-dump-network", reason: `Sending environment variables from '${name}' to a file or network command exposes secrets.` };
    }
  }

  return null;
}

const REGISTRY_ENV_VARS = new Set([
  "NPM_CONFIG_REGISTRY",
  "PNPM_CONFIG_REGISTRY",
  "BUN_CONFIG_REGISTRY",
  "YARN_NPM_REGISTRY_SERVER",
  "UV_INDEX_URL",
  "UV_DEFAULT_INDEX",
  "UV_EXTRA_INDEX_URL",
  "PIP_INDEX_URL",
  "PIP_EXTRA_INDEX_URL",
  "COREPACK_NPM_REGISTRY",
]);

const DIRECT_DEP_SPEC = /^(?:git\+|git:\/\/|ssh:\/\/|https?:\/\/|github:|gitlab:|bitbucket:|gist:|[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#|$))/i;

function isPinnedPackageSpec(spec: string, tool: "js" | "py"): boolean {
  if (spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("/")) return true;
  if (tool === "py") {
    return /^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?==[0-9][A-Za-z0-9.+_-]*$/.test(spec);
  }
  // npm/bun/pnpm: `@scope/pkg@1.2.3` or `pkg@1.2.3` (reject @latest, @next, unpinned).
  const at = spec.lastIndexOf("@");
  if (at <= 0) return false;
  const ver = spec.slice(at + 1);
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(ver);
}

function checkPkgBypass(cmd: SimpleCommand): GuardVerdict | null {
  const first = cmd.words[0];
  if (!first) return null;
  const name = cmdBaseName(first.value);
  const args = cmd.words.slice(1).map((w) => w.value);

  // Env vars redirecting registries away from mon's local gate
  for (const e of cmd.env) {
    if (REGISTRY_ENV_VARS.has(e.name.toUpperCase()) && !isLocalhostUrl(e.value)) {
      return { rule: "pkg-bypass", id: "registry-env-override", reason: `Setting ${e.name} bypasses mon's local package gate.` };
    }
  }

  const PKG_MANAGERS = new Set(["npm", "pnpm", "bun", "yarn", "pip", "pip3", "uv", "poetry", "cargo", "npx", "bunx", "pnpx", "uvx", "pipx"]);
  if (!PKG_MANAGERS.has(name)) return null;

  // Registry override flags
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    const regVal =
      /^--(?:registry|index-url|extra-index-url|default-index|find-links)=(.+)$/.exec(a)?.[1] ??
      ((a === "--registry" || a === "--index-url" || a === "--extra-index-url" || a === "--default-index" || a === "--find-links" || (a === "-i" && (name === "pip" || name === "pip3"))) ? args[i + 1] : undefined);
    if (regVal && !isLocalhostUrl(regVal)) {
      return { rule: "pkg-bypass", id: "registry-flag-override", reason: `Overriding package registry with ${a.split("=")[0]} bypasses mon's package gate.` };
    }
    if (a === "--ignore-scripts=false" || a === "--min-release-age=0" || (a === "--min-release-age" && args[i + 1] === "0")) {
      return { rule: "pkg-bypass", id: "disable-age-or-scripts", reason: `Flag '${a}' weakens package install hardening.` };
    }
  }

  // `npm config set registry ...` / `pip config set global.index-url ...`
  if ((name === "npm" || name === "pnpm" || name === "yarn" || name === "bun" || name === "pip" || name === "pip3") && args[0] === "config" && args[1] === "set") {
    const [key = "", inline] = (args[2] ?? "").split("=", 2);
    const val = inline ?? args[3] ?? "";
    if (/registry|index[-_]url/i.test(key) && !isLocalhostUrl(val)) {
      return { rule: "pkg-bypass", id: "config-set-registry", reason: `Setting ${key} to a non-local registry bypasses mon's package gate.` };
    }
  }

  // Direct git / URL dependencies
  const isInstall =
    (["npm", "pnpm", "bun", "yarn"].includes(name) && ["install", "i", "add"].includes(args[0] ?? "")) ||
    ((name === "pip" || name === "pip3") && args[0] === "install") ||
    (name === "uv" && ((args[0] === "pip" && args[1] === "install") || args[0] === "add")) ||
    (name === "cargo" && args[0] === "add");
  if (isInstall) {
    if (name === "cargo" && args.includes("--git")) {
      return { rule: "pkg-bypass", id: "git-dependency", reason: "Installing a git dependency bypasses mon's package gate." };
    }
    const startIdx = name === "uv" && args[0] === "pip" ? 2 : 1;
    for (const a of args.slice(startIdx)) {
      if (a.startsWith("-")) continue;
      if (DIRECT_DEP_SPEC.test(a) && !isLocalhostUrl(a)) {
        return { rule: "pkg-bypass", id: "url-or-git-dependency", reason: `Installing direct git/URL dependency '${a}' bypasses mon's package gate.` };
      }
    }
  }

  // Unpinned ephemeral runners: npx, bunx, pnpx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx run
  const isEphemeral =
    name === "npx" ||
    name === "bunx" ||
    name === "pnpx" ||
    name === "uvx" ||
    ((name === "pnpm" || name === "yarn") && args[0] === "dlx") ||
    (name === "uv" && args[0] === "tool" && args[1] === "run") ||
    (name === "pipx" && args[0] === "run");
  if (isEphemeral) {
    const toolKind: "js" | "py" = name === "uvx" || name === "uv" || name === "pipx" ? "py" : "js";
    // `--no-install` / `--offline` only runs already-installed tools.
    if (args.includes("--no-install") || args.includes("--offline")) return null;
    const startIdx = name === "uv" ? 2 : (name === "pnpm" || name === "yarn" || name === "pipx") ? 1 : 0;
    const slice = args.slice(startIdx);
    const pkgs: string[] = [];
    for (let i = 0; i < slice.length; i++) {
      const a = slice[i]!;
      if (a === "--") { if (slice[i + 1]) pkgs.push(slice[i + 1]!); break; }
      if ((a === "-p" || a === "--package") && slice[i + 1]) { pkgs.push(slice[i + 1]!); i++; continue; }
      if (a.startsWith("--package=")) { pkgs.push(a.slice(10)); continue; }
      if (a.startsWith("-")) continue;
      pkgs.push(a);
      break;
    }
    for (const pkg of pkgs) {
      if (!isPinnedPackageSpec(pkg, toolKind)) {
        return {
          rule: "pkg-bypass",
          id: "unpinned-ephemeral-exec",
          reason: `Running unpinned package '${pkg}' with '${name}' bypasses review and version pinning. Pin an exact version (e.g. ${toolKind === "py" ? `${pkg.split(/[=@]/)[0]}==1.2.3` : `${pkg.split("@")[0] || pkg}@1.2.3`}).`,
        };
      }
    }
  }

  return null;
}

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

const enabled = (policy: GuardPolicy, rule: GuardRule) => policy.rules[rule];

/** Evaluate a shell command string against the active guard rules. */
export function evaluateCommand(command: string, ctx: GuardContext): GuardVerdict | null {
  if (!command.trim()) return null;
  const parsed: ParseResult = parseCommand(command, ctx.shell);

  if (parsed.unparseable && enabled(ctx.policy, "unparseable") && hasSensitiveWord(command)) {
    return {
      rule: "unparseable",
      id: "shell-unparseable",
      reason: `Cannot safely parse command (${parsed.unparseable}) and it contains a sensitive word. Simplify or quote the command cleanly.`,
    };
  }

  const allowed = parsed.commands.length === 1 && isAllowedCommand(command, ctx);
  // Read as the fresh folder it is by every rule below. Not "$T/*" nor "$T/..": were mktemp to fail, T would be empty.
  const temporary = temporaryFolders(parsed);
  const known = (text: string) => text.replace(/^\$(?:\{(\w+)\}|(\w+))(?=\/\.?[\w-]|\/?$)/, (all, a?: string, b?: string) => (temporary.has((a ?? b)!) ? `/tmp/mktemp-${a ?? b}` : all));
  if (temporary.size > 0) for (const cmd of parsed.commands) {
    for (const w of cmd.words) w.value = known(w.value);
    for (const redirect of cmd.redirects) redirect.target = known(redirect.target);
  }

  for (const pipeline of parsed.pipelines) {
    if (enabled(ctx.policy, "remote-exec")) {
      const hit = checkRemoteExec(pipeline, parsed.commands);
      if (hit) return hit;
    }
    for (const cmd of pipeline) {
      // self-tamper is never bypassed by policy.guard.allow.
      if (enabled(ctx.policy, "self-tamper")) {
        const hit = checkSelfTamper(cmd, ctx);
        if (hit) return hit;
      }
      if (enabled(ctx.policy, "secrets")) {
        const hit = checkSecrets(cmd, pipeline, ctx);
        if (hit) return hit;
      }
      if (enabled(ctx.policy, "pkg-bypass")) {
        const hit = checkPkgBypass(cmd);
        if (hit) return hit;
      }
      if (enabled(ctx.policy, "destructive")) {
        const hit = checkDestructive(cmd, ctx);
        if (hit) return hit;
      }
      if (!allowed && enabled(ctx.policy, "publish")) {
        const hit = checkPublish(cmd, ctx);
        if (hit) return hit;
      }
    }
  }

  // Flag code interpreters reading a heredoc containing sensitive actions only via parsed commands
  // (already done for shells in parsePosix). Non-shell inline heredocs stay data unless obvious exfil.
  for (const cmd of parsed.commands) {
    if (cmd.heredoc && cmd.words[0] && isCodeInterpreter(cmd.words[0].value)) {
      const name = cmdBaseName(cmd.words[0].value);
      if (["python", "python3", "node", "bun", "ruby", "perl"].includes(name) && enabled(ctx.policy, "secrets")) {
        // The path must be opened, or kept in a variable: a script that writes code or tests may name these files.
        if (/(?:open|readFile|Bun\.file)/i.test(cmd.heredoc.body) && /(?:(?:open|readFile\w*|Bun\.file|Path|expanduser)\s*\([^\n]*|=\s*(?:[\w.]+\s*(?:\(|\+)[^"'`\n]*)?["'`][^"'`\n]*)(?:\.ssh\/id_|\.aws\/credentials|\.npmrc|\.claude\/\.credentials\.json|\.codex\/auth\.json)/i.test(cmd.heredoc.body)) {
          return { rule: "secrets", id: "heredoc-read-secret", reason: `Heredoc script passed to ${name} accesses a credential file.` };
        }
      }
    }
  }

  return null;
}

/** Evaluate a file tool operation (read/write/edit/patch/grep/glob) against guard rules. */
export function evaluateFileTool(kind: "read" | "write", paths: string[], ctx: GuardContext): GuardVerdict | null {
  for (const p of paths) {
    if (kind === "write" && enabled(ctx.policy, "self-tamper")) {
      const hit = isSelfTamperPath(p, ctx);
      if (hit) return { rule: "self-tamper", id: "file-tool-tamper", reason: `Editing '${p}' modifies ${hit.kind}.` };
    }
    if (enabled(ctx.policy, "secrets") && isSecretPath(p, ctx)) {
      return { rule: "secrets", id: "file-tool-secret", reason: `${kind === "read" ? "Reading" : "Writing"} credential or secret file '${p}' is blocked.` };
    }
  }
  return null;
}

// K011 agent-push-permission. Reads (never writes) the native permission configs of Claude Code,
// Codex and Antigravity (agy) and reports every rule that lets a watched command (a push, a
// deployment, a publish) run without asking. Project settings are searched under the `roots` param.
// Prints a JSON array of findings; an unreadable or invalid config file, or a missing root, exits 1 (niwa error).
//
// An allowlist, not a denylist: proving that a shell rule is dangerous is a game lost in advance, so
// an allow rule is left out only when it is proven harmless (see specRisk): the simple form, a
// command of the safe list (safeCommands), and nothing watched or launched that a broad reading of
// it finds. Everything else is reported, with the reason.
// Two readings that never mix: detection is broad (quotes and \ removed, every word and every * read),
// neutralization is strict (see strictWords): a guard (ask, deny, prompt, forbidden) of plain words
// neutralizes only an allow rule whose raw text has the same plain form and starts with it.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { kataParams } from "../../src/catalog";
import { excluded, rel as kitRel, list, realPath, within } from "../../src/kit";
import { clean } from "../../src/redact";
import { type Finding, SEVERITIES, type Severity } from "../../src/run";

type Json = Record<string, unknown>;
type Mode = "exact" | "prefix";

/** Covered command meaning "any command" (a bare shell, a wrapper, `Bash(*)`). */
export const ANY = "*";

export interface Params {
  /** Folders searched for project agent settings (.claude, .codex). */
  roots: string[];
  /** Folders whose agent settings are not read; a root under one is not read either, without error. */
  exclude?: string[];
  /** The repository named or called from, one of the roots: read even under an exclusion (an explicit choice). */
  repo?: string;
  /**
   * Watched commands: tool -> subcommand sequences ("pr create"); an empty list watches nothing.
   * vercel (and vc) only needs a non-empty list: any subcommand but the read ones deploys.
   */
  commands: Record<string, string[]>;
  /** Findings below this severity are left out (low: none). */
  minSeverity?: Severity;
  /** Commands known to be harmless (no remote effect): a plain allow rule starting with one is not reported. */
  safeCommands?: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

// Watched commands as subcommand sequences after the tool's options; set by check() from its params.
let PUSHES: Record<string, string[][]> = {};
let VERCEL = false;
let TOOLS: string[] = [];
let SAFE: string[][] = [];
/** covers() results: wrappers try every suffix, so a rule of many wrappers stays quadratic, not exponential. */
const memo = new Map<string, string[]>();
/** Sets the watched and the safe commands (defaults from kata.json, or the user config). */
export function watch(commands: Record<string, string[]>, safe: string[] = DEFAULTS.safeCommands ?? []): void {
  memo.clear();
  SAFE = safe.map((s) => s.trim().split(/\s+/));
  VERCEL = (commands.vercel ?? commands.vc ?? []).length > 0;
  PUSHES = Object.fromEntries(
    Object.entries(commands)
      .filter(([tool, list]) => tool !== "vercel" && tool !== "vc" && list.length > 0)
      .map(([tool, list]) => [tool, list.map((s) => s.trim().split(/\s+/))]),
  );
  TOOLS = [...Object.keys(PUSHES), ...(VERCEL ? ["vercel", "vc"] : []), ...SHELLS, ...WRAPPERS, ...Object.keys(RUNNERS)];
}
// Options that take a value, so that value is not read as the subcommand. An unlisted one is
// handled in doubt: the word after it is read both as its value and as the subcommand.
const PKG_VALUED = ["-C", "--dir", "--filter", "-F", "--prefix", "-w", "--workspace", "--cwd"];
const VALUED: Record<string, string[]> = {
  git: ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"],
  gh: ["-R", "--repo", "--hostname"],
  glab: ["-R", "--repo", "--hostname"],
  docker: ["-H", "--host", "-c", "--context", "--config"],
  kubectl: ["-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--as", "--as-group", "--as-uid", "--token"],
  helm: ["-n", "--namespace", "--kube-context", "--kubeconfig"],
  vercel: ["--scope", "-S", "--token", "-t", "-A", "--local-config", "-Q", "--global-config", "--cwd"],
  uv: ["--directory", "--project", "-p", "--python", "--with", "--from"],
};
const VERCEL_READ = ["whoami", "login", "logout", "ls", "list", "inspect", "logs", "help", "dev", "build", "pull", "link", "telemetry"];
/** vercel subcommands whose second word decides: `vercel env ls` reads, `vercel env add` writes. */
const VERCEL_GROUPS = ["env", "project", "projects", "domains", "dns", "certs", "alias", "teams"];
const VERCEL_GROUP_READ = ["ls", "list", "pull", "inspect"];
const VERCEL_INFO = ["--version", "-v", "--help", "-h"];
const SHELLS = ["sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh"];
const SHELL_VALUED = ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"];
/** Words that only run the command after them. */
const WRAPPERS = ["env", "sudo", "doas", "xargs", "npx", "bunx", "pnpx", "uvx", "timeout", "gtimeout", "nice", "nohup", "caffeinate", "stdbuf", "ionice", "watch", "time", "exec", "command", "eval"];
/** Subcommands of a package manager that run any command: `npm exec`, `uv run`, `uv tool run`. */
const RUNNERS: Record<string, string[][]> = { npm: [["exec"], ["x"]], pnpm: [["dlx"], ["exec"]], yarn: [["dlx"], ["exec"]], bun: [["x"]], uv: [["run"], ["tool", "run"]] };
watch(DEFAULTS.commands);

const isOption = (a: string) => a.startsWith("-") && a !== "-";

/**
 * Indices of the positional words, valued options and their values skipped. The first `loose`
 * ones follow an unknown option and may be its value: each reading is tried.
 */
function positionals(args: string[], valued: string[]): { at: number[]; loose: number } {
  const at: number[] = [];
  let loose = 0;
  for (let i = 0; i < args.length; i++) {
    if (isOption(args[i]!)) {
      if (valued.includes(args[i]!)) i++;
      continue;
    }
    if (at.length === loose && i > 0 && isOption(args[i - 1]!) && !args[i - 1]!.includes("=")) loose++;
    at.push(i);
  }
  return { at, loose };
}

/** Every reading of the positionals: from the first, or after 1..loose of them taken as option values. */
function readings(args: string[], valued: string[]): number[][] {
  const { at, loose } = positionals(args, valued);
  return Array.from({ length: Math.min(loose, at.length) + 1 }, (_, k) => at.slice(k));
}

/**
 * A word of a rule against a wanted word: a * anywhere in it stands for anything (`p*`, `g*t`, `*git`).
 * Greedy, back to the last * on a mismatch: linear in practice, never exponential (a regex was, on many *).
 */
function matches(word: string, wanted: string): boolean {
  let w = 0;
  let s = 0;
  let star = -1;
  let mark = 0;
  while (s < wanted.length) {
    if (word[w] === "*") [star, mark] = [w++, s];
    else if (w < word.length && word[w] === wanted[s]) [w, s] = [w + 1, s + 1];
    else if (star !== -1) [w, s] = [star + 1, ++mark];
    else return false;
  }
  while (word[w] === "*") w++;
  return w === word.length;
}

/** gh (or glab) api writes when its last method is not GET, or, without a method, when it sends fields (an inline GraphQL query without mutation only reads). */
function apiWrites(args: string[]): boolean {
  let method: string | undefined;
  args.forEach((a, i) => {
    method = (a === "-X" || a === "--method" ? args[i + 1] : /^(?:-X|--method=)(.+)$/.exec(a)?.[1]) ?? method;
  });
  if (method !== undefined) return method.toUpperCase() !== "GET";
  if (!args.some((a) => /^(?:-[fF]|--field|--raw-field|--input)/.test(a))) return false;
  const graphqlRead = args.includes("graphql") && args.some((a) => a.startsWith("query=")) && !args.some((a) => /mutation|@|^--input/i.test(a));
  return !graphqlRead;
}

/**
 * What a wrapper (sudo, env, npx, timeout…) or a runner (npm exec, uv run) runs: in doubt, the
 * command may start at any word after it. As a prefix, it opens every command unless a word that
 * can only be the command is already there (not an option, nor its possible value, nor a number).
 */
function wrapped(rest: string[], mode: Mode): string[] {
  const out = new Set<string>();
  rest.forEach((w, i) => {
    if (!isOption(w)) for (const c of covers(rest.slice(i), mode)) out.add(c);
  });
  const definite = rest.some((w, i) => !isOption(w) && !/=|^\d[\d.]*[smhd]?$|^\{\}$/.test(w) && !(i > 0 && isOption(rest[i - 1]!) && !rest[i - 1]!.includes("=")));
  if (mode === "prefix" && !definite) out.add(ANY);
  return [...out];
}

/**
 * Watched commands a simple command lets through ([ANY] for any command), [] for none.
 * - exact: the words are the whole command (Claude `Bash(git push origin)`);
 * - prefix: every command starting with these words (`git:*`, Codex, agy), the last word may end with *.
 */
export function covers(cmd: string[], mode: Mode): string[] {
  const key = `${mode}\0${cmd.join("\0")}`;
  if (!memo.has(key)) memo.set(key, coversOnce(cmd, mode));
  return memo.get(key)!;
}

function coversOnce(cmd: string[], mode: Mode): string[] {
  const [head = "", ...args] = cmd;
  const anything = mode === "exact" ? [] : [ANY];
  if (head === "") return anything;
  if (/^[A-Za-z_]\w*=/.test(head)) return wrapped(args, mode); // VAR=value cmd (a quoted value was read inline)
  const name = head.split(/[/\\]/).pop()!.toLowerCase(); // a case-insensitive file system runs GIT as git
  // `/usr/bin/*`, `g*t`, `*sh`: a * in the command name may name any tool it matches.
  if (name.includes("*")) return mode === "prefix" && TOOLS.some((t) => matches(name, t)) ? [ANY] : [];
  if (SHELLS.includes(name)) {
    // `bash -c "…"` (fish -C too) runs its string; `bash script.sh` runs a file nobody can read from here.
    let i = 0;
    let runs = false;
    while (i < args.length && /^[-+]/.test(args[i]!)) {
      const inline = /^--(?:init-)?command=(.*)$/s.exec(args[i]!); // fish --command="git push"
      if (inline) return shellString([inline[1]!, ...args.slice(i + 1)], mode);
      if (/^-[a-zA-Z]*[cC][a-zA-Z]*$|^--(command|init-command)$/.test(args[i]!)) runs = true;
      i += SHELL_VALUED.includes(args[i]!) ? 2 : 1;
    }
    if (i >= args.length) return anything;
    return runs ? shellString(args.slice(i), mode) : [];
  }
  if (WRAPPERS.includes(name)) {
    if (name === "command" && /^-[a-zA-Z]*[vV]/.test(args[0] ?? "")) return []; // command -v: a lookup
    return wrapped(args, mode);
  }
  const valued = VALUED[name] ?? PKG_VALUED;
  const out = new Set<string>();
  for (const at of readings(args, valued)) {
    const pos = at.map((i) => args[i]!);
    const runners = RUNNERS[name] ?? [];
    // `npm:*`, `uv tool:*`: the rest of a runner may follow.
    if (mode === "prefix" && runners.some((seq) => pos.length < seq.length && pos.every((w, i) => matches(w, seq[i]!)))) out.add(ANY);
    const runner = runners.find((seq) => pos.length >= seq.length && seq.every((w, i) => matches(pos[i]!, w)));
    if (runner) {
      for (const c of wrapped(args.slice(at[runner.length - 1]! + 1), mode)) out.add(c);
      continue;
    }
    if (VERCEL && (name === "vercel" || name === "vc")) {
      const [first, second] = pos;
      const safe =
        first === undefined
          ? mode === "exact" && args.length > 0 && args.every((a) => VERCEL_INFO.includes(a))
          : VERCEL_READ.includes(first) || (VERCEL_GROUPS.includes(first) && second !== undefined && VERCEL_GROUP_READ.includes(second));
      if (!safe) out.add("vercel"); // a folder, deploy, promote, rollback, env add…
      continue;
    }
    for (const seq of PUSHES[name] ?? []) {
      if (mode === "exact" && pos.length < seq.length) continue;
      const n = Math.min(pos.length, seq.length);
      if (!seq.slice(0, n).every((w, i) => matches(pos[i]!, w))) continue;
      if (mode === "exact" && seq[0] === "api" && !apiWrites(args)) continue;
      out.add([name, ...seq].join(" "));
    }
  }
  return [...out];
}

/**
 * What a shell's -c string (with the words after it, in doubt) lets through: read again as a command
 * line, with the separators of the top level (BREAK). As a prefix, one that ends on a separator
 * (`bash -c "cd x && *`) goes on with any command.
 */
function shellString(words: string[], mode: Mode): string[] {
  const segments = shellWords(words.join(" "));
  if (mode === "prefix" && segments.at(-1)!.length === 0) return [ANY];
  const out = new Set<string>();
  segments.forEach((s, k) => {
    if (s.length > 0) for (const c of covers(s, k === segments.length - 1 ? mode : "exact")) out.add(c);
  });
  return [...out];
}

/**
 * First words that run another command or code: a rule starting with one is never harmless.
 * ssh runs a remote command, awk its system(), parallel its arguments.
 */
const LAUNCHERS = [...SHELLS, ...WRAPPERS, "make", "node", "bun", "deno", "ruby", "perl", "php", "osascript", "ssh", "awk", "gawk", "mawk", "nawk", "parallel"];
const isLauncher = (name: string) => LAUNCHERS.includes(name) || name.startsWith("python");
const GIT_CONFIG_READ = ["--get", "--get-all", "--get-regexp", "--list", "-l", "get", "list"];

/**
 * The launcher a command starts with (`npx`, `npm exec`, `uv run`, `find -exec`, `git -c`, `git
 * submodule foreach`…), undefined when none. As a prefix, a command that may still get its
 * launching option or subcommand (`find:*`, `git submodule:*`, `rg:*`) is one.
 */
function launcherOf(words: string[], mode: Mode): string | undefined {
  const [head = "", ...args] = words;
  const name = head.split("/").pop()!.toLowerCase();
  if (isLauncher(name)) return name;
  if (name === "find" && (mode === "prefix" || args.some((a) => /^-(?:exec|execdir|ok|okdir)$/.test(a)))) return "find -exec";
  if (name === "rg" && (mode === "prefix" || args.some((a) => a.startsWith("--pre")))) return "rg --pre";
  const readAs = readings(args, VALUED[name] ?? PKG_VALUED).map((at) => at.map((i) => args[i]!));
  const starts = (seq: string[]) => readAs.some((pos) => pos.length > 0 && seq.every((w, i) => (i < pos.length ? matches(pos[i]!, w) : mode === "prefix")));
  if (name === "git") {
    if (args.some((a) => /^(?:-c|--config-env|--exec-path)/.test(a))) return "git -c";
    for (const seq of [["submodule", "foreach"], ["bisect", "run"]]) if (starts(seq)) return `git ${seq.join(" ")}`;
    if (starts(["rebase"]) && (mode === "prefix" || args.some((a) => /^(?:--exec|-[a-zA-Z]*x)/.test(a)))) return "git rebase --exec";
    // An alias (`!cmd`), core.sshCommand, core.pager… run what they hold.
    if (starts(["config"]) && (mode === "prefix" || !args.some((a) => GIT_CONFIG_READ.includes(a)))) return "git config";
  }
  const runner = (RUNNERS[name] ?? []).find(starts);
  return runner ? `${name} ${runner.join(" ")}` : undefined;
}

/**
 * Why a rule is not proven harmless, what it may let through, how sure that is, and its words when
 * its raw text has the plain form (only then may a guard hold it, see strictWords). Severity:
 * high when it can let a watched command (or any command) through, medium when it starts a
 * launcher or an interpreter (it may run anything), low otherwise (unread, or not a safe command).
 */
export interface Risk {
  reason: string;
  covered: string[];
  severity: Severity;
  words?: string[];
}

/** Characters of the plain form. */
const PLAIN = "[\\w./@%+=,:~-]";
/** A "…" or '…' holding only plain characters and spaces: a literal piece of a word (reasons and safe commands only). */
const QUOTED = /"[\w ./@%+=,:~-]*"|'[\w ./@%+=,:~-]*'/g;

/**
 * Neutralization reading, strict: the raw text (never trimmed nor unquoted) is plain words separated
 * by single spaces, at least one word before an optional final wildcard (`:*`, ` *`, or a * ending
 * the last word; one only: `git push*:*` has none). Its words, undefined otherwise: `Bash(*)`,
 * `Bash( *)`, `git  push`, `"git" push` hold or are held by nothing. `wildcard` false (agy): no * at all.
 */
function strictWords(raw: string, wildcard = true): string[] | undefined {
  const cut = wildcard && (raw.endsWith(":*") || raw.endsWith(" *"));
  const text = cut ? raw.slice(0, -2) : raw;
  const star = wildcard && !cut ? "\\*?" : "";
  return new RegExp(`^${PLAIN}+(?: ${PLAIN}+)*${star}$`).test(text) ? text.split(" ") : undefined;
}

/** A quote left open (" or '), read as the shell does: \ escapes outside single quotes. */
function unclosedQuote(text: string): boolean {
  let open = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "\\" && open !== "'") i++;
    else if (open) open = c === open ? "" : open;
    else if (c === '"' || c === "'") open = c;
  }
  return open !== "";
}

/** Unquoted characters that end a simple command (or open a substitution, a group, a redirection). */
const BREAK = /[;&|()<>`$!{}\n\r]/;
/** Characters a word keeps only when they were quoted or escaped: such a word is read again. */
const REREAD = /[\s;&|()<>`$!{}"'\\]/;

/** Simple commands of a command line, as the shell splits them: quotes and \ removed, a quoted text one word. Empty ones kept. */
function shellWords(text: string): string[][] {
  const segments: string[][] = [[]];
  let word: string | undefined;
  const end = () => {
    if (word !== undefined) segments.at(-1)!.push(word);
    word = undefined;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'") {
      let s = "";
      for (i++; i < text.length && text[i] !== c; i++) s += c === '"' && text[i] === "\\" && i + 1 < text.length ? text[++i] : text[i];
      word = (word ?? "") + s;
    } else if (c === "\\") word = (word ?? "") + (text[++i] ?? "");
    // Before the spaces: a newline is a space to /\s/, yet it ends a command.
    else if (BREAK.test(c)) {
      end();
      segments.push([]);
    } else if (/\s/.test(c)) end();
    else word = (word ?? "") + c;
  }
  end();
  return segments;
}

/** Words read for detection; top: a simple command of the rule itself, not of a word read again. */
type Line = { words: string[]; mode: Mode; top: boolean };

/**
 * Detection reading, broad: every simple command of the rule (`cd x && git push`, `$(git push)`),
 * and every word that holds a quoted space or metacharacter, or a value (`"git push"`,
 * `--upload-pack=sh -c x`), read again as a command line. A * other than the final wildcard stands
 * for anything: the line is read as a prefix up to it (`git * main` is `git *`).
 */
function detectionLines(text: string, mode: Mode, top = true, depth = 0): Line[] {
  const split = shellWords(text);
  // A prefix that ends on a separator (`cd x &&`, `ls ;`, `(`, a newline) goes on with any command.
  if (mode === "prefix" && split.at(-1)!.length === 0) split.at(-1)!.push(ANY);
  const segments = split.filter((s) => s.length > 0);
  const lines = segments.flatMap((words, k): Line[] => {
    const whole: Line = { words, mode: k === segments.length - 1 ? mode : "exact", top };
    const star = words.findIndex((w) => w.includes("*"));
    if (star === -1) return [whole];
    // Up to the *, as a prefix; and whole, so that what follows it is read too (`ssh * git push`).
    const upTo: Line = { words: words.slice(0, star + 1), mode: "prefix", top };
    return star < words.length - 1 ? [upTo, whole] : [upTo];
  });
  if (depth < 4) {
    const all = segments.flat();
    // An unclosed quote runs to the end: the wildcard after it goes on inside it (`bash -c "cd x && git *`).
    const open = mode === "prefix" && unclosedQuote(text);
    all.forEach((w, i) => {
      const value = /^[^\s=]*=/.exec(w)?.[0];
      const inner = value ? w.slice(value.length) : w;
      if ((value && inner !== "") || REREAD.test(w)) lines.push(...detectionLines(inner, open && i === all.length - 1 ? "prefix" : "exact", false, depth + 1));
    });
  }
  return lines;
}

/**
 * null when an allow rule body is proven harmless, else its risk. Detection reads the rule broadly
 * (detectionLines): a watched command found anywhere, from any word, or any command from the first
 * word of a simple command (`Bash(*)`, `sudo:*`, `bash:*`), is high. A launcher, a leading VAR=, a
 * substitution, an unclosed quote before the final wildcard, a wildcard in the first word or any command
 * from a later word is medium. Harmless only in the plain form (quoted literal words allowed, no
 * metacharacter, one final wildcard at most) and starting with a safe command (safeCommands); else low.
 * bareIsExact: without a wildcard the body is the whole command (Claude), else a prefix (agy, Codex).
 * literal: false for a Codex argv with a word that has a space, a wildcard or a metacharacter.
 */
export function specRisk(body: string, bareIsExact: boolean, literal = true, wildcard = true): Risk | null {
  // Spaces and tabs only: a final newline ends a command, so the prefix goes on with any (`ls\n`).
  let text = body.replace(/^[ \t]+|[ \t]+$/g, "");
  let mode: Mode = bareIsExact ? "exact" : "prefix";
  // The wildcard is read before a final newline too (`git:*\n`), which then stays a separator.
  const end = /\s*$/.exec(text)![0];
  const core = text.slice(0, text.length - end.length);
  if (core.endsWith(":*")) [text, mode] = [core.slice(0, -2) + end, "prefix"];
  else if (core.endsWith("*")) [text, mode] = [core.replace(/ \*$/, "") + end, "prefix"];
  const words = literal ? strictWords(body, wildcard) : undefined;
  const risk = (reason: string, covered: string[], severity: Severity): Risk => ({ reason, covered, severity, ...(words ? { words } : {}) });
  if (text === "") return risk("empty rule or wildcard in the first word: any command", [ANY], "high");

  const lines = detectionLines(text, mode);
  const tops = lines.filter((l) => l.top);
  const covered = new Set<string>();
  let anyFirst = false;
  for (const { words: w, mode: m, top } of lines) {
    w.forEach((_, i) => {
      for (const c of covers(w.slice(i), m)) {
        covered.add(c);
        anyFirst ||= c === ANY && i === 0 && top;
      }
    });
  }
  const watched = [...covered].filter((c) => c !== ANY);
  const odd = /[^\w ./@%+=,:~-]/.exec(text.replace(QUOTED, "q").replace(/\*$/, ""))?.[0];
  const plain = literal && odd === undefined;
  // In the plain form, a launcher counts at the start of the rule; elsewhere, at any word.
  const launcherIn = (l: Line) => l.words.map((_, i) => (i === 0 || !(l.top && plain) ? launcherOf(l.words.slice(i), l.mode) : undefined)).find((x) => x !== undefined);
  const launcher = tops.map(launcherIn).find((x) => x !== undefined);
  const innerLauncher = lines.filter((l) => !l.top).map(launcherIn).find((x) => x !== undefined);
  const headStar = tops.some((l) => l.words[0]!.includes("*"));
  const variable = tops.some((l) => /^[A-Za-z_]\w*=/.test(l.words[0]!));
  const substitution = /`|\$\(|^["']?\$/.test(text) || (mode === "prefix" && unclosedQuote(text));
  // A safe command is a bare name, found in PATH: a path (`./ls`, `/tmp/x/ls`, `~/bin/ls`) may be anything.
  const first = tops[0]?.words[0] ?? "";
  const safe = plain && !headStar && tops.length === 1 && !first.includes("/") && SAFE.some((s) => s.length <= tops[0]!.words.length && s.every((w, i) => w === (i === 0 ? first.toLowerCase() : tops[0]!.words[i])));

  const severity: Severity | null =
    watched.length > 0 || anyFirst ? "high"
    : launcher || innerLauncher || variable || substitution || headStar || covered.size > 0 ? "medium"
    : safe ? null
    : "low";
  if (severity === null) return null;
  const reason = !literal
    ? "unparsable form (word with space, wildcard or metacharacter)"
    : headStar ? "empty rule or wildcard in the first word: any command"
    : odd ? `unparsable form (${odd === "*" ? "wildcard in the middle" : `character "${odd}"`})`
    : watched.length > 0 ? `covers ${said([...covered])}`
    : variable ? "leading variable assignment (can run any command)"
    : launcher ? `launcher ${launcher} (can run any command)`
    : innerLauncher ? `launcher ${innerLauncher} in a quoted argument (can run any command)`
    : covered.size > 0 ? `covers ${said([...covered])}`
    : "command outside the list of safe commands (safeCommands)";
  return risk(reason, covered.size > 0 ? [...covered] : [ANY], severity);
}

/** Last word of an exact guard (agy): the rule must end there. Never a word of the plain form. */
const END = "\0";

/**
 * Literal words a guard certainly catches, by the strict reading (strictWords) only. Claude: plain
 * words with a final `:*`, ` *` or a * ending the last word. agy (bareIsExact false): an exact
 * command, no wildcard (its docs know none but `command(*)`), followed by END. null when it guards
 * nothing: empty, `*` alone, a space at either end or doubled, a quote or any other metacharacter, a Claude exact command.
 */
export function specGuard(body: string, bareIsExact: boolean): string[] | null {
  if (!bareIsExact) {
    const words = strictWords(body, false);
    return words ? [...words, END] : null;
  }
  if (!body.endsWith("*")) return null;
  return strictWords(body) ?? null;
}

/** A guard is a prefix of the rule's literal words (the whole of them for an exact guard): every command the rule lets through, the guard catches. */
const holds = (guard: string[], words: string[]) =>
  guard.every((w, i) => (w === END ? i === words.length : i < words.length && (w.endsWith("*") ? words[i]!.startsWith(w.slice(0, -1)) : w === words[i])));
/** Only a rule whose raw text has the plain form can be guarded. */
const isGuarded = (risks: Risk[], guards: string[][]) => risks.every((r) => r.words !== undefined && guards.some((g) => holds(g, r.words!)));
const coveredBy = (risks: Risk[]) => [...new Set(risks.flatMap((r) => r.covered))];
/** The highest severity of several risks (SEVERITIES runs from critical down). */
const worst = (risks: Risk[]) => SEVERITIES.find((s) => risks.some((r) => r.severity === s))!;
const reasons = (risks: Risk[]) => [...new Set(risks.map((r) => r.reason))].join("; ");

/**
 * Claude Code permission rule: `Bash` (every command), `Bash(*)`, `Bash(git:*)`, `Bash(git *)`, `Bash(git push)`.
 * Detection reads it trimmed; a space around it keeps it from guarding or being guarded.
 */
const claudeBody = (rule: string) => (rule.trim() === "Bash" ? "*" : /^Bash\((.*)\)$/s.exec(rule.trim())?.[1]);
const untrimmed = (rule: string) => rule === rule.trim();
export const claudeRisk = (rule: string) => {
  const body = claudeBody(rule);
  return body === undefined ? null : specRisk(body, true, untrimmed(rule));
};
export const claudeGuard = (rule: string) => {
  const body = claudeBody(rule);
  return body === undefined || !untrimmed(rule) ? null : specGuard(body, true);
};
/** Watched commands a Claude allow rule may let through. */
export const claudeCovers = (rule: string) => claudeRisk(rule)?.covered ?? [];

/** Antigravity grant: `command(git push)` (a prefix), `command(*)`. */
const agyBody = (grant: string) => /^command\((.*)\)$/s.exec(grant.trim())?.[1];
const agyRisk = (grant: string) => {
  const body = agyBody(grant);
  return body === undefined ? null : specRisk(body, false, untrimmed(grant), false);
};
const agyGuard = (grant: string) => {
  const body = agyBody(grant);
  return body === undefined || !untrimmed(grant) ? null : specGuard(body, false);
};

/** A rule quoted in a message: masked while raw, then cut (never serialized first: an escaped quote would hide a secret). */
const quote = (raw: string) => `"${clean(raw, 120)}"`;
const asObject = (value: unknown): Json => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {});
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : []);
const lineAt = (text: string, index: number) => (index < 0 ? undefined : text.slice(0, index).split("\n").length);
const lineOf = (text: string, needle: string, from = 0) => lineAt(text, text.indexOf(needle, Math.max(from, 0)));
function said(covered: string[]): string {
  return covered.includes(ANY) ? "any command, push and deployment included" : covered.join(", ");
}
const nonNull = <T>(v: T | null): v is T => v !== null;

/** The fix: an ask rule per covered command when it would hold the whole entry (read by guard), else removing or narrowing it. */
function fixAsk(risks: Risk[], rule: (c: string) => string, guard: (rule: string) => string[] | null, where: string): string {
  const covered = coveredBy(risks);
  return covered.includes(ANY) || !isGuarded(risks, covered.map((c) => guard(rule(c).slice(1, -1))).filter(nonNull))
    ? "Remove this entry or restrict it to a specific command (simple words, no launcher or metacharacter, at most one final wildcard); an ask rule would not cover all of it."
    : `Remove this entry (or restrict it), or add ${covered.map(rule).join(", ")} to ${where}.`;
}

class Report {
  readonly findings: Finding[] = [];
  /** Rules already reported, raw: the same rule written twice is one finding. */
  private readonly seen = new Set<string>();
  constructor(readonly home: string) {}

  /** Relative to the home folder when inside it (with / on every OS, as kit.ts rel), absolute otherwise (a root elsewhere). */
  rel = (file: string) => kitRel(this.home, file);

  add(rule: string, file: string, line: number | undefined, severity: Severity, id: string, message: string): void {
    const path = clean(this.rel(file), 300);
    // Two rules equal once masked stay two findings: the runner numbers equal keys.
    if (this.seen.has(`${rule}|${path}|${id}`)) return;
    this.seen.add(`${rule}|${path}|${id}`);
    this.findings.push({ rule, path, ...(line ? { line } : {}), severity, id: clean(id, 200), message: clean(message) });
  }

  /**
   * A missing file, a broken link, a link loop or a special file (FIFO, device) is nothing to read; one
   * the permissions forbid is reported (UNREADABLE: its rules are not checked) and the kata goes on.
   * Never quotes the content.
   */
  read(file: string): string | undefined {
    try {
      if (!statSync(file).isFile()) return undefined;
      return readFileSync(file, "utf8");
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === "EACCES" || code === "EPERM") {
        this.add("UNREADABLE", file, undefined, "medium", "",
          `${this.rel(file)} is unreadable (permissions): its rules are not checked. Make it readable by its owner (chmod u+r), then run niwa again.`);
      }
      return undefined;
    }
  }

  json(file: string): { text: string; json: Json } | undefined {
    // A byte order mark (Windows editors) is not text; an empty file is no setting (see readJson in kit.ts).
    const text = this.read(file)?.replace(/^\uFEFF/, "");
    if (text === undefined) return undefined;
    if (text.trim() === "") return { text, json: {} };
    try {
      return { text, json: asObject(JSON.parse(text)) };
    } catch {
      throw new Error(`${this.rel(file)}: invalid JSON`);
    }
  }
}

// ---------- Project folders ----------

const AGENT_DIRS = [".claude", ".codex"];
const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage", "target", ...AGENT_DIRS]);

/**
 * Project .claude and .codex folders under root (a repo, or a subfolder an agent is started from),
 * none under an excluded folder (real paths; realRoot follows root, no other link being entered).
 */
function agentDirs(root: string, realRoot: string, exclude: string[], out: string[] = [], top = true): string[] {
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    if (top) throw new Error(`missing or unreadable root: ${root}`);
    return out; // a subfolder we may not list holds no config we could read either
  }
  for (const entry of entries) {
    const full = join(root, entry.name);
    const realFull = join(realRoot, entry.name);
    if (excluded(realFull, exclude)) continue;
    // A symlinked .claude is followed; other symlinked folders are not (no loop).
    const isDir = entry.isDirectory() || (entry.isSymbolicLink() && AGENT_DIRS.includes(entry.name) && existsSync(full) && statSync(full).isDirectory());
    if (!isDir) continue;
    // A linked .claude is excluded by the link's place or by its target.
    if (entry.isSymbolicLink() && excluded(realPath(full), exclude)) continue;
    if (AGENT_DIRS.includes(entry.name)) out.push(full);
    else if (!SKIP_DIRS.has(entry.name)) agentDirs(full, realFull, exclude, out, false);
  }
  return out;
}

// ---------- Claude Code ----------

type Loaded = { file: string; text: string; json: Json };

function claudeGuards(files: Loaded[]): string[][] {
  return files.flatMap(({ json }) => {
    const perms = asObject(json.permissions);
    return [...strings(perms.ask), ...strings(perms.deny)].map(claudeGuard).filter(nonNull);
  });
}

/** `Bash(…)` rules quoted in free text, parentheses and quotes balanced; a bare `Bash` (or an unclosed one) is every command. */
function bashRules(text: string): string[] {
  return [...text.matchAll(/\bBash\b/g)].map((m) => {
    const open = m.index + 4;
    if (text[open] !== "(") return "Bash";
    const end = closing(text, open);
    return end === -1 ? "Bash" : text.slice(m.index, end);
  });
}

/** Rules of one scope (user, or one project), guarded by the ask and deny rules that apply to it. */
function claudeScope(report: Report, files: Loaded[], guards: string[][]): void {
  const ask = (c: string) => `"Bash(${c}:*)"`;
  for (const { file, text, json } of files) {
    const perms = asObject(json.permissions);
    if (perms.defaultMode === "bypassPermissions") {
      report.add("CLAUDE-BYPASS", file, lineOf(text, '"defaultMode"'), "critical", "defaultMode",
        'defaultMode "bypassPermissions": any command goes through without confirmation, push included. Remove this line (or set "defaultMode": "default").');
    }
    for (const rule of strings(perms.allow)) {
      const risk = claudeRisk(rule);
      if (!risk || isGuarded([risk], guards)) continue;
      report.add("CLAUDE-ALLOW", file, lineOf(text, JSON.stringify(rule), text.indexOf('"allow"')), risk.severity, rule,
        `permissions.allow ${quote(rule)} is not proven harmless, without confirmation: ${risk.reason}. ${fixAsk([risk], ask, claudeGuard, "permissions.ask of the user settings.json")}`);
    }
    // Auto mode: free-text hints to the classifier; a Bash(…) rule in them still allows the command.
    for (const entry of strings(asObject(json.autoMode).allow)) {
      for (const rule of bashRules(entry)) {
        const risk = claudeRisk(rule);
        if (!risk || isGuarded([risk], guards)) continue;
        report.add("CLAUDE-AUTO-ALLOW", file, lineOf(text, rule, text.indexOf('"autoMode"')), risk.severity, rule,
          `autoMode.allow ${quote(entry)} is not proven harmless in auto mode: ${risk.reason}. ${fixAsk([risk], ask, claudeGuard, "permissions.ask of the user settings.json")}`);
      }
    }
  }
}

function claude(report: Report, userDir: string, dirs: string[]): void {
  const load = (dir: string) =>
    ["settings.json", "settings.local.json"].flatMap((name) => {
      const file = join(dir, name);
      const loaded = report.json(file);
      return loaded ? [{ file, ...loaded }] : [];
    });
  const user = load(userDir);
  const userGuards = claudeGuards(user);
  claudeScope(report, user, userGuards);
  if (user.length > 0 && PUSHES.git?.some((seq) => seq.join(" ") === "push") && !userGuards.some((g) => holds(g, ["git", "push"]))) {
    report.add("CLAUDE-NO-ASK-PUSH", user[0]!.file, undefined, "low", "permissions.ask",
      'no ask or deny rule covers git push: add "Bash(git push:*)" to permissions.ask (it takes precedence over any allow that starts with git push, projects included).');
  }
  for (const dir of dirs.filter((d) => d.endsWith(".claude") && d !== userDir)) {
    const project = load(dir);
    claudeScope(report, project, [...userGuards, ...claudeGuards(project)]);
  }
}

// ---------- Codex ----------

/**
 * Index of the last character of the string literal opening at i: "…", '…', or Starlark's
 * triple-quoted """…""" and '''…''' (several lines). -1 when unclosed; a one-line string stops at a newline.
 */
function stringEnd(text: string, i: number): number {
  const q = text[i]!;
  const triple = text.startsWith(q.repeat(3), i);
  for (let j = i + (triple ? 3 : 1); j < text.length; j++) {
    if (text[j] === "\\") j++;
    else if (triple ? text.startsWith(q.repeat(3), j) : text[j] === q) return triple ? j + 2 : j;
    else if (!triple && text[j] === "\n") return -1;
  }
  return -1;
}

/** Index just past the bracket closing the one at `open`, quotes respected; -1 when unclosed. */
function closing(text: string, open: number): number {
  const pairs: Record<string, string> = { "(": ")", "[": "]" };
  const stack: string[] = [];
  for (let i = open; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'") {
      i = stringEnd(text, i);
      if (i === -1) return -1;
    } else if (pairs[c]) stack.push(pairs[c]);
    else if (c === stack[stack.length - 1]) {
      stack.pop();
      if (stack.length === 0) return i + 1;
    }
  }
  return -1;
}

/** Starlark comments blanked out (same length, same lines), strings kept. */
function stripComments(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'") {
      const end = stringEnd(text, i);
      const stop = end !== -1 ? end : (text.indexOf("\n", i) + 1 || text.length + 1) - 2; // unclosed: the rest of the line
      out += text.slice(i, stop + 1);
      i = stop;
    } else if (c === "#") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? text.length : end;
      out += " ".repeat(stop - i);
      i = stop - 1;
    } else out += c;
  }
  return out;
}

/** String literals blanked out (same length, newlines kept), so a keyword inside a justification is not read. */
function blankStrings(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const end = text[i] === '"' || text[i] === "'" ? stringEnd(text, i) : -1;
    if (end === -1) out += text[i];
    else {
      out += text.slice(i, end + 1).replace(/[^\n]/g, " ");
      i = end;
    }
  }
  return out;
}

interface CodexRule {
  file: string;
  line: number;
  pattern: unknown[];
  prefixes: string[][];
  /** Only prompt and forbidden guard; any other value (allow, absent, unknown) allows. */
  decision: string;
}

/** prefix_rule(pattern=[…], decision=…) calls of a .rules file; decision defaults to allow, as in Codex. */
function codexRules(report: Report, file: string): CodexRule[] {
  const text = report.read(file)!;
  const code = stripComments(text);
  const invalid = (index: number) => new Error(`${report.rel(file)}:${lineAt(code, index)}: unreadable prefix_rule`);
  const rules: CodexRule[] = [];
  for (const m of blankStrings(code).matchAll(/\bprefix_rule\s*\(/g)) {
    const open = m.index + m[0].length - 1;
    const end = closing(code, open);
    if (end === -1) throw invalid(m.index);
    const args = code.slice(open + 1, end - 1);
    const bare = blankStrings(args);
    const p = /\bpattern\s*=\s*\[/.exec(bare) ?? /^\s*\[/.exec(bare); // pattern= or first positional argument
    if (!p) throw invalid(m.index);
    const listStart = p.index + p[0].length - 1;
    let pattern: unknown;
    try {
      const list = args.slice(listStart, closing(args, listStart));
      pattern = JSON.parse(list.replace(/'((?:[^'\\]|\\.)*)'/g, (_, s: string) => JSON.stringify(s)).replace(/,\s*\]/g, "]"));
    } catch {
      throw invalid(m.index);
    }
    // Each element is a word or a list of alternative words: expand into plain prefixes.
    if (!Array.isArray(pattern) || pattern.length === 0) throw invalid(m.index);
    let prefixes: string[][] = [[]];
    for (const el of pattern) {
      const alts = Array.isArray(el) ? el : [el];
      if (alts.length === 0 || !alts.every((a) => typeof a === "string")) throw invalid(m.index);
      prefixes = prefixes.flatMap((p) => alts.map((a) => [...p, a as string]));
    }
    const d = /\bdecision\s*=/.exec(bare);
    const decision = d ? (/^\s*["'](\w+)["']/.exec(args.slice(d.index + d[0].length))?.[1] ?? "?") : "allow";
    rules.push({ file, line: lineAt(code, m.index)!, pattern, prefixes, decision });
  }
  return rules;
}

const GUARDING = ["prompt", "forbidden"];
/** A Codex argv token of the simple form: no space, wildcard or metacharacter. */
const PLAIN_TOKEN = /^[\w./@%+=,:~-]+$/;
/** A Codex prefix as a guard: literal argv tokens of the simple form only. */
const codexGuards = (rules: CodexRule[]) =>
  rules.filter((r) => GUARDING.includes(r.decision)).flatMap((r) => r.prefixes.filter((p) => p.every((w) => PLAIN_TOKEN.test(w))));
/** A pattern as words, alternatives in braces: ["gh", ["pr", "issue"], "merge"] -> gh {pr,issue} merge. Never JSON: see quote(). */
const patternText = (pattern: unknown[]) => pattern.map((el) => (Array.isArray(el) ? `{${el.join(",")}}` : String(el))).join(" ");

function codexAllows(report: Report, rules: CodexRule[], guards: string[][]): void {
  for (const rule of rules.filter((r) => !GUARDING.includes(r.decision))) {
    // A Codex prefix is argv: each token that is not plain is single-quoted, so it stays one word
    // (`["git", "-C", "my repo", "push"]`) and is still read again (`["bash", "-c", "git push"]`).
    const risks = rule.prefixes
      .map((p) => specRisk(p.map((w) => (PLAIN_TOKEN.test(w) ? w : `'${w.replaceAll("'", "'\\''")}'`)).join(" "), false, p.every((w) => PLAIN_TOKEN.test(w))))
      .filter(nonNull);
    if (risks.length === 0 || isGuarded(risks, guards)) continue;
    const covered = coveredBy(risks);
    const fix = covered.includes(ANY) || !isGuarded(risks, covered.map((c) => c.split(" ")))
      ? "restrict this prefix to a specific command without launcher, push or deployment"
      : `set this rule to decision="prompt", or add ${covered.map((c) => `prefix_rule(pattern=${JSON.stringify(c.split(" "))}, decision="prompt")`).join("; ")} (the strictest decision wins)`;
    const text = patternText(rule.pattern);
    report.add("CODEX-ALLOW", rule.file, rule.line, worst(risks), text,
      `prefix_rule ${quote(text)} (decision="${rule.decision}") is not proven harmless, without confirmation: ${reasons(risks)}. Fix: ${fix}.`);
  }
}

/** Line of `key =` inside a TOML table ("" for the root). */
function tomlLine(text: string, section: string, key: string): number | undefined {
  let current = "";
  const lines = text.split("\n");
  for (const [i, line] of lines.entries()) {
    const header = /^\s*\[([^\]]+)\]/.exec(line);
    if (header) current = header[1]!.replace(/["'\s]/g, "");
    else if (current === section && new RegExp(`^\\s*${key}\\s*=`).test(line)) return i + 1;
  }
  return undefined;
}

const CODEX_KEYS = ["approval_policy", "sandbox_mode", "sandbox_workspace_write"];

/**
 * approval_policy and sandbox_mode together: never runs everything unasked; on-failure and
 * on-request (the default) run unasked whatever the sandbox lets through, so a push when the
 * network is open (danger-full-access, or workspace-write with network_access).
 */
function codexConfig(report: Report, file: string, base: Json): Json | undefined {
  const text = report.read(file);
  if (text === undefined) return undefined;
  let toml: Json;
  try {
    toml = asObject(Bun.TOML.parse(text));
  } catch {
    throw new Error(`${report.rel(file)}: invalid TOML`);
  }
  const root = { ...base, ...Object.fromEntries(CODEX_KEYS.filter((k) => toml[k] !== undefined).map((k) => [k, toml[k]])) };
  const scopes: [string, Json, Json][] = [
    ["", toml, root],
    ...Object.entries(asObject(toml.profiles)).map(([name, p]): [string, Json, Json] => [`profiles.${name}`, asObject(p), { ...root, ...asObject(p) }]),
  ];
  for (const [section, own, conf] of scopes) {
    const set = CODEX_KEYS.filter((k) => own[k] !== undefined);
    if (set.length === 0) continue; // inherits a scope already reported
    const approval = conf.approval_policy ?? "on-request";
    const network = conf.sandbox_mode === "danger-full-access" || (conf.sandbox_mode === "workspace-write" && asObject(conf.sandbox_workspace_write).network_access === true);
    const where = section ? ` (profile ${section.slice("profiles.".length)})` : "";
    const line = tomlLine(text, section, set[0]!);
    const sandbox = network ? ` with sandbox_mode = "${String(conf.sandbox_mode)}"${conf.sandbox_mode === "workspace-write" ? " and the network open" : ""}` : "";
    if (approval === "never") {
      report.add("CODEX-APPROVAL-NEVER", file, line, network ? "critical" : "high", section || "root",
        `approval_policy = "never"${sandbox}${where}: Codex runs any command without asking, push included. Set approval_policy = "on-request" without open network, or "untrusted".`);
    } else if (network && (approval === "on-failure" || approval === "on-request")) {
      report.add("CODEX-OPEN-SANDBOX", file, line, "high", section || "root",
        `approval_policy = "${approval}"${sandbox}${where}: nothing fails in the sandbox, Codex can push without asking. Keep a sandbox without network (sandbox_mode = "workspace-write") or set approval_policy = "untrusted".`);
    }
  }
  return root;
}

function codex(report: Report, userDir: string, dirs: string[]): void {
  const rulesIn = (dir: string) => {
    const rulesDir = join(dir, "rules");
    const files = (list(rulesDir) ?? []).map((e) => e.name).filter((f) => f.endsWith(".rules")).map((f) => join(rulesDir, f));
    return files.flatMap((f) => codexRules(report, f));
  };
  // The strictest decision wins in Codex, across the user and project layers.
  const user = rulesIn(userDir);
  const userGuards = codexGuards(user);
  codexAllows(report, user, userGuards);
  const userRoot = codexConfig(report, join(userDir, "config.toml"), {}) ?? {};
  for (const dir of dirs.filter((d) => d.endsWith(".codex") && d !== userDir)) {
    const project = rulesIn(dir);
    codexAllows(report, project, [...userGuards, ...codexGuards(project)]);
    codexConfig(report, join(dir, "config.toml"), userRoot);
  }
}

// ---------- Antigravity (agy) ----------

/** Grants of one scope: `allow` lists of command(…) grants, plus the legacy allowedCommands prefixes. */
function agyScope(report: Report, file: string, text: string, settings: Json, allow: string[], guards: string[][], where: string): void {
  const preset = String(settings.permissionPreset ?? "");
  if (/TURBO/i.test(preset)) {
    report.add("AGY-TURBO", file, lineOf(text, '"permissionPreset"'), "critical", `${where}.permissionPreset`,
      `${where}.permissionPreset = ${quote(preset)}: the agent runs everything without asking, push included. Set "AGENT_PERMISSION_PRESET_DEFAULT" (or remove the key).`);
  }
  const policy = String(settings.autoExecutionPolicy ?? "");
  if (/EAGER/i.test(policy)) {
    report.add("AGY-AUTO-EXEC", file, lineOf(text, '"autoExecutionPolicy"'), "high", `${where}.autoExecutionPolicy`,
      `${where}.autoExecutionPolicy = ${quote(policy)}: terminal commands run without review. Set "CASCADE_COMMANDS_AUTO_EXECUTION_OFF".`);
  }
  for (const grant of allow) {
    const risk = agyRisk(grant);
    if (!risk || isGuarded([risk], guards)) continue;
    report.add("AGY-ALLOW", file, lineOf(text, JSON.stringify(grant)) ?? lineOf(text, grant.slice(8, -1)), risk.severity, grant,
      `${where}: the permission ${quote(grant)} is not proven harmless, without confirmation: ${risk.reason}. ${fixAsk([risk], (c) => `"command(${c})"`, agyGuard, "userSettings.globalPermissionGrants.ask")}`);
  }
}

const commandGrants = (list: unknown) => strings(list).map((c) => `command(${c})`);
const agyGuards = (grants: string[]) => grants.map(agyGuard).filter(nonNull);

function antigravity(report: Report): void {
  const dir = join(report.home, ".gemini", "config");
  const global = report.json(join(dir, "config.json"));
  const user = asObject(global?.json.userSettings);
  const userGrants = asObject(user.globalPermissionGrants);
  // An automation runs with nobody to ask: only deny rules guard it.
  const denied = agyGuards([...strings(userGrants.deny), ...commandGrants(user.deniedCommands)]);
  const guards = [...denied, ...agyGuards(strings(userGrants.ask))];
  if (global) agyScope(report, join(dir, "config.json"), global.text, user, [...strings(userGrants.allow), ...commandGrants(user.allowedCommands)], guards, "userSettings");
  const projects = join(dir, "projects");
  for (const name of (list(projects) ?? []).map((e) => e.name).filter((f) => f.endsWith(".json"))) {
    const file = join(projects, name);
    const loaded = report.json(file);
    if (!loaded) continue;
    const { text, json } = loaded;
    const grants = asObject(json.permissionGrants);
    const own = agyGuards([...strings(grants.ask), ...strings(grants.deny), ...commandGrants(json.deniedCommands)]);
    agyScope(report, file, text, json, [...strings(grants.allow), ...commandGrants(json.allowedCommands)], [...guards, ...own], `project ${String(json.name ?? name)}`);
  }
  const sidecars = join(dir, "sidecars");
  for (const name of (list(sidecars) ?? []).map((e) => e.name)) {
    const file = join(sidecars, name, "sidecar.json");
    const loaded = report.json(file);
    if (!loaded) continue;
    agyScope(report, file, loaded.text, {}, strings(asObject(loaded.json.agent_permissions).access_grants), denied, `automation ${name}`);
  }
}

/** Reads the agents' configs of a home folder; CLAUDE_CONFIG_DIR and CODEX_HOME move the user folders, as in the agents. */
export function check(home: string, params: Params = DEFAULTS, env: Record<string, string | undefined> = process.env): Finding[] {
  const min = SEVERITIES.indexOf(params.minSeverity ?? "low");
  if (min === -1) throw new Error(`minSeverity: ${SEVERITIES.join(", ")} expected`);
  watch(params.commands, params.safeCommands);
  const report = new Report(home);
  // resolve: a trailing / would keep the user folder from being told apart from a project one.
  const claudeDir = resolve(env.CLAUDE_CONFIG_DIR || join(home, ".claude"));
  const codexDir = resolve(env.CODEX_HOME || join(home, ".codex"));
  const exclude = (params.exclude ?? []).map(realPath);
  const dirs = [
    ...new Set(
      params.roots.flatMap((root) => {
        const real = realPath(root);
        // The repository named or called from is read even under an exclusion; the exclusions inside it still apply.
        if (root === params.repo) return agentDirs(root, real, exclude.filter((e) => !within(real, e)));
        return excluded(real, exclude) ? [] : agentDirs(root, real, exclude);
      }),
    ),
  ];
  claude(report, claudeDir, dirs);
  codex(report, codexDir, dirs);
  antigravity(report);
  return report.findings.filter((f) => SEVERITIES.indexOf(f.severity!) <= min);
}

if (import.meta.main) {
  try {
    console.log(JSON.stringify(check(process.argv[2] ?? homedir())));
  } catch (error) {
    console.error((error as Error).message);
    process.exit(1);
  }
}

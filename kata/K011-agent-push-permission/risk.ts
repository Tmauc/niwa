// Shell command risk analysis shared by Claude Code, Codex and Antigravity.
// An allowlist, not a denylist: an allow rule is left out only when proven harmless (see specRisk).
// Detection is broad (quotes and \ removed, every word and every * read); neutralization is strict
// (see strictWords): a guard only neutralizes an allow rule whose raw text has the same plain form.
import { kataParams } from "../../src/catalog";
import { SEVERITIES, type Severity } from "../../src/run";

export type Mode = "exact" | "prefix";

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

export const watchesGitPush = () => Boolean(PUSHES.git?.some((seq) => seq.join(" ") === "push"));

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

const said = (covered: string[]) => (covered.includes(ANY) ? "any command, push and deployment included" : covered.join(", "));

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
export const holds = (guard: string[], words: string[]) =>
  guard.every((w, i) => (w === END ? i === words.length : i < words.length && (w.endsWith("*") ? words[i]!.startsWith(w.slice(0, -1)) : w === words[i])));
/** Only a rule whose raw text has the plain form can be guarded. */
export const isGuarded = (risks: Risk[], guards: string[][]) => risks.every((r) => r.words !== undefined && guards.some((g) => holds(g, r.words!)));
export const coveredBy = (risks: Risk[]) => [...new Set(risks.flatMap((r) => r.covered))];
/** The highest severity of several risks (SEVERITIES runs from critical down). */
export const worst = (risks: Risk[]) => SEVERITIES.find((s) => risks.some((r) => r.severity === s))!;
export const reasons = (risks: Risk[]) => [...new Set(risks.map((r) => r.reason))].join("; ");
export const untrimmed = (rule: string) => rule === rule.trim();

/** The fix: an ask rule per covered command when it would hold the whole entry (read by guard), else removing or narrowing it. */
export function fixAsk(risks: Risk[], rule: (c: string) => string, guard: (rule: string) => string[] | null, where: string): string {
  const covered = coveredBy(risks);
  return covered.includes(ANY) || !isGuarded(risks, covered.map((c) => guard(rule(c).slice(1, -1))).filter((g): g is string[] => g !== null))
    ? "Remove this entry or restrict it to a specific command (simple words, no launcher or metacharacter, at most one final wildcard); an ask rule would not cover all of it."
    : `Remove this entry (or restrict it), or add ${covered.map(rule).join(", ")} to ${where}.`;
}

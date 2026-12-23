// What makes a command that starts by itself suspicious, from its text and the files it names.
import { basename } from "node:path";
import { type Exposure, type Me, exposed } from "../../src/trust";
import { lstat } from "../../src/kit";

export interface Context {
  platform: string;
  home: string;
  /** Who else can write a path; undefined on Windows, where only the location is judged. */
  who?: Me;
}

const SHELL = "(?:ba|z|da|k|fi)?sh";
const RUNNER = `(?:sudo\\s+(?:-\\S+\\s+)*)?(?:/\\S*/)?(?:env\\s+)?(?:${SHELL}|python[\\d.]*|perl|ruby|node|php)\\b`;
/** What gets piped to an interpreter; a || is not a pipe. */
const TO_RUNNER = new RegExp(`(?<!\\|)\\|(?!\\|)\\s*${RUNNER}`);
const WEB = /downloadstring|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|net\.webclient/i;
const IEX = /\b(?:iex|invoke-expression)\b/i;
const DOWNLOADED = "it runs what it downloads";
/**
 * [where, first, then, why]: `then` is looked for after the first match of `first`, in one shell command
 * (up to ; or &&) or one line. Two searches, not one pattern with a gap: a hostile line stays linear.
 */
const PATTERNS: ["command" | "line", RegExp, RegExp, string][] = [
  ["command", /\b(?:curl|wget)\b/, TO_RUNNER, DOWNLOADED],
  ["command", /\bbase64\s+(?:-d|-D|--decode)\b/, TO_RUNNER, "it runs encoded text"],
  ["line", new RegExp(`(?:^|[\\s;&|(/'"])(?:${SHELL}|eval|source|\\.)\\s+(?:-\\w+\\s+)*["']?(?:\\$\\(|<\\(|\`)\\s*(?:curl|wget)\\b`), /^/, DOWNLOADED],
  ["line", IEX, WEB, DOWNLOADED],
  ["line", WEB, IEX, DOWNLOADED],
  ["line", /\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b/i, /https?:|javascript:|vbscript:/i, "it runs a script from the network"],
  // Any prefix of -EncodedCommand works; -ec too.
  ["line", /\b(?:powershell|pwsh)(?:\.exe)?\b/i, /\s[-/]e(?:c|n(?:c(?:o[a-z]*)?)?)?\s+["']?[A-Za-z0-9+/]{16,}/i, "its PowerShell command is encoded"],
];

/** Why a shell text runs something nobody can read beforehand. */
export function hiddenCode(text: string): string | undefined {
  const parts = { line: text.split("\n"), command: text.split(/\n|;|&&/) };
  return PATTERNS.find(([where, first, then]) =>
    parts[where].some((part) => {
      const at = part.search(first);
      return at >= 0 && then.test(part.slice(at));
    }),
  )?.[3];
}

/** The words of a shell command, quotes removed, control operators as their own word. */
export function words(command: string): string[] {
  const out: string[] = [];
  for (const [token] of command.matchAll(/(?:\\[\s\S]|"(?:[^"\\]|\\[\s\S])*"|'[^']*'|[^\s"'\\;&|()<>])+|[;&|()<>\n]+/g))
    out.push(/^[;&|()<>\n]/.test(token) ? token : token.replace(/\\([\s\S])|"((?:[^"\\]|\\[\s\S])*)"|'([^']*)'/g, (_, e, d, s) => e ?? d?.replace(/\\(["\\$`])/g, "$1") ?? s));
  return out;
}

const WRAPPERS = new Set(["env", "nice", "ionice", "nohup", "setsid", "sudo", "exec", "command", "time", "timeout", "chronic", "systemd-cat", "caffeinate"]);
/** Wrapper flags that consume the following word as their argument, not as the wrapped command. */
const WRAPPER_VALUE_OPTS: Record<string, Set<string>> = {
  exec: new Set(["-a"]),
  sudo: new Set(["-u", "-g", "-C", "-D", "-R", "-T", "-h", "-p", "-r", "-t", "-U", "--user", "--group", "--chdir", "--chroot", "--host", "--prompt", "--role", "--type", "--other-user"]),
  timeout: new Set(["-s", "-k", "--signal", "--kill-after"]),
  nice: new Set(["-n", "--adjustment"]),
  ionice: new Set(["-c", "-n", "-p", "-P", "-u"]),
  env: new Set(["-u", "-C", "-S", "--unset", "--chdir", "--split-string"]),
};
const INTERPRETER = /^(?:(?:ba|z|da|k|fi)?sh|python[\d.]*|node|bun|deno|perl|ruby|php|osascript)$/;

/** The files a shell command executes: the first word of each part, and the script an interpreter is given. */
export function programs(command: string, home: string): string[] {
  const out: string[] = [];
  let expected = true; // whether the next word is a program
  let interpreter = "";
  let wrapper = "";
  let skipNext = false;
  let previous = "";
  for (const raw of words(command)) {
    const word = raw.replace(/^(?:~(?=\/|$)|\$HOME\b|\$\{HOME\}|%h)/, home);
    if (/^[;&|()\n]/.test(word)) [expected, interpreter, wrapper, skipNext] = [true, "", "", false];
    else if (/^[<>]/.test(word)) [expected, interpreter, wrapper, skipNext] = [false, "", "", false];
    else if (skipNext) skipNext = false;
    else if (expected || interpreter) {
      if (interpreter && previous === "-c" && /sh$/.test(interpreter)) {
        out.push(...programs(word, home));
        [expected, interpreter, wrapper] = [false, "", ""];
      } else if (/^-/.test(word) || /^\w+=/.test(word) || /^\d+(?:\.\d+)?[smhd]?$/.test(word)) {
        // Inline code of another interpreter (python -c, node -e): no file.
        if (interpreter && !/sh$/.test(interpreter) && /^-[ce]$/.test(word)) [expected, interpreter] = [false, ""];
        else if (wrapper && WRAPPER_VALUE_OPTS[wrapper]?.has(word)) skipNext = true;
      } else {
        const name = basename(word);
        if (word.startsWith("/")) out.push(word);
        const script = interpreter !== "";
        interpreter = !script && INTERPRETER.test(name) ? name : "";
        expected = !script && WRAPPERS.has(name);
        wrapper = expected ? name : "";
      }
      previous = /^-\w*c$/.test(word) ? "-c" : word;
    }
  }
  return out;
}

const WIN_PROGRAM = /(?:[A-Za-z]:|%[^%\s]+%|\\\\)[^"<>|*?\n]*?\.(?:exe|com|cmd|bat|ps1|vbs|js|wsf|hta|scr|dll)\b/gi;
const WIN_OPEN = /\\(?:temp|tmp)\\|^%(?:temp|tmp|public)%|\\users\\public\\/i;
const POSIX_TEMP = /^(?:\/private)?\/(?:tmp|var\/tmp|dev\/shm|var\/folders)\//;

/** Why a file that is run or loaded by itself is suspicious; undefined when nothing is. */
export function suspiciousFile(path: string, { who }: Context): string | undefined {
  if (POSIX_TEMP.test(path)) return `${path} is in a temporary folder`;
  if (basename(path).startsWith(".")) return `${path} is a hidden file`;
  const open: Exposure | undefined = who && exposed(path, who);
  if (!open) return undefined;
  return lstat(path) ? `${path} can be replaced: ${open.at} is ${open.why}` : `${path} does not exist and another account can create it: ${open.at} is ${open.why}`;
}

/** Why a command is suspicious; undefined when nothing is. */
export function suspicious(command: string, ctx: Context): string | undefined {
  const code = hiddenCode(command);
  if (code) return code;
  if (ctx.platform === "win32") {
    const open = (command.match(WIN_PROGRAM) ?? []).find((p) => WIN_OPEN.test(p));
    return open && `${open} is in a temporary or public folder`;
  }
  for (const p of programs(command, ctx.home)) {
    const why = suspiciousFile(p, ctx);
    if (why) return why;
  }
  return undefined;
}

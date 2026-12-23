// Linear-time shell reader for POSIX sh/bash/zsh, plus honest readers for common PowerShell and cmd
// forms. Comments inside a command, heredoc bodies fed to non-interpreters, and literal arguments
// (commit messages, grep patterns) are kept as data, never confused with commands.

export interface Redirect {
  op: string;
  target: string;
  fd?: string;
}

export interface Assignment {
  name: string;
  value: string;
  /** True when the value contains command substitution ($(...) or backticks). */
  hasSub: boolean;
}

export interface Word {
  /** Unquoted text, with ANSI-C escapes decoded for obfuscation checks. */
  value: string;
  /** True when the word was produced from a command or process substitution. */
  hasSub: boolean;
  /** True when the word itself is a process substitution like <(curl ...). */
  isProcessSub: boolean;
  /** True when single/double/ANSI-C quotes were used. */
  quoted: boolean;
  /** Command substitutions embedded in this word (only the raw inner text). */
  subs: string[];
}

export interface SimpleCommand {
  env: Assignment[];
  words: Word[];
  redirects: Redirect[];
  /** Unquoted heredoc body when attached to this command. */
  heredoc?: { body: string; quoted: boolean };
  /** 0-based index of the pipeline this command belongs to. */
  pipeline: number;
  /** 0-based index of this command inside its pipeline. */
  stage: number;
  /** Shell flavor that produced this command. */
  shell: "posix" | "powershell" | "cmd";
  /** True when reached through a wrapper such as sudo, env, xargs, or sh -c. */
  wrapped?: boolean;
}

export interface ParseResult {
  commands: SimpleCommand[];
  /** Pipelines in order; each entry holds the commands piped together. */
  pipelines: SimpleCommand[][];
  /** Non-empty when something could not be parsed safely. */
  unparseable?: string;
}

const MAX_DEPTH = 12;
const MAX_COMMANDS = 1024;

const SHELL_KEYWORDS = new Set(["if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "in", "case", "esac", "!", "time", "coproc", "{", "}"]);
const SHELL_INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh"]);
const CODE_INTERPRETERS = new Set([...SHELL_INTERPRETERS, "fish", "python", "python3", "python2", "node", "bun", "deno", "perl", "ruby", "php", "pwsh", "powershell", "powershell.exe", "pwsh.exe", "cmd", "cmd.exe"]);

/** Words that justify failing closed when the shell reader cannot parse the command. */
const SENSITIVE_WORD =
  /\b(?:rm|rmdir|unlink|shred|dd|mkfs|wipefs|fdisk|sfdisk|parted|diskutil|git|push|publish|merge|release|deploy|wrangler|vercel|kubectl|helm|terraform|tofu|pulumi|fly|flyctl|netlify|railway|curl|wget|aria2c|fetch|iwr|irm|iex|invoke-expression|invoke-webrequest|invoke-restmethod|eval|exec|source|sh|bash|zsh|dash|ksh|fish|powershell|pwsh|python|python3|node|bun|deno|perl|ruby|php|base64|xxd|hexdump|openssl|ssh|scp|rsync|sftp|nc|ncat|netcat|socat|env|printenv|export|sudo|doas|chmod|chown|crontab|systemctl|launchctl|schtasks|reg|npm|pnpm|yarn|npx|bunx|pnpx|uvx|uv|pip|pip3|pipx|cargo|twine|poetry|gem|registry|index-url|no-verify|hooksPath|hookspath|policy\.json|decisions\.jsonl|authorized_keys|bashrc|bash_profile|zshrc|zshenv|zprofile|profile|settings\.json|hooks\.json|npmrc|pypirc|netrc|git-credentials|keychain|keyring|secret|token|password|passwd|credential|id_rsa|id_ed25519|id_ecdsa)\b|\.env\b/i;

export const hasSensitiveWord = (text: string): boolean => SENSITIVE_WORD.test(text);

const baseName = (cmd: string): string => {
  const slash = Math.max(cmd.lastIndexOf("/"), cmd.lastIndexOf("\\"));
  return (slash >= 0 ? cmd.slice(slash + 1) : cmd).toLowerCase();
};

const isIdent = (s: string): boolean => /^[A-Za-z_][A-Za-z0-9_]*$/.test(s);

/** Decode common ANSI-C $'...' escapes (used to disguise commands like $'\x72m'). */
function decodeAnsiC(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch !== "\\" || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    const next = raw[++i]!;
    switch (next) {
      case "n": out += "\n"; break;
      case "r": out += "\r"; break;
      case "t": out += "\t"; break;
      case "a": out += "\x07"; break;
      case "b": out += "\b"; break;
      case "f": out += "\f"; break;
      case "v": out += "\v"; break;
      case "e": case "E": out += "\x1b"; break;
      case "\\": case "'": case '"': case "?": out += next; break;
      case "x": {
        const hex = raw.slice(i + 1, i + 3);
        const m = /^[0-9a-fA-F]{1,2}/.exec(hex);
        if (m) { out += String.fromCharCode(Number.parseInt(m[0], 16)); i += m[0].length; }
        else out += "\\x";
        break;
      }
      case "u": {
        const hex = raw.slice(i + 1, i + 5);
        const m = /^[0-9a-fA-F]{1,4}/.exec(hex);
        if (m) { out += String.fromCharCode(Number.parseInt(m[0], 16)); i += m[0].length; }
        else out += "\\u";
        break;
      }
      case "U": {
        const hex = raw.slice(i + 1, i + 9);
        const m = /^[0-9a-fA-F]{1,8}/.exec(hex);
        if (m) {
          const cp = Number.parseInt(m[0], 16);
          out += cp <= 0x10ffff ? String.fromCodePoint(cp) : "\\U" + m[0];
          i += m[0].length;
        } else out += "\\U";
        break;
      }
      default: {
        const oct = raw.slice(i, i + 3);
        const m = /^[0-7]{1,3}/.exec(oct);
        if (m) { out += String.fromCharCode(Number.parseInt(m[0], 8) & 0xff); i += m[0].length - 1; }
        else out += next;
      }
    }
  }
  return out;
}

interface PendingHeredoc {
  delim: string;
  stripTabs: boolean;
  quoted: boolean;
  cmd: SimpleCommand;
}

/** Find the closing `)` for `$(` or `<(` starting at `start` (right after `(`), linear scan. */
function scanBalancedParen(src: string, start: number): { end: number; inner: string } | null {
  let depth = 1;
  let i = start;
  const n = src.length;
  while (i < n) {
    const ch = src[i]!;
    if (ch === "\\" && i + 1 < n) {
      i += 2;
      continue;
    }
    if (ch === "'") {
      const close = src.indexOf("'", i + 1);
      if (close < 0) return null;
      i = close + 1;
      continue;
    }
    if (ch === '"') {
      i++;
      while (i < n) {
        const d = src[i]!;
        if (d === "\\" && i + 1 < n) { i += 2; continue; }
        if (d === "$" && src[i + 1] === "(") {
          const sub = scanBalancedParen(src, i + 2);
          if (!sub) return null;
          i = sub.end + 1;
          continue;
        }
        if (d === "`") {
          const sub = scanBacktick(src, i + 1);
          if (!sub) return null;
          i = sub.end + 1;
          continue;
        }
        if (d === '"') { i++; break; }
        i++;
      }
      continue;
    }
    if (ch === "$" && src[i + 1] === "(") {
      depth++;
      i += 2;
      continue;
    }
    if (ch === "(") {
      depth++;
      i++;
      continue;
    }
    if (ch === ")") {
      depth--;
      if (depth === 0) return { end: i, inner: src.slice(start, i) };
      i++;
      continue;
    }
    if (ch === "`") {
      const sub = scanBacktick(src, i + 1);
      if (!sub) return null;
      i = sub.end + 1;
      continue;
    }
    i++;
  }
  return null;
}

/** Find the closing backtick starting right after the opening backtick. */
function scanBacktick(src: string, start: number): { end: number; inner: string } | null {
  let i = start;
  let inner = "";
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === "\\" && i + 1 < src.length) {
      const next = src[i + 1]!;
      if (next === "\\" || next === "`" || next === "$") {
        inner += next;
        i += 2;
        continue;
      }
    }
    if (ch === "`") return { end: i, inner };
    inner += ch;
    i++;
  }
  return null;
}

function unquoteHeredocDelim(raw: string): { delim: string; quoted: boolean } {
  let quoted = false;
  let delim = "";
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === "'" || ch === '"') {
      quoted = true;
      continue;
    }
    if (ch === "\\" && i + 1 < raw.length) {
      quoted = true;
      delim += raw[++i]!;
      continue;
    }
    delim += ch;
  }
  return { delim, quoted };
}

/** Parse a POSIX shell command string in linear time (with bounded recursion for substitutions). */
export function parsePosix(input: string, depth = 0, wrapped = false): ParseResult {
  const commands: SimpleCommand[] = [];
  const pipelines: SimpleCommand[][] = [];
  let unparseable: string | undefined;

  const markUnparseable = (reason: string) => {
    if (!unparseable) unparseable = reason;
  };

  if (input.includes("\0")) return { commands, pipelines, unparseable: "contains NUL byte" };
  if (depth > MAX_DEPTH) return { commands, pipelines, unparseable: "nesting depth limit exceeded" };

  const n = input.length;
  let i = 0;
  let pipelineIdx = 0;
  let currentPipeline: SimpleCommand[] = [];
  let current: SimpleCommand = { env: [], words: [], redirects: [], pipeline: 0, stage: 0, shell: "posix", ...(wrapped ? { wrapped: true } : {}) };
  let heredocs: PendingHeredoc[] = [];
  let expectRedirectTarget: { op: string; fd?: string } | null = null;
  let lineStart = true;

  const nestedQueue: string[] = [];

  const pushCommand = () => {
    if (current.words.length === 0 && current.env.length === 0 && current.redirects.length === 0) return;
    if (commands.length >= MAX_COMMANDS) {
      markUnparseable("command count limit exceeded");
      current = { env: [], words: [], redirects: [], pipeline: pipelineIdx, stage: currentPipeline.length, shell: "posix", ...(wrapped ? { wrapped: true } : {}) };
      return;
    }
    current.pipeline = pipelineIdx;
    current.stage = currentPipeline.length;
    commands.push(current);
    currentPipeline.push(current);
    current = { env: [], words: [], redirects: [], pipeline: pipelineIdx, stage: currentPipeline.length, shell: "posix", ...(wrapped ? { wrapped: true } : {}) };
  };

  const endPipeline = () => {
    pushCommand();
    if (currentPipeline.length > 0) {
      pipelines.push(currentPipeline);
      pipelineIdx++;
      currentPipeline = [];
    }
  };

  const consumeHeredocs = () => {
    if (heredocs.length === 0) return;
    const pending = heredocs;
    heredocs = [];
    for (const h of pending) {
      let body = "";
      let found = false;
      while (i < n) {
        const nl = input.indexOf("\n", i);
        const lineEnd = nl >= 0 ? nl : n;
        const line = input.slice(i, lineEnd);
        const stripped = h.stripTabs ? line.replace(/^\t+/, "") : line;
        i = nl >= 0 ? nl + 1 : n;
        if (stripped === h.delim) {
          found = true;
          break;
        }
        body += (body ? "\n" : "") + line;
      }
      if (!found) markUnparseable(`unterminated heredoc ${h.delim}`);
      h.cmd.heredoc = { body, quoted: h.quoted };
      if (!h.quoted) {
        // Scan unquoted heredoc body for $(...) and backticks without parsing prose as commands.
        for (let k = 0; k < body.length; k++) {
          const ch = body[k]!;
          if (ch === "\\" && k + 1 < body.length) { k++; continue; }
          if (ch === "$" && body[k + 1] === "(") {
            const sub = scanBalancedParen(body, k + 2);
            if (sub) { nestedQueue.push(sub.inner); k = sub.end; }
            else markUnparseable("unterminated $(...) in heredoc");
          } else if (ch === "`") {
            const sub = scanBacktick(body, k + 1);
            if (sub) { nestedQueue.push(sub.inner); k = sub.end; }
            else markUnparseable("unterminated backtick in heredoc");
          }
        }
      }
    }
  };

  const addWord = (word: Word, assignment = false) => {
    if (expectRedirectTarget) {
      const { op, fd } = expectRedirectTarget;
      expectRedirectTarget = null;
      if (op === "<<" || op === "<<-") {
        const { delim, quoted } = unquoteHeredocDelim(word.value);
        heredocs.push({ delim, stripTabs: op === "<<-", quoted: quoted || word.quoted, cmd: current });
      } else {
        current.redirects.push({ op, target: word.value, ...(fd !== undefined ? { fd } : {}) });
      }
      return;
    }
    // Strip leading shell control keywords so `if curl ...; then ...` exposes the real command.
    if (current.words.length === 0 && current.env.length === 0 && !word.quoted && !word.hasSub && SHELL_KEYWORDS.has(word.value)) {
      return;
    }
    // Leading VAR=value assignments belong to env, not argv.
    if (current.words.length === 0 && assignment) {
      const eq = word.value.indexOf("=");
      if (eq > 0 && isIdent(word.value.slice(0, eq))) {
        current.env.push({ name: word.value.slice(0, eq), value: word.value.slice(eq + 1), hasSub: word.hasSub });
        return;
      }
    }
    current.words.push(word);
  };

  while (i < n) {
    const ch = input[i]!;

    // Horizontal whitespace
    if (ch === " " || ch === "\t" || ch === "\r") {
      i++;
      continue;
    }

    // Line continuation
    if (ch === "\\" && input[i + 1] === "\n") {
      i += 2;
      continue;
    }

    // Newline ends the current pipeline and starts heredoc bodies if any.
    if (ch === "\n") {
      i++;
      endPipeline();
      consumeHeredocs();
      lineStart = true;
      continue;
    }

    // Comment (only when starting a token)
    if (ch === "#" && (lineStart || i === 0 || " \t\r\n;|&(".includes(input[i - 1]!))) {
      const nl = input.indexOf("\n", i);
      i = nl >= 0 ? nl : n;
      continue;
    }
    lineStart = false;

    // Separators and pipes
    if (ch === ";") {
      i++;
      if (input[i] === ";") i++; // case terminator ;;
      endPipeline();
      continue;
    }
    if (ch === "&") {
      if (input[i + 1] === "&") {
        i += 2;
        endPipeline();
        continue;
      }
      if (input[i + 1] === ">") {
        const op = input[i + 2] === ">" ? "&>>" : "&>";
        i += op.length;
        expectRedirectTarget = { op };
        continue;
      }
      i++;
      endPipeline();
      continue;
    }
    if (ch === "|") {
      if (input[i + 1] === "|") {
        i += 2;
        endPipeline();
        continue;
      }
      if (input[i + 1] === "&") i += 2;
      else i++;
      pushCommand();
      continue;
    }

    // Subshell / group parens
    if (ch === "(" || ch === ")") {
      i++;
      endPipeline();
      continue;
    }

    // Redirections (with optional numeric fd prefix)
    let fdPrefix: string | undefined;
    if (ch >= "0" && ch <= "9") {
      let k = i;
      while (k < n && input[k]! >= "0" && input[k]! <= "9") k++;
      if (k < n && (input[k] === "<" || input[k] === ">")) {
        fdPrefix = input.slice(i, k);
        i = k;
      }
    }
    const rch = input[i]!;
    if (rch === ">" || rch === "<") {
      const next = input[i + 1];
      const next2 = input[i + 2];
      // Process substitution <(cmd) or >(cmd) is a word, not a redirect.
      if (next === "(" && fdPrefix === undefined) {
        const sub = scanBalancedParen(input, i + 2);
        if (!sub) {
          markUnparseable(`unterminated ${rch}(...)`);
          break;
        }
        nestedQueue.push(sub.inner);
        addWord({ value: `${rch}(${sub.inner})`, hasSub: true, isProcessSub: true, quoted: false, subs: [sub.inner] });
        i = sub.end + 1;
        continue;
      }
      let op = rch;
      if (rch === "<" && next === "<" && next2 === "<") op = "<<<";
      else if (rch === "<" && next === "<" && next2 === "-") op = "<<-";
      else if (rch === "<" && next === "<") op = "<<";
      else if (rch === ">" && next === ">") op = ">>";
      else if (rch === ">" && next === "|") op = ">|";
      else if (rch === ">" && next === "&") op = ">&";
      else if (rch === "<" && next === "&") op = "<&";
      else if (rch === "<" && next === ">") op = "<>";
      i += op.length;
      if (op === "<<-" || op === "<<") {
        // Skip whitespace before delimiter and read raw delimiter keeping quotes visible.
        while (i < n && (input[i] === " " || input[i] === "\t")) i++;
        let rawDelim = "";
        while (i < n && !" \t\r\n;|&<>()".includes(input[i]!)) {
          rawDelim += input[i]!;
          i++;
        }
        if (!rawDelim) markUnparseable("missing heredoc delimiter");
        const { delim, quoted } = unquoteHeredocDelim(rawDelim);
        heredocs.push({ delim, stripTabs: op === "<<-", quoted, cmd: current });
      } else {
        expectRedirectTarget = { op, ...(fdPrefix !== undefined ? { fd: fdPrefix } : {}) };
      }
      continue;
    }

    // Read a complete word (possibly mixing unquoted, '...', "...", $'...', $(...), `...`).
    let value = "";
    let hasSub = false;
    let quoted = false;
    const subs: string[] = [];
    const start = i;
    while (i < n) {
      const c = input[i]!;
      if (" \t\r\n;|&<>()".includes(c)) break;
      if (c === "\\") {
        if (i + 1 >= n) { i++; break; }
        if (input[i + 1] === "\n") { i += 2; continue; }
        value += input[i + 1]!;
        quoted = true;
        i += 2;
        continue;
      }
      if (c === "'") {
        quoted = true;
        const close = input.indexOf("'", i + 1);
        if (close < 0) {
          markUnparseable("unterminated single quote");
          i = n;
          break;
        }
        value += input.slice(i + 1, close);
        i = close + 1;
        continue;
      }
      if (c === "$" && input[i + 1] === "'") {
        quoted = true;
        i += 2;
        let raw = "";
        let closed = false;
        while (i < n) {
          const a = input[i]!;
          if (a === "\\" && i + 1 < n) { raw += a + input[i + 1]!; i += 2; continue; }
          if (a === "'") { closed = true; i++; break; }
          raw += a;
          i++;
        }
        if (!closed) markUnparseable("unterminated ANSI-C quote");
        value += decodeAnsiC(raw);
        continue;
      }
      if (c === '"') {
        quoted = true;
        i++;
        let closed = false;
        while (i < n) {
          const d = input[i]!;
          if (d === "\\" && i + 1 < n) {
            const next = input[i + 1]!;
            if (next === "\n") { i += 2; continue; }
            if ('"$`\\'.includes(next)) { value += next; i += 2; continue; }
            value += d + next;
            i += 2;
            continue;
          }
          if (d === "$" && input[i + 1] === "(") {
            if (input[i + 2] === "(") {
              // Arithmetic expansion $((...)) — skip safely.
              const sub = scanBalancedParen(input, i + 2);
              if (!sub) { markUnparseable("unterminated $((...))"); i = n; break; }
              value += `$(${sub.inner})`;
              i = sub.end + 1;
              continue;
            }
            const sub = scanBalancedParen(input, i + 2);
            if (!sub) { markUnparseable("unterminated $(...) in double quotes"); i = n; break; }
            hasSub = true;
            subs.push(sub.inner);
            nestedQueue.push(sub.inner);
            value += `$(${sub.inner})`;
            i = sub.end + 1;
            continue;
          }
          if (d === "`") {
            const sub = scanBacktick(input, i + 1);
            if (!sub) { markUnparseable("unterminated backtick in double quotes"); i = n; break; }
            hasSub = true;
            subs.push(sub.inner);
            nestedQueue.push(sub.inner);
            value += `\`${sub.inner}\``;
            i = sub.end + 1;
            continue;
          }
          if (d === '"') { closed = true; i++; break; }
          value += d;
          i++;
        }
        if (!closed) markUnparseable("unterminated double quote");
        continue;
      }
      if (c === "$" && input[i + 1] === "(") {
        if (input[i + 2] === "(") {
          const sub = scanBalancedParen(input, i + 2);
          if (!sub) { markUnparseable("unterminated $((...))"); i = n; break; }
          value += `$(${sub.inner})`;
          i = sub.end + 1;
          continue;
        }
        const sub = scanBalancedParen(input, i + 2);
        if (!sub) { markUnparseable("unterminated $(...)"); i = n; break; }
        hasSub = true;
        subs.push(sub.inner);
        nestedQueue.push(sub.inner);
        value += `$(${sub.inner})`;
        i = sub.end + 1;
        continue;
      }
      if (c === "`") {
        const sub = scanBacktick(input, i + 1);
        if (!sub) { markUnparseable("unterminated backtick"); i = n; break; }
        hasSub = true;
        subs.push(sub.inner);
        nestedQueue.push(sub.inner);
        value += `\`${sub.inner}\``;
        i = sub.end + 1;
        continue;
      }
      value += c;
      i++;
    }
    if (value !== "" || quoted || hasSub) addWord({ value, hasSub, isProcessSub: false, quoted, subs }, /^[A-Za-z_][A-Za-z0-9_]*=/.test(input.slice(start, i)));
  }

  endPipeline();
  consumeHeredocs();

  // Dynamic command name like `$(echo rm) -rf /` cannot be inspected reliably.
  for (const cmd of commands) {
    if (cmd.words[0]?.hasSub && !cmd.words[0].isProcessSub) {
      markUnparseable("dynamic command name via command substitution");
    }
  }

  // Recursively parse command/process substitutions and wrapper commands (sudo, env, sh -c, xargs…).
  const allCommands = [...commands];
  const allPipelines = [...pipelines];

  const absorb = (sub: ParseResult) => {
    const offset = allPipelines.length;
    for (const p of sub.pipelines) allPipelines.push(p);
    for (const c of sub.commands) allCommands.push({ ...c, pipeline: c.pipeline + offset });
    if (sub.unparseable) markUnparseable(sub.unparseable);
  };

  for (const q of nestedQueue) absorb(parsePosix(q, depth + 1, true));

  for (const cmd of commands) {
    for (const inner of unwrapCommand(cmd, depth)) {
      absorb(inner);
      for (const child of inner.commands) {
        if (child.heredoc && child.heredoc === cmd.heredoc && child.words[0] && SHELL_INTERPRETERS.has(baseName(child.words[0].value))) {
          absorb(parsePosix(child.heredoc.body, depth + 1, true));
        }
      }
    }
    // Feed heredocs sent to a shell interpreter back into the reader.
    if (cmd.heredoc && cmd.words[0] && SHELL_INTERPRETERS.has(baseName(cmd.words[0].value))) {
      absorb(parsePosix(cmd.heredoc.body, depth + 1, true));
    }
  }

  return { commands: allCommands, pipelines: allPipelines, ...(unparseable ? { unparseable } : {}) };
}

/** Skip leading flags belonging to a wrapper and return the index of the wrapped command. */
function skipWrapperFlags(words: Word[], takesArg: Set<string>): { index: number; env: Assignment[]; splitArg?: string } {
  const env: Assignment[] = [];
  let i = 1;
  while (i < words.length) {
    const w = words[i]!.value;
    if (w === "--") return { index: i + 1, env };
    if (w === "-S" || w === "--split-string") {
      return { index: words.length, env, ...(words[i + 1] ? { splitArg: words[i + 1]!.value } : {}) };
    }
    if (w.startsWith("-")) {
      if (takesArg.has(w)) i += 2;
      else if (w.includes("=")) i += 1;
      else i += 1;
      continue;
    }
    const eq = w.indexOf("=");
    if (eq > 0 && isIdent(w.slice(0, eq))) {
      env.push({ name: w.slice(0, eq), value: w.slice(eq + 1), hasSub: words[i]!.hasSub });
      i++;
      continue;
    }
    break;
  }
  return { index: i, env };
}

const WRAPPER_FLAGS: Record<string, Set<string>> = {
  env: new Set(["-u", "--unset", "-C", "--chdir"]),
  sudo: new Set(["-u", "--user", "-g", "--group", "-C", "--close-from", "-D", "--chdir", "-h", "--host", "-p", "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user"]),
  doas: new Set(["-u", "-C"]),
  timeout: new Set(["-k", "--kill-after", "-s", "--signal"]),
  nice: new Set(["-n", "--adjustment"]),
  ionice: new Set(["-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"]),
  stdbuf: new Set(["-i", "--input", "-o", "--output", "-e", "--error"]),
  xargs: new Set(["-a", "--arg-file", "-d", "--delimiter", "-E", "-e", "--eof", "-I", "-i", "--replace", "-L", "-l", "--max-lines", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"]),
  watch: new Set(["-n", "--interval"]),
  command: new Set([]),
  builtin: new Set([]),
  exec: new Set(["-a"]),
  nohup: new Set([]),
  setsid: new Set([]),
  caffeinate: new Set(["-t", "-w"]),
};

/** Extract nested commands from wrappers (sudo, env, timeout, nohup, xargs, sh -c, bash -lc, …). */
function unwrapCommand(cmd: SimpleCommand, depth = 0): ParseResult[] {
  const first = cmd.words[0];
  if (!first) return [];
  const name = baseName(first.value);

  if (/^(?:python(?:[23](?:[.]\d+)?)?|py)$/.test(name)) {
    const index = cmd.words.findIndex((w, i) => i > 0 && !/^-[BIOSsuEv]+$/.test(w.value));
    if (index > 0 && cmd.words[index]!.value === "-m" && cmd.words[index + 1]) {
      const inner = { ...cmd, words: cmd.words.slice(index + 1), wrapped: true };
      return [{ commands: [inner], pipelines: [[inner]] }];
    }
  }

  // Shell interpreters: `sh -c "..."`, `bash -lc "..."`, `zsh -ec "..."`.
  if (SHELL_INTERPRETERS.has(name)) {
    for (let i = 1; i < cmd.words.length; i++) {
      const w = cmd.words[i]!.value;
      if (w === "--") break;
      if (w.startsWith("-") && !w.startsWith("--") && w.includes("c")) {
        const script = cmd.words[i + 1];
        // When the argument is itself a command substitution (`sh -c "$(curl ...)"`), it was
        // already parsed via nestedQueue; re-parsing it as shell text would misclassify it as dynamic.
        if (script && !script.hasSub) return [parsePosix(script.value, depth + 1, true)];
        break;
      }
      if (!w.startsWith("-")) break;
    }
    return [];
  }

  // `eval "..."` re-parses its joined arguments (unless already parsed as a substitution).
  if (name === "eval" && cmd.words.length > 1) {
    if (cmd.words.slice(1).some((w) => w.hasSub)) return [];
    const joined = cmd.words.slice(1).map((w) => w.value).join(" ");
    return [parsePosix(joined, depth + 1, true)];
  }

  // `powershell -Command "..."` / `pwsh -c "..."` / `cmd /c ...`
  if (name === "powershell" || name === "powershell.exe" || name === "pwsh" || name === "pwsh.exe") {
    for (let i = 1; i < cmd.words.length; i++) {
      const w = cmd.words[i]!.value.toLowerCase();
      if (w === "-c" || w === "-command") {
        const rest = cmd.words.slice(i + 1).map((x) => x.value).join(" ");
        return [parsePowerShell(rest)];
      }
    }
    return [];
  }
  if (name === "cmd" || name === "cmd.exe") {
    for (let i = 1; i < cmd.words.length; i++) {
      const w = cmd.words[i]!.value.toLowerCase();
      if (w === "/c" || w === "/k") {
        const rest = cmd.words.slice(i + 1).map((x) => x.value).join(" ");
        return [parseCmd(rest)];
      }
    }
    return [];
  }

  const takesArg = WRAPPER_FLAGS[name];
  if (!takesArg) return [];
  // `command -v foo` / `command -V foo` only looks up a name; it does not run foo.
  if (name === "command" && cmd.words.slice(1).some((w) => w.value === "-v" || w.value === "-V")) return [];
  const { index, env, splitArg } = skipWrapperFlags(cmd.words, takesArg);
  if (name === "env" && splitArg) return [parsePosix(splitArg, depth + 1, true)];
  // `timeout 10s rm -rf /` skips the duration operand before the wrapped command.
  let start = index;
  if (name === "timeout" && start < cmd.words.length && /^\d+(?:\.\d+)?[smhd]?$/.test(cmd.words[start]!.value)) start++;
  if (start >= cmd.words.length) return [];
  if (depth >= MAX_DEPTH) return [{ commands: [], pipelines: [], unparseable: "wrapper nesting depth limit exceeded" }];
  const inner: SimpleCommand = {
    env: [...cmd.env, ...env],
    words: cmd.words.slice(start),
    redirects: cmd.redirects,
    ...(cmd.heredoc ? { heredoc: cmd.heredoc } : {}),
    pipeline: cmd.pipeline,
    stage: cmd.stage,
    shell: cmd.shell,
    wrapped: true,
  };
  const deeper = unwrapCommand(inner, depth + 1);
  return [{ commands: [inner], pipelines: [[inner]] }, ...deeper];
}

/**
 * Common PowerShell reader (not a full AST parser): splits on `;`, `|`, `&&`, `||`, `\n`, honors
 * single/double quotes and backtick escapes.
 */
export function parsePowerShell(input: string): ParseResult {
  if (input.includes("\0")) return { commands: [], pipelines: [], unparseable: "contains NUL byte" };
  const commands: SimpleCommand[] = [];
  const pipelines: SimpleCommand[][] = [];
  let unparseable: string | undefined;
  let pipeline: SimpleCommand[] = [];
  let words: Word[] = [];
  let i = 0;

  const flushCmd = () => {
    if (words.length === 0) return;
    const cmd: SimpleCommand = { env: [], words, redirects: [], pipeline: pipelines.length, stage: pipeline.length, shell: "powershell" };
    commands.push(cmd);
    pipeline.push(cmd);
    words = [];
  };
  const flushPipe = () => {
    flushCmd();
    if (pipeline.length > 0) {
      pipelines.push(pipeline);
      pipeline = [];
    }
  };

  while (i < input.length) {
    const ch = input[i]!;
    if (ch === " " || ch === "\t" || ch === "\r") { i++; continue; }
    if (ch === "#") { const nl = input.indexOf("\n", i); i = nl >= 0 ? nl : input.length; continue; }
    if (ch === ";" || ch === "\n" || (ch === "&" && input[i + 1] !== "&")) { i++; flushPipe(); continue; }
    if ((ch === "&" && input[i + 1] === "&") || (ch === "|" && input[i + 1] === "|")) { i += 2; flushPipe(); continue; }
    if (ch === "|") { i++; flushCmd(); continue; }
    if (ch === "(" || ch === ")") { i++; flushPipe(); continue; }
    let value = "";
    let quoted = false;
    while (i < input.length) {
      const c = input[i]!;
      if (" \t\r\n;|&()".includes(c)) break;
      if (c === "`" && i + 1 < input.length) { value += input[i + 1]!; i += 2; quoted = true; continue; }
      if (c === "'") {
        quoted = true;
        i++;
        let closed = false;
        while (i < input.length) {
          if (input[i] === "'" && input[i + 1] === "'") { value += "'"; i += 2; continue; }
          if (input[i] === "'") { closed = true; i++; break; }
          value += input[i++]!;
        }
        if (!closed) unparseable ??= "unterminated PowerShell single quote";
        continue;
      }
      if (c === '"') {
        quoted = true;
        i++;
        let closed = false;
        while (i < input.length) {
          if (input[i] === "`" && i + 1 < input.length) { value += input[i + 1]!; i += 2; continue; }
          if (input[i] === '"') { closed = true; i++; break; }
          value += input[i++]!;
        }
        if (!closed) unparseable ??= "unterminated PowerShell double quote";
        continue;
      }
      value += c;
      i++;
    }
    if (value || quoted) words.push({ value, hasSub: false, isProcessSub: false, quoted, subs: [] });
  }
  flushPipe();
  return { commands, pipelines, ...(unparseable ? { unparseable } : {}) };
}

/**
 * Common cmd.exe reader (not a full batch parser): splits on `&`, `&&`, `||`, `|`, `\n`, honors
 * double quotes and `^` escapes.
 */
export function parseCmd(input: string): ParseResult {
  if (input.includes("\0")) return { commands: [], pipelines: [], unparseable: "contains NUL byte" };
  const commands: SimpleCommand[] = [];
  const pipelines: SimpleCommand[][] = [];
  let unparseable: string | undefined;
  let pipeline: SimpleCommand[] = [];
  let words: Word[] = [];
  let i = 0;

  const flushCmd = () => {
    if (words.length === 0) return;
    const cmd: SimpleCommand = { env: [], words, redirects: [], pipeline: pipelines.length, stage: pipeline.length, shell: "cmd" };
    commands.push(cmd);
    pipeline.push(cmd);
    words = [];
  };
  const flushPipe = () => {
    flushCmd();
    if (pipeline.length > 0) {
      pipelines.push(pipeline);
      pipeline = [];
    }
  };

  while (i < input.length) {
    const ch = input[i]!;
    if (ch === " " || ch === "\t" || ch === "\r") { i++; continue; }
    if (ch === "\n") { i++; flushPipe(); continue; }
    if ((ch === "&" && input[i + 1] === "&") || (ch === "|" && input[i + 1] === "|")) { i += 2; flushPipe(); continue; }
    if (ch === "&") { i++; flushPipe(); continue; }
    if (ch === "|") { i++; flushCmd(); continue; }
    let value = "";
    let quoted = false;
    while (i < input.length) {
      const c = input[i]!;
      if (" \t\r\n|&".includes(c)) break;
      if (c === "^" && i + 1 < input.length) { value += input[i + 1]!; i += 2; continue; }
      if (c === '"') {
        quoted = true;
        i++;
        let closed = false;
        while (i < input.length) {
          if (input[i] === '"') { closed = true; i++; break; }
          value += input[i++]!;
        }
        if (!closed) unparseable ??= "unterminated cmd double quote";
        continue;
      }
      value += c;
      i++;
    }
    if (value || quoted) words.push({ value, hasSub: false, isProcessSub: false, quoted, subs: [] });
  }
  flushPipe();
  return { commands, pipelines, ...(unparseable ? { unparseable } : {}) };
}

/** Pick the reader matching the explicit shell hint or the command prefix. */
export function parseCommand(command: string, shell?: "posix" | "powershell" | "cmd"): ParseResult {
  if (shell === "powershell") return parsePowerShell(command);
  if (shell === "cmd") return parseCmd(command);
  const head = command.trimStart().slice(0, 24).toLowerCase();
  if (/^(?:iwr|irm|iex|invoke-(?:expression|webrequest|restmethod)|remove-item|get-content|get-childitem)\b/.test(head)) return parsePowerShell(command);
  if (/^(?:del|rmdir|rd|type)\s+\/[sq]/i.test(head)) return parseCmd(command);
  return parsePosix(command);
}

export const isCodeInterpreter = (cmd: string): boolean => CODE_INTERPRETERS.has(baseName(cmd));
export const cmdBaseName = baseName;

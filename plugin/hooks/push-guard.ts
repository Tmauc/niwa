// niwa K011, PreToolUse hook on Bash: a command that publishes something waits for the user's go ("ask").
// Self-contained on purpose: Claude Code runs it from its plugin cache, away from the niwa repo.

const SHELLS = ["sh", "bash", "zsh", "dash", "ksh"];
// A heredoc fed to a shell (`sh <<EOF`, `bash -s <<EOF`, `cat <<EOF | sh`) is code, not data.
const SHELL_WORD = `(?:${SHELLS.join("|")})`;
const SHELL_BEFORE = new RegExp(`(?:^|[\\s;&|(/])${SHELL_WORD}(?:\\s+(?:[-+]o\\s+\\S+|[-+]\\S*))*\\s*$`);
const SHELL_AFTER = new RegExp(`\\|[^|]*(?:^|[\\s/])${SHELL_WORD}(?=[\\s;&|)]|$)`);

/** Heredoc bodies are data, not commands: drop them, keep the line that opens them; a shell's heredoc stays. */
function dropHeredocs(command: string): string {
  return command.replace(
    /^([^\n]*?)<<-?\s*\\?(['"]?)([\w.-]+)\2([^\n]*)\n([\s\S]*?)\n[\t ]*\3[\t ]*(?=\n|$)/gm,
    (_, before: string, _q, _tag, after: string, body: string) => `${before}${after}${SHELL_BEFORE.test(before) || SHELL_AFTER.test(after) ? `\n${body}` : ""}`,
  );
}

/**
 * Splits a shell command into simple commands (on ; & | ( ) ` and newlines), each a list of
 * words. Quotes are honoured: a quoted string stays one word and never splits anything.
 * Redirections (`2>/dev/null`, `<in`, `>&2`) are dropped with their target; `<<<` stays a word.
 */
export function simpleCommands(command: string): string[][] {
  const commands: string[][] = [[]];
  let word: string | undefined;
  let redirectTarget = false;
  const flush = () => {
    if (word !== undefined && !redirectTarget) commands[commands.length - 1]!.push(word);
    if (word !== undefined) redirectTarget = false;
    word = undefined;
  };
  const text = dropHeredocs(command);
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "'") {
      const end = text.indexOf(c, i + 1);
      word = (word ?? "") + text.slice(i + 1, end === -1 ? undefined : end);
      i = end === -1 ? text.length : end;
    } else if (c === '"') {
      // Inside double quotes a backslash escapes " \ $ and `.
      word ??= "";
      for (i++; i < text.length && text[i] !== '"'; i++) {
        if (text[i] === "\\" && '"\\$`'.includes(text[i + 1] ?? "")) i++;
        word += text[i];
      }
    } else if (c === "\\") {
      if (text[i + 1] === "\n") i++; // line continuation
      else word = (word ?? "") + (text[++i] ?? "");
    } else if (c === "#" && word === undefined) {
      i = text.indexOf("\n", i) === -1 ? text.length : text.indexOf("\n", i) - 1;
    } else if (text.startsWith("<<<", i)) {
      flush();
      commands[commands.length - 1]!.push("<<<");
      i += 2;
    } else if (c === "<" || c === ">") {
      if (word !== undefined && /^\d+$/.test(word)) word = undefined; // a file descriptor
      flush();
      while ("<>&|".includes(text[i + 1] ?? " ")) i++;
      redirectTarget = true;
    } else if (";&|()`\n".includes(c)) {
      flush();
      redirectTarget = false;
      if (commands[commands.length - 1]!.length > 0) commands.push([]);
    } else if (/\s/.test(c)) {
      flush();
    } else {
      word = (word ?? "") + c;
    }
  }
  flush();
  return commands.filter((words) => words.length > 0);
}

/** Skips leading options; `valued` lists those that take the next word (or the rest of a short cluster). */
function skipOptions(words: string[], valued: string[]): string[] {
  let i = 0;
  while (i < words.length && words[i]!.startsWith("-") && words[i] !== "-") {
    const w = words[i++]!;
    if (w === "--") break;
    if (w.startsWith("--")) {
      if (!w.includes("=") && valued.includes(w)) i++;
      continue;
    }
    for (let k = 1; k < w.length; k++) {
      if (!valued.includes(`-${w[k]}`)) continue;
      if (k === w.length - 1) i++;
      break;
    }
  }
  return words.slice(i);
}

// Words that only run the command after them, with their options that take a value.
const WRAPPERS: Record<string, string[]> = {
  env: ["-u", "--unset", "-C", "--chdir", "-P"],
  sudo: ["-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "-D", "--chdir", "-R", "-T", "-U", "-r", "-t"],
  xargs: ["-a", "-d", "-E", "-I", "-J", "-L", "-n", "-P", "-R", "-S", "-s"],
  exec: ["-a"],
  npx: ["-p", "--package"],
  bunx: ["-p", "--package"],
  command: [],
  time: [],
  nohup: [],
  // timeout also takes its duration before the command.
  timeout: ["-s", "--signal", "-k", "--kill-after"],
  gtimeout: ["-s", "--signal", "-k", "--kill-after"],
  ...Object.fromEntries(["{", "!", "if", "then", "else", "elif", "do", "while", "until"].map((k) => [k, []])),
};

// Package managers' options that take a value, and their subcommands that run a package.
const PKG_VALUED = ["-C", "--dir", "--filter", "-F", "--prefix", "-w", "--workspace", "--cwd", "--directory", "--project", "--registry", "--userconfig", "--cache"];
const RUNNERS: Record<string, string[]> = { npm: ["exec", "x"], pnpm: ["dlx", "exec"], yarn: ["dlx", "exec"], bun: ["x"] };

/** Leading words that only run the real command: env assignments, wrappers, shell keywords, package runners. */
function stripPrefix(words: string[]): string[] {
  let rest = words;
  for (;;) {
    const [head = "", ...args] = rest;
    const name = head.split("/").pop()!;
    // First runner word anywhere: an option whose arity differs between managers (-w) cannot hide it.
    const run = Object.hasOwn(RUNNERS, name) ? args.findIndex((a) => RUNNERS[name]!.includes(a)) : -1;
    if (/^\w+=/.test(head)) rest = args;
    else if (name === "command" && /^-[a-zA-Z]*[vV]/.test(args[0] ?? "")) return []; // a lookup, runs nothing
    else if (Object.hasOwn(WRAPPERS, name)) rest = skipOptions(args, WRAPPERS[name]!).slice(name.endsWith("timeout") ? 1 : 0);
    else if (run !== -1) rest = skipOptions(args.slice(run + 1), ["-p", "--package"]);
    else return rest;
  }
}

/** The script a shell runs from its arguments (-c string, here-string), or undefined. */
function shellScript(args: string[]): string | undefined {
  let dashC = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "<<<") return args[i + 1];
    if (["-o", "+o", "--rcfile", "--init-file"].includes(a)) i++;
    else if (/^-[a-zA-Z]+$/.test(a)) dashC ||= a.includes("c");
    else if (!a.startsWith("-") && !a.startsWith("+")) return dashC ? a : undefined;
  }
  return undefined;
}

/** Positional words of a command, skipping its options and the values of those listed in `valued`. */
function positionals(args: string[], valued: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (!arg.startsWith("-")) out.push(arg);
    else if (valued.includes(arg)) i++;
  }
  return out;
}

const hasOption = (args: string[], names: string[]) => args.some((a) => names.some((n) => a === n || a.startsWith(`${n}=`)));

/** gh (or glab) api writes when its (last) method is not GET, or, without an explicit method, when it sends fields. */
function ghApiWrites(args: string[]): boolean {
  let method: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    method = (arg === "-X" || arg === "--method" ? args[i + 1] : /^(?:-X|--method=)(.+)$/.exec(arg)?.[1]) ?? method;
  }
  if (method !== undefined) return method.toUpperCase() !== "GET";
  return hasOption(args, ["-f", "-F", "--field", "--raw-field", "--input"]) || args.some((a) => /^-[fF]./.test(a));
}

const GH_VALUED = ["-R", "--repo", "--hostname"];
const KUBE_VALUED = ["-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--as", "--as-group", "--as-uid", "--token", "--certificate-authority", "--client-certificate", "--client-key", "--request-timeout"];
const GUARDED: Record<string, (args: string[]) => string | undefined> = {
  git: (args) =>
    positionals(args, ["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env", "--super-prefix", "--list-cmds"])[0] === "push" ? "git push" : undefined,
  gh: (args) => {
    const [group = "", action = ""] = positionals(args, GH_VALUED);
    if (group === "api") return ghApiWrites(args) ? "gh api in write mode" : undefined;
    const writes: Record<string, string[]> = {
      pr: ["create", "merge", "close", "comment", "review"],
      repo: ["archive", "delete"],
      release: ["create"],
      issue: ["comment", "close"],
    };
    return writes[group]?.includes(action) ? `gh ${group} ${action}` : undefined;
  },
  glab: (args) => {
    const [group, action = ""] = positionals(args, GH_VALUED);
    if (group === "api") return ghApiWrites(args) ? "glab api in write mode" : undefined;
    return group === "mr" && ["create", "merge", "close", "note", "approve"].includes(action) ? `glab mr ${action}` : undefined;
  },
  docker: (args) => {
    const [first, second] = positionals(args, ["-H", "--host", "-c", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"]);
    return first === "push" || (first === "image" && second === "push") ? "docker push" : undefined;
  },
  vercel: () => "Vercel command (bare vercel deploys)",
  vc: () => "Vercel command (bare vc deploys)",
  kubectl: (args) => {
    const [action = ""] = positionals(args, KUBE_VALUED);
    return ["apply", "create", "replace", "delete", "patch", "edit", "scale", "rollout"].includes(action) ? `kubectl ${action}` : undefined;
  },
  helm: (args) => {
    const [action = ""] = positionals(args, [
      "-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver", "--kube-as-user", "--kube-as-group", "--kube-ca-file",
      "--kube-token", "--kube-tls-server-name", "--registry-config", "--repository-config", "--repository-cache", "--burst-limit", "--qps",
    ]);
    return ["install", "upgrade", "uninstall", "delete", "rollback"].includes(action) ? `helm ${action}` : undefined;
  },
};
for (const tool of ["npm", "pnpm", "bun", "yarn", "uv"]) {
  GUARDED[tool] = (args) => {
    const words = positionals(args, PKG_VALUED);
    const publishes = words[0] === "publish" || (tool === "yarn" && words[0] === "npm" && words[1] === "publish");
    return publishes ? `package publication (${tool})` : undefined;
  };
}

/** Reason to ask for the go, or undefined when no simple command of the line publishes anything. */
export function guard(command: string): string | undefined {
  for (const words of simpleCommands(command)) {
    const [bin = "", ...args] = stripPrefix(words);
    const name = bin.split("/").pop()!;
    const inner = SHELLS.includes(name) ? shellScript(args) : name === "eval" ? (args[0] === "--" ? args.slice(1) : args).join(" ") : undefined;
    const reason = (inner !== undefined ? guard(inner) : undefined) ?? GUARDED[name]?.(args);
    if (reason) return reason;
  }
  return undefined;
}

export const askOutput = (reason: string) =>
  JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "ask",
      permissionDecisionReason: `niwa K011: ${reason}, user go-ahead required.`,
    },
  });

if (import.meta.main) {
  const input = (await Bun.stdin.json().catch(() => null)) as { tool_input?: { command?: unknown } } | null;
  const command = input?.tool_input?.command;
  // Fails closed: an input it cannot read asks, as does hooks.json when this script cannot run.
  const reason = typeof command === "string" ? guard(command) : "unreadable hook input";
  if (reason) console.log(askOutput(reason));
}

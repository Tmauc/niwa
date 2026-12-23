// Codex permission (.rules Starlark) and config.toml checks for K011.
import { join } from "node:path";
import { type Json, asObject, list } from "../../src/kit";
import { type Report, closing, lineAt, nonNull, quote, stringEnd } from "./report";
import { ANY, coveredBy, isGuarded, reasons, specRisk, worst } from "./risk";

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
      const listText = args.slice(listStart, closing(args, listStart));
      pattern = JSON.parse(listText.replace(/'((?:[^'\\]|\\.)*)'/g, (_, s: string) => JSON.stringify(s)).replace(/,\s*\]/g, "]"));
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

export function codex(report: Report, userDir: string, dirs: string[]): void {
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

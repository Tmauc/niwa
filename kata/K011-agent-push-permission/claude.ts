// Claude Code permission checks for K011.
import { join } from "node:path";
import { asObject } from "../../src/kit";
import { type Loaded, type Report, closing, lineOf, nonNull, quote, strings } from "./report";
import { fixAsk, holds, isGuarded, specGuard, specRisk, untrimmed, watchesGitPush } from "./risk";

/**
 * Claude Code permission rule: `Bash` (every command), `Bash(*)`, `Bash(git:*)`, `Bash(git *)`, `Bash(git push)`.
 * Detection reads it trimmed; a space around it keeps it from guarding or being guarded.
 */
const claudeBody = (rule: string) => (rule.trim() === "Bash" ? "*" : /^Bash\((.*)\)$/s.exec(rule.trim())?.[1]);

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

export function claude(report: Report, userDir: string, dirs: string[]): void {
  const load = (dir: string) =>
    ["settings.json", "settings.local.json"].flatMap((name) => {
      const file = join(dir, name);
      const loaded = report.json(file);
      return loaded ? [{ file, ...loaded }] : [];
    });
  const user = load(userDir);
  const userGuards = claudeGuards(user);
  claudeScope(report, user, userGuards);
  if (user.length > 0 && watchesGitPush() && !userGuards.some((g) => holds(g, ["git", "push"]))) {
    report.add("CLAUDE-NO-ASK-PUSH", user[0]!.file, undefined, "low", "permissions.ask",
      'no ask or deny rule covers git push: add "Bash(git push:*)" to permissions.ask (it takes precedence over any allow that starts with git push, projects included).');
  }
  for (const dir of dirs.filter((d) => d.endsWith(".claude") && d !== userDir)) {
    const project = load(dir);
    claudeScope(report, project, [...userGuards, ...claudeGuards(project)]);
  }
}

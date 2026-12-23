// K011 agent-push-permission. Reads (never writes) the native permission configs of Claude Code,
// Codex and Antigravity (agy) and reports every rule that lets a watched command (a push, a
// deployment, a publish) run without asking. Project settings are searched under the `roots` param.
// Prints a JSON array of findings; an unreadable or invalid config file, or a missing root, exits 1 (niwa error).
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { excluded, realPath, within } from "../../src/kit";
import { type Finding, SEVERITIES } from "../../src/run";
import { antigravity } from "./antigravity";
import { claude } from "./claude";
import { codex } from "./codex";
import { Report, agentDirs } from "./report";
import { DEFAULTS, type Params, watch } from "./risk";

export { claudeCovers, claudeGuard, claudeRisk } from "./claude";
export { ANY, DEFAULTS, type Params, type Risk, covers, specGuard, specRisk, watch } from "./risk";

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

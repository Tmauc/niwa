// Antigravity (agy) permission checks for K011.
import { join } from "node:path";
import { type Json, asObject, list } from "../../src/kit";
import { type Report, lineOf, nonNull, quote, strings } from "./report";
import { fixAsk, isGuarded, specGuard, specRisk, untrimmed } from "./risk";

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

const commandGrants = (items: unknown) => strings(items).map((c) => `command(${c})`);
const agyGuards = (grants: string[]) => grants.map(agyGuard).filter(nonNull);

export function antigravity(report: Report): void {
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

// K019 github-settings. Offline rules applied to GitHub repository security settings collected by
// `ido collect --github <owner> --settings` (schema 1, Amendment 6).
// Findings are grouped by rule/severity so that forty repositories yield a handful of actionable
// entries. Archived repositories and forks are skipped. Commands shown in findings are text only
// (never executed) and only proposed when safe, reversible, and safe for solo owners.
import { homedir } from "node:os";
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, finding, main } from "../../src/kit";
import { clean } from "../../src/redact";
import { type Finding, SEVERITIES, type Severity, fingerprint, plural } from "../../src/run";
import { type GithubRepoSettingsFacts, loadGithubSettings } from "./facts";

export interface Params {
  factsFile: string;
  maxAgeHours: number;
  recentPushDays: number;
  oldDeployKeyDays: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

const DAY = 86_400_000;
const LISTED = 10;
const WRITE_ROLES = new Set(["write", "push", "maintain", "admin"]);

const PERMISSION_FOR_FIELD: Record<string, string> = {
  protection: "Administration (read)",
  actions: "Administration (read)",
  secretScanning: "Administration (read)",
  pushProtection: "Administration (read)",
  dependabotAlerts: "Administration (read)",
  automatedSecurityFixes: "Administration (read)",
  privateVulnerabilityReporting: "Administration (read)",
  deployKeys: "Administration (read)",
  webhooks: "Webhooks (read)",
  collaborators: "Metadata (read) + write/maintain/admin repo role",
};

const listed = (items: string[], max = LISTED) =>
  `${items.slice(0, max).join(", ")}${items.length > max ? ` and ${items.length - max} more` : ""}`;

const shortName = (identity: string) => {
  const parts = identity.split("/");
  return parts.length >= 3 ? parts.slice(2).join("/") : identity;
};

const repoSlug = (identity: string) => {
  const parts = identity.split("/");
  return parts.length >= 3 ? parts.slice(1).join("/") : identity;
};

const ownerPath = (identity: string) => {
  const parts = identity.split("/");
  return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : identity;
};

const rank = (s: Severity | undefined) => SEVERITIES.indexOf(s ?? "medium");

const RULE_ORDER = [
  "GH-WEBHOOK-INSECURE",
  "GH-DEPLOY-KEY-WRITE",
  "GH-BRANCH-PROTECTION",
  "GH-ACTIONS-WRITE",
  "GH-SECRET-SCANNING",
  "GH-OUTSIDE-COLLAB",
  "GH-ACTIONS-UNPINNED",
  "GH-DEPENDABOT-OFF",
  "GH-DEPENDABOT-AUTO-OFF",
  "GH-UNREADABLE",
  "GH-PLAN",
];

const order = (a: Finding, b: Finding) =>
  rank(a.severity) - rank(b.severity) ||
  RULE_ORDER.indexOf(a.rule) - RULE_ORDER.indexOf(b.rule) ||
  ((a.path ?? "") < (b.path ?? "") ? -1 : (a.path ?? "") > (b.path ?? "") ? 1 : (a.id ?? "") < (b.id ?? "") ? -1 : (a.id ?? "") > (b.id ?? "") ? 1 : 0);

const plenty = (n: number, kind = "") => `${n} ${kind}${n === 1 ? "repository" : "repositories"}`;

const commandTarget = (repos: GithubRepoSettingsFacts[]) =>
  repos.length === 1 ? repoSlug(repos[0]!.identity) : "<owner>/<repo>";

const isUnprotected = (r: GithubRepoSettingsFacts) =>
  r.protection === null || (r.protection.forcePushAllowed && r.protection.deletionAllowed);

const hasWriteAccess = (role: string) => WRITE_ROLES.has(role.trim().toLowerCase());

function evaluateOwner(
  ownerKey: string,
  repos: GithubRepoSettingsFacts[],
  checkedAt: number,
  params: Params,
): Finding[] {
  const findings: Finding[] = [];
  const path = `${ownerKey}/settings`;
  // `items`: what the finding is about, when one more must not hide behind an ignore of the others.
  const push = (rule: string, severity: Severity, message: string, id: string, items?: string[]) =>
    findings.push({ ...finding(rule, severity, message, path, id), ...(items ? { fingerprint: fingerprint({ items: [...items].sort() }) } : {}) });

  const unprotectedActive: GithubRepoSettingsFacts[] = [];
  const unprotectedStale: GithubRepoSettingsFacts[] = [];
  const actionsWrite: string[] = [];
  const actionsApprove: string[] = [];
  const actionsAffected: GithubRepoSettingsFacts[] = [];
  const actionsUnpinned: GithubRepoSettingsFacts[] = [];
  const secretOff: GithubRepoSettingsFacts[] = [];
  const dependabotOff: GithubRepoSettingsFacts[] = [];
  const dependabotAutoOff: GithubRepoSettingsFacts[] = [];
  const oldWriteKeys: string[] = [];
  const oldKeyIds: string[] = [], recentKeyIds: string[] = [];
  const recentWriteKeys: string[] = [];
  const insecureHooks: string[] = [];
  const outsideCollabs: string[] = [];
  const planLimited: string[] = [];
  const unreadableFields = new Set<string>();
  let unreadableRepos = 0;

  for (const r of repos) {
    const name = shortName(r.identity);
    const unreadable = new Set(r.unreadable);

    if (r.notOffered.includes("protection")) planLimited.push(name);
    else if (!unreadable.has("protection") && isUnprotected(r)) {
      const recentlyPushed = r.pushedAt !== null && checkedAt - r.pushedAt <= params.recentPushDays * DAY;
      if (r.visibility === "public" || recentlyPushed) unprotectedActive.push(r);
      else unprotectedStale.push(r);
    }

    if (r.actions !== null && r.actions.enabled) {
      let flagged = false;
      if (r.actions.tokenDefault === "write") {
        actionsWrite.push(name);
        flagged = true;
      }
      if (r.actions.canApprovePullRequests) {
        actionsApprove.push(name);
        flagged = true;
      }
      if (flagged) actionsAffected.push(r);
      if (r.actions.allowed === "all" && r.actions.shaPinningRequired !== true) {
        actionsUnpinned.push(r);
      }
    }

    if (r.visibility === "public") {
      const ssOff = r.secretScanning === false;
      const ppOff = r.pushProtection === false;
      if (ssOff || ppOff) secretOff.push(r);
    }

    if (r.dependabotAlerts === false) dependabotOff.push(r);
    else if (r.dependabotAlerts === true && r.automatedSecurityFixes === false) dependabotAutoOff.push(r);

    if (r.deployKeys !== null) {
      for (const k of r.deployKeys) {
        if (k.readOnly) continue;
        const ageDays = k.createdAt !== null ? Math.floor((checkedAt - k.createdAt) / DAY) : null;
        const label = `${name} (${k.title || "untitled"}${ageDays !== null ? `, ${plural(Math.max(0, ageDays), "day")} old` : ", age unknown"})`;
        const old = ageDays !== null && ageDays >= params.oldDeployKeyDays;
        (old ? oldWriteKeys : recentWriteKeys).push(label);
        // Without its age, which changes every day.
        (old ? oldKeyIds : recentKeyIds).push(`${name} ${k.title} ${k.createdAt}`);
      }
    }

    if (r.webhooks !== null) {
      for (const w of r.webhooks) {
        if (!w.insecureSsl) continue;
        const host = w.host || "unknown-host";
        insecureHooks.push(`${name} (${host}${w.active ? "" : ", inactive"})`);
      }
    }

    if (r.collaborators !== null) {
      for (const c of r.collaborators) {
        if (c.outside && hasWriteAccess(c.role)) {
          outsideCollabs.push(`${name} (${c.login}: ${c.role})`);
        }
      }
    }

    if (r.unreadable.length > 0) {
      unreadableRepos++;
      for (const f of r.unreadable) unreadableFields.add(f);
    }
  }

  const branchCmd = (group: GithubRepoSettingsFacts[]) =>
    `gh api -X POST repos/${commandTarget(group)}/rulesets --input - <<< '{"name":"protect-default","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}'`;

  if (unprotectedActive.length > 0) {
    push(
      "GH-BRANCH-PROTECTION",
      "medium",
      `Unprotected default branch (${plural(unprotectedActive.length, "active or public repo")}): ${listed(unprotectedActive.map((r) => shortName(r.identity)))}. Settings -> Rules -> Rulesets (or Branches). Do not require approving PR reviews on a solo repo. Safe command (not run): ${branchCmd(unprotectedActive)}`,
      "unprotected-active",
      unprotectedActive.map((r) => r.identity),
    );
  }
  if (unprotectedStale.length > 0) {
    push(
      "GH-BRANCH-PROTECTION",
      "low",
      `Unprotected default branch (${plural(unprotectedStale.length, "stale private repo")}): ${listed(unprotectedStale.map((r) => shortName(r.identity)))}. Settings -> Rules -> Rulesets (Pro/Team for private). No required reviews for solo owners. Safe command (not run): ${branchCmd(unprotectedStale)}`,
      "unprotected-stale",
    );
  }
  if (actionsAffected.length > 0) {
    const parts: string[] = [];
    if (actionsWrite.length > 0) parts.push(`default write token on ${listed(actionsWrite)}`);
    if (actionsApprove.length > 0) parts.push(`Actions allowed to approve PRs on ${listed(actionsApprove)}`);
    push(
      "GH-ACTIONS-WRITE",
      "medium",
      `GitHub Actions workflow permissions are overly broad (${parts.join("; ")}). Change in Settings -> Actions -> General -> Workflow permissions. Safe command (not run): gh api -X PUT repos/${commandTarget(actionsAffected)}/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false`,
      "workflow-permissions",
      [...actionsWrite.map((r) => `write ${r}`), ...actionsApprove.map((r) => `approve ${r}`)],
    );
  }
  if (actionsUnpinned.length > 0) {
    const unknownPin = actionsUnpinned.some((r) => r.actions?.shaPinningRequired === null);
    const names = actionsUnpinned.map((r) => `${shortName(r.identity)}${r.actions?.shaPinningRequired === null ? " (pinning unknown)" : ""}`);
    push(
      "GH-ACTIONS-UNPINNED",
      "low",
      `${plenty(actionsUnpinned.length)} allow all Actions without enforced SHA pinning: ${listed(names)}.${unknownPin ? " Some responses omitted sha_pinning_required." : ""} Change in Settings -> Actions -> General -> Actions permissions. Pin workflow actions to commit SHAs first; command (reversible with sha_pinning_required=false, not run): gh api -X PUT repos/${commandTarget(actionsUnpinned)}/actions/permissions -F enabled=true -f allowed_actions=all -F sha_pinning_required=true`,
      "actions-pinning",
    );
  }
  if (secretOff.length > 0) {
    const labels = secretOff.map((r) => {
      const missing: string[] = [];
      if (r.secretScanning === false) missing.push("secret scanning");
      if (r.pushProtection === false) missing.push("push protection");
      return `${shortName(r.identity)} (${missing.join(" + ")})`;
    });
    push(
      "GH-SECRET-SCANNING",
      "medium",
      `${plenty(secretOff.length, "public ")} have free secret scanning or push protection disabled: ${listed(labels)}. Change in Settings -> Code security. Safe command (not run): gh api -X PATCH repos/${commandTarget(secretOff)} -f security_and_analysis[secret_scanning][status]=enabled -f security_and_analysis[secret_scanning_push_protection][status]=enabled`,
      "secret-scanning",
      labels,
    );
  }
  if (dependabotOff.length > 0) {
    push(
      "GH-DEPENDABOT-OFF",
      "low",
      `${plenty(dependabotOff.length)} have Dependabot alerts disabled: ${listed(dependabotOff.map((r) => shortName(r.identity)))}. Change in Settings -> Code security. Safe command (reversible with -X DELETE, not run): gh api -X PUT repos/${commandTarget(dependabotOff)}/vulnerability-alerts`,
      "dependabot-alerts",
    );
  }
  if (dependabotAutoOff.length > 0) {
    push(
      "GH-DEPENDABOT-AUTO-OFF",
      "low",
      `${plenty(dependabotAutoOff.length)} have Dependabot alerts enabled but automated security fixes disabled or paused: ${listed(dependabotAutoOff.map((r) => shortName(r.identity)))}. Change in Settings -> Code security. Safe command (reversible with -X DELETE, not run): gh api -X PUT repos/${commandTarget(dependabotAutoOff)}/automated-security-fixes`,
      "automated-security-fixes",
    );
  }
  if (oldWriteKeys.length > 0) {
    push(
      "GH-DEPLOY-KEY-WRITE",
      "high",
      `${plural(oldWriteKeys.length, "write-access deploy key")} older than ${params.oldDeployKeyDays} days: ${listed(oldWriteKeys)}. Review and replace with read-only keys or remove in Settings -> Deploy keys (no automatic command: deleting a key can break deployments).`,
      "write-keys-old",
      oldKeyIds,
    );
  }
  if (recentWriteKeys.length > 0) {
    push(
      "GH-DEPLOY-KEY-WRITE",
      "medium",
      `${plural(recentWriteKeys.length, "write-access deploy key")}: ${listed(recentWriteKeys)}. Prefer read-only deploy keys or fine-grained tokens in Settings -> Deploy keys (no automatic command: deleting a key can break deployments).`,
      "write-keys",
      recentKeyIds,
    );
  }
  if (insecureHooks.length > 0) {
    push(
      "GH-WEBHOOK-INSECURE",
      "high",
      `${plural(insecureHooks.length, "webhook")} disable TLS certificate verification: ${listed(insecureHooks)}. Re-enable SSL verification in Settings -> Webhooks (no automatic command: updating a hook requires its id and may affect delivery).`,
      "insecure-ssl",
      insecureHooks,
    );
  }
  if (outsideCollabs.length > 0) {
    push(
      "GH-OUTSIDE-COLLAB",
      "medium",
      `${plural(outsideCollabs.length, "outside collaborator")} hold write or admin access: ${listed(outsideCollabs)}. Review access in Settings -> Collaborators (no automatic command: removing access requires human confirmation).`,
      "outside-collaborators",
      outsideCollabs,
    );
  }
  if (planLimited.length > 0) {
    push(
      "GH-PLAN",
      "low",
      `${plenty(planLimited.length, "private ")} cannot protect the default branch on this GitHub plan (GitHub Pro adds it): ${listed(planLimited)}. Until then, whoever can push can rewrite their history: keep a confirmation on git push for agents, narrow tokens, and a copy elsewhere.`,
      "plan-protection",
    );
  }
  if (unreadableRepos > 0) {
    const fields = [...unreadableFields].sort();
    const perms = [...new Set(fields.map((f) => PERMISSION_FOR_FIELD[f] ?? `read access for ${f}`))].sort();
    push(
      "GH-UNREADABLE",
      "low",
      `Could not read ${listed(fields)} on ${plenty(unreadableRepos)} (never assumed clean). Grant fine-grained token permission(s): ${perms.join(", ")}.`,
      "unreadable-fields",
    );
  }

  return findings;
}

export function check(home: string, params: Params = DEFAULTS, env: Env = process.env, now = Date.now()): Outcome {
  if (typeof params.factsFile !== "string") throw new Error("factsFile: text expected");
  if (typeof params.maxAgeHours !== "number" || !Number.isFinite(params.maxAgeHours) || params.maxAgeHours < 0) {
    throw new Error("maxAgeHours: non-negative number expected");
  }
  if (typeof params.recentPushDays !== "number" || !Number.isFinite(params.recentPushDays) || params.recentPushDays < 0) {
    throw new Error("recentPushDays: non-negative number expected");
  }
  if (typeof params.oldDeployKeyDays !== "number" || !Number.isFinite(params.oldDeployKeyDays) || params.oldDeployKeyDays < 0) {
    throw new Error("oldDeployKeyDays: non-negative number expected");
  }

  const loaded = loadGithubSettings(home, params.factsFile, params.maxAgeHours, env, now);
  if (loaded.status === "skip") return { skip: loaded.reason };
  if (loaded.status === "error") throw new Error(loaded.error);

  const gs = loaded.data;
  const active = gs.repos.filter((r) => !r.archived && !r.fork);
  const byOwner = new Map<string, GithubRepoSettingsFacts[]>();
  for (const r of active) {
    const key = ownerPath(r.identity);
    const list = byOwner.get(key) ?? [];
    list.push(r);
    byOwner.set(key, list);
  }

  const findings = [...byOwner.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .flatMap(([key, repos]) => evaluateOwner(key, repos, gs.checkedAt, params))
    .sort(order);

  // An owner is covered only when every active repo of that owner was read completely (no unreadable fields, no fatal error,
  // and automatedSecurityFixes present — older facts files without it are accepted without calling the repo clean).
  const hasFatal = loaded.fatalErrors.length > 0;
  const covered: string[] = [];
  const isCoveredRepo = (r: GithubRepoSettingsFacts) =>
    r.unreadable.length === 0 && r.automatedSecurityFixes !== undefined && clean(r.identity, 300) === r.identity;
  if (!hasFatal) {
    for (const [key, repos] of byOwner.entries()) {
      const completeOwner = repos.every(isCoveredRepo);
      if (completeOwner && gs.complete) covered.push(key);
      for (const r of repos) {
        if (isCoveredRepo(r)) covered.push(r.identity);
      }
    }
  }
  const uniqueCovered = [...new Set(covered)].sort();
  const hasUnreadable = active.some((r) => r.unreadable.length > 0);

  if (hasFatal || (!gs.complete && !hasUnreadable)) {
    const why = hasFatal ? `: ${listed(loaded.fatalErrors, 3)}` : "";
    return {
      findings,
      covered: uniqueCovered,
      error: `facts file ${loaded.file}: githubSettings incomplete${why}; findings shown are real, others may be missing: run ido collect --github <owner> --settings again`,
    };
  }
  if (active.length === 0 && gs.repos.length === 0 && gs.complete) {
    return { skip: `no repository in githubSettings (${loaded.file}): run ido collect --github <owner> --settings` };
  }
  return { findings, covered: uniqueCovered };
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

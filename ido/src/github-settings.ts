// Repository security settings collected from the GitHub REST API (Amendment 6).
// Read-only GET requests only. Never stores deploy key material, webhook URLs beyond
// their host, webhook secrets, or email addresses. Facts only: never judges.
import {
  MAX_GITHUB_PAGES,
  PER_PAGE,
  type GithubGet,
  type ListedGithubRepo,
  listGithubRepos,
  visibilityOf,
} from "./sources";
import {
  type ActionsSettingsFacts,
  type BranchProtectionFacts,
  type CollaboratorFacts,
  type DeployKeyFacts,
  type FactError,
  type GithubRepoSettingsFacts,
  type GithubSettingsFacts,
  type WebhookFacts,
  asArray,
  asObject,
  asString,
  clean,
  isObject,
  messageOf,
  own,
  pool,
} from "./types";

const SCOPE = "github-settings";
const PLAN_LIMIT = /upgrade to github pro|make this repository public/i;
const BRANCH_NOT_PROTECTED = /^branch not protected$/i;
const ALERTS_DISABLED = /vulnerability alerts are disabled/i;
const ALLOWED_ACTIONS = new Set(["all", "local_only", "selected"]);

const statusOf = (error: unknown): number | undefined =>
  isObject(error) || error instanceof Error ? (typeof (error as { status?: unknown }).status === "number" ? (error as { status: number }).status : undefined) : undefined;

const detailOf = (error: unknown): string => {
  if (error instanceof Error || isObject(error)) {
    const d = (error as { detail?: unknown }).detail;
    if (typeof d === "string") return clean(d, 200);
  }
  return "";
};

const isAccessDenied = (status: number | undefined): boolean => status === 401 || status === 403 || status === 404;

const isoOrNull = (value: unknown): string | null => {
  if (typeof value !== "string" || value.trim() === "") return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? clean(value, 64) : null;
};

/** Hostname only: never a scheme, userinfo, path, query, fragment, or secret. */
export function webhookHost(rawUrl: unknown): string {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") return "";
  try {
    const parsed = new URL(rawUrl);
    return clean(parsed.hostname.toLowerCase(), 200);
  } catch {
    return "";
  }
}

const isInsecureSsl = (value: unknown): boolean => value === "1" || value === 1 || value === true;

function roleOf(entry: Record<string, unknown>): string {
  const roleName = asString(entry.role_name)?.trim().toLowerCase();
  if (roleName) return clean(roleName, 50);
  const perms = asObject(entry.permissions);
  if (perms.admin === true) return "admin";
  if (perms.maintain === true) return "maintain";
  if (perms.push === true) return "write";
  if (perms.triage === true) return "triage";
  if (perms.pull === true) return "read";
  return "unknown";
}

function analysisStatus(sa: Record<string, unknown>, key: string): boolean | undefined {
  const entry = own(sa, key);
  if (!isObject(entry)) return undefined;
  const status = asString(entry.status);
  if (status === "enabled") return true;
  if (status === "disabled") return false;
  return undefined;
}

type FieldResult<T> = { kind: "ok"; value: T; notOffered?: true } | { kind: "unreadable" } | { kind: "error"; message: string };

async function getPaged(baseEndpoint: string, get: GithubGet): Promise<unknown[]> {
  const sep = baseEndpoint.includes("?") ? "&" : "?";
  const all: unknown[] = [];
  for (let page = 1; ; page++) {
    if (page > MAX_GITHUB_PAGES) throw new Error(`GitHub API: more than ${MAX_GITHUB_PAGES} pages for ${baseEndpoint}`);
    const answer = await get(`${baseEndpoint}${sep}per_page=${PER_PAGE}&page=${page}`);
    if (!Array.isArray(answer)) throw new Error(`GitHub API: unexpected array response for ${baseEndpoint}`);
    all.push(...answer);
    if (answer.length < PER_PAGE) return all;
  }
}

function parseClassicProtection(raw: unknown): BranchProtectionFacts {
  const doc = asObject(raw);
  const rsc = asObject(doc.required_status_checks);
  const contexts = new Set<string>();
  for (const c of asArray(rsc.contexts)) {
    const s = asString(c)?.trim();
    if (s) contexts.add(clean(s, 200));
  }
  for (const c of asArray(rsc.checks).map(asObject)) {
    const s = asString(c.context)?.trim();
    if (s) contexts.add(clean(s, 200));
  }
  return {
    pullRequestRequired: isObject(doc.required_pull_request_reviews),
    statusChecks: [...contexts].sort(),
    forcePushAllowed: asObject(doc.allow_force_pushes).enabled === true,
    deletionAllowed: asObject(doc.allow_deletions).enabled === true,
    adminsBound: asObject(doc.enforce_admins).enabled === true,
  };
}

function parseBranchRules(raw: unknown[]): BranchProtectionFacts | null {
  if (raw.length === 0) return null;
  let pullRequestRequired = false;
  let blocksForcePush = false;
  let blocksDeletion = false;
  const contexts = new Set<string>();
  for (const item of raw.map(asObject)) {
    const type = asString(item.type);
    if (type === "pull_request") pullRequestRequired = true;
    else if (type === "non_fast_forward") blocksForcePush = true;
    else if (type === "deletion") blocksDeletion = true;
    else if (type === "required_status_checks") {
      const params = asObject(item.parameters);
      for (const check of asArray(params.required_status_checks).map(asObject)) {
        const s = asString(check.context)?.trim();
        if (s) contexts.add(clean(s, 200));
      }
    }
  }
  return {
    pullRequestRequired,
    statusChecks: [...contexts].sort(),
    forcePushAllowed: !blocksForcePush,
    deletionAllowed: !blocksDeletion,
    // GET /repos/{owner}/{repo}/rules/branches/{branch} does not return bypass actors.
    adminsBound: false,
  };
}

async function readClassicProtection(owner: string, name: string, branch: string, get: GithubGet): Promise<FieldResult<BranchProtectionFacts | null>> {
  const encoded = encodeURIComponent(branch);
  try {
    const raw = await get(`repos/${owner}/${name}/branches/${encoded}/protection`);
    if (!isObject(raw)) return { kind: "error", message: "unexpected classic protection response" };
    return { kind: "ok", value: parseClassicProtection(raw) };
  } catch (error) {
    const status = statusOf(error);
    const detail = detailOf(error);
    // GitHub answers 404 "Branch not protected" when no classic rule exists, and 404 "Not Found" when unauthorized.
    if (status === 404 && BRANCH_NOT_PROTECTED.test(detail)) return { kind: "ok", value: null };
    // GitHub answers 403 on private repos under Free plans ("Upgrade to GitHub Pro...").
    if (status === 403 && PLAN_LIMIT.test(detail)) return { kind: "ok", value: null, notOffered: true };
    if (isAccessDenied(status)) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readRulesetProtection(owner: string, name: string, branch: string, get: GithubGet): Promise<FieldResult<BranchProtectionFacts | null>> {
  const encoded = encodeURIComponent(branch);
  try {
    const rules = await getPaged(`repos/${owner}/${name}/rules/branches/${encoded}`, get);
    return { kind: "ok", value: parseBranchRules(rules) };
  } catch (error) {
    const status = statusOf(error);
    const detail = detailOf(error);
    if (status === 403 && PLAN_LIMIT.test(detail)) return { kind: "ok", value: null, notOffered: true };
    if (isAccessDenied(status)) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

function mergeProtection(classic: BranchProtectionFacts | null, ruleset: BranchProtectionFacts | null): BranchProtectionFacts | null {
  if (!classic && !ruleset) return null;
  if (!classic) return ruleset;
  if (!ruleset) return classic;
  return {
    pullRequestRequired: classic.pullRequestRequired || ruleset.pullRequestRequired,
    statusChecks: [...new Set([...classic.statusChecks, ...ruleset.statusChecks])].sort(),
    // Blocked by either classic protection or an active ruleset => force push / deletion is NOT allowed.
    forcePushAllowed: classic.forcePushAllowed && ruleset.forcePushAllowed,
    deletionAllowed: classic.deletionAllowed && ruleset.deletionAllowed,
    adminsBound: classic.adminsBound || ruleset.adminsBound,
  };
}

async function readActions(owner: string, name: string, get: GithubGet): Promise<FieldResult<ActionsSettingsFacts>> {
  let permsRaw: unknown;
  try {
    permsRaw = await get(`repos/${owner}/${name}/actions/permissions`);
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
  if (!isObject(permsRaw) || typeof permsRaw.enabled !== "boolean") {
    return { kind: "error", message: "unexpected actions permissions response" };
  }
  const enabled = permsRaw.enabled;
  const rawAllowed = asString(permsRaw.allowed_actions);
  const shaPinningRequired = typeof permsRaw.sha_pinning_required === "boolean" ? permsRaw.sha_pinning_required : null;
  if (!enabled) {
    const allowed = rawAllowed && ALLOWED_ACTIONS.has(rawAllowed) ? (rawAllowed as ActionsSettingsFacts["allowed"]) : "all";
    return { kind: "ok", value: { enabled: false, allowed, tokenDefault: "read", canApprovePullRequests: false, shaPinningRequired } };
  }
  if (!rawAllowed || !ALLOWED_ACTIONS.has(rawAllowed)) {
    return { kind: "error", message: "unexpected allowed_actions value" };
  }
  let wfRaw: unknown;
  try {
    wfRaw = await get(`repos/${owner}/${name}/actions/permissions/workflow`);
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
  if (!isObject(wfRaw)) return { kind: "error", message: "unexpected workflow permissions response" };
  const tokenDefault = wfRaw.default_workflow_permissions;
  const canApprove = wfRaw.can_approve_pull_request_reviews;
  if ((tokenDefault !== "read" && tokenDefault !== "write") || typeof canApprove !== "boolean") {
    return { kind: "error", message: "unexpected workflow permissions fields" };
  }
  return {
    kind: "ok",
    value: {
      enabled: true,
      allowed: rawAllowed as ActionsSettingsFacts["allowed"],
      tokenDefault,
      canApprovePullRequests: canApprove,
      shaPinningRequired,
    },
  };
}

async function readDependabotAlerts(owner: string, name: string, get: GithubGet): Promise<FieldResult<boolean>> {
  try {
    // HTTP 204 No Content (parsed as null by ghApi) means alerts are enabled.
    await get(`repos/${owner}/${name}/vulnerability-alerts`);
    return { kind: "ok", value: true };
  } catch (error) {
    const status = statusOf(error);
    const detail = detailOf(error);
    // GitHub answers 404 "Vulnerability alerts are disabled." when off, and 404 "Not Found" when unauthorized.
    if (status === 404 && ALERTS_DISABLED.test(detail)) return { kind: "ok", value: false };
    if (isAccessDenied(status)) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readAutomatedSecurityFixes(owner: string, name: string, get: GithubGet): Promise<FieldResult<boolean | null>> {
  try {
    const raw = await get(`repos/${owner}/${name}/automated-security-fixes`);
    if (!isObject(raw) || typeof raw.enabled !== "boolean" || typeof raw.paused !== "boolean") {
      return { kind: "error", message: "unexpected automated-security-fixes response" };
    }
    // Paused updates are not applying security fixes automatically.
    return { kind: "ok", value: raw.enabled && !raw.paused };
  } catch (error) {
    const status = statusOf(error);
    const detail = detailOf(error);
    if (status === 403 && PLAN_LIMIT.test(detail)) return { kind: "ok", value: null, notOffered: true };
    // GitHub returns 404 both when disabled and when unauthorized: never guess false.
    if (isAccessDenied(status)) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readPrivateVulnReporting(owner: string, name: string, visibility: string, get: GithubGet): Promise<FieldResult<boolean | null>> {
  if (visibility !== "public") return { kind: "ok", value: null };
  try {
    const raw = await get(`repos/${owner}/${name}/private-vulnerability-reporting`);
    if (!isObject(raw) || typeof raw.enabled !== "boolean") {
      return { kind: "error", message: "unexpected private-vulnerability-reporting response" };
    }
    return { kind: "ok", value: raw.enabled };
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readDeployKeys(owner: string, name: string, get: GithubGet): Promise<FieldResult<DeployKeyFacts[]>> {
  try {
    const list = await getPaged(`repos/${owner}/${name}/keys`, get);
    return {
      kind: "ok",
      value: list.map(asObject).map((k) => ({
        // Never keep k.key.
        title: clean(asString(k.title) ?? "", 200),
        readOnly: k.read_only === true,
        createdAt: isoOrNull(k.created_at),
      })),
    };
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readWebhooks(owner: string, name: string, get: GithubGet): Promise<FieldResult<WebhookFacts[]>> {
  try {
    const list = await getPaged(`repos/${owner}/${name}/hooks`, get);
    return {
      kind: "ok",
      value: list.map(asObject).map((h) => {
        const config = asObject(h.config);
        // Never keep config.url, path, query, or config.secret.
        return {
          host: webhookHost(config.url),
          insecureSsl: isInsecureSsl(config.insecure_ssl),
          active: h.active !== false,
        };
      }),
    };
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

async function readCollaborators(owner: string, name: string, ownerKind: string | undefined, get: GithubGet): Promise<FieldResult<CollaboratorFacts[]>> {
  try {
    const allRaw = await getPaged(`repos/${owner}/${name}/collaborators?affiliation=all`, get);
    let outsideSet: Set<string> | undefined;
    if (ownerKind === "Organization") {
      const outsideRaw = await getPaged(`repos/${owner}/${name}/collaborators?affiliation=outside`, get);
      outsideSet = new Set(
        outsideRaw
          .map(asObject)
          .map((c) => asString(c.login)?.toLowerCase())
          .filter((l): l is string => Boolean(l)),
      );
    }
    const ownerLow = owner.toLowerCase();
    const out: CollaboratorFacts[] = [];
    for (const c of allRaw.map(asObject)) {
      const loginRaw = asString(c.login);
      if (!loginRaw) continue;
      // Never keep email or profile details.
      out.push({
        login: clean(loginRaw, 100),
        role: roleOf(c),
        outside: outsideSet ? outsideSet.has(loginRaw.toLowerCase()) : loginRaw.toLowerCase() !== ownerLow,
      });
    }
    return { kind: "ok", value: out };
  } catch (error) {
    if (isAccessDenied(statusOf(error))) return { kind: "unreadable" };
    return { kind: "error", message: messageOf(error) };
  }
}

const emptyRepo = (identity: string, entry: ListedGithubRepo, unreadable: string[] = []): GithubRepoSettingsFacts => ({
  identity,
  visibility: entry.visibility,
  archived: entry.archived,
  fork: entry.fork,
  pushedAt: isoOrNull(entry.pushedAt),
  defaultBranch: clean(entry.branch, 200),
  unreadable,
  notOffered: [],
  protection: null,
  actions: null,
  secretScanning: null,
  pushProtection: null,
  dependabotAlerts: null,
  automatedSecurityFixes: null,
  privateVulnerabilityReporting: null,
  deployKeys: null,
  webhooks: null,
  collaborators: null,
});

const ALL_FIELDS = [
  "actions",
  "automatedSecurityFixes",
  "collaborators",
  "dependabotAlerts",
  "deployKeys",
  "privateVulnerabilityReporting",
  "protection",
  "pushProtection",
  "secretScanning",
  "webhooks",
];

async function collectRepoSettings(
  owner: string,
  ownerKind: string | undefined,
  entry: ListedGithubRepo,
  get: GithubGet,
  errors: FactError[],
): Promise<GithubRepoSettingsFacts> {
  const identity = `github.com/${owner}/${entry.name}`.toLowerCase();
  if (entry.archived || entry.fork) return emptyRepo(identity, entry);

  let detailRaw: unknown;
  try {
    detailRaw = await get(`repos/${owner}/${entry.name}`);
  } catch (error) {
    errors.push({ scope: SCOPE, message: `repo ${identity}: ${messageOf(error)}` });
    return emptyRepo(identity, entry, [...ALL_FIELDS]);
  }
  const detail = asObject(detailRaw);
  const visibility = detailRaw && isObject(detailRaw) ? visibilityOf(detail) : entry.visibility;
  const archived = detail.archived === true;
  const fork = detail.fork === true;
  const pushedAt = isoOrNull(detail.pushed_at ?? entry.pushedAt);
  const defaultBranch = clean(asString(detail.default_branch) ?? entry.branch, 200);
  if (archived || fork) {
    return emptyRepo(identity, { name: entry.name, branch: defaultBranch, archived, fork, visibility, pushedAt });
  }

  const unreadable = new Set<string>(), notOffered = new Set<string>();
  // An administrator sees these settings when they exist: their absence on a private repository is the plan, not the token.
  const absent = asObject(detail.permissions).admin === true && visibility !== "public" ? notOffered : unreadable;
  const record = <T>(field: string, res: FieldResult<T>, fallback: T): T => {
    if (res.kind === "ok") return res.value;
    unreadable.add(field);
    if (res.kind === "error") errors.push({ scope: SCOPE, message: `repo ${identity} ${field}: ${res.message}` });
    return fallback;
  };

  let secretScanning: boolean | null = null;
  let pushProtection: boolean | null = null;
  const sa = own(detail, "security_and_analysis");
  if (isObject(sa)) {
    const ss = analysisStatus(sa, "secret_scanning");
    const pp = analysisStatus(sa, "secret_scanning_push_protection");
    if (ss === undefined) absent.add("secretScanning");
    else secretScanning = ss;
    if (pp === undefined) absent.add("pushProtection");
    else pushProtection = pp;
  } else {
    absent.add("secretScanning");
    absent.add("pushProtection");
  }

  const [classicRes, rulesetRes, actionsRes, dependabotRes, autoFixesRes, pvrRes, keysRes, hooksRes, collabRes] = await Promise.all([
    defaultBranch ? readClassicProtection(owner, entry.name, defaultBranch, get) : Promise.resolve<FieldResult<BranchProtectionFacts | null>>({ kind: "ok", value: null }),
    defaultBranch ? readRulesetProtection(owner, entry.name, defaultBranch, get) : Promise.resolve<FieldResult<BranchProtectionFacts | null>>({ kind: "ok", value: null }),
    readActions(owner, entry.name, get),
    readDependabotAlerts(owner, entry.name, get),
    readAutomatedSecurityFixes(owner, entry.name, get),
    readPrivateVulnReporting(owner, entry.name, visibility, get),
    readDeployKeys(owner, entry.name, get),
    readWebhooks(owner, entry.name, get),
    readCollaborators(owner, entry.name, ownerKind, get),
  ]);

  let protection: BranchProtectionFacts | null = null;
  if (classicRes.kind === "ok" && rulesetRes.kind === "ok") {
    protection = mergeProtection(classicRes.value, rulesetRes.value);
    if (!protection && (classicRes.notOffered || rulesetRes.notOffered)) notOffered.add("protection");
  } else {
    unreadable.add("protection");
    if (classicRes.kind === "error") errors.push({ scope: SCOPE, message: `repo ${identity} protection (classic): ${classicRes.message}` });
    if (rulesetRes.kind === "error") errors.push({ scope: SCOPE, message: `repo ${identity} protection (rulesets): ${rulesetRes.message}` });
  }

  const actions = record("actions", actionsRes, null);
  const dependabotAlerts = record("dependabotAlerts", dependabotRes, null);
  const automatedSecurityFixes = record("automatedSecurityFixes", autoFixesRes, null);
  if (autoFixesRes.kind === "ok" && autoFixesRes.notOffered) notOffered.add("automatedSecurityFixes");
  const privateVulnerabilityReporting = record("privateVulnerabilityReporting", pvrRes, null);
  const deployKeys = record("deployKeys", keysRes, null);
  const webhooks = record("webhooks", hooksRes, null);
  const collaborators = record("collaborators", collabRes, null);

  return {
    identity,
    visibility,
    archived,
    fork,
    pushedAt,
    defaultBranch,
    unreadable: [...unreadable].sort(),
    notOffered: [...notOffered].sort(),
    protection,
    actions,
    secretScanning,
    pushProtection,
    dependabotAlerts,
    automatedSecurityFixes,
    privateVulnerabilityReporting,
    deployKeys,
    webhooks,
    collaborators,
  };
}

export async function collectGithubSettings(
  owners: string[],
  get: GithubGet,
): Promise<{ facts: GithubSettingsFacts; errors: FactError[] }> {
  const errors: FactError[] = [];
  const reposMap = new Map<string, GithubRepoSettingsFacts>();
  for (const owner of owners) {
    let listed: { kind: string | undefined; repos: ListedGithubRepo[] };
    try {
      listed = await listGithubRepos(owner, get);
    } catch (error) {
      errors.push({ scope: SCOPE, message: `source github.com/${owner.toLowerCase()}: ${messageOf(error)}` });
      continue;
    }
    const collected = await pool(listed.repos, 4, (entry) => collectRepoSettings(owner, listed.kind, entry, get, errors));
    for (const r of collected) {
      if (!reposMap.has(r.identity)) reposMap.set(r.identity, r);
    }
  }
  const repos = [...reposMap.values()].sort((a, b) => (a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0));
  const unreadableFields = new Set<string>();
  let unreadableRepos = 0;
  for (const r of repos) {
    if (r.unreadable.length > 0) {
      unreadableRepos++;
      for (const f of r.unreadable) unreadableFields.add(f);
    }
  }
  if (unreadableRepos > 0) {
    errors.push({
      scope: SCOPE,
      message: `unreadable fields (${[...unreadableFields].sort().join(", ")}) on ${unreadableRepos} ${unreadableRepos === 1 ? "repo" : "repos"}: missing token permissions`,
    });
  }
  return {
    facts: {
      checkedAt: new Date().toISOString(),
      owner: owners.map((o) => o.toLowerCase()).join(","),
      complete: errors.length === 0 && unreadableRepos === 0,
      repos,
    },
    errors,
  };
}

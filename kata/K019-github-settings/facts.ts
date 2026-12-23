// Parser and freshness loader for the `githubSettings` section of ido's facts file
// (schema 1, Amendment 6). Hostile input is assumed: every field read is validated and bounded,
// text is masked and cut, and an incomplete or unreadable snapshot is never treated as clean.
import { isAbsolute, join } from "node:path";
import { asObject, type Env, readOwn, stateHome } from "../../src/kit";
import { clean } from "../../src/redact";
import { plural } from "../../src/run";

export type Visibility = "public" | "private" | "internal";
export type AllowedActions = "all" | "local_only" | "selected";

export interface BranchProtectionFacts {
  pullRequestRequired: boolean;
  statusChecks: string[];
  forcePushAllowed: boolean;
  deletionAllowed: boolean;
  adminsBound: boolean;
}

export interface ActionsSettingsFacts {
  enabled: boolean;
  allowed: AllowedActions;
  tokenDefault: "read" | "write";
  canApprovePullRequests: boolean;
  shaPinningRequired: boolean | null;
}

export interface DeployKeyFacts {
  title: string;
  readOnly: boolean;
  createdAt: number | null;
}

export interface WebhookFacts {
  host: string;
  insecureSsl: boolean;
  active: boolean;
}

export interface CollaboratorFacts {
  login: string;
  role: string;
  outside: boolean;
}

export interface GithubRepoSettingsFacts {
  identity: string;
  visibility: Visibility;
  archived: boolean;
  fork: boolean;
  pushedAt: number | null;
  defaultBranch: string;
  unreadable: string[];
  /** What the plan does not offer on this repository. Absent in the first files of ido: nothing is known to be. */
  notOffered: string[];
  protection: BranchProtectionFacts | null;
  actions: ActionsSettingsFacts | null;
  secretScanning: boolean | null;
  pushProtection: boolean | null;
  dependabotAlerts: boolean | null;
  /** Absent in facts collected before this field existed: not checked, never a finding or clean. */
  automatedSecurityFixes?: boolean | null;
  privateVulnerabilityReporting: boolean | null;
  deployKeys: DeployKeyFacts[] | null;
  webhooks: WebhookFacts[] | null;
  collaborators: CollaboratorFacts[] | null;
}

export interface GithubSettingsFacts {
  checkedAt: number;
  owner: string;
  complete: boolean;
  repos: GithubRepoSettingsFacts[];
}

export type LoadResult =
  | { status: "ok"; file: string; data: GithubSettingsFacts; fatalErrors: string[] }
  | { status: "skip"; file: string; reason: string }
  | { status: "error"; file: string; error: string };

/** Same limit as K013 and K014. */
const MAX_FACTS_BYTES = 32 * 1024 * 1024;
const HOUR = 3_600_000;
const CLOCK_SKEW = 60_000;
const UNREADABLE_SUMMARY = /^unreadable fields \(/;

const ISO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/;
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;
const IDENTITY = /^[a-z0-9.-]+\/[^\s|@:]+$/;
const VISIBILITIES = new Set<string>(["public", "private", "internal"]);
const ALLOWED_ACTIONS = new Set<string>(["all", "local_only", "selected"]);

const LISTED_ERRORS = 3;
const listed = (all: string[], max = LISTED_ERRORS) =>
  `${all.slice(0, max).join("; ")}${all.length > max ? ` and ${all.length - max} more` : ""}`;

const bad = (what: string): never => {
  throw new Error(`malformed (${clean(what, 200)})`);
};
const object = (v: unknown, what: string) => (typeof v === "object" && v !== null && !Array.isArray(v) ? asObject(v) : bad(what));
const array = (v: unknown, what: string): unknown[] => (Array.isArray(v) ? v : bad(what));
const boolean = (v: unknown, what: string): boolean => (typeof v === "boolean" ? v : bad(what));
const nullableBoolean = (v: unknown, what: string): boolean | null => (v === null ? null : boolean(v, what));
const text = (v: unknown, what: string, max = 200): string => (typeof v === "string" && v !== "" && v.length <= max ? v : bad(what));
const prose = (v: unknown, what: string, max = 200): string => (typeof v === "string" ? clean(v, max) : bad(what));

const validIdentity = (id: string): boolean => {
  if (!IDENTITY.test(id) || CONTROL.test(id)) return false;
  const path = id.slice(id.indexOf("/") + 1);
  return path.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
};

function parseDate(v: unknown, what: string): number {
  const m = typeof v === "string" ? ISO.exec(v) : null;
  if (!m) bad(what);
  const [y, mo, d, h, mi, s] = m!.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const [oh, om] = [Number(m![7] ?? 0), Number(m![8] ?? 0)];
  if (oh > 23 || om > 59) bad(what);
  const check = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() + 1 !== mo ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== h ||
    check.getUTCMinutes() !== mi ||
    check.getUTCSeconds() !== s
  ) {
    bad(what);
  }
  const ms = Date.parse(v as string);
  return Number.isNaN(ms) ? bad(what) : ms;
}

function parseProtection(v: unknown, identity: string): BranchProtectionFacts | null {
  if (v === null) return null;
  const at = (field: string) => `githubSettings.${identity}.protection.${field}`;
  const p = object(v, `githubSettings.${identity}.protection`);
  return {
    pullRequestRequired: boolean(p.pullRequestRequired, at("pullRequestRequired")),
    statusChecks: array(p.statusChecks, at("statusChecks")).map((c) => prose(c, at("statusChecks"))),
    forcePushAllowed: boolean(p.forcePushAllowed, at("forcePushAllowed")),
    deletionAllowed: boolean(p.deletionAllowed, at("deletionAllowed")),
    adminsBound: boolean(p.adminsBound, at("adminsBound")),
  };
}

function parseActions(v: unknown, identity: string): ActionsSettingsFacts | null {
  if (v === null) return null;
  const at = (field: string) => `githubSettings.${identity}.actions.${field}`;
  const a = object(v, `githubSettings.${identity}.actions`);
  if (typeof a.allowed !== "string" || !ALLOWED_ACTIONS.has(a.allowed)) bad(at("allowed"));
  const tokenDefault = a.tokenDefault;
  if (tokenDefault !== "read" && tokenDefault !== "write") bad(at("tokenDefault"));
  return {
    enabled: boolean(a.enabled, at("enabled")),
    allowed: a.allowed as AllowedActions,
    tokenDefault: tokenDefault as "read" | "write",
    canApprovePullRequests: boolean(a.canApprovePullRequests, at("canApprovePullRequests")),
    shaPinningRequired: nullableBoolean(a.shaPinningRequired, at("shaPinningRequired")),
  };
}

function parseRepo(raw: unknown, seen: Set<string>): GithubRepoSettingsFacts {
  const r = object(raw, "githubSettings.repos");
  const identity = text(r.identity, "githubSettings.repos.identity", 300).toLowerCase();
  if (!validIdentity(identity)) bad(`githubSettings repo identity ${identity}`);
  if (seen.has(identity)) bad(`githubSettings repo listed twice: ${identity}`);
  seen.add(identity);
  const at = (field: string) => `githubSettings.${identity}.${field}`;
  if (typeof r.visibility !== "string" || !VISIBILITIES.has(r.visibility)) bad(at("visibility"));

  const unreadable = [...new Set(array(r.unreadable, at("unreadable")).map((u) => {
    const cleaned = prose(u, at("unreadable"), 64);
    return cleaned !== "" ? cleaned : bad(at("unreadable"));
  }))].sort();
  const notOffered = [...new Set(array(r.notOffered ?? [], at("notOffered")).map((u) => {
    const cleaned = prose(u, at("notOffered"), 64);
    return cleaned !== "" ? cleaned : bad(at("notOffered"));
  }))].sort();

  const deployKeys =
    r.deployKeys === null
      ? null
      : array(r.deployKeys, at("deployKeys")).map((rawKey) => {
          const k = object(rawKey, at("deployKeys"));
          return {
            title: prose(k.title, at("deployKeys.title")),
            readOnly: boolean(k.readOnly, at("deployKeys.readOnly")),
            createdAt: k.createdAt === null ? null : parseDate(k.createdAt, at("deployKeys.createdAt")),
          };
        });

  const webhooks =
    r.webhooks === null
      ? null
      : array(r.webhooks, at("webhooks")).map((rawHook) => {
          const h = object(rawHook, at("webhooks"));
          return {
            host: prose(h.host, at("webhooks.host")),
            insecureSsl: boolean(h.insecureSsl, at("webhooks.insecureSsl")),
            active: boolean(h.active, at("webhooks.active")),
          };
        });

  const collaborators =
    r.collaborators === null
      ? null
      : array(r.collaborators, at("collaborators")).map((rawCollab) => {
          const c = object(rawCollab, at("collaborators"));
          const login = prose(c.login, at("collaborators.login"), 100);
          if (login === "") bad(at("collaborators.login"));
          const role = prose(c.role, at("collaborators.role"), 50);
          if (role === "") bad(at("collaborators.role"));
          return { login, role, outside: boolean(c.outside, at("collaborators.outside")) };
        });

  return {
    identity,
    visibility: r.visibility as Visibility,
    archived: boolean(r.archived, at("archived")),
    fork: boolean(r.fork, at("fork")),
    pushedAt: r.pushedAt === null ? null : parseDate(r.pushedAt, at("pushedAt")),
    defaultBranch: prose(r.defaultBranch, at("defaultBranch")),
    unreadable,
    notOffered,
    protection: parseProtection(r.protection, identity),
    actions: parseActions(r.actions, identity),
    secretScanning: nullableBoolean(r.secretScanning, at("secretScanning")),
    pushProtection: nullableBoolean(r.pushProtection, at("pushProtection")),
    dependabotAlerts: nullableBoolean(r.dependabotAlerts, at("dependabotAlerts")),
    ...(r.automatedSecurityFixes === undefined
      ? {}
      : { automatedSecurityFixes: nullableBoolean(r.automatedSecurityFixes, at("automatedSecurityFixes")) }),
    privateVulnerabilityReporting: nullableBoolean(r.privateVulnerabilityReporting, at("privateVulnerabilityReporting")),
    deployKeys,
    webhooks,
    collaborators,
  };
}

export function parseGithubSettingsFacts(raw: unknown): {
  generatedAt: number;
  settingsErrors: string[];
  fatalErrors: string[];
  githubSettings: GithubSettingsFacts | undefined;
} {
  const f = object(raw, "object expected");
  if (f.schema !== 1) throw new Error(`unknown schema ${clean(JSON.stringify(f.schema) ?? "(none)", 40)}: this niwa reads schema 1`);
  if (object(f.tool, "tool").name !== "ido") bad("tool.name");
  const generatedAt = parseDate(f.generatedAt, "generatedAt");
  const settingsErrors = array(f.errors, "errors")
    .map((e) => object(e, "errors"))
    .filter((o) => {
      const scope = typeof o.scope === "string" ? o.scope : bad("errors.scope");
      return scope === "github-settings";
    })
    .map((o) => prose(o.message, "errors.message"));
  const fatalErrors = settingsErrors.filter((m) => !UNREADABLE_SUMMARY.test(m));

  if (f.githubSettings === undefined) return { generatedAt, settingsErrors, fatalErrors, githubSettings: undefined };
  const gs = object(f.githubSettings, "githubSettings");
  const owner = prose(gs.owner, "githubSettings.owner", 200);
  if (owner === "") bad("githubSettings.owner");
  const seen = new Set<string>();
  const githubSettings: GithubSettingsFacts = {
    checkedAt: parseDate(gs.checkedAt, "githubSettings.checkedAt"),
    owner,
    complete: boolean(gs.complete, "githubSettings.complete"),
    repos: array(gs.repos, "githubSettings.repos").map((r) => parseRepo(r, seen)),
  };
  return { generatedAt, settingsErrors, fatalErrors, githubSettings };
}

export function loadGithubSettings(
  home: string,
  factsFile: string,
  maxAgeHours: number,
  env: Env,
  now = Date.now(),
): LoadResult {
  const configured = factsFile !== "";
  const file = configured ? factsFile.replace(/^~(?=[\\/])/, () => home) : join(stateHome(env, home), "ido", "facts.json");
  if (!isAbsolute(file)) {
    return { status: "error", file, error: `factsFile: absolute path or path starting with ~/ expected: ${file}` };
  }
  const err = (why: string): LoadResult => ({ status: "error", file, error: `facts file ${file}: ${why}` });

  let parsed: ReturnType<typeof parseGithubSettingsFacts>;
  try {
    parsed = parseGithubSettingsFacts(JSON.parse(readOwn(file, MAX_FACTS_BYTES).replace(/^\uFEFF/, "")));
  } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") {
      if (!configured) {
        return {
          status: "skip",
          file,
          reason: `no facts file (${file}): run ido collect --github <owner> --settings, or set kata.K019.factsFile`,
        };
      }
      return err("missing (it is the factsFile of the config): run ido collect --github <owner> --settings");
    }
    return err(error instanceof SyntaxError ? "invalid JSON" : (error as Error).message);
  }

  if (parsed.generatedAt > now + CLOCK_SKEW) {
    return err(`dated in the future (${new Date(parsed.generatedAt).toISOString()}): check the clock, then run ido again`);
  }
  if (!parsed.githubSettings) {
    if (parsed.settingsErrors.length > 0) {
      return err(`githubSettings missing (${listed(parsed.settingsErrors)}): run ido collect --github <owner> --settings again`);
    }
    return {
      status: "skip",
      file,
      reason: `facts file (${file}) has no githubSettings section: run ido collect --github <owner> --settings`,
    };
  }

  const gs = parsed.githubSettings;
  if (gs.checkedAt > now + CLOCK_SKEW) {
    return err(`githubSettings dated in the future (${new Date(gs.checkedAt).toISOString()}): check the clock, then run ido again`);
  }
  const age = now - gs.checkedAt;
  if (age > maxAgeHours * HOUR) {
    return err(`githubSettings too old (${plural(Math.floor(age / HOUR), "hour")}, at most ${maxAgeHours}): run ido collect --github <owner> --settings again`);
  }
  return { status: "ok", file, data: gs, fatalErrors: parsed.fatalErrors };
}

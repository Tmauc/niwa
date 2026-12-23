// The facts file of the contract (schema 1), shared with niwa, and the few text helpers every module uses.
export type Ecosystem = "npm" | "PyPI" | "crates.io" | "Go" | "RubyGems" | "Packagist" | "NuGet" | "Pub";
export type Severity = "critical" | "high" | "medium" | "low";

export interface Advisory {
  id: string;
  aliases: string[];
  malware: boolean;
  severity: Severity | null;
  summary: string;
  fixed: string[];
}

export interface NewDependency {
  name: string;
  ageDays: number | null;
  related: boolean;
  direct: boolean;
}

/** What this version changed against the previous version in semver order (npm only for now). */
export interface PackageChanges {
  since: string | null;
  installHooks: string[];
  provenanceLost: boolean;
  newDependencies: NewDependency[];
  dormantDays: number;
  newPublisher: boolean | null;
}

/** What a registry says of one version. */
export interface RegistryFacts {
  publishedAt: string | null;
  deprecated: string | null;
  withdrawn: boolean;
  newer: { version: string; publishedAt: string }[];
  unsupported?: string[];
  /** Absent: not computed for this ecosystem; null: could not be told. */
  changes?: PackageChanges | null;
}

export interface PackageFacts extends RegistryFacts {
  advisories: Advisory[];
  private?: true;
}

export interface FactError {
  scope: string;
  message: string;
}

export interface LockfileFacts {
  path: string;
  ecosystem: string;
  packages: string[];
  direct: string[];
  directKnown: boolean;
  /** Dependencies no source can check (git, tarball URL, local file outside workspace), as `name (kind)`. */
  unchecked: string[];
}

export interface RepoFacts {
  identity: string;
  commit: string | null;
  /** False when one of its lockfiles, or a fact about one of its packages, could not be read. */
  complete: boolean;
  lockfiles: LockfileFacts[];
}

/** A fork: what is in one of the bases belongs to the original project. */
export interface ForkFacts {
  identity: string;
  /** The original project: its identity, as for a repository. */
  parent: string;
  /** Commits of the original project: the head of its default branch, and where each followed branch started. */
  bases: string[];
}

export interface MaliciousExtension {
  id: string;
  versions: string[] | null;
  advisory: string | null;
}

export interface DeprecatedExtension {
  id: string;
  message: string;
}

export interface EditorExtensionsFacts {
  checkedAt: string;
  complete: boolean;
  sources: string[];
  malicious: MaliciousExtension[];
  deprecated: DeprecatedExtension[];
}

export interface BranchProtectionFacts {
  pullRequestRequired: boolean;
  statusChecks: string[];
  forcePushAllowed: boolean;
  deletionAllowed: boolean;
  adminsBound: boolean;
}

export interface ActionsSettingsFacts {
  enabled: boolean;
  allowed: "all" | "local_only" | "selected";
  tokenDefault: "read" | "write";
  canApprovePullRequests: boolean;
  shaPinningRequired: boolean | null;
}

export interface DeployKeyFacts {
  title: string;
  readOnly: boolean;
  createdAt: string | null;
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
  visibility: "public" | "private" | "internal";
  archived: boolean;
  fork: boolean;
  pushedAt: string | null;
  defaultBranch: string;
  unreadable: string[];
  /** Fields the plan of the owner does not offer on this repository: nothing to read, nothing to turn on. */
  notOffered: string[];
  protection: BranchProtectionFacts | null;
  actions: ActionsSettingsFacts | null;
  secretScanning: boolean | null;
  pushProtection: boolean | null;
  dependabotAlerts: boolean | null;
  automatedSecurityFixes: boolean | null;
  privateVulnerabilityReporting: boolean | null;
  deployKeys: DeployKeyFacts[] | null;
  webhooks: WebhookFacts[] | null;
  collaborators: CollaboratorFacts[] | null;
}

export interface GithubSettingsFacts {
  checkedAt: string;
  owner: string;
  complete: boolean;
  repos: GithubRepoSettingsFacts[];
}

export interface Facts {
  schema: 1;
  tool: { name: "ido"; version: string };
  generatedAt: string;
  complete: boolean;
  errors: FactError[];
  repos: RepoFacts[];
  packages: Record<string, PackageFacts>;
  /** Only with --github, when the owner has forks. */
  forks?: ForkFacts[];
  editorExtensions?: EditorExtensionsFacts;
  githubSettings?: GithubSettingsFacts;
}

export type Json = Record<string, unknown>;
export const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
export const asObject = (v: unknown): Json => (isObject(v) ? v : {});
export const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
export const asString = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);
/** An own property only: a hostile key such as "constructor" never reaches Object.prototype. */
export const own = (o: Json, key: string): unknown => (Object.hasOwn(o, key) ? o[key] : undefined);

/** Text from a lockfile, a registry or a server made inert: no control, ANSI, bidi or hidden character, one line, cut. */
export function clean(s: string, max = 500): string {
  const flat = s
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b./g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu, " ")
    .replace(/\/\/[^/\s?#]*@/g, "//***@")
    .replace(/([?&](?:token|access_token|private_token|auth|api_key|apikey|key|secret|password|sig|signature|x-amz-signature|x-amz-credential)=)[^&\s#]+/gi, "$1***")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b/g, "***")
    .replace(/\s+/g, " ")
    .trim();
  return flat.length <= max ? flat : `${flat.slice(0, max - 1).trimEnd()}…`;
}

export const messageOf = (error: unknown) => clean(error instanceof Error ? error.message : String(error), 300);

/** Runs `work` on every item, at most `size` at a time; results in order. */
export async function pool<T, R>(items: readonly T[], size: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await work(items[i]!);
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  return out;
}

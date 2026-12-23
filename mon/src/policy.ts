// The policy file, shared by every mon command: optional, strictly validated, never written by mon.
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { CRATE_NAME, NPM_NAME, PYPI_NAME } from "./gate/names";
import { canonicalVersion } from "./gate/pep440";

/** The names OSV uses, also those of the policy file and of the decision log. */
export const ECOSYSTEMS = ["npm", "PyPI", "crates.io"] as const;
export type EcosystemName = (typeof ECOSYSTEMS)[number];

/** Agent-guard rule names, each with its own switch under policy.guard.rules. */
export const GUARD_RULES = ["publish", "destructive", "secrets", "remote-exec", "pkg-bypass", "self-tamper", "unparseable"] as const;
export type GuardRule = (typeof GUARD_RULES)[number];
export type GuardMode = "observe" | "enforce";

export interface GuardAllow {
  /** Exact command prefix allowed (whitespace-normalized). */
  command: string;
  /** Optional repository root (absolute path) where this exception applies. */
  repo?: string;
  reason: string;
}

export interface GuardPolicy {
  mode: GuardMode;
  rules: Record<GuardRule, boolean>;
  /** Branches treated as protected for git push (exact name or prefix ending with /*). */
  protectedBranches: string[];
  allow: GuardAllow[];
  /** Maximum hook stdin payload in bytes; larger inputs are denied in enforce mode. */
  maxInputBytes: number;
}

export const DEFAULT_GUARD_POLICY: GuardPolicy = {
  mode: "observe",
  rules: {
    publish: true,
    destructive: true,
    secrets: true,
    "remote-exec": true,
    "pkg-bypass": true,
    "self-tamper": true,
    unparseable: true,
  },
  protectedBranches: ["main", "master", "production", "prod", "release/*"],
  allow: [],
  maxInputBytes: 262_144,
};

export interface Exception {
  ecosystem: EcosystemName;
  name: string;
  version: string;
  reason: string;
  /** Last day (YYYY-MM-DD, inclusive, local time) the exception applies. */
  until: string;
  /** Without it, the exception covers age, date and withdrawal, never a malware verdict or its absence. */
  malware: boolean;
  /** Without it, the exception does not lift a new install script refusal. */
  installScript: boolean;
}

export interface PrivateRule {
  ecosystem: EcosystemName;
  /** Exact name, or a prefix ending with * (@acme/*, acme-*). */
  name: string;
  /** Registry these names are asked to; without it they are refused. */
  upstream?: string;
  /** File holding the Authorization header value sent to this upstream, and to nothing else. */
  authorizationFile?: string;
  /** Replaces the global age for these names (0: the date is not looked at). */
  minReleaseAgeDays?: number;
}

export interface Policy {
  minReleaseAgeDays: number;
  /** Another age for some public packages, by ecosystem then name (exact, or @scope/prefix*). Every other rule still applies. */
  minReleaseAgeDaysFor: Partial<Record<EcosystemName, Record<string, number>>>;
  port: number;
  /** How long a malware verdict may still be used once OSV no longer answers. */
  osvMaxStaleHours: number;
  /** Refuse npm versions younger than 180 days that gain an install script or gypfile. */
  blockNewInstallScripts: boolean;
  exceptions: Exception[];
  private: PrivateRule[];
  guard: GuardPolicy;
}

export class PolicyError extends Error {}

export const DEFAULT_POLICY: Policy = {
  minReleaseAgeDays: 7,
  minReleaseAgeDaysFor: {},
  port: 4874,
  osvMaxStaleHours: 24,
  blockNewInstallScripts: true,
  exceptions: [],
  private: [],
  guard: { ...DEFAULT_GUARD_POLICY, rules: { ...DEFAULT_GUARD_POLICY.rules }, protectedBranches: [...DEFAULT_GUARD_POLICY.protectedBranches], allow: [] },
};

type Env = Record<string, string | undefined>;
export const home = (env: Env = process.env) => env.HOME || env.USERPROFILE || homedir();
export const configDir = (env: Env = process.env) => join(env.XDG_CONFIG_HOME || join(home(env), ".config"), "mon");
export const stateDir = (env: Env = process.env) => join(env.XDG_STATE_HOME || join(home(env), ".local", "state"), "mon");
export const cacheDir = (env: Env = process.env) => join(env.XDG_CACHE_HOME || join(home(env), ".cache"), "mon");
export const policyPath = (env: Env = process.env) => join(configDir(env), "policy.json");

/** One spelling per package, so that a private name or an exception cannot be missed by its case or its dashes. */
export function normalizeName(ecosystem: EcosystemName, name: string): string {
  const lower = name.toLowerCase();
  if (ecosystem === "PyPI") return lower.replace(/[-_.]+/g, "-");
  return ecosystem === "crates.io" ? lower.replaceAll("_", "-") : lower;
}

export const sameVersion = (ecosystem: EcosystemName, a: string, b: string) =>
  a === b || (ecosystem === "PyPI" && canonicalVersion(a) !== null && canonicalVersion(a) === canonicalVersion(b));

/** Local date as YYYY-MM-DD. */
export function today(d = new Date()): string {
  const two = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
}

function validDate(s: string): boolean {
  const d = new Date(`${s}T00:00:00Z`);
  return /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(d.getTime()) && d.toISOString().startsWith(s);
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Validates a parsed policy: an unknown key, a wrong type or a vague exception throws PolicyError. */
export function parsePolicy(raw: unknown): Policy {
  const fail = (where: string, what: string): never => {
    throw new PolicyError(`${where}: ${what}`);
  };
  const object = (v: unknown, where: string, allowed: string[]) => {
    if (!isObject(v)) return fail(where, "object expected");
    for (const k of Object.keys(v)) if (!allowed.includes(k)) fail(`${where}.${k}`, `unknown key (expected: ${allowed.join(", ")})`);
    return v;
  };
  const array = (v: unknown, where: string) => (v === undefined ? [] : Array.isArray(v) ? (v as unknown[]) : fail(where, "list expected"));
  const text = (v: unknown, where: string) => (typeof v === "string" && v.trim() === v && v !== "" ? v : fail(where, "non-blank text expected"));
  const integer = (v: unknown, where: string, min: number, max: number) =>
    Number.isInteger(v) && (v as number) >= min && (v as number) <= max ? (v as number) : fail(where, `integer from ${min} to ${max} expected`);
  const ecosystem = (v: unknown, where: string) =>
    ECOSYSTEMS.find((e) => e === v) ?? fail(where, `unknown ecosystem ${JSON.stringify(v)} (expected: ${ECOSYSTEMS.join(", ")})`);

  const top = object(raw, "policy", Object.keys(DEFAULT_POLICY));
  const policy: Policy = {
    ...DEFAULT_POLICY,
    guard: { ...DEFAULT_GUARD_POLICY, rules: { ...DEFAULT_GUARD_POLICY.rules }, protectedBranches: [...DEFAULT_GUARD_POLICY.protectedBranches], allow: [] },
  };
  if (top.minReleaseAgeDays !== undefined) policy.minReleaseAgeDays = integer(top.minReleaseAgeDays, "policy.minReleaseAgeDays", 1, 3650);
  if (top.minReleaseAgeDaysFor !== undefined) {
    const where = "policy.minReleaseAgeDaysFor";
    const lists = object(top.minReleaseAgeDaysFor, where, [...ECOSYSTEMS]);
    policy.minReleaseAgeDaysFor = Object.fromEntries(
      Object.entries(lists).map(([eco, list]) => {
        if (!isObject(list)) return fail(`${where}.${eco}`, 'object expected, such as {"@openai/codex": 1}');
        const seen = new Map<string, string>();
        for (const [name, days] of Object.entries(list)) {
          // Without a scope, anyone may publish a new name that starts the same.
          const scoped = eco === "npm" && name.startsWith("@") && name.endsWith("*");
          const pattern = eco === "npm" ? NPM_NAME : eco === "PyPI" ? PYPI_NAME : CRATE_NAME;
          if (!pattern.test(scoped ? name.slice(0, -1) + "x" : name) || (eco === "npm" && (name === "-" || name.length > 214))) {
            fail(`${where}.${eco}`, `${JSON.stringify(name)}: exact package name${eco === "npm" ? " or @scope/prefix*" : ""} expected`);
          }
          const key = normalizeName(eco as EcosystemName, name);
          if (seen.has(key)) fail(`${where}.${eco}`, `${name}: duplicate rule for ${seen.get(key)}`);
          seen.set(key, name);
          integer(days, `${where}.${eco}[${JSON.stringify(name)}]`, 1, 3650);
        }
        return [eco, list];
      }),
    );
  }
  if (top.port !== undefined) policy.port = integer(top.port, "policy.port", 1024, 65535);
  if (top.osvMaxStaleHours !== undefined) policy.osvMaxStaleHours = integer(top.osvMaxStaleHours, "policy.osvMaxStaleHours", 1, 168);
  if (top.blockNewInstallScripts !== undefined) {
    if (typeof top.blockNewInstallScripts !== "boolean") fail("policy.blockNewInstallScripts", "true or false expected");
    policy.blockNewInstallScripts = top.blockNewInstallScripts as boolean;
  }

  policy.exceptions = array(top.exceptions, "policy.exceptions").map((entry, i) => {
    const where = `policy.exceptions[${i}]`;
    const e = object(entry, where, ["ecosystem", "name", "version", "reason", "until", "malware", "installScript"]);
    const exact = (v: unknown, w: string) => (/[*^<>|\s]/.test(text(v, w)) ? fail(w, "exact value expected, no range or wildcard") : (v as string));
    const until = text(e.until, `${where}.until`);
    if (!validDate(until)) fail(`${where}.until`, "date expected as YYYY-MM-DD");
    if (e.malware !== undefined && typeof e.malware !== "boolean") fail(`${where}.malware`, "true or false expected");
    if (e.installScript !== undefined && typeof e.installScript !== "boolean") fail(`${where}.installScript`, "true or false expected");
    return {
      ecosystem: ecosystem(e.ecosystem, `${where}.ecosystem`),
      name: exact(e.name, `${where}.name`),
      version: exact(e.version, `${where}.version`),
      reason: text(e.reason, `${where}.reason`),
      until,
      malware: e.malware === true,
      installScript: e.installScript === true,
    };
  });

  policy.private = array(top.private, "policy.private").map((entry, i) => {
    const where = `policy.private[${i}]`;
    const e = object(entry, where, ["ecosystem", "name", "upstream", "authorizationFile", "minReleaseAgeDays"]);
    const rule: PrivateRule = { ecosystem: ecosystem(e.ecosystem, `${where}.ecosystem`), name: text(e.name, `${where}.name`) };
    if (!/^[^*\s]+\*?$/.test(rule.name)) fail(`${where}.name`, "exact name, or prefix ending with * expected");
    if (rule.name === "@*") fail(`${where}.name`, "every scope would be private");
    if (e.upstream !== undefined) {
      if (rule.ecosystem === "crates.io") fail(`${where}.upstream`, "not supported for crates.io (declare a cargo registry instead)");
      const url = URL.parse(text(e.upstream, `${where}.upstream`)) ?? fail(`${where}.upstream`, "URL expected");
      const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname);
      if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) fail(`${where}.upstream`, "https URL expected");
      if (url.username || url.password || url.search || url.hash) fail(`${where}.upstream`, "no credentials, query or fragment in the URL (use authorizationFile)");
      rule.upstream = url.href.replace(/\/+$/, "");
    }
    if (e.authorizationFile !== undefined) {
      if (!rule.upstream) fail(`${where}.authorizationFile`, "only with an upstream");
      rule.authorizationFile = text(e.authorizationFile, `${where}.authorizationFile`);
      if (!isAbsolute(rule.authorizationFile)) fail(`${where}.authorizationFile`, "absolute path expected");
    }
    if (e.minReleaseAgeDays !== undefined) {
      if (!rule.upstream) fail(`${where}.minReleaseAgeDays`, "only with an upstream");
      rule.minReleaseAgeDays = integer(e.minReleaseAgeDays, `${where}.minReleaseAgeDays`, 0, 3650);
    }
    return rule;
  });

  if (top.guard !== undefined) {
    const g = object(top.guard, "policy.guard", ["mode", "rules", "protectedBranches", "allow", "maxInputBytes"]);
    if (g.mode !== undefined) {
      if (g.mode !== "observe" && g.mode !== "enforce") fail("policy.guard.mode", `"observe" or "enforce" expected`);
      policy.guard.mode = g.mode as GuardMode;
    }
    if (g.rules !== undefined) {
      const r = object(g.rules, "policy.guard.rules", [...GUARD_RULES]);
      for (const [k, v] of Object.entries(r)) {
        if (typeof v !== "boolean") fail(`policy.guard.rules.${k}`, "true or false expected");
        policy.guard.rules[k as GuardRule] = v as boolean;
      }
    }
    if (g.protectedBranches !== undefined) {
      policy.guard.protectedBranches = array(g.protectedBranches, "policy.guard.protectedBranches").map((b, i) => {
        const name = text(b, `policy.guard.protectedBranches[${i}]`);
        if (!/^[^*\s]+\/?\*?$/.test(name)) fail(`policy.guard.protectedBranches[${i}]`, "branch name or prefix ending with /* expected");
        return name;
      });
    }
    if (g.allow !== undefined) {
      policy.guard.allow = array(g.allow, "policy.guard.allow").map((entry, i) => {
        const where = `policy.guard.allow[${i}]`;
        const e = object(entry, where, ["command", "repo", "reason"]);
        const item: GuardAllow = { command: text(e.command, `${where}.command`), reason: text(e.reason, `${where}.reason`) };
        if (e.repo !== undefined) {
          item.repo = text(e.repo, `${where}.repo`);
          if (!isAbsolute(item.repo)) fail(`${where}.repo`, "absolute path expected");
        }
        return item;
      });
    }
    if (g.maxInputBytes !== undefined) {
      policy.guard.maxInputBytes = integer(g.maxInputBytes, "policy.guard.maxInputBytes", 4096, 4 * 1024 * 1024);
    }
  }
  return policy;
}

/** Text of the policy file, null when there is none. */
function readPolicy(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw new PolicyError(`${path}: ${(error as Error).message}`);
  }
}

function policyOf(content: string | null, path: string): Policy {
  if (content === null) return DEFAULT_POLICY;
  try {
    return parsePolicy(JSON.parse(content));
  } catch (error) {
    throw new PolicyError(`${path}: ${(error as Error).message}`);
  }
}

/** The policy at `path`, the defaults when there is no file. Unreadable or invalid: PolicyError. */
export const loadPolicy = (path = policyPath()): Policy => policyOf(readPolicy(path), path);

/** Reads the policy again when its file changes, so an exception applies without a restart. */
export function policyReader(path = policyPath()): () => { policy: Policy; revision: string } {
  let last: { policy: Policy; revision: string } | undefined;
  return () => {
    // By content: two edits of the same size may share a date, and the second one would be missed.
    // The day is part of the revision: an exception stops applying at midnight, cache or not.
    const content = readPolicy(path), revision = `${content === null ? "none" : Bun.hash(content)}:${today()}`;
    if (last?.revision !== revision) last = { policy: policyOf(content, path), revision };
    return last;
  };
}

/** The private rule a name falls under: the first one listed that matches. */
export function privateRule(policy: Policy, ecosystem: EcosystemName, name: string): PrivateRule | undefined {
  const wanted = normalizeName(ecosystem, name);
  return policy.private.find((r) => {
    if (r.ecosystem !== ecosystem) return false;
    if (!r.name.endsWith("*")) return normalizeName(ecosystem, r.name) === wanted;
    return wanted.startsWith(normalizeName(ecosystem, r.name.slice(0, -1)));
  });
}

/** Days a version of this public package must have been out: its own line in the policy (exact name, then longest prefix), else the general one. */
export function releaseAgeDays(policy: Policy, ecosystem: EcosystemName, name: string): number {
  const wanted = normalizeName(ecosystem, name);
  const lines = Object.entries(policy.minReleaseAgeDaysFor[ecosystem] ?? {}).map(([n, days]) => ({ name: normalizeName(ecosystem, n), days }));
  const exact = lines.find((l) => l.name === wanted);
  const prefix = lines.filter((l) => l.name.endsWith("*") && wanted.startsWith(l.name.slice(0, -1))).sort((a, b) => b.name.length - a.name.length)[0];
  return (exact ?? prefix)?.days ?? policy.minReleaseAgeDays;
}

export function activeException(policy: Policy, ecosystem: EcosystemName, name: string, version: string, day = today()): Exception | undefined {
  return policy.exceptions.find(
    (e) =>
      e.ecosystem === ecosystem &&
      e.until >= day &&
      normalizeName(ecosystem, e.name) === normalizeName(ecosystem, name) &&
      sameVersion(ecosystem, e.version, version),
  );
}

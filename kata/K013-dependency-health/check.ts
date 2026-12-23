// K013 dependency-health. Rules applied offline to the facts ido collected over the network: niwa opens
// no connection. The facts cover repositories that are not cloned here, hence the machine scope; the
// repositories read are returned as `covered`, so that niwa diff never takes a repository missing from
// the facts for a fixed one.
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, finding, main, readOwn, stateHome } from "../../src/kit";
import { clean } from "../../src/redact";
import { type Finding, SEVERITIES, type Severity, plural } from "../../src/run";
import { type Advisory, type Facts, type Lockfile, type Package, type RepoFacts, parseFacts, splitKey } from "./facts";
import { compareVersions, isStable, lowestFix, parseVersion } from "./versions";

export interface Params {
  factsFile: string;
  maxAgeHours: number;
  minReleaseAgeDays: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

/** 1,300 packages weigh 1 to 2 MB. */
const MAX_FACTS_BYTES = 32 * 1024 * 1024;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** A clock set back a little by NTP between the two tools is not a date in the future. */
const CLOCK_SKEW = 60_000;
/** Names or ids listed in one message. */
const LISTED = 10;

const day = (ms: number) => new Date(ms).toISOString().split("T")[0];
const listed = (all: string[], max = LISTED) => `${all.slice(0, max).join(", ")}${all.length > max ? ` and ${all.length - max} more` : ""}`;
const rank = (s: Severity | undefined) => SEVERITIES.indexOf(s ?? "medium");
/** An advisory without a severity counts as medium. */
const bySeverity = (a: Advisory, b: Advisory) => rank(a.severity ?? undefined) - rank(b.severity ?? undefined) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

const vulnerabilities = (p: Package) => p.advisories.filter((a) => !a.malware).sort(bySeverity);

/** What to do about the vulnerabilities, the version first: the ids come last, a long list may be cut. */
function vulnerable(what: string, ecosystem: string, version: string, direct: boolean, vulns: Advisory[]): string {
  const fix = lowestFix(version, vulns.map((a) => a.fixed), ecosystem);
  const how = (v: string) => (direct ? `update to ${v}` : `raise to ${v}, through the dependency that brings it or an override`);
  const ids = `${vulns.length === 1 ? "1 advisory" : `${vulns.length} advisories`}: ${listed(vulns.map((a) => a.id))}`;
  if (fix) return `${what}: ${how(fix)} (lowest version known to fix ${vulns.length === 1 ? "it" : "them all"}). ${ids}.`;
  const fixable = vulns.filter((a) => lowestFix(version, [a.fixed], ecosystem));
  const some = fixable.length > 0 ? lowestFix(version, fixable.map((a) => a.fixed), ecosystem) : undefined;
  if (!some) return `${what}: no fixed version known, replace it or check that the vulnerable part is not used. ${ids}.`;
  return `${what}: no version known to fix them all, none for ${listed(vulns.filter((a) => !fixable.includes(a)).map((a) => a.id))}; ${how(some)} for the others. ${ids}.`;
}

/** The newest stable version of the highest newer major, among those old enough to be installed. */
function newerMajor(ecosystem: string, version: string, p: Package, oldEnough: (at: number) => boolean) {
  const now = parseVersion(version, ecosystem);
  if (!now) return undefined;
  return p.newer
    .flatMap((n) => {
      const v = parseVersion(n.version, ecosystem);
      return v && isStable(v) && v.numbers[0]! > now.numbers[0]! && oldEnough(n.publishedAt) ? [{ ...n, v }] : [];
    })
    .sort((a, b) => compareVersions(b.v, a.v))[0];
}

const TAKEOVER_DORMANT_DAYS = 365;
/**
 * A suspicious change is news for that long after its publication. The slowest of the 40 incidents studied took 122 days to be
 * found; past that it has an advisory (DEP-MALWARE), and the handovers of years ago would bury the rest.
 */
const CHANGE_NEWS_DAYS = 180;

/** Format a fractional or integer age in days concisely. */
const ageText = (days: number) => (days < 1 ? "<1 day old" : `${plural(Math.floor(days), "day")} old`);

function lockfileFindings(identity: string, lock: Lockfile, facts: Facts, minAgeDays: number): Finding[] {
  const path = `${identity}/${lock.path}`;
  const out: Finding[] = [];
  const undated: string[] = [];
  const deprecated: string[] = [];
  const oldEnough = (at: number) => facts.generatedAt - at >= minAgeDays * DAY;
  for (const key of lock.packages) {
    const p = facts.packages.get(key);
    if (!p) continue; // a hole of the facts: reported as such by check
    const { ecosystem, name, version } = splitKey(key);
    const direct = lock.direct.has(key);
    const add = (rule: string, severity: Severity, message: string) => out.push(finding(rule, severity, message, path, key));
    const pkg = `${name} ${version}`;
    const what = `${pkg}${direct ? " (direct)" : lock.direct.size > 0 ? " (transitive)" : ""}`;

    const malware = p.advisories.filter((a) => a.malware);
    if (malware.length > 0) {
      add("DEP-MALWARE", "critical", `${what} is known malware (${listed(malware.map((a) => a.id))}): remove it and do not install this lockfile; on every machine or CI that did, revoke the secrets it could read.`);
    }
    const vulns = vulnerabilities(p);
    if (vulns.length > 0) add("DEP-VULN", vulns[0]!.severity ?? "medium", vulnerable(what, ecosystem, version, direct, vulns));
    if (p.withdrawn) add("DEP-WITHDRAWN", "high", `${what} was withdrawn from its registry (yanked or unpublished): find out why, then move to a version still published.`);

    const c = p.changes;
    const recent = p.publishedAt === null || facts.generatedAt - p.publishedAt <= CHANGE_NEWS_DAYS * DAY;
    if (c && c.since !== null && recent) {
      if (c.installHooks.length > 0) {
        add("DEP-NEW-HOOK", "high", `${what} adds ${listed(c.installHooks)} (absent from prior versions before ${c.since}): inspect the published package and compare it with the source tag before installing; stay on ${c.since} if unexpected.`);
      }
      if (c.provenanceLost) {
        add("DEP-PROVENANCE-LOST", "medium", `${what} lost build provenance or trusted-publisher metadata present before ${c.since}: verify whether CI publishing changed intentionally or a token was leaked; compare the archive against the source tag.`);
      }
      const riskyDeps = c.newDependencies.filter((d) => d.direct || (!d.related && d.ageDays !== null && d.ageDays < minAgeDays));
      if (riskyDeps.length > 0) {
        const labels = riskyDeps.map((d) => (d.direct ? `${d.name} (git/URL)` : `${d.name} (${ageText(d.ageDays!)}, unrelated)`));
        const one = riskyDeps.length === 1;
        add("DEP-FRESH-DEPENDENCY", "high", `${what} added ${one ? "a risky new dependency" : `${riskyDeps.length} risky new dependencies`} since ${c.since}: ${listed(labels)}. Check who owns ${one ? "it" : "them"} and whether the source repo added ${one ? "it" : "them"}; stay on ${c.since} if unexpected.`);
      }
      if (c.dormantDays >= TAKEOVER_DORMANT_DAYS && c.newPublisher === true) {
        add("DEP-TAKEOVER", "low", `${what} was published ${plural(Math.floor(c.dormantDays), "day")} after ${c.since} by a publisher never seen before on this package: check the source repo for a legitimate handoff and review the diff before updating.`);
      }
    }

    if (p.publishedAt !== null) {
      if (!oldEnough(p.publishedAt)) {
        add("DEP-FRESH", "medium", `${what} was published on ${day(p.publishedAt)}, less than ${plural(minAgeDays, "day")} before the check: go back to the previous version, or wait before installing it.`);
      }
    } else if (!p.private && !p.unsupported.includes("publishedAt")) undated.push(pkg);

    if (p.deprecated !== null) {
      if (direct) add("DEP-DEPRECATED", "low", `${what} is deprecated: replace it.${p.deprecated ? ` Its registry says: "${p.deprecated}"` : ""}`);
      else deprecated.push(pkg);
    }
    const major = direct ? newerMajor(ecosystem, version, p, oldEnough) : undefined;
    if (major) add("DEP-MAJOR", "low", `${what}: a newer major is available, ${major.version} (published on ${day(major.publishedAt)}).`);
  }
  if (undated.length > 0) {
    out.push(finding("DEP-FRESH", "low", `${plural(undated.length, "package")} without a known publication date, so not known to be old enough: ${listed(undated)}.`, path, "unknown-date"));
  }
  if (deprecated.length > 0) {
    const kind = lock.direct.size > 0 ? "deprecated transitive package" : "deprecated package";
    out.push(finding("DEP-DEPRECATED", "low", `${plural(deprecated.length, kind)}, to replace through the dependencies that bring them: ${listed(deprecated)}.`, path, "grouped"));
  }
  if (lock.unchecked === null) {
    out.push(finding("DEP-UNCHECKED", "low", "Unchecked dependencies (git, tarball URL, local file) were not told by this facts file: run a newer ido to see them.", path, "unchecked"));
  } else if (lock.unchecked.length > 0) {
    const label = lock.unchecked.length === 1 ? "1 unchecked dependency" : `${lock.unchecked.length} unchecked dependencies`;
    out.push(finding("DEP-UNCHECKED", "low", `${label} (no source can check them): ${listed(lock.unchecked)}.`, path, "unchecked"));
  }
  return out;
}

/**
 * What to do first: by severity, malware before the rest, what has a fix before what has none, then the
 * same package together (one fix, many lockfiles).
 */
const RULES = [
  "DEP-MALWARE",
  "DEP-NEW-HOOK",
  "DEP-FRESH-DEPENDENCY",
  "DEP-WITHDRAWN",
  "DEP-VULN",
  "DEP-PROVENANCE-LOST",
  "DEP-FRESH",
  "DEP-TAKEOVER",
  "DEP-DEPRECATED",
  "DEP-MAJOR",
  "DEP-UNCHECKED",
];
const order = (stuck: (f: Finding) => boolean) => (a: Finding, b: Finding) =>
  rank(a.severity) - rank(b.severity) ||
  RULES.indexOf(a.rule) - RULES.indexOf(b.rule) ||
  Number(stuck(a)) - Number(stuck(b)) ||
  (a.id! < b.id! ? -1 : a.id! > b.id! ? 1 : a.path! < b.path! ? -1 : a.path! > b.path! ? 1 : 0);

export function check(home: string, params: Params = DEFAULTS, env: Env = process.env, now = Date.now()): Outcome {
  const configured = params.factsFile !== "";
  const file = configured ? params.factsFile.replace(/^~(?=[\\/])/, () => home) : join(stateHome(env, home), "ido", "facts.json");
  if (!isAbsolute(file)) throw new Error(`factsFile: absolute path or path starting with ~/ expected: ${file}`);
  const refuse = (why: string): never => {
    throw new Error(`facts file ${file}: ${why}`);
  };

  let facts: Facts;
  try {
    // A byte order mark is not part of the text, as in readJson.
    facts = parseFacts(JSON.parse(readOwn(file, MAX_FACTS_BYTES).replace(/^\uFEFF/, "")));
  } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") {
      if (!configured) return { skip: `no facts file (${file}): run ido, the separate tool that queries the registries and advisories, or set kata.K013.factsFile` };
      return refuse("missing (it is the factsFile of the config): run ido");
    }
    return refuse(error instanceof SyntaxError ? "invalid JSON" : (error as Error).message);
  }
  if (facts.generatedAt > now + CLOCK_SKEW) refuse(`dated in the future (${new Date(facts.generatedAt).toISOString()}): check the clock, then run ido again`);
  const age = now - facts.generatedAt;
  if (age > params.maxAgeHours * HOUR) refuse(`too old (${plural(Math.floor(age / HOUR), "hour")}, at most ${params.maxAgeHours}): run ido again`);

  // The lists of editor extensions and GitHub settings are the business of K014 and K019: their failure says nothing about a package.
  const errors = facts.errors.filter((e) => e.scope !== "editor-extensions" && e.scope !== "github-settings");
  const complete = facts.complete || (facts.errors.length > 0 && errors.length === 0);
  // `ido collect --editors` alone reads no repository: that is not a clean bill of health.
  if (complete && facts.repos.length === 0 && errors.length === 0) return { skip: `no repository in the facts file (${file}): run ido collect with --path or --github` };

  // Keyed like the id of a finding, cleaned.
  const noFix = new Set(
    [...facts.packages]
      .filter(([key, p]) => {
        const { ecosystem, version } = splitKey(key);
        return !lowestFix(version, vulnerabilities(p).map((a) => a.fixed), ecosystem);
      })
      .map(([key]) => clean(key, 200)),
  );
  const findings = facts.repos.flatMap((r) => r.lockfiles.flatMap((l) => lockfileFindings(r.identity, l, facts, params.minReleaseAgeDays))).sort(order((f) => noFix.has(f.id!)));
  // A private default registry hides every public package from ido: most of the answers are then missing, and that is not health.
  const hidden = [...facts.packages.values()].filter((p) => p.private).length;
  if (hidden >= 10 && hidden * 2 > facts.packages.size) {
    findings.unshift(finding("DEP-UNCHECKED", "high", `${hidden} of ${facts.packages.size} packages were not looked up: ido takes the default registry of this machine (~/.npmrc, pip.conf, uv.toml, cargo config) for a private one. Their flaws and malware are unknown, not absent. If this registry only mirrors the public one, point ido at the public one.`, undefined, "private-registry"));
  }
  // Amendment 1 & 2: a repo is covered only when complete itself, without holes or errors affecting it.
  const erroredRepos = new Set<string>();
  const erroredSources: string[] = [];
  const erroredPackages = new Set<string>();
  const erroredEcosystems = new Set<string>();
  let globalError = false;
  for (const e of errors) {
    if (e.scope === "path") continue; // another folder without usable identity
    if (e.scope.startsWith("repo:")) erroredRepos.add(e.scope.slice(5).toLowerCase());
    else if (e.scope.startsWith("source:")) {
      const prefix = e.scope.slice(7).toLowerCase().replace(/\/+$/, "");
      if (prefix === "") globalError = true;
      else erroredSources.push(`${prefix}/`);
    } else if (e.scope.startsWith("package:")) erroredPackages.add(e.scope.slice(8));
    else if (e.scope.startsWith("registry:")) erroredEcosystems.add(e.scope.slice(9).toLowerCase());
    else globalError = true; // "osv" or any unknown scope: fail closed
  }
  const hasHole = (r: RepoFacts) => r.lockfiles.some((l) => l.packages.some((k) => !facts.packages.has(k)));
  const isRepoComplete = (r: RepoFacts) =>
    r.complete &&
    !globalError &&
    !erroredRepos.has(r.identity.toLowerCase()) &&
    !erroredSources.some((prefix) => r.identity.toLowerCase().startsWith(prefix)) &&
    !hasHole(r) &&
    !r.lockfiles.some((l) => erroredEcosystems.has(l.ecosystem.toLowerCase()) || l.packages.some((k) => erroredPackages.has(k)));
  // An identity changed by the masking could be taken for another one: never told as read.
  const covered = facts.repos.filter((r) => isRepoComplete(r) && clean(r.identity, 300) === r.identity).map((r) => r.identity);
  // A file saying it is complete while listing an error, a hole or an incomplete repo is not.
  const holes = new Set(facts.repos.flatMap((r) => r.lockfiles.flatMap((l) => l.packages.filter((k) => !facts.packages.has(k)))));
  const incompleteRepos = facts.repos.filter((r) => !r.complete);
  if (complete && errors.length === 0 && holes.size === 0 && incompleteRepos.length === 0) return { findings, covered };
  const why = [
    ...(errors.length > 0 ? [`${plural(errors.length, "error")}: ${listed(errors.map((e) => e.text), 3)}`] : []),
    ...(holes.size > 0 ? [`${plural(holes.size, "package")} without facts`] : []),
    ...(incompleteRepos.length > 0 ? [`${incompleteRepos.length} incomplete ${incompleteRepos.length === 1 ? "repository" : "repositories"}`] : []),
  ];
  return { findings, covered, error: `facts file ${file}: incomplete${why.length > 0 ? ` (${why.join("; ")})` : ""}; the findings shown are real, others may be missing: run ido again` };
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

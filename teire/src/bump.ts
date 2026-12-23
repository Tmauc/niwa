// Upgrades vulnerable packages without a language model: niwa's K013 findings and ido's facts say what to fix, the
// repository's own package manager resolves it in the pr-check sandbox, then the lockfile, a new scan and the
// repository's checks must all agree before a local commit. Never pushes.
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import { commitIdentity, loadConfig, loadOptionalConfig, resolveTool } from "./config";
import { setKey } from "./edit";
import { branchOf, compareLockfiles, declaredParentsOf, dict, LOCKFILES, parentsOf, parseLockfile, sameProject, versionsOf, type LockfileChange, type LockGraph, type PackageManager } from "./lockfile";
import { createSandbox, githubAuthEnv, planCommands, type PrStep, type Sandbox } from "./pr";
import { execute, redact, reducedEnv, safeGitEnv, safeGitOptions, type Env, type Execution } from "./process";
import { REGISTRY_HOSTS, type ProxyOptions } from "./proxy";
import { ownerRepo, stateDir } from "./ship";

export type Severity = "critical" | "high" | "medium" | "low";
export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
const rank = (s: Severity | undefined) => SEVERITIES.indexOf(s ?? "medium");

export type DecisionReason =
  | "major-needed" | "too-fresh" | "unknown-age" | "no-fix-known" | "unsupported-pm" | "unsupported-rule"
  | "hostile-config" | "unparseable-version" | "pinned-by-repo" | "not-resolved"
  | "transitive-package" | "peer-conflict";

export interface MajorSummary {
  package: string;
  from: string;
  to: string;
  /** Declared packages of the same project moved alongside it to satisfy peer ranges. */
  companions?: string[];
}

export interface BumpDecision {
  key: string; severity: Severity; lockfile: string; package: string; current: string;
  target: string | null; reason: DecisionReason; detail: string;
}
export interface BumpAction {
  key: string; severity: Severity; lockfile: string; package: string; current: string; target: string;
  /** The vulnerable copy removed by upgrading this parent. */
  parentFix?: { package: string; current: string };
  /** in-range: lockfile only. direct: a declared range was raised. override: a pin stays in the repository. */
  strategy: "in-range" | "direct" | "override";
  detail: string;
}
export interface BumpReceipt {
  version: 2;
  repo: string;
  base: string;
  /** Set on pass only: the commit, its branch, and the folder to push it from. */
  commit: string | null; branch: string | null; worktree: string | null;
  checkedAt: string;
  durationMs: number;
  /** no-check: nothing shows that the upgraded repository still works, so nothing is committed. */
  verdict: "pass" | "fail" | "no-check" | "blocked" | "nothing-fixable";
  /** Known vulnerabilities are left after the commit. */
  partial: boolean;
  minAgeDays: number;
  applied: BumpAction[];
  decisions: BumpDecision[];
  /** Vulnerabilities the candidate still has, whether they were targeted or not. */
  remaining: string[];
  warnings: string[];
  changedFiles: string[];
  lockfileChanges: LockfileChange[];
  baseSteps: PrStep[]; candidateSteps: PrStep[];
  preExistingFailures: string[];
  /** The Bun that wrote bun.lock: it may differ from the one the repository pins. */
  bun?: string;
  /** Set only on a passing --major bump: the requested major upgrade and any declared peer companions. */
  major?: MajorSummary;
  reasons: string[];
}
export interface BumpOptions {
  origin?: string; repo?: string; keysFile?: string; minSeverity?: Severity; commands?: string[];
  out: string; timeoutMs: number; minAgeDays?: number; branch?: string; major?: string;
}
/** For the tests' fake registry: never reachable from the command line, the environment or a repository. */
export interface BumpInternal { npmRegistry?: string; proxyOptions?: ProxyOptions; now?: number; fetchFn?: typeof fetch }

const DAY_MS = 86_400_000;
const MIN_AGE_DAYS = 7;
const NAME = /^(?:@[\w.~-]+\/)?[\w.~-]+$/;
export const isSafePackageName = (name: string) =>
  NAME.test(name) && !name.split("/").some(seg => seg === "." || seg === ".." || seg === "");
const VERSION = /^\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$/;
/** A check named test: required before and after for a major upgrade. */
export const isTestCommand = (command: string) => /\btests?\b|pytest/i.test(command);

/** Lowest version that fixes every advisory, by the rule of niwa's K013: each one in its own branch, or past its last fix. */
export function lowestFix(current: string, fixes: string[][]): string | undefined {
  const { order } = Bun.semver;
  const lists = fixes.map(list => list.filter(v => VERSION.test(v)));
  if (!VERSION.test(current) || !lists.length || lists.some(list => !list.some(v => order(v, current) > 0))) return undefined;
  return lists.flat().filter(v => order(v, current) > 0).sort(order)
    .find(v => lists.every(list => list.includes(v) || list.every(f => order(f, v) <= 0)));
}

/** True when `version` fixes every advisory list, by the same rule as `lowestFix`. */
function fixesAll(version: string, fixes: string[][]): boolean {
  const { order } = Bun.semver;
  if (!VERSION.test(version) || !fixes.length) return false;
  return fixes.every(list => {
    const valid = list.filter(v => VERSION.test(v));
    return valid.length > 0 && (valid.includes(version) || valid.every(f => order(f, version) <= 0));
  });
}

/** Content of a file of the repository, null when absent. A link could show or overwrite a file of this machine. */
function readOwn(tree: string, file: string): string | null {
  const path = join(tree, file), stat = lstatSync(path, { throwIfNoEntry: false });
  if (relative(tree, path).startsWith("..")) throw new Error(`${file} is outside the repository`);
  if (!stat) return null;
  if (!stat.isFile() || realpathSync(path) !== join(realpathSync(tree), file)) throw new Error(`${file} is a link, or is behind one`);
  return readFileSync(path, "utf8");
}

export interface Policy { blocked?: string; warnings: string[]; minAgeDays: number }

/** Refuses the settings that run code or change the registry, and reads the minimum release age. */
export function inspectRepoPolicy(tree: string, dirs: string[], hosts: string[] = REGISTRY_HOSTS): Policy {
  const policy: Policy = { warnings: [], minAgeDays: MIN_AGE_DAYS };
  const refuse = (why: string): never => { throw new Error(why); };
  const registry = (url: unknown, file: string) => {
    let host = "";
    try { host = new URL(String(url)).hostname; } catch { /* Refused below. */ }
    if (!hosts.includes(host)) refuse(`non-public registry in ${file}`);
  };
  const age = (days: number, file: string) => {
    if (days < MIN_AGE_DAYS) policy.warnings.push(`${file} accepts versions younger than ${MIN_AGE_DAYS} days; bump does not`);
    if (days > policy.minAgeDays) policy.minAgeDays = days;
  };
  const forbid = (settings: Record<string, unknown>, names: string[], file: string) => {
    for (const name of names) if (settings[name] !== undefined) refuse(`${name} in ${file} can run code`);
  };
  try {
    for (const dir of new Set([".", ...dirs])) {
      for (const name of [".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.cjs", "pnpmfile.mjs"]) {
        if (lstatSync(join(tree, dir, name), { throwIfNoEntry: false })) refuse(`${name} runs code during the resolution`);
      }
      const npmrc = join(dir, ".npmrc");
      for (const line of (readOwn(tree, npmrc) ?? "").split(/\r?\n/).map(l => l.trim())) {
        if (!line || /^[#;]/.test(line)) continue;
        if (/_auth|password|\$\{/i.test(line)) refuse(`auth credentials or a variable in ${npmrc}`);
        const [, key = "", value = ""] = /^([^=\s]+)\s*=\s*["']?(.*?)["']?$/.exec(line) ?? [];
        if (/(?:^|:)registry$/i.test(key)) registry(value, npmrc);
        forbid({ [key.toLowerCase()]: value }, ["script-shell", "node-options", "pnpmfile", "global-pnpmfile"], npmrc);
        if (key === "min-release-age") age(Number(value), npmrc);
        if (key === "minimum-release-age") age(Number(value) / 1440, npmrc);
      }
      const workspace = join(dir, "pnpm-workspace.yaml"), pnpm = dict(Bun.YAML.parse(readOwn(tree, workspace) ?? "{}"));
      forbid(pnpm, ["pnpmfile", "globalPnpmfile", "configDependencies", "scriptShell", "nodeOptions"], workspace);
      for (const url of [pnpm.registry ?? [], ...Object.values(dict(pnpm.registries))].flat()) registry(url, workspace);
      if (typeof pnpm.minimumReleaseAge === "number") age(pnpm.minimumReleaseAge / 1440, workspace);

      const bunfig = join(dir, "bunfig.toml"), bun = dict(Bun.TOML.parse(readOwn(tree, bunfig) ?? "")), install = dict(bun.install);
      forbid(bun, ["preload"], bunfig);
      for (const value of [install.registry ?? [], ...Object.values(dict(install.scopes))].flat()) registry(dict(value).url ?? value, bunfig);
      if (typeof install.minimumReleaseAge === "number") age(install.minimumReleaseAge / 86_400, bunfig);
    }
  } catch (error) {
    policy.blocked = `hostile configuration: ${(error as Error).message}`;
  }
  return policy;
}

interface Facts {
  repos: { identity: string; complete: boolean; lockfiles: { path: string; packages: string[] }[] }[];
  packages: Record<string, { publishedAt: string | null; advisories: { id: string; malware: boolean; fixed: string[] }[] }>;
}
interface Finding { rule: string; severity?: Severity; path?: string; id?: string; key: string }
interface Scan { facts: Facts; repo: Facts["repos"][0]; findings: Finding[] }

/** ido then niwa on one checkout, with their own state: neither the owner's config nor an older facts file is read. */
async function scan(tree: string, root: string, baseEnv: Env, minAgeDays: number, tools: { niwa: string; ido: string }): Promise<Scan> {
  mkdirSync(root, { mode: 0o700 });
  const factsFile = join(root, "facts.json"), config = join(root, "niwa.json");
  writeFileSync(config, JSON.stringify({ kata: { K013: { factsFile, maxAgeHours: 24, minReleaseAgeDays: Math.ceil(minAgeDays) } } }));
  const env: Env = { ...reducedEnv(baseEnv), XDG_STATE_HOME: root, XDG_CACHE_HOME: join(dirname(root), "scan-cache"), XDG_CONFIG_HOME: root, NIWA_CONFIG: config };
  const run = async (argv: string[], timeoutMs: number, codes: number[]) => {
    const r = await execute(argv, root, env, timeoutMs, 32_000_000);
    if (!codes.includes(r.code ?? -1) || r.timedOut || r.truncated) throw new Error(`${basename(argv[0]!)} ${argv[1]} failed (exit ${r.code}): ${(r.stderr || r.stdout).trim().slice(-400)}`);
    return r.stdout;
  };
  await run([tools.ido, "collect", "--path", tree, "--out", factsFile], 300_000, [0]);
  const facts = JSON.parse(readFileSync(factsFile, "utf8")) as Facts, repo = facts.repos[0];
  if (facts.repos.length !== 1 || !repo?.complete) throw new Error("ido did not read the whole repository");
  const results = JSON.parse(await run([tools.niwa, "check", "K013", "--json"], 120_000, [0, 1])) as { kata: string; error?: string; covered?: string[]; findings: Finding[]; ignored?: Finding[] }[];
  const k013 = results.find(r => r.kata === "K013");
  if (!k013 || k013.error || !k013.covered?.includes(repo.identity)) throw new Error(`niwa K013 did not cover the repository: ${k013?.error ?? "no result"}`);
  return { facts, repo, findings: [...k013.findings, ...(k013.ignored ?? [])] };
}

/** `lockfile|package|advisory` for every known flaw, malware included. */
const flawsOf = ({ facts, repo }: Scan) => new Set(repo.lockfiles.flatMap(l => l.packages.flatMap(id =>
  facts.packages[id]!.advisories.map(a => `${l.path}|${id.slice(0, id.lastIndexOf("|"))}|${a.id}`))));

interface ParentFixInfo {
  package: string; current: string; target: string;
  accepts: (version: string) => boolean;
  candidates: string[];
  allowsParent: (version: string) => boolean;
}
interface Item { finding: Finding; severity: Severity; lockfile: string; name: string; current: string; target: string; companionOf?: string; parentFix?: ParentFixInfo }
interface Packument {
  time: Record<string, string>;
  versions: Record<string, {
    dependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    deprecated?: string;
  }>;
}
type GetPackument = (name: string) => Promise<Packument | null>;

const isDeclared = (declaredMap: Map<string, string[]>, name: string, version: string) =>
  declaredMap.get(name)?.some(range => Bun.semver.satisfies(version, range)) ?? false;

function dependencySpec(name: string, range: string) {
  if (!range.startsWith("npm:")) return { name, range };
  const id = range.slice(4), at = id.indexOf("@", 1);
  return at < 0 ? { name: id, range: "*" } : { name: id.slice(0, at), range: id.slice(at + 1) };
}

function dependencyRanges(meta: Record<string, unknown>, name: string, peers: boolean) {
  const deps = peers ? dict(meta.peerDependencies) : { ...dict(meta.dependencies), ...dict(meta.optionalDependencies) };
  return Object.entries(deps).flatMap(([key, value]) => {
    if (typeof value !== "string") return key === name ? [""] : [];
    const spec = dependencySpec(key, value);
    return spec.name === name ? [spec.range] : [];
  });
}

/** Parent upgrades must also respect the peer contract of each workspace. */
function readDeclared(tree: string, lockfile: string, graph: LockGraph, includePeers = false): Map<string, string[]> {
  const dir = dirname(lockfile), map = new Map<string, string[]>();
  const workspace: Record<string, unknown> = includePeers && basename(lockfile) === "pnpm-lock.yaml"
    ? dict(Bun.YAML.parse(readOwn(tree, join(dir, "pnpm-workspace.yaml")) ?? "{}")) : {};
  for (const file of new Set([".", ...graph.importers].map(p => join(dir, p, "package.json")))) {
    const text = readOwn(tree, file);
    if (!text) continue;
    const pkg = dict(JSON.parse(text));
    const sections = ["dependencies", "devDependencies", "optionalDependencies"];
    if (includePeers) sections.push("peerDependencies");
    for (const section of sections) {
      for (const [name, range] of Object.entries(dict(pkg[section]))) {
        if (typeof range !== "string" || range.startsWith("workspace:")) continue;
        let resolved = range;
        if (includePeers && range.startsWith("catalog:")) {
          const key = range.slice("catalog:".length) || "default";
          const catalog = key === "default" ? workspace.catalog ?? dict(workspace.catalogs).default : dict(workspace.catalogs)[key];
          const value = dict(catalog)[name];
          if (typeof value === "string") resolved = value;
        }
        const spec = includePeers ? dependencySpec(name, resolved) : { name, range };
        map.set(spec.name, [...(map.get(spec.name) ?? []), spec.range]);
      }
    }
  }
  return map;
}

/**
 * Finds declared same-project companions that must move with `primary` to keep peer ranges satisfied.
 * Picks the lowest version matching every required peer range, never beyond what peers need.
 */
async function planPeers(
  primary: Item,
  graph: LockGraph,
  declaredMap: Map<string, string[]>,
  getPackument: GetPackument,
  minAgeDays: number,
  now: number,
): Promise<{ companions: Item[]; error?: { reason: DecisionReason; detail: string } }> {
  const planned = new Map<string, { name: string; current: string; target: string; peers: Record<string, string> }>();
  const primaryDoc = await getPackument(primary.name);
  const primaryTargetPeers = dict(primaryDoc?.versions[primary.target]?.peerDependencies) as Record<string, string>;
  const primaryBasePeers = graph.packages.get(`${primary.name}@${primary.current}`)?.peers ?? {};
  planned.set(primary.name, { name: primary.name, current: primary.current, target: primary.target, peers: primaryTargetPeers });
  const basePeersOf = (name: string, version: string) => name === primary.name && version === primary.current
    ? primaryBasePeers : graph.packages.get(`${name}@${version}`)?.peers ?? {};

  const maxSteps = declaredMap.size + 2;
  for (let step = 0; step < maxSteps; step++) {
    const queued = new Map<string, { current: string; constraints: { from: string; range: string }[] }>();
    const conflicts: string[] = [];
    const queue = (name: string, current: string, from: string, range: string) => {
      const entry = queued.get(name) ?? { current, constraints: [] };
      entry.constraints.push({ from, range });
      queued.set(name, entry);
    };

    for (const moved of planned.values()) {
      // Direction 1: another installed package requires `moved.name` in a range that `moved.target` breaks.
      for (const pkg of graph.packages.values()) {
        if (pkg.name === moved.name || planned.has(pkg.name)) continue;
        const range = pkg.peers[moved.name];
        if (typeof range !== "string") continue;
        if (!Bun.semver.satisfies(moved.current, range) || Bun.semver.satisfies(moved.target, range)) continue;
        if (isDeclared(declaredMap, pkg.name, pkg.version) && sameProject(primary.name, pkg.name)) {
          queue(pkg.name, pkg.version, moved.name, `accepts ${moved.name} ${moved.target}`);
        } else {
          const why = !isDeclared(declaredMap, pkg.name, pkg.version) ? "not declared directly" : "different project";
          conflicts.push(`${pkg.name}@${pkg.version} wants ${moved.name} ${range}, target is ${moved.target} (${why})`);
        }
      }
      // Direction 2: `moved@target` requires an installed package in a range that no installed copy satisfies.
      for (const [peerName, range] of Object.entries(moved.peers)) {
        if (typeof range !== "string" || planned.has(peerName)) continue;
        const installed = versionsOf(graph, peerName);
        if (!installed.length || installed.some(v => Bun.semver.satisfies(v, range))) continue;
        const prevRange = basePeersOf(moved.name, moved.current)[peerName];
        if (typeof prevRange === "string" && !installed.some(v => Bun.semver.satisfies(v, prevRange))) continue;
        const matchingDeclared = installed.filter(v => isDeclared(declaredMap, peerName, v));
        // Only the packages that move bring it in: the old copy leaves with them, and the resolved lockfile is checked for broken peers.
        const parents = installed.flatMap(v => parentsOf(graph, peerName, v));
        if (!matchingDeclared.length && parents.length && parents.every(p => planned.has(p.name))) continue;
        if (matchingDeclared.length && sameProject(primary.name, peerName)) {
          queue(peerName, matchingDeclared[0]!, `${moved.name}@${moved.target}`, range);
        } else {
          const why = !matchingDeclared.length ? "not declared directly" : "different project";
          conflicts.push(`${moved.name}@${moved.target} wants ${peerName} ${range}, installed: ${installed.join(", ")} (${why})`);
        }
      }
    }

    if (conflicts.length) return { companions: [], error: { reason: "peer-conflict", detail: conflicts.join("; ") } };
    if (!queued.size) break;

    for (const [compName, { current, constraints }] of queued) {
      const doc = await getPackument(compName);
      if (!doc) return { companions: [], error: { reason: "peer-conflict", detail: `cannot read metadata for peer ${compName}` } };
      const allowPre = current.includes("-") || primary.target.includes("-");
      const candidates = Object.keys(doc.versions).filter(v => {
        if (!VERSION.test(v) || (!allowPre && v.includes("-"))) return false;
        if (Bun.semver.order(v, current) <= 0) return false;
        const vPeers = dict(doc.versions[v]?.peerDependencies);
        for (const moved of planned.values()) {
          const req = moved.peers[compName];
          if (typeof req === "string" && !Bun.semver.satisfies(v, req)) return false;
          const back = vPeers[moved.name];
          if (typeof back === "string" && !Bun.semver.satisfies(moved.target, back)) return false;
        }
        return true;
      }).sort(Bun.semver.order);
      const best = candidates[0];
      if (!best) {
        const desc = constraints.map(c => `${c.from}: ${c.range}`).join(", ");
        return { companions: [], error: { reason: "peer-conflict", detail: `no version of ${compName} fits (${desc})` } };
      }
      const at = Date.parse(String(dict(doc.time)[best]));
      if (!Number.isFinite(at)) return { companions: [], error: { reason: "unknown-age", detail: `publication date of peer ${compName}@${best} unknown` } };
      if (now - at < minAgeDays * DAY_MS) {
        return { companions: [], error: { reason: "too-fresh", detail: `peer ${compName}@${best} can be installed from ${new Date(at + minAgeDays * DAY_MS).toISOString().slice(0, 10)}` } };
      }
      planned.set(compName, { name: compName, current, target: best, peers: dict(doc.versions[best]?.peerDependencies) as Record<string, string> });
    }
    if (step === maxSteps - 1) return { companions: [], error: { reason: "peer-conflict", detail: "peer resolution did not converge" } };
  }

  for (const a of planned.values()) {
    for (const b of planned.values()) {
      if (a === b) continue;
      const range = a.peers[b.name];
      if (typeof range === "string" && !Bun.semver.satisfies(b.target, range)) {
        return { companions: [], error: { reason: "peer-conflict", detail: `${a.name}@${a.target} wants ${b.name} ${range}, planned: ${b.target}` } };
      }
    }
  }

  const companions: Item[] = [...planned.values()].filter(p => p.name !== primary.name).map(p => ({
    finding: { rule: "PEER-COMPANION", severity: primary.severity, key: `peer:${primary.finding.key}:${p.name}` },
    severity: primary.severity, lockfile: primary.lockfile, name: p.name, current: p.current, target: p.target, companionOf: primary.name,
  }));
  return { companions };
}

/**
 * Looks one level up for newer same-branch versions of every parent of a vulnerable transitive package
 * that stay inside all dependents' accepted ranges, respect release age, are not deprecated or known
 * vulnerable, and either drop the package or require a fixed version of it.
 */
async function planParentFixes(
  finding: Finding,
  name: string,
  current: string,
  target: string,
  lockfile: string,
  base: Scan,
  graph: LockGraph,
  declaredMap: Map<string, string[]>,
  getPackument: GetPackument,
  minAgeDays: number,
  now: number,
): Promise<{ items: Item[] } | { detail: string }> {
  const baseMsg = `the lowest fix, ${target}, may break what uses ${current}`;
  const block = (parentName: string, parentVersion: string, accepts: string, why: string) => ({
    detail: `${baseMsg}; parent ${parentName}@${parentVersion} blocks (${accepts ? `${accepts}; ` : ""}${why}; one level only, no grandparent search)`,
  });
  const parents = parentsOf(graph, name, current);
  if (!parents.length) {
    return { detail: `${baseMsg}; no parent found in the lockfile (one level only, no grandparent search)` };
  }
  const fixLists = base.facts.packages[finding.id!]!.advisories.map(a => a.fixed);
  const pkgDoc = await getPackument(name);
  const accepts = (version: string) => fixesAll(version, fixLists)
    && !base.facts.packages[`npm|${name}|${version}`]?.advisories.length;
  const checkDepRange = (depRange: string): { ok: true } | { ok: false; why: string } => {
    if (Bun.semver.satisfies(current, depRange)) return { ok: false, why: `still accepts ${name} ${current}` };
    if (!pkgDoc) return { ok: false, why: `cannot read metadata for ${name}` };
    const allowPre = current.includes("-") || target.includes("-") || depRange.includes("-");
    const matching = Object.keys(pkgDoc.versions).filter(v =>
      VERSION.test(v) && (allowPre || !v.includes("-")) && Bun.semver.order(v, current) > 0
      && Bun.semver.satisfies(v, depRange) && accepts(v),
    ).sort(Bun.semver.order);
    let freshUntil = "", hasDeprecated = false;
    for (const v of matching) {
      const meta = dict(pkgDoc.versions[v]);
      if (meta.deprecated) { hasDeprecated = true; continue; }
      const at = Date.parse(String(dict(pkgDoc.time)[v]));
      if (!Number.isFinite(at)) continue;
      if (now - at < minAgeDays * DAY_MS) {
        if (!freshUntil) freshUntil = `available from ${new Date(at + minAgeDays * DAY_MS).toISOString().slice(0, 10)}`;
        continue;
      }
      return { ok: true };
    }
    if (freshUntil) return { ok: false, why: `fixed ${name} matching ${depRange} is too fresh (${freshUntil})` };
    if (hasDeprecated) return { ok: false, why: `fixed ${name} matching ${depRange} is deprecated` };
    return { ok: false, why: `no fixed version of ${name} satisfies ${depRange}` };
  };

  const items: Item[] = [];
  for (const parent of parents) {
    if (!isSafePackageName(parent.name) || !VERSION.test(parent.version)) {
      return block(parent.name, parent.version, "", "unusual parent name or version");
    }
    const accepted: { who: string; range: string }[] = [];
    for (const range of declaredMap.get(parent.name) ?? []) {
      if (range.startsWith("catalog:")) return block(parent.name, parent.version, range, "cannot verify catalog range");
      if (Bun.semver.satisfies(parent.version, range)) accepted.push({ who: "package.json", range });
    }
    for (const gp of parentsOf(graph, parent.name, parent.version)) {
      const gpDoc = await getPackument(gp.name);
      const gpMeta = dict(gpDoc?.versions[gp.version]);
      const isDep = gp.deps.some(d => d.name === parent.name && d.version === parent.version);
      const ranges = dependencyRanges(gpMeta, parent.name, !isDep);
      if (!ranges.length || ranges.some(r => !r || /^(?:workspace|catalog):/.test(r))) {
        return block(parent.name, parent.version, "", `cannot verify what ${gp.name}@${gp.version} accepts`);
      }
      for (const range of ranges) accepted.push({ who: `${gp.name}@${gp.version}`, range });
    }
    if (!accepted.length) return block(parent.name, parent.version, "", "cannot verify what accepts it");

    const peerConstraints = [...graph.packages.values()].flatMap(p => {
      if (p.name === parent.name) return [];
      const pr = p.peers[parent.name];
      if (typeof pr !== "string") return [];
      const copies = p.peerCopies?.filter(d => d.name === parent.name) ?? [];
      if (copies.length && !copies.some(d => d.version === parent.version)) return [];
      return Bun.semver.satisfies(parent.version, pr) ? [{ who: `${p.name}@${p.version} (peer)`, range: pr }] : [];
    });
    const allConstraints = [...accepted, ...peerConstraints];
    const acceptsDesc = allConstraints.map(c => `${c.who} accepts ${c.range}`).join(", ");
    const parentDoc = await getPackument(parent.name);
    if (!parentDoc) return block(parent.name, parent.version, acceptsDesc, `cannot read metadata for ${parent.name}`);

    const parentOwnFixes = (base.facts.packages[`npm|${parent.name}|${parent.version}`]?.advisories ?? []).map(a => a.fixed);
    const allowPre = parent.version.includes("-");
    const candidates = Object.keys(parentDoc.versions).filter(v =>
      VERSION.test(v) && (allowPre || !v.includes("-")) && Bun.semver.order(v, parent.version) > 0 && branchOf(v) === branchOf(parent.version),
    ).sort(Bun.semver.order);

    const reasons = new Set<string>();
    const allowsParent = (v: string) => {
      if (!allConstraints.every(c => Bun.semver.satisfies(v, c.range))) { reasons.add("out of range"); return false; }
      const meta = dict(parentDoc.versions[v]);
      if (meta.deprecated) { reasons.add("deprecated"); return false; }
      const at = Date.parse(String(dict(parentDoc.time)[v]));
      if (!Number.isFinite(at)) { reasons.add("unknown release date"); return false; }
      if (now - at < minAgeDays * DAY_MS) {
        reasons.add(`too fresh (available from ${new Date(at + minAgeDays * DAY_MS).toISOString().slice(0, 10)})`);
        return false;
      }
      if ((parentOwnFixes.length && !fixesAll(v, parentOwnFixes)) || base.facts.packages[`npm|${parent.name}|${v}`]?.advisories?.length) {
        reasons.add("parent itself is vulnerable");
        return false;
      }
      for (const range of [...dependencyRanges(meta, name, false), ...dependencyRanges(meta, name, true)]) {
        if (!range || /^(?:workspace|catalog):/.test(range)) { reasons.add("unknown dependency range"); return false; }
        const chk = checkDepRange(range);
        if (!chk.ok) { reasons.add(chk.why); return false; }
      }
      return true;
    };
    const chosen = candidates.find(allowsParent);
    if (!chosen) {
      const inRangeReasons = [...reasons].filter(r => r !== "out of range");
      const why = inRangeReasons.length ? inRangeReasons.join(", ")
        : reasons.has("out of range") ? "no newer version in range" : "no newer version in the same major";
      return block(parent.name, parent.version, acceptsDesc, why);
    }
    items.push({
      finding, severity: finding.severity ?? "medium", lockfile,
      name: parent.name, current: parent.version, target: chosen,
      parentFix: { package: name, current, target, accepts, candidates, allowsParent },
    });
  }
  return { items };
}

/** The version to reach, or why a person must decide. */
async function planItem(
  finding: Finding,
  base: Scan,
  tree: string,
  policies: Map<string, Policy>,
  getPackument: GetPackument,
  now: number,
  hosts: string[],
  major?: string,
  fallback?: string,
): Promise<{ items: Item[] } | BumpDecision> {
  const lockfile = finding.path!.slice(base.repo.identity.length + 1), dir = dirname(lockfile);
  const [ecosystem, name = "", current = ""] = (finding.id ?? "").split("|"), severity = finding.severity ?? "medium";
  let target: string | null = null;
  const decide = (reason: DecisionReason, detail: string): BumpDecision => ({ key: finding.key, severity, lockfile, package: name, current, target, reason, detail });

  if (finding.rule !== "DEP-VULN") return decide("unsupported-rule", `${finding.rule} is not fixed by an upgrade`);
  const pm = LOCKFILES[basename(lockfile)];
  if (!pm || ecosystem !== "npm") return decide("unsupported-pm", `${basename(lockfile)} is not supported`);
  if (base.repo.lockfiles.filter(l => dirname(l.path) === dir).length > 1) return decide("unsupported-pm", "several lockfiles in the same folder: only one can be right");
  const policy = policies.get(dir)!;
  if (policy.blocked) return decide("hostile-config", policy.blocked);
  if (!isSafePackageName(name) || !VERSION.test(current)) return decide("unparseable-version", "unusual name or version");

  let graph: LockGraph | undefined, declaredMap: Map<string, string[]> | undefined;
  if (major) {
    try {
      graph = parseLockfile(pm, readOwn(tree, lockfile)!, hosts);
      declaredMap = readDeclared(tree, lockfile, graph);
    } catch (error) { return decide("hostile-config", (error as Error).message); }
    if (!isDeclared(declaredMap, name, current)) {
      const roots = declaredParentsOf(graph, name, current, new Set(declaredMap.keys()));
      return decide("transitive-package", roots.length
        ? `${name} is not declared directly; ask for ${roots.join(", ")} instead`
        : `${name} is not declared directly in any package.json of this lockfile`);
    }
  }

  target = lowestFix(current, base.facts.packages[finding.id!]!.advisories.map(a => a.fixed)) ?? null;
  if (!target) return decide("no-fix-known", "no version fixes every advisory");
  if (!major && branchOf(current) !== branchOf(target)) {
    if (fallback) return decide("major-needed", `the lowest fix, ${target}, may break what uses ${current}; ${fallback}`);
    let lockGraph: LockGraph, lockDeclared: Map<string, string[]>;
    try {
      lockGraph = parseLockfile(pm, readOwn(tree, lockfile)!, hosts);
      lockDeclared = readDeclared(tree, lockfile, lockGraph, true);
    } catch (error) { return decide("hostile-config", (error as Error).message); }
    if (isDeclared(lockDeclared, name, current)) return decide("major-needed", `the lowest fix, ${target}, may break what uses ${current}`);
    const parentPlan = await planParentFixes(finding, name, current, target, lockfile, base, lockGraph, lockDeclared, getPackument, policy.minAgeDays, now);
    if ("items" in parentPlan) return parentPlan;
    return decide("major-needed", parentPlan.detail);
  }
  const doc = await getPackument(name);
  const at = doc ? Date.parse(String(dict(doc.time)[target])) : NaN;
  if (!Number.isFinite(at)) return decide("unknown-age", `publication date of ${target} unknown`);
  if (now - at < policy.minAgeDays * DAY_MS) return decide("too-fresh", `${target} can be installed from ${new Date(at + policy.minAgeDays * DAY_MS).toISOString().slice(0, 10)}`);

  const primary: Item = { finding, severity, lockfile, name, current, target };
  if (major && graph && declaredMap && branchOf(current) !== branchOf(target)) {
    const { companions, error } = await planPeers(primary, graph, declaredMap, getPackument, policy.minAgeDays, now);
    if (error) return decide(error.reason, error.detail);
    return { items: [primary, ...companions] };
  }
  return { items: [primary] };
}

function resolveCommand(pm: PackageManager, minAgeDays: number): string[] {
  if (pm === "pnpm") return ["pnpm", "--ignore-pnpmfile", "--config.ignore-scripts=true", "--config.block-exotic-subdeps=true",
    `--config.minimum-release-age=${Math.ceil(minAgeDays * 1440)}`, "--config.minimum-release-age-strict=true", "install", "--lockfile-only", "--no-frozen-lockfile"];
  if (pm === "bun") return ["bun", "install", "--lockfile-only", "--ignore-scripts", `--minimum-release-age=${Math.ceil(minAgeDays * 86_400)}`];
  return ["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", `--min-release-age=${Math.ceil(minAgeDays)}`];
}

/** Where a manifest asks for this exact copy: `[section, range]`. */
const declared = (manifest: string, item: Item) => ["dependencies", "devDependencies", "optionalDependencies"].flatMap(section => {
  const range = dict(dict(JSON.parse(manifest))[section])[item.name];
  return typeof range === "string" && !range.startsWith("workspace:") && Bun.semver.satisfies(item.current, range) ? [[section, range] as const] : [];
});

/** The same kind of range, just high enough; undefined for a form that cannot be raised without widening it. */
const raise = (range: string, target: string) =>
  Bun.semver.satisfies(target, range) ? range : /^[~^]?\d+\.\d+\.\d+$/.test(range) ? range.replace(/\d.*/, target) : undefined;

/** Upgrades packages of one lockfile, always starting again from the committed files. */
export class Upgrade {
  private readonly originals = new Map<string, string | null>();
  private readonly pm: PackageManager;
  private readonly dir: string;
  readonly base: LockGraph;
  changes: LockfileChange[] = [];
  applied: BumpAction[] = [];

  constructor(private readonly tree: string, private readonly lockfile: string, private readonly hosts: string[], private readonly run: (pm: PackageManager, dir: string) => Promise<Execution>) {
    this.pm = LOCKFILES[basename(lockfile)]!;
    this.dir = dirname(lockfile);
    this.base = this.graph();
    for (const file of [...this.base.importers.map(path => join(this.dir, path, "package.json")), join(this.dir, "package.json"), join(this.dir, "pnpm-workspace.yaml"), lockfile]) {
      this.originals.set(file, readOwn(tree, file));
    }
  }

  get files() { return [...this.originals.keys()]; }
  private graph() { return parseLockfile(this.pm, readOwn(this.tree, this.lockfile)!, this.hosts); }
  private write(files: Map<string, string | null>) {
    for (const [file, text] of files) {
      if (text === null) rmSync(join(this.tree, file), { force: true });
      else writeFileSync(join(this.tree, file), text);
    }
  }

  /** An override of the repository that holds this copy: someone chose it, and wrote why nearby. */
  pinned(item: Item): string | undefined {
    const root = dict(JSON.parse(this.originals.get(join(this.dir, "package.json")) ?? "{}"));
    const flat = (map: unknown, path = ""): [string, string][] => Object.entries(dict(map)).flatMap(([k, v]) => typeof v === "string" ? [[k === "." ? path : path ? `${path}>${k}` : k, v] as [string, string]] : flat(v, k));
    return [...this.base.overrides, ...flat(root.overrides)]
      .find(([selector, version]) => new RegExp(`(?:^|>)${item.name.replace(/[.]/g, "\\.")}(?:@[^>]*)?$`).test(selector)
        && Bun.semver.satisfies(item.current, version) && !Bun.semver.satisfies(item.target, version))?.join(": ");
  }

  /** Writes the original manifests with the direct versions, exact or as ranges, and the overrides `[parent, item]`. */
  private edit(items: Item[], exact: boolean, overrides: [string, Item][]) {
    const texts = new Map(this.originals);
    texts.delete(this.lockfile);
    for (const [file, text] of texts) {
      if (!text || !file.endsWith("package.json")) continue;
      let next = text;
      for (const item of items) for (const [section, range] of declared(text, item)) {
        const wanted = raise(range, item.target);
        if (!wanted) throw new Error(`${file} asks for ${item.name} ${range}: raise it by hand`);
        next = setKey(next, [section, item.name], exact ? item.target : wanted, "json");
      }
      texts.set(file, next);
    }
    const root = join(this.dir, "package.json"), workspace = join(this.dir, "pnpm-workspace.yaml");
    const inYaml = this.pm === "pnpm" && !dict(dict(JSON.parse(texts.get(root) ?? "{}")).pnpm).overrides;
    const file = inYaml ? workspace : root;
    for (const [parent, item] of overrides) {
      const path = this.pm === "pnpm" ? [...(inYaml ? [] : ["pnpm"]), "overrides", `${parent}>${item.name}`]
        : this.pm === "npm" ? ["overrides", parent.slice(0, parent.lastIndexOf("@")), item.name] : ["overrides", item.name];
      texts.set(file, setKey(texts.get(file) ?? (inYaml ? "" : "{}"), path, item.target, inYaml ? "yaml" : "json"));
    }
    this.write(texts);
  }

  private async resolve(): Promise<LockGraph> {
    const r = await this.run(this.pm, join(this.tree, this.dir));
    if (r.code !== 0 || r.timedOut) throw new Error(`${this.pm} failed (${r.timedOut ? "timeout" : `exit ${r.code}`}): ${redact(r.stdout + r.stderr).trim().slice(-300)}`);
    return this.graph();
  }

  /** Returns why these upgrades cannot be trusted together, or null once the files hold them. */
  async attempt(items: Item[], allowMajors?: ReadonlyMap<string, string>): Promise<string | null> {
    this.write(this.originals);
    this.applied = []; this.changes = [];
    if (!items.length) return null;
    try {
      // A later release can reintroduce a dependency dropped by an earlier release.
      const effective: Item[] = [];
      for (const group of Map.groupBy(items, i => `${i.name}@${i.current}`).values()) {
        const highest = group.reduce((a, b) => Bun.semver.order(a.target, b.target) >= 0 ? a : b);
        const fixes = group.flatMap(i => i.parentFix ?? []);
        if (fixes.length < 2) { effective.push(highest); continue; }
        const target = fixes[0]!.candidates.find(v => Bun.semver.order(v, highest.target) >= 0
          && fixes.every(f => f.allowsParent(v)) && !this.pinned({ ...highest, target: v }));
        if (!target) return `no common fix in ${highest.name}@${highest.current}`;
        effective.push({ ...highest, target });
      }
      const overridesIn = (graph: LockGraph, wanted: Item[]) => wanted.flatMap(item => parentsOf(graph, item.name, item.current).map(p => [`${p.name}@${p.version}`, item] as [string, Item]));
      // Exact pins bring the lowest fix in. Without them again, the package manager keeps the locked versions its
      // ranges accept: only what a parent refuses comes back, and only that needs an override for good.
      const moved = (id: string) => effective.filter(i => `${i.name}@${i.current}` === id).map(i => `${i.name}@${i.target}`);
      const initialOverrides = overridesIn(this.base, effective).flatMap(([parent, item]) => [parent, ...moved(parent)].map(p => [p, item] as [string, Item]));
      this.edit(effective, true, initialOverrides);
      await this.resolve();
      this.edit(effective, false, []);
      let next = await this.resolve();
      const overrides = overridesIn(next, effective);
      if (overrides.length) {
        if (items.some(i => i.parentFix && overrides.some(([, o]) => o.name === i.name && o.current === i.current))) {
          return "parent upgrade would need an override";
        }
        this.edit(effective, false, overrides);
        next = await this.resolve();
      }
      // For an explicit major, keep exact pins if raising to a caret range let the resolver jump past the target.
      const exact = allowMajors && compareLockfiles(this.base, next, effective.map(i => i.name), allowMajors).problems.some(p => p.includes("exceeds target"));
      if (exact) {
        this.edit(effective, true, overrides);
        next = await this.resolve();
      }

      const left = effective.filter(i => next.packages.has(`${i.name}@${i.current}`));
      if (left.length) return `still locked: ${left.map(i => `${i.name} ${i.current}`).join(", ")}`;
      const stillVuln = items.filter(i => i.parentFix && next.packages.has(`${i.parentFix.package}@${i.parentFix.current}`));
      if (stillVuln.length) return `still locked: ${[...new Set(stillVuln.map(i => `${i.parentFix!.package} ${i.parentFix!.current}`))].join(", ")}`;
      const { changes, problems } = compareLockfiles(this.base, next, effective.map(i => i.name), allowMajors);
      if (problems.length) return problems.join("; ");
      this.changes = changes.map(c => ({ lockfile: this.lockfile, ...c }));
      this.applied = items.map(item => {
        const planned = effective.find(e => e.name === item.name && e.current === item.current)!.target;
        const target = versionsOf(next, item.name).find(v => branchOf(v) === branchOf(planned) && Bun.semver.order(v, planned) >= 0) ?? "removed";
        const raised = this.files.filter(f => f.endsWith("package.json")).flatMap(f =>
          declared(this.originals.get(f) ?? "{}", item).flatMap(([, range]) => {
            const wanted = exact ? item.target : raise(range, item.target);
            return wanted === range ? [] : [`${f}: ${range} -> ${wanted}`];
          }));
        const parents = overrides.filter(([, i]) => i.name === item.name && i.current === item.current).map(([parent]) => parent);
        if (item.parentFix && raised.length) throw new Error("parent upgrade would modify declared range");
        const peerNote = item.companionOf ? [`peer of ${item.companionOf}`] : [];
        const parentNote: string[] = [];
        const fix = item.parentFix;
        if (fix) {
          const parent = next.packages.get(`${item.name}@${target}`);
          if (!parent || target !== planned) throw new Error(`expected ${item.name}@${planned}`);
          const movedTo = [...parent.deps, ...parent.peerCopies ?? []].filter(d => d.name === fix.package).map(d => d.version);
          const unsafe = movedTo.find(v => !fix.accepts(v));
          if (unsafe) throw new Error(`${item.name} still uses unfixed ${fix.package} ${unsafe}`);
          parentNote.push(movedTo.length
            ? `fixes ${fix.package} ${fix.current} -> ${[...new Set(movedTo)].join(", ")} (parent upgrade)`
            : `drops ${fix.package} ${fix.current} (parent upgrade)`);
        }
        return {
          key: item.finding.key, severity: item.severity, lockfile: this.lockfile, package: item.name, current: item.current, target,
          ...(fix ? { parentFix: { package: fix.package, current: fix.current } } : {}),
          strategy: parents.length ? "override" : raised.length ? "direct" : "in-range",
          detail: [...peerNote, ...parentNote, ...raised, ...(parents.length ? [`${this.pm === "bun" ? "override for the whole project" : "override"}, to remove once ${parents.join(", ")} accepts ${item.target}`] : [])].join("; ") || "inside the declared ranges, lockfile only",
        };
      });
      return null;
    } catch (error) {
      return (error as Error).message;
    }
  }
}

const QUOTED = /^>? ?\d+ \|/;
const ADVICE = /\b(?:leads? to|causes?) (?:errors|failures) when\b/i;
const EXPLICIT_FAILURE = /^(?:[A-Za-z]*Error|FAIL(?:ED)?|not ok|[✗✘×✖]|Exception)\b[:\s]|\b\d+\s+failures?\b/i;
const isAdvice = (line: string) => ADVICE.test(line) && !EXPLICIT_FAILURE.test(line);
const normalizeLines = (output: string, tree: string) =>
  redact(output).replaceAll(tree, ".").replace(/\.git\/worktrees\/\w+/g, ".git").split(/\r?\n/).map(line => line
    .replace(/\b\d+(?:[.,]\d+)?\s?(?:ms|s|min|m)\b|\b\d{1,2}:\d{2}:\d{2}(?:[.,]\d+)?/g, "T").replace(/\b(?=[a-z]*\d)[0-9a-f]{8,}\b/g, "H").replace(/\s+/g, " ").trim());

/** Lines that tell a failure, without what changes at every run: times, hashes, the folder. */
export function failureLines(output: string, tree: string): Set<string> {
  const lines = normalizeLines(output, tree);
  // Not failures: source code quoted around a warning, and advice such as "this can lead to failures when ...".
  return new Set(lines.filter(line => !QUOTED.test(line) && !isAdvice(line) && /(?<![\w/.@-])(?:(?:type|syntax|reference|range|assertion|eval|uri|aggregate)?errors?|fail(?:ed|ing|ures?|s)?|exception|cannot|not ok|[✗✘×✖])(?![\w/-]|\.\w)/i.test(line)));
}

interface Check { dir: string; command: string; hollow: boolean }
const INSTALL = /^(?:pnpm|bun|npm) (?:install|ci)(?:\s+[^&|;\n]*)?$/;
/** A script made to succeed, or that ran nothing, proves nothing. */
const HOLLOW_SCRIPT = /^\s*(?:echo|true|exit 0|:)(?:\s|$)|(?:\|\||;)\s*(?:true|exit 0|:|echo\b.*)\s*$/;
const HOLLOW_OUTPUT = /No tasks were executed|No test files found|no tests? (?:found|specified)/i;

/** The sandbox only reaches the package registries: a build that downloads fonts or data cannot be judged here. */
const NEEDS_NETWORK = /\b(?:ENOTFOUND|EAI_AGAIN|ENETUNREACH|ECONNREFUSED|ERR_PROXY\w*|fetch failed|Failed to fetch|Could not resolve host|getaddrinfo|Error while requesting resource)\b/i;

/** Compares what the checks say on both sides, by content: a script may hide its errors, or fail for a new reason. */
export function judge(checks: Check[], base: Execution[], next: Execution[], trees: [string, string]) {
  const ok = (r: Execution) => r.code === 0 && !r.timedOut;
  const regressions: string[] = [], preExisting: string[] = [], unusable: string[] = [], proven: string[] = [];
  checks.forEach(({ command, hollow }, i) => {
    const b = base[i]!, n = next[i]!, install = INSTALL.test(command);
    const bOut = `${b.stdout}\n${b.stderr}`, nOut = `${n.stdout}\n${n.stderr}`;
    const bLines = normalizeLines(bOut, trees[0]).filter(l => !QUOTED.test(l) && !isAdvice(l));
    const nLines = normalizeLines(nOut, trees[1]).filter(l => !QUOTED.test(l) && !isAdvice(l));
    const before = failureLines(bOut, trees[0]), after = [...failureLines(nOut, trees[1])];
    // Both sides stop on the network, and a new version may word the network error differently: excuse only network lines
    // (and a trailing-colon header right before one), never an unrelated failure, new timeout or new signal.
    const offline = !ok(b) && !ok(n) && !(n.timedOut && !b.timedOut) && !(n.signal && n.signal !== b.signal)
      && bLines.some(l => NEEDS_NETWORK.test(l)) && nLines.some(l => NEEDS_NETWORK.test(l));
    const isNetworkLine = (line: string) =>
      NEEDS_NETWORK.test(line) || (line.endsWith(":") && nLines.some((l, idx) => l === line && NEEDS_NETWORK.test(nLines[idx + 1] ?? "")));
    const fresh = install ? [] : after.filter(line => !before.has(line) && !(offline && isNetworkLine(line)));
    if (!ok(b)) (install ? unusable : preExisting).push(command);
    if (ok(b) && !ok(n)) regressions.push(`${command}: passed before, now ${n.timedOut ? "timeout" : `exit ${n.code}`}`);
    else if (!ok(b) && !ok(n) && n.timedOut && !b.timedOut) regressions.push(`${command}: new timeout`);
    else if (!ok(b) && !ok(n) && n.signal && n.signal !== b.signal) regressions.push(`${command}: new signal ${n.signal}`);
    else if (fresh.length) regressions.push(`${command}: new failure lines: ${fresh.slice(0, 3).join(" | ").slice(0, 300)}`);
    if (!install && !hollow && ok(n) && !HOLLOW_OUTPUT.test(nOut)) proven.push(command);
  });
  return { regressions, preExisting, unusable, proven };
}

function commitMessage(r: BumpReceipt, proven: string[]): string {
  const moves = r.applied.map(a => `${a.package} ${a.current} -> ${a.target}`);
  const subject = r.major
    ? `fix(deps)!: ${r.major.package} ${r.major.from} -> ${r.major.to} (major)`
    : `fix(deps): ${moves.length <= 2 ? `bump ${moves.join(", ")}` : `bump ${moves.length} vulnerable packages`}`;
  return [
    subject, "",
    ...r.applied.map((a, i) => `- ${moves[i]} (${a.severity}, ${a.lockfile}): ${a.detail}`),
    ...(r.major ? ["", "Major version upgrade: read the release notes before merging."] : []),
    "", `Passed before and after, in a sandbox: ${proven.join(", ")}`,
    ...(r.preExistingFailures.length ? [`Not proven, fails there without this commit too: ${r.preExistingFailures.join(", ")}`] : []),
    // Counted, not listed: the commit may become public before they are fixed.
    ...(r.remaining.length ? [`Known vulnerabilities left: ${r.remaining.length}`] : []),
  ].join("\n");
}

export async function bump(options: BumpOptions, env: Env = process.env, internal: BumpInternal = {}): Promise<BumpReceipt> {
  return runBump(options, env, internal, performance.now());
}

async function runBump(options: BumpOptions, env: Env, internal: BumpInternal, started: number, fallback?: { base: string; why: string }): Promise<BumpReceipt> {
  const now = internal.now ?? Date.now();
  let appliedParents = false, appliedRegular = false;
  const secrets = env.GH_TOKEN ? [env.GH_TOKEN, Buffer.from(`x-access-token:${env.GH_TOKEN}`).toString("base64")] : [];
  const receipt: BumpReceipt = {
    version: 2, repo: options.repo ?? basename(options.origin ?? ""), base: "", commit: null, branch: null, worktree: null,
    checkedAt: new Date(now).toISOString(), durationMs: 0, verdict: "blocked", partial: false, minAgeDays: Math.max(MIN_AGE_DAYS, options.minAgeDays ?? 0),
    applied: [], decisions: [], remaining: [], warnings: [], changedFiles: [], lockfileChanges: [], baseSteps: [], candidateSteps: [], preExistingFailures: [], reasons: [],
  };
  mkdirSync(dirname(options.out), { recursive: true, mode: 0o700 });
  const parent = realpathSync(mkdtempSync(join(tmpdir(), "teire-bump-")));
  const baseTree = join(parent, "base"), tree = join(parent, "candidate");
  const gitEnv = safeGitEnv(env);
  let identity = commitIdentity(null, "bump");
  let origin = "", clone: string | undefined, gitOptions: string[] = [];
  const sandboxes: Sandbox[] = [];
  const runGit = async (opts: string[], args: string[], cwd = origin, e = gitEnv) => {
    const r = await execute(["git", ...opts, ...args], cwd, e, 300_000);
    if (r.code !== 0 || r.truncated) throw new Error(`git ${args[0]} failed: ${(r.stderr || r.stdout).trim().slice(-400)}`);
    return r.stdout.trim();
  };
  const git = (args: string[], cwd = origin, e = gitEnv) => runGit(gitOptions, args, cwd, e);

  const run = async (): Promise<BumpReceipt["verdict"]> => {
    if (!options.origin === !options.repo) throw new Error("bump needs exactly one of --origin or --repo");
    if (options.major !== undefined && !isSafePackageName(options.major)) throw new Error("--major must be a valid package name");
    const teireConfig = options.repo ? loadConfig(env).config : loadOptionalConfig(env).config;
    identity = commitIdentity(teireConfig, "bump");
    const tools = {
      niwa: resolveTool("niwa", teireConfig?.niwa, env),
      ido: resolveTool("ido", teireConfig?.ido, env),
    };
    if (options.repo) {
      if (!/^[A-Za-z0-9._-]+$/.test(options.repo)) throw new Error("--repo must be a valid repository name");
      // Beside the receipt: it holds the commit until it is pushed.
      origin = clone = mkdtempSync(join(dirname(options.out), "bump-repo-"));
      const url = `https://github.com/${teireConfig!.owner}/${options.repo}.git`;
      await git(["init", "--quiet"]);
      gitOptions = await safeGitOptions(origin, gitEnv, identity);
      await git(["remote", "add", "origin", url]);
      await git(["fetch", "--quiet", "--depth=1", "origin", "HEAD"], origin, githubAuthEnv(env));
      receipt.base = await git(["rev-parse", "FETCH_HEAD"]);
    } else {
      origin = resolve(options.origin!);
      gitOptions = await safeGitOptions(origin, gitEnv, identity);
      const remoteUrl = await git(["config", "--default", "", "--get", "remote.origin.url"]);
      if (teireConfig?.owner) receipt.repo = ownerRepo(remoteUrl, teireConfig.owner) ?? receipt.repo;
      receipt.base = await git(["rev-parse", "HEAD"]);
    }
    if (fallback && receipt.base !== fallback.base) throw new Error("base changed while retrying without parent upgrades");
    const branch = options.branch ?? `teire/bump-${receipt.base.slice(0, 7)}-${Math.floor(now / 1000)}`;
    await git(["check-ref-format", "--branch", branch]);
    for (const dir of [baseTree, tree]) {
      await git(["worktree", "add", "--no-checkout", "--quiet", "--detach", dir, receipt.base]);
      const wtOptions = await safeGitOptions(dir, gitEnv, identity);
      await runGit(wtOptions, ["checkout", "--quiet", "--detach", receipt.base], dir);
    }

    // What to fix.
    const base = await scan(baseTree, join(parent, "scan-base"), env, receipt.minAgeDays, tools);
    const malware = base.findings.filter(f => f.rule === "DEP-MALWARE");
    if (malware.length) throw new Error(`known malware is locked, nothing is installed: ${malware.map(f => f.id).join(", ")}`);
    const keys = options.keysFile ? new Set(readFileSync(options.keysFile, "utf8").split(/\r?\n/).map(l => l.trim()).filter(Boolean)) : null;
    const targeted = base.findings.filter(f => {
      if (f.rule !== "DEP-VULN") return false;
      if (keys && !(keys.has(f.key) && f.path?.startsWith(`${base.repo.identity}/`))) return false;
      if (!keys && rank(f.severity) > rank(options.minSeverity ?? "low")) return false;
      return options.major ? f.id?.split("|")[1] === options.major : true;
    });
    if (keys && targeted.length < keys.size) receipt.warnings.push(`${keys.size - targeted.length} of the ${keys.size} keys are not findings of this commit`);
    const npm = internal.npmRegistry ?? "https://registry.npmjs.org", hosts = [...REGISTRY_HOSTS, new URL(npm).hostname];
    const policies = new Map<string, Policy>();
    for (const f of targeted) {
      const dir = dirname(f.path!.slice(base.repo.identity.length + 1));
      if (!policies.has(dir)) policies.set(dir, inspectRepoPolicy(baseTree, [dir], hosts));
    }
    receipt.warnings.push(...new Set([...policies.values()].flatMap(p => p.warnings)));
    receipt.minAgeDays = Math.max(receipt.minAgeDays, ...[...policies.values()].map(p => p.minAgeDays));
    for (const p of policies.values()) p.minAgeDays = receipt.minAgeDays;
    const packumentCache = new Map<string, Promise<Packument | null>>();
    const getPackument: GetPackument = name => {
      let pending = packumentCache.get(name);
      if (!pending) {
        pending = (internal.fetchFn ?? fetch)(`${npm}/${name.replace("/", "%2f")}`, { signal: AbortSignal.timeout(20_000) })
          .then(async r => (r.ok ? (await r.json()) as Packument : null))
          .catch(() => null);
        packumentCache.set(name, pending);
      }
      return pending;
    };
    const planned = new Map<string, Item[]>();
    for (const plan of await Promise.all(targeted.map(f => planItem(f, base, baseTree, policies, getPackument, now, hosts, options.major, fallback?.why)))) {
      if ("items" in plan) {
        const lockfile = plan.items[0]!.lockfile;
        planned.set(lockfile, [...(planned.get(lockfile) ?? []), ...plan.items]);
      } else receipt.decisions.push(plan);
    }
    if (options.major && !planned.size) {
      if (!receipt.decisions.length) receipt.reasons.push(`no matching vulnerability for ${options.major}`);
      return "nothing-fixable";
    }
    if (!planned.size) return "nothing-fixable";
    let majorCandidate: MajorSummary | undefined;
    if (options.major) {
      const primary = [...planned.values()].flat().find(i => i.name === options.major && !i.companionOf);
      if (primary && branchOf(primary.current) === branchOf(primary.target)) {
        receipt.reasons.push(`${primary.name} ${primary.current} -> ${primary.target} stays in the same major: run bump without --major`);
        return "nothing-fixable";
      }
      // One major, one lockfile, one commit.
      if (planned.size > 1) {
        const first = [...planned.entries()][0]!;
        planned.clear();
        planned.set(first[0], first[1]);
        receipt.warnings.push(`${options.major} appears in multiple lockfiles; handling ${first[0]} only`);
      }
      const only = [...planned.values()][0]!;
      const primaryItem = only.find(i => !i.companionOf)!;
      const companions = only.filter(i => i.companionOf).map(i => i.name);
      majorCandidate = { package: primaryItem.name, from: primaryItem.current, to: primaryItem.target, ...(companions.length ? { companions } : {}) };
    }

    // Separate sandboxes keep resolution, base checks and candidate checks from poisoning one another.
    const openSandbox = async (name: string, writable: string[]) => {
      const sbParent = join(parent, name);
      mkdirSync(sbParent, { mode: 0o700 });
      const sb = await createSandbox({ parent: sbParent, writable, env, secrets, proxyOptions: internal.proxyOptions });
      sandboxes.push(sb);
      if (sb.blocked) throw new Error(sb.blocked);
      return sb;
    };
    const envFor = (sb: Sandbox): Env => ({ ...sb.runEnv, ...(internal.npmRegistry ? { npm_config_registry: npm, pnpm_config_registry: npm, BUN_CONFIG_REGISTRY: npm } : {}) });
    const resolveSandbox = await openSandbox("sb-resolve", [tree]);
    const resolveEnv = envFor(resolveSandbox);
    const gitFile = readFileSync(join(tree, ".git"), "utf8");
    const allowed: string[] = [];
    for (const [lockfile, all] of planned) {
      const decide = (item: Item, reason: DecisionReason, detail: string) =>
        void receipt.decisions.push({ key: item.finding.key, severity: item.severity, lockfile, package: item.name, current: item.current, target: item.target, reason, detail });
      let upgrade: Upgrade;
      try {
        upgrade = new Upgrade(tree, lockfile, hosts, (pm, dir) => execute([...resolveSandbox.prefix, ...resolveCommand(pm, receipt.minAgeDays)], dir, resolveEnv, options.timeoutMs));
      } catch (error) { for (const item of all) decide(item, "hostile-config", (error as Error).message); continue; }
      const pinnedParentKeys = new Map<string, string>();
      for (const item of all) {
        const pin = upgrade.pinned(item);
        if (pin && item.parentFix) pinnedParentKeys.set(item.finding.key, `${item.name}@${item.current} (${pin})`);
      }
      const items = all.filter(item => {
        if (item.parentFix && pinnedParentKeys.has(item.finding.key)) return false;
        const pin = upgrade.pinned(item);
        if (pin) decide(item, "pinned-by-repo", `the repository chose ${pin}: read why before changing it`);
        return !pin;
      });
      const reportedPins = new Set<string>();
      for (const item of all) {
        if (!item.parentFix || !pinnedParentKeys.has(item.finding.key) || reportedPins.has(item.finding.key)) continue;
        reportedPins.add(item.finding.key);
        const pf = item.parentFix;
        receipt.decisions.push({
          key: item.finding.key, severity: item.severity, lockfile, package: pf.package, current: pf.current, target: pf.target,
          reason: "major-needed",
          detail: `the lowest fix, ${pf.target}, may break what uses ${pf.current}; parent ${pinnedParentKeys.get(item.finding.key)} is pinned by an override (one level only, no grandparent search)`,
        });
      }
      if (majorCandidate && items.length !== all.length) return "nothing-fixable";
      const allowMajors = majorCandidate ? new Map(items.map(i => [i.name, i.target])) : undefined;
      // Together when possible; otherwise one group after the other (never dropping part of a --major or parent-fix plan).
      let good = items, failed = await upgrade.attempt(items, allowMajors);
      if (failed) {
        if (majorCandidate) {
          const primaryItem = items.find(i => !i.companionOf) ?? items[0]!;
          decide(primaryItem, "not-resolved", redact(failed, secrets).slice(0, 600));
          return "nothing-fixable";
        }
        const groups: Item[][] = [];
        for (const item of items) {
          const g = item.parentFix ? groups.find(xs => xs.some(x => x.parentFix && x.finding.key === item.finding.key)) : undefined;
          if (g) g.push(item);
          else groups.push([item]);
        }
        good = [];
        // Preserve the upgrades that did not need the parent search.
        groups.sort((a, b) => Number(!!a[0]?.parentFix) - Number(!!b[0]?.parentFix));
        for (const group of groups) {
          failed = groups.length === 1 ? failed : await upgrade.attempt([...good, ...group]);
          if (failed) {
            const rep = group[0]!;
            if (rep.parentFix) {
              receipt.decisions.push({
                key: rep.finding.key, severity: rep.severity, lockfile,
                package: rep.parentFix.package, current: rep.parentFix.current, target: rep.parentFix.target,
                reason: "major-needed",
                detail: `the lowest fix, ${rep.parentFix.target}, may break what uses ${rep.parentFix.current}; parent upgrade (${group.map(i => `${i.name}@${i.current}->${i.target}`).join(", ")}) did not resolve (${redact(failed, secrets).slice(0, 400)}; one level only, no grandparent search)`,
              });
            } else decide(rep, "not-resolved", redact(failed, secrets).slice(0, 600));
          } else good.push(...group);
        }
        if (failed) failed = await upgrade.attempt(good);
        if (failed) throw new Error(`${lockfile}: ${failed}`);
      }
      appliedParents ||= good.some(i => i.parentFix);
      appliedRegular ||= good.some(i => !i.parentFix);
      receipt.applied.push(...upgrade.applied);
      receipt.lockfileChanges.push(...upgrade.changes);
      allowed.push(...upgrade.files);
    }
    resolveSandbox.close();
    if (!receipt.applied.length) return "nothing-fixable";

    // The tree is frozen here, before any code of the repository runs: what is proven is what is committed.
    if (readFileSync(join(tree, ".git"), "utf8") !== gitFile) throw new Error("the resolution touched .git");
    const treeGitOptions = await safeGitOptions(tree, gitEnv, identity);
    await runGit(treeGitOptions, ["add", "--all"], tree);
    receipt.changedFiles = (await runGit(treeGitOptions, ["diff", "--cached", "--name-only", "-z"], tree)).split("\0").filter(Boolean);
    const surprise = receipt.changedFiles.filter(f => !allowed.includes(f));
    if (surprise.length) receipt.reasons.push(`unexpected files: ${surprise.join(", ")}`);
    const frozen = await runGit(treeGitOptions, ["write-tree"], tree);

    // Proof 1: a new scan.
    const next = await scan(tree, join(parent, "scan-next"), env, receipt.minAgeDays, tools);
    const lost = base.repo.lockfiles.filter(l => !next.repo.lockfiles.some(n => n.path === l.path));
    if (lost.length) receipt.reasons.push(`lockfiles no longer read: ${lost.map(l => l.path).join(", ")}`);
    const verifyTarget = (lockfile: string, name: string, version: string) => {
      const id = `npm|${name}|${version}`, facts = next.facts.packages[id];
      if (!facts || !next.repo.lockfiles.find(l => l.path === lockfile)?.packages.includes(id)) receipt.reasons.push(`not seen by ido: ${name} ${version}`);
      else if (facts.advisories.length) receipt.reasons.push(`still vulnerable: ${name} ${version} (${facts.advisories.map(f => f.id).join(", ")})`);
    };
    for (const a of receipt.applied) {
      if (next.findings.some(f => f.key === a.key)) receipt.reasons.push(`still present: ${a.package} ${a.current}`);
      if (a.target !== "removed") verifyTarget(a.lockfile, a.package, a.target);
    }
    for (const c of receipt.lockfileChanges) for (const v of c.to.filter(v => !c.from.includes(v))) {
      // An existing advisory ID on a newly resolved leaf is invisible to the advisory set difference.
      if (receipt.applied.some(a => a.lockfile === c.lockfile && a.parentFix?.package === c.name)) verifyTarget(c.lockfile, c.name, v);
      const at = Date.parse(next.facts.packages[`npm|${c.name}|${v}`]?.publishedAt ?? "");
      if (!(now - at >= receipt.minAgeDays * DAY_MS)) receipt.reasons.push(`too fresh or undated: ${c.name} ${v}`);
    }
    const before = flawsOf(base), worse = [...flawsOf(next)].filter(f => !before.has(f));
    if (worse.length) receipt.reasons.push(`new vulnerabilities: ${worse.join(", ")}`);
    const seen = new Set(base.findings.map(f => f.key));
    // DEP-VULN is compared just above, by advisory: a moved version has a new key for an old flaw.
    const added = next.findings.filter(f => !seen.has(f.key) && f.rule !== "DEP-VULN" && rank(f.severity) < rank("low"));
    if (added.length) receipt.reasons.push(`new findings: ${added.map(f => `${f.rule} ${f.id}`).join(", ")}`);
    // Another upgrade may have taken the flawed copy away.
    receipt.decisions = receipt.decisions.filter(d => next.findings.some(f => f.key === d.key));
    receipt.remaining = next.findings.filter(f => f.rule === "DEP-VULN").map(f => `${f.severity} ${f.id} in ${f.path!.slice(next.repo.identity.length + 1)}`);
    if (receipt.reasons.length) return "fail";
    if (receipt.changedFiles.some(f => basename(f) === "bun.lock")) receipt.bun = Bun.version;

    // Proof 2: the repository's checks, on both sides.
    const checks: Check[] = options.commands?.length ? options.commands.map(command => ({ dir: ".", command, hollow: false }))
      : [...new Set(receipt.applied.map(a => dirname(a.lockfile)))].flatMap(dir => {
        const scripts = dict(dict(JSON.parse(readOwn(tree, join(dir, "package.json")) ?? "{}")).scripts) as Record<string, string>;
        return planCommands({ has: f => readOwn(tree, join(dir, f)) !== null, scripts })
          .map(command => ({ dir, command, hollow: HOLLOW_SCRIPT.test(scripts[command.split(" run ")[1] ?? ""] ?? "") }));
      });
    const baseSandbox = await openSandbox("sb-base", [baseTree]);
    const candidateSandbox = await openSandbox("sb-candidate", [tree]);
    const run = ({ dir, command }: Check, root: string, sb: Sandbox) => execute([...sb.prefix, "/bin/sh", "-c", command], join(root, dir), envFor(sb), options.timeoutMs);
    const step = ({ dir, command }: Check, r: Execution): PrStep => ({ command: dir === "." ? command : `${dir}: ${command}`, exit: r.code, timedOut: r.timedOut, durationMs: r.durationMs, tail: redact((r.stdout + r.stderr).slice(-1500), secrets) });
    const baseRuns: Execution[] = [], nextRuns: Execution[] = [], trees: [string, string] = [baseTree, tree];
    for (const c of checks) baseRuns.push(await run(c, baseTree, baseSandbox));
    for (const c of checks) nextRuns.push(await run(c, tree, candidateSandbox));
    // A regression is confirmed by a second run of both sides: a test timed on a loaded machine must not sink a fix.
    const retried = new Set<number>();
    for (const [i, c] of checks.entries()) {
      if (!judge([c], [baseRuns[i]!], [nextRuns[i]!], trees).regressions.length) continue;
      const first = baseRuns[i]!, b = await run(c, baseTree, baseSandbox);
      // What failed once without the change, in either run, is not its fault.
      baseRuns[i] = { ...b, code: first.code || b.code, stdout: `${first.stdout}\n${b.stdout}`, stderr: `${first.stderr}\n${b.stderr}` };
      nextRuns[i] = await run(c, tree, candidateSandbox);
      retried.add(i);
    }
    receipt.baseSteps = checks.map((c, i) => step(c, baseRuns[i]!));
    receipt.candidateSteps = checks.map((c, i) => ({ ...step(c, nextRuns[i]!), ...(retried.has(i) ? { retried: true as const } : {}) }));
    const verdict = judge(checks, baseRuns, nextRuns, trees);
    receipt.preExistingFailures = verdict.preExisting;
    if (verdict.regressions.length) { receipt.reasons.push(...verdict.regressions.map(r => redact(`regression: ${r}`, secrets))); return "fail"; }
    if (verdict.unusable.length) { receipt.reasons.push(`the repository does not install even before the change: ${verdict.unusable.join(", ")}`); return "no-check"; }
    if (!verdict.proven.length) { receipt.reasons.push("no check of the repository passed on the candidate: give one with --run"); return "no-check"; }
    if (majorCandidate) {
      const testedBoth = checks.some((c, i) =>
        !INSTALL.test(c.command) && !c.hollow && isTestCommand(c.command)
        && baseRuns[i]!.code === 0 && !baseRuns[i]!.timedOut
        && nextRuns[i]!.code === 0 && !nextRuns[i]!.timedOut
        && !HOLLOW_OUTPUT.test(`${nextRuns[i]!.stdout}\n${nextRuns[i]!.stderr}`),
      );
      if (!testedBoth) { receipt.reasons.push("a major upgrade requires at least one passing test check before and after"); return "no-check"; }
      receipt.major = majorCandidate;
    }

    receipt.partial = receipt.remaining.length > 0;
    receipt.commit = await git(["commit-tree", frozen, "-p", receipt.base, "-m", commitMessage(receipt, verdict.proven)]);
    await git(["branch", branch, receipt.commit]);
    receipt.branch = branch; receipt.worktree = origin;
    return "pass";
  };

  try {
    receipt.verdict = await run();
  } catch (error) {
    receipt.reasons.push(redact((error as Error).message, secrets));
  } finally {
    for (const sb of sandboxes) sb.close();
    if (origin) for (const dir of [baseTree, tree]) await execute(["git", ...gitOptions, "worktree", "remove", "--force", dir], origin, gitEnv, 60_000);
    // A read-only folder made by a check must not lose the receipt of a good commit.
    try { rmSync(parent, { recursive: true, force: true }); } catch { receipt.warnings.push(`left behind: ${parent}`); }
    if (clone && receipt.verdict !== "pass") rmSync(clone, { recursive: true, force: true });
  }
  // A new flaw or regression can surface only after resolution. Reprove the ordinary plan from scratch once.
  if (!fallback && appliedParents && appliedRegular && receipt.verdict === "fail") {
    const why = `combined proof with parent upgrades failed (${receipt.reasons.join("; ").slice(0, 400)})`;
    return runBump(options, env, internal, started, { base: receipt.base, why });
  }
  receipt.durationMs = Math.round(performance.now() - started);
  writeFileSync(options.out, JSON.stringify(receipt, null, 2) + "\n", { mode: 0o600 });
  return receipt;
}

export const defaultBumpReceipt = (env: Env, repo: string) => join(stateDir(env), "bump", `${repo}-${Date.now()}.json`);

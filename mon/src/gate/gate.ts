// The gate: a name in, the versions the policy allows out. Nothing is served that was not judged.
import { readFileSync } from "node:fs";
import type { Decision, Entry } from "../log";
import { type EcosystemName, type Policy, normalizeName, privateRule, releaseAgeDays } from "../policy";
import { NotFound, type Upstream, UpstreamError, type Upstreams, fetchFrom, readText } from "./net";
import { NPM_NAME } from "./npm";
import type { Malware } from "./osv";
import { type Item, type Registry, isObject } from "./registry";
import { type Verdict, judge } from "./verdict";

/** How long a judged document is served again without asking the registry. */
const TTL = 5 * 60 * 1000;
/** Path npm, pnpm and bun ask for known vulnerabilities. */
export const AUDIT = "-/npm/v1/security/advisories/bulk";
const MAX_CACHED_CHARS = 128 * 1024 * 1024;
const MAX_AUDIT_ANSWER = 32 * 1024 * 1024;

export class Refusal extends Error {
  constructor(
    readonly ecosystem: EcosystemName,
    readonly packageName: string,
    readonly version: string,
    readonly rule: string,
    readonly detail: string,
    policyFile: string,
  ) {
    super(`mon refused ${ecosystem} ${packageName}${version ? ` ${version}` : ""}: ${rule} (${detail}). ${remedy(rule, ecosystem, packageName, version, policyFile)}`);
  }
}

function remedy(rule: string, ecosystem: string, name: string, version: string, file: string): string {
  if (rule === "private-name") return `To allow it, give this name an "upstream" in "private" of ${file}.`;
  if (["unreadable", "bad-policy", "not-listed"].includes(rule)) return "No exception applies to this rule.";
  const flags =
    rule === "malware" || rule === "osv-unavailable"
      ? { malware: true }
      : rule === "new-install-script" || rule === "unknown-scripts"
        ? { installScript: true }
        : {};
  const example = JSON.stringify({ ecosystem, name, version: version || "<exact version>", reason: "<why>", until: "<YYYY-MM-DD>", ...flags });
  const wait = rule === "osv-unavailable" ? "Try again once api.osv.dev answers. " : "";
  return `${wait}To allow it, a person adds ${example} to "exceptions" in ${file}.`;
}

interface Judged {
  item: Pick<Item, "version" | "url">;
  verdict: Verdict;
}

interface Resolved {
  document: string;
  byFile: Map<string, Judged>;
  upstream: Upstream;
  /** False when OSV did not answer: asked again next time. */
  lasting: boolean;
  /** Set when every version is refused. */
  refusal?: Refusal;
}

export interface GateOptions {
  policy: () => { policy: Policy; revision: string };
  policyFile: string;
  osv: (ecosystem: EcosystemName, name: string) => Promise<Malware[] | null>;
  log: (decision: Decision) => Entry;
  upstreams: Upstreams;
  now?: () => number;
}

export function openGate({ policy: readPolicy, policyFile, osv, log, upstreams, now = Date.now }: GateOptions) {
  const cache = new Map<string, { at: number; size: number; value: Promise<Resolved> }>();

  const hidden = new Map<string, string>();

  function upstreamFor(ecosystem: EcosystemName, name: string, policy: Policy): { upstream: Upstream; isPrivate: boolean; minAgeDays: number } {
    const rule = privateRule(policy, ecosystem, name);
    if (!rule) return { upstream: upstreams[ecosystem], isPrivate: false, minAgeDays: releaseAgeDays(policy, ecosystem, name) };
    if (!rule.upstream) throw new Refusal(ecosystem, name, "", "private-name", `${rule.name} is private and has no upstream: not asked to the public registry`, policyFile);
    let authorization: string | undefined;
    if (rule.authorizationFile) {
      try {
        authorization = readFileSync(rule.authorizationFile, "utf8").trim();
      } catch {
        throw new Refusal(ecosystem, name, "", "bad-policy", `authorizationFile for ${rule.name} could not be read`, policyFile);
      }
    }
    return { upstream: { base: rule.upstream, fileOrigins: [], authorization }, isPrivate: true, minAgeDays: rule.minReleaseAgeDays ?? policy.minReleaseAgeDays };
  }

  async function load(registry: Registry, name: string, gate: string, type: string, policy: Policy): Promise<Resolved> {
    const { ecosystem } = registry;
    const { upstream, isPrivate, minAgeDays } = upstreamFor(ecosystem, name, policy);
    const [text, malware] = await Promise.all([
      fetchFrom(upstream, registry.url(upstream.base, name), { accept: registry.accept }).then((r) => readText(r)),
      // A private name is not told to OSV either.
      isPrivate ? undefined : osv(ecosystem, ecosystem === "PyPI" ? normalizeName(ecosystem, name) : name),
    ]);
    const at = now();
    let listing: ReturnType<Registry["parse"]>;
    try {
      listing = registry.parse(text, name, at);
    } catch (error) {
      throw new Refusal(ecosystem, name, "", "unreadable", `metadata not understood: ${(error as Error).message}`, policyFile);
    }
    const rules = { policy, minAgeDays, malware, blockNewInstallScripts: !isPrivate && policy.blockNewInstallScripts, now: at };
    const judged = listing.items.map((item) => ({ item, verdict: judge(ecosystem, name, item, rules) }));
    const refused = judged.filter((j) => !j.verdict.allowed);
    for (const [rule, group] of Map.groupBy(refused, (j) => j.verdict.rule!)) {
      const last = group.at(-1)!;
      const versions = [...new Set(group.map((j) => j.item.version))];
      // The same document is judged every few minutes: a line only when what is hidden changes.
      const key = [ecosystem, name, rule].join("\0");
      if (hidden.get(key) === versions.join()) continue;
      if (hidden.size > 10_000) hidden.clear();
      try {
        log({ action: "hide", ecosystem, name, versions, rule, detail: `${last.item.version}: ${last.verdict.detail}` });
        hidden.set(key, versions.join());
      } catch {
        // Do not let a broken log turn a policy refusal into a 500.
      }
    }
    const byFile = new Map<string, Judged>();
    // mon's own names first: a registry cannot make one version answer for another.
    // Only the version and URL are kept in memory, not the whole manifest.
    const brief = ({ item: { version, url }, verdict }: Judged): Judged => ({ item: { version, url }, verdict });
    for (const j of judged) {
      const key = j.item.files[0]!;
      const existing = byFile.get(key);
      if (!existing || (existing.verdict.allowed && !j.verdict.allowed)) byFile.set(key, brief(j));
    }
    for (const j of judged) for (const alias of j.item.files.slice(1)) if (!byFile.has(alias)) byFile.set(alias, brief(j));
    const kept = judged.filter((j) => j.verdict.allowed).map((j) => j.item);
    const newest = refused.at(-1);
    return {
      document: listing.render(kept, gate, type),
      byFile,
      upstream,
      lasting: malware !== null,
      ...(kept.length === 0 && newest ? { refusal: new Refusal(ecosystem, name, newest.item.version, newest.verdict.rule!, `no version left; the last one: ${newest.verdict.detail}`, policyFile) } : {}),
    };
  }

  /** One load at a time per package and type; only complete successes are kept. Without `type`, any will do. */
  function resolve(registry: Registry, name: string, gate: string, type?: string): Promise<Resolved> {
    let current: ReturnType<typeof readPolicy>;
    try {
      current = readPolicy();
    } catch (error) {
      throw new Refusal(registry.ecosystem, name, "", "bad-policy", (error as Error).message, policyFile);
    }
    const keyOf = (t: string) => [registry.ecosystem, name, current.revision, t].join("\0");
    for (const t of type ? [type] : registry.types) {
      const hit = cache.get(keyOf(t));
      const age = hit ? now() - hit.at : -1;
      if (hit && age >= 0 && age < TTL) return hit.value;
    }
    const wanted = type ?? registry.types[0]!;
    const key = keyOf(wanted);
    const entry = { at: now(), size: 0, value: load(registry, name, gate, wanted, current.policy) };
    cache.delete(key);
    cache.set(key, entry);
    entry.value.then(
      (r) => {
        if (!r.lasting && cache.get(key) === entry) return void cache.delete(key);
        entry.size = r.document.length;
        let total = [...cache.values()].reduce((n, e) => n + e.size, 0);
        for (const [old, e] of cache) {
          if (total <= MAX_CACHED_CHARS && now() - e.at < TTL) break;
          if (e === entry) continue;
          total -= e.size;
          cache.delete(old);
        }
      },
      () => cache.get(key) === entry && cache.delete(key),
    );
    return entry.value;
  }

  return {
    /**
     * npm's answer to `npm audit` for these names and versions. Private names are taken out, never told to the public registry.
     * Undefined when the question is not a list of names and versions.
     */
    async audit(question: unknown): Promise<{ answer: string; checked: number; withheld: string[] } | undefined> {
      if (typeof question !== "object" || question === null || Array.isArray(question)) return undefined;
      const entries = Object.entries(question);
      if (!entries.every(([name, versions]) => name.length <= 214 && NPM_NAME.test(name) && Array.isArray(versions) && versions.every((v) => typeof v === "string" && /^[\w.+-]{1,256}$/.test(v)))) return undefined;
      const { policy } = readPolicy();
      const [secret, open] = [true, false].map((hide) => entries.filter(([name]) => !!privateRule(policy, "npm", name) === hide)) as [typeof entries, typeof entries];
      const withheld = secret.map(([name]) => name);
      if (open.length === 0) return { answer: "{}", checked: 0, withheld };
      const response = await fetchFrom(upstreams.npm, `${upstreams.npm.base}/${AUDIT}`, { method: "POST", body: JSON.stringify(Object.fromEntries(open)), accept: "application/json" });
      const answer = await readText(response, MAX_AUDIT_ANSWER);
      let parsed: unknown;
      try {
        parsed = JSON.parse(answer);
      } catch {
        throw new UpstreamError("npm audit answer is not valid JSON");
      }
      const requested = new Set(open.map(([name]) => name));
      const advisory = (item: unknown) => isObject(item) && (Number.isInteger(item.id) || (typeof item.id === "string" && item.id.length > 0))
        && typeof item.severity === "string" && ["low", "moderate", "high", "critical", "info"].includes(item.severity);
      if (!isObject(parsed) || !Object.entries(parsed).every(([name, list]) => requested.has(name) && Array.isArray(list) && list.every(advisory))) {
        throw new UpstreamError("npm audit answer has an unexpected shape");
      }
      return { answer, checked: open.length, withheld };
    },
    /** The filtered document of a package, in one of the registry's types. */
    async document(registry: Registry, name: string, gate: string, type: string): Promise<string> {
      const resolved = await resolve(registry, name, gate, type);
      if (resolved.refusal) throw resolved.refusal;
      return resolved.document;
    },

    /** The bytes of a file, as the registry stores them. */
    async file(registry: Registry, name: string, file: string, gate: string, method: "GET" | "HEAD", suffix = ""): Promise<Response> {
      const { ecosystem } = registry;
      const { byFile, upstream } = await resolve(registry, name, gate);
      const found = byFile.get(file);
      if (!found) throw new Refusal(ecosystem, name, "", "not-listed", `${file} is not a file the registry lists for this package (withdrawn, or of another package)`, policyFile);
      const { item, verdict } = found;
      if (!verdict.allowed) throw new Refusal(ecosystem, name, item.version, verdict.rule!, verdict.detail, policyFile);
      if (verdict.exception && !suffix) {
        const { reason, until } = verdict.exception;
        log({ action: "exception", ecosystem, name, versions: [item.version], rule: verdict.rule!, detail: `${reason} (until ${until}); ${verdict.detail}` });
      }
      const target = new URL(item.url);
      target.pathname += suffix;
      return fetchFrom(upstream, target.href, { raw: true, method });
    },
  };
}

export type Gate = ReturnType<typeof openGate>;
export { NotFound, UpstreamError };

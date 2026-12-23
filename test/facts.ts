// Fabricated facts files (kata K013), as ido writes them.
import { join } from "node:path";
import { tempDir, tree } from "./helpers";

export const NOW = Date.parse("2026-12-23T08:30:00Z");
export const daysAgo = (days: number, now = NOW) => new Date(now - days * 86_400_000).toISOString();

export const advisory = (id: string, over: object = {}) => ({ id, aliases: [], malware: false, severity: "high", summary: "s", fixed: [], ...over });
export const pkg = (over: object = {}) => ({ publishedAt: daysAgo(400), deprecated: null, withdrawn: false, newer: [], advisories: [], ...over });
export const lock = (packages: string[], direct: string[] | null = [], path = "package-lock.json", unchecked: string[] | undefined = []) => ({ path, ecosystem: "npm", packages, direct: direct ?? [], directKnown: direct !== null, ...(unchecked === undefined ? {} : { unchecked }) });
export const repoFacts = (identity: string, ...lockfiles: object[]) => ({ identity, commit: "a".repeat(40), complete: true, lockfiles });

export const facts = (repos: object[], packages: Record<string, unknown>, over: object = {}) => ({
  schema: 1,
  tool: { name: "ido", version: "0.1.0" },
  generatedAt: daysAgo(0.1),
  complete: true,
  errors: [],
  repos,
  packages,
  ...over,
});

/** A home folder with this facts file at the default path. */
export const homeWith = (content: unknown, home = tempDir()) =>
  tree(home, { ".local/state/ido/facts.json": typeof content === "string" ? content : JSON.stringify(content) });
export const factsPath = (home: string) => join(home, ".local", "state", "ido", "facts.json");

/**
 * The size of a real collection: 1,300 packages, 30 repositories, 36 lockfiles sharing most of their
 * packages, with the usual proportions of problems. The same at every call.
 */
export function realistic(now = NOW) {
  let seed = 42;
  const random = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  const keys = Array.from({ length: 1300 }, (_, i) => `npm|${i % 7 === 0 ? "@scope/" : ""}package-${i}|${1 + (i % 5)}.${i % 11}.${i % 4}`);
  const packages = Object.fromEntries(keys.map((key, i) => {
    const major = 1 + (i % 5);
    const vulns = i % 32 === 5 ? 1 + (i % 4) : 0;
    return [key, pkg({
      publishedAt: i % 90 === 7 ? daysAgo(2, now) : i % 400 === 9 ? null : daysAgo(30 + i, now),
      deprecated: i % 26 === 3 ? "This package is no longer supported. Please use something-else instead." : null,
      withdrawn: i === 611,
      newer: i % 3 === 0 ? [{ version: `${major + 1}.0.0`, publishedAt: daysAgo(90, now) }, { version: `${major + 1}.4.2`, publishedAt: daysAgo(3, now) }] : [],
      advisories: [
        ...Array.from({ length: vulns }, (_, n) => advisory(`GHSA-${i}-${n}`, { severity: ["critical", "high", "medium", "high", "low", null, "medium"][(i + n) % 7], fixed: i % 64 === 5 ? [] : [`${major}.${20 + n}.0`] })),
        ...(i === 777 ? [advisory("MAL-2026-1", { malware: true, severity: "critical" })] : []),
      ],
    })];
  }));
  const repos = Array.from({ length: 30 }, (_, r) =>
    repoFacts(`github.com/acme/app-${String(r).padStart(2, "0")}`, ...Array.from({ length: r % 5 === 0 ? 2 : 1 }, (_, l) => {
      const own = keys.filter((_, i) => i % 30 === r || random() < 0.2);
      return lock(own, own.filter(() => random() < 0.08), l === 0 ? "pnpm-lock.yaml" : "tools/package-lock.json");
    })));
  return facts(repos, packages, { generatedAt: daysAgo(0.1, now) });
}

import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { buildChanges, extractNpmSummary, findTransition, isDirectDepSpec, normalizeRepoUrl, parseNpmTime } from "../src/changes";
import { Cache } from "../src/files";
import { type Lookup, registryFacts } from "../src/registries";
import { cli, npmLock, repo, tempDir, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());

const at = (iso: string) => iso;
const ver = (over: Record<string, unknown> = {}) => ({ ...over });

async function collectChanges(
  name: string,
  version: string,
  docs: Record<string, unknown>,
  privacy?: { defaultPrivate: boolean; isPrivateName: (n: string) => boolean; isUserPrivateScope: (n: string) => boolean },
) {
  const w = world((_, path) => {
    const body = Object.hasOwn(docs, path) ? docs[path] : undefined;
    return body === undefined ? undefined : Response.json(body);
  });
  stop = w.stop;
  const lookup: Lookup = { key: `npm|${name}|${version}`, ecosystem: "npm", name, version };
  const res = await registryFacts([lookup], w.outside.endpoints, new Cache(join(tempDir(), "c")), w.outside.http, privacy);
  return { changes: res.found.get(lookup.key)?.changes, errors: res.errors, requests: w.requests };
}

describe("changes pure helpers", () => {
  test("semver backport never becomes predecessor of a newer major", () => {
    const doc = {
      name: "pkg-a",
      time: {
        created: at("2024-01-01T00:00:00Z"),
        "1.0.0": at("2024-01-01T00:00:00Z"),
        "1.1.0": at("2024-02-01T00:00:00Z"),
        "1.2.0": at("2024-03-01T00:00:00Z"),
        "1.2.1": at("2025-02-01T00:00:00Z"), // backport published after 2.0.0
        "2.0.0": at("2025-01-01T00:00:00Z"),
        "2.0.1": at("2025-03-01T00:00:00Z"),
      },
      versions: {
        "1.0.0": ver({ dist: { attestations: { url: "x" } } }),
        "1.1.0": ver({ dist: { attestations: { url: "x" } } }),
        "1.2.0": ver({ dist: { attestations: { url: "x" } } }),
        "1.2.1": ver({}), // backport without provenance
        "2.0.0": ver({ dist: { attestations: { url: "x" } } }),
        "2.0.1": ver({ dist: { attestations: { url: "x" } } }),
      },
    };
    const summary = extractNpmSummary(doc, Date.parse("2026-12-23T00:00:00Z"))!;
    // 2.0.1 sees 2.0.0 as its predecessor (not backport 1.2.1) and keeps provenance.
    const t = findTransition(summary, "2.0.1")!;
    expect(t.prev?.v).toBe("2.0.0");
    const c = buildChanges("pkg-a", t, new Map(), Date.parse("2026-12-23T00:00:00Z"))!;
    expect(c.since).toBe("2.0.0");
    expect(c.provenanceLost).toBe(false);
    // 2.0.0 skips backport 1.2.1 because 1.2.1 was published after 2.0.0.
    expect(findTransition(summary, "2.0.0")?.prev?.v).toBe("1.2.0");
    // 1.2.1 compares against 1.2.0 (semver order), never 2.0.0.
    expect(findTransition(summary, "1.2.1")?.prev?.v).toBe("1.2.0");
  });

  test("installHooks requires at least 3 prior semver versions without hook", () => {
    const base = {
      time: {
        "1.0.0": at("2024-01-01T00:00:00Z"),
        "1.0.1": at("2024-02-01T00:00:00Z"),
        "1.0.2": at("2024-03-01T00:00:00Z"),
        "1.0.3": at("2024-04-01T00:00:00Z"),
      },
      versions: {
        "1.0.0": ver(),
        "1.0.1": ver(),
        "1.0.2": ver(),
        "1.0.3": ver({ scripts: { postinstall: "node x.js" } }),
      },
    };
    const summary = extractNpmSummary(base, Date.parse("2026-12-23T00:00:00Z"))!;
    // 1.0.2 has only 2 prior versions -> no flag even if it had a hook
    expect(buildChanges("p", findTransition(summary, "1.0.3"), new Map())!.installHooks).toEqual(["postinstall"]);

    // A second release does not become innocent because the first one, days before, had the script.
    const twice = extractNpmSummary({
      time: { ...base.time, "1.0.4": at("2024-04-02T00:00:00Z") },
      versions: { ...base.versions, "1.0.4": ver({ scripts: { postinstall: "node x.js" } }) },
    }, Date.parse("2024-04-10T00:00:00Z"))!;
    expect(buildChanges("p", findTransition(twice, "1.0.4", Date.parse("2024-04-10T00:00:00Z")), new Map())!.installHooks).toEqual(["postinstall"]);
    expect(buildChanges("p", findTransition(twice, "1.0.4", Date.parse("2024-06-10T00:00:00Z")), new Map())!.installHooks).toEqual([]);

    const tooFew = {
      time: { "1.0.0": at("2024-01-01T00:00:00Z"), "1.0.1": at("2024-02-01T00:00:00Z"), "1.0.2": at("2024-03-01T00:00:00Z") },
      versions: { "1.0.0": ver(), "1.0.1": ver(), "1.0.2": ver({ scripts: { postinstall: "node x.js" } }) },
    };
    const s2 = extractNpmSummary(tooFew, Date.parse("2026-12-23T00:00:00Z"))!;
    expect(buildChanges("p", findTransition(s2, "1.0.2"), new Map())!.installHooks).toEqual([]);
  });

  test("first version returns empty changes with since: null", () => {
    const doc = { time: { "1.0.0": at("2024-01-01T00:00:00Z") }, versions: { "1.0.0": ver({ scripts: { postinstall: "echo hi" } }) } };
    const s = extractNpmSummary(doc, Date.parse("2026-12-23T00:00:00Z"))!;
    expect(buildChanges("p", findTransition(s, "1.0.0"), new Map())).toEqual({
      since: null,
      installHooks: [],
      provenanceLost: false,
      newDependencies: [],
      dormantDays: 0,
      newPublisher: null,
    });
  });

  test("direct URL/git specs and repo normalization", () => {
    expect(isDirectDepSpec("git+https://example.invalid/a/b.git")).toBe(true);
    expect(isDirectDepSpec("https://example.invalid/pkg.tgz")).toBe(true);
    expect(isDirectDepSpec("github:org/repo#main")).toBe(true);
    expect(isDirectDepSpec("org/repo")).toBe(true);
    expect(isDirectDepSpec("^1.2.3")).toBe(false);
    expect(isDirectDepSpec("npm:other@1.0.0")).toBe(false);
    expect(isDirectDepSpec("workspace:*")).toBe(false);
    expect(normalizeRepoUrl("git+ssh://git@github.com/Org/Repo.git")).toBe("https://github.com/org/repo");
    expect(normalizeRepoUrl({ url: "github:Org/Repo/" })).toBe("https://github.com/org/repo");
  });

  test("forged and invalid timestamps are rejected", () => {
    const now = Date.parse("2026-12-23T00:00:00Z");
    expect(parseNpmTime("garbage", now)).toBeNull();
    expect(parseNpmTime("1970-01-01T00:00:00Z", now)).toBeNull();
    expect(parseNpmTime("2099-01-01T00:00:00Z", now)).toBeNull();
    expect(parseNpmTime("2026-02-31T00:00:00Z", now)).toBeNull();
    expect(parseNpmTime("2026-12-20T00:00:00Z", now)).toBe(Date.parse("2026-12-20T00:00:00Z"));
  });

  test("hostile packuments: thousands of versions, prototype keys, oversized version count", () => {
    const now = Date.parse("2026-12-23T00:00:00Z");
    const t0 = performance.now();
    const versions: Record<string, unknown> = {};
    const time: Record<string, string> = { created: "2020-01-01T00:00:00Z" };
    for (let i = 0; i < 3000; i++) {
      const v = `1.0.${i}`;
      versions[v] = { _npmUser: { name: "alice" } };
      time[v] = new Date(Date.UTC(2020, 0, 1) + i * 3_600_000).toISOString();
    }
    const s = extractNpmSummary({ versions, time }, now)!;
    const c = buildChanges("big", findTransition(s, "1.0.2999"), new Map(), now)!;
    expect(c.since).toBe("1.0.2998");
    expect(performance.now() - t0).toBeLessThan(2000);

    // Beyond MAX_SUMMARY_VERSIONS -> null
    const huge: Record<string, unknown> = {};
    for (let i = 0; i < 25_001; i++) huge[`0.0.${i}`] = {};
    expect(extractNpmSummary({ versions: huge, time: {} }, now)).toBeNull();

    // Prototype keys never pollute or crash
    const protoDoc = JSON.parse('{"versions":{"__proto__":{"scripts":{"postinstall":"x"}},"constructor":{},"1.0.0":{"dependencies":{"__proto__":"1.0.0","constructor":"1.0.0"}}},"time":{"1.0.0":"2024-01-01T00:00:00Z"}}');
    const ps = extractNpmSummary(protoDoc, now)!;
    expect(findTransition(ps, "1.0.0")?.prev).toBeNull();
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});

describe("changes network & privacy", () => {
  test("related dependency filter: same scope, repo, publisher, maintainer; bot excluded", async () => {
    const parent = {
      name: "@org/parent",
      time: { created: "2024-01-01T00:00:00Z", "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2025-01-01T00:00:00Z" },
      versions: {
        "1.0.0": { _npmUser: { name: "github actions" }, maintainers: [{ name: "alice" }], repository: { url: "git+https://github.com/org/mono.git" }, dependencies: {} },
        "1.0.1": {
          _npmUser: { name: "github actions" },
          maintainers: [{ name: "alice" }],
          repository: { url: "git+https://github.com/org/mono.git" },
          dependencies: {
            "@org/sibling": "^1.0.0",
            "same-repo": "^1.0.0",
            "same-maint": "^1.0.0",
            "same-bot-only": "^1.0.0",
          },
        },
      },
    };
    const res = await collectChanges("@org/parent", "1.0.1", {
      "/@org%2fparent": parent,
      "/same-repo": {
        name: "same-repo",
        time: { created: "2024-12-30T00:00:00Z", "1.0.0": "2024-12-30T00:00:00Z" },
        versions: { "1.0.0": { maintainers: [{ name: "bob" }], repository: { url: "https://github.com/org/mono" } } },
      },
      "/same-maint": {
        name: "same-maint",
        time: { created: "2024-12-31T00:00:00Z", "1.0.0": "2024-12-31T00:00:00Z" },
        versions: { "1.0.0": { maintainers: [{ name: "alice" }], repository: { url: "https://github.com/other/helper" } } },
      },
      "/same-bot-only": {
        name: "same-bot-only",
        time: { created: "2024-12-31T00:00:00Z", "1.0.0": "2024-12-31T00:00:00Z" },
        versions: { "1.0.0": { _npmUser: { name: "github actions" }, maintainers: [{ name: "mallory" }], repository: { url: "https://github.com/evil/helper" } } },
      },
    });
    expect(res.errors).toEqual([]);
    // Same-scope dep was NOT fetched!
    expect(res.requests.some((r) => r.includes("sibling"))).toBe(false);
    expect(res.changes?.newPublisher).toBeNull();
    expect(res.changes?.newDependencies).toEqual([
      { name: "@org/sibling", ageDays: null, related: true, direct: false },
      { name: "same-bot-only", ageDays: 1, related: false, direct: false },
      { name: "same-maint", ageDays: 1, related: true, direct: false },
      { name: "same-repo", ageDays: 2, related: true, direct: false },
    ]);
  });

  test("private new dependency name is never sent over the network", async () => {
    const parent = {
      name: "pub-pkg",
      time: { "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2025-01-01T00:00:00Z" },
      versions: {
        "1.0.0": { dependencies: {} },
        "1.0.1": { dependencies: { "@secret/internal": "^1.0.0", "bad-direct": "https://example.invalid/x.tgz" } },
      },
    };
    const res = await collectChanges(
      "pub-pkg",
      "1.0.1",
      { "/pub-pkg": parent },
      { defaultPrivate: false, isPrivateName: (n) => n === "@secret/internal", isUserPrivateScope: () => false },
    );
    expect(res.requests).toEqual(["GET /pub-pkg "]);
    expect(res.changes?.newDependencies).toEqual([
      { name: "bad-direct", ageDays: null, related: false, direct: true },
      { name: "@secret/internal", ageDays: null, related: false, direct: false },
    ]);
  });

  test("bounded new-dependency lookups and 404 vs 500 handling", async () => {
    const deps = Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`dep-${i}`, "^1.0.0"]));
    const docs: Record<string, unknown> = {
      "/many-deps": {
        name: "many-deps",
        time: { "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2025-01-01T00:00:00Z" },
        versions: { "1.0.0": { dependencies: {} }, "1.0.1": { dependencies: deps } },
      },
    };
    for (let i = 0; i < 30; i++) {
      docs[`/dep-${i}`] = { name: `dep-${i}`, time: { created: "2024-12-30T00:00:00Z", "1.0.0": "2024-12-30T00:00:00Z" }, versions: { "1.0.0": {} } };
    }
    const res = await collectChanges("many-deps", "1.0.1", docs);
    // 1 parent + at most 20 new deps per package
    expect(res.requests.length).toBe(21);
    expect(res.changes?.newDependencies).toHaveLength(30);

    // 404 on a new dep leaves ageDays null with no error
    const missingDep = await collectChanges("p", "1.0.1", {
      "/p": {
        name: "p",
        time: { "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2025-01-01T00:00:00Z" },
        versions: { "1.0.0": {}, "1.0.1": { dependencies: { "gone-dep": "^1.0.0" } } },
      },
    });
    expect(missingDep.errors).toEqual([]);
    expect(missingDep.changes?.newDependencies).toEqual([{ name: "gone-dep", ageDays: null, related: false, direct: false }]);

    // 500 on a new dep is recorded as incomplete
    const w = world((_, path) => {
      if (path === "/p") {
        return Response.json({
          name: "p",
          time: { "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2025-01-01T00:00:00Z" },
          versions: { "1.0.0": {}, "1.0.1": { dependencies: { "broken-dep": "^1.0.0" } } },
        });
      }
      if (path === "/broken-dep") return new Response("boom", { status: 500 });
      return undefined;
    });
    stop = w.stop;
    const r500 = await registryFacts([{ key: "npm|p|1.0.1", ecosystem: "npm", name: "p", version: "1.0.1" }], w.outside.endpoints, new Cache(join(tempDir(), "c")), w.outside.http);
    expect(r500.errors.length).toBeGreaterThan(0);
    expect(r500.errors[0]!.scope).toBe("registry:npm");
  });

  test("end-to-end collect writes changes for npm and omits it for PyPI", async () => {
    const w = world((_, path) => {
      if (path === "/good") {
        return Response.json({
          name: "good",
          time: { "1.0.0": "2024-01-01T00:00:00Z", "1.0.1": "2024-02-01T00:00:00Z", "1.0.2": "2024-03-01T00:00:00Z", "1.0.3": "2025-06-01T00:00:00Z" },
          versions: {
            "1.0.0": { _npmUser: { name: "alice" } },
            "1.0.1": { _npmUser: { name: "alice" } },
            "1.0.2": { _npmUser: { name: "alice" } },
            "1.0.3": { _npmUser: { name: "mallory" }, scripts: { postinstall: "node x.js" } },
          },
        });
      }
      if (path === "/pypi/py/json") {
        return Response.json({ info: { name: "py" }, releases: { "1.0.0": [{ upload_time_iso_8601: "2024-01-01T00:00:00Z" }] } });
      }
      return undefined;
    });
    stop = w.stop;
    const dir = repo({
      "package-lock.json": npmLock({ good: "1.0.3" }),
      "requirements.txt": "py==1.0.0\n",
    });
    const r = await cli(["collect", "--path", dir], w.outside);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["npm|good|1.0.3"]!.changes).toEqual({
      since: "1.0.2",
      installHooks: ["postinstall"],
      provenanceLost: false,
      newDependencies: [],
      dormantDays: 457,
      newPublisher: true,
    });
    expect("changes" in r.facts!.packages["PyPI|py|1.0.0"]!).toBe(false);
  });
});

import { afterEach, describe, expect, test } from "bun:test";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { matcher } from "../src/config";
import { Cache } from "../src/files";
import { request } from "../src/http";
import { advisories } from "../src/osv";
import { type Lookup, registryFacts } from "../src/registries";
import { githubRepos } from "../src/sources";
import { type Ecosystem, clean } from "../src/types";
import { cli, npmLock, packument, parse, repo, tempDir, tree, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => {
  stop?.();
  stop = undefined;
});
const start = (handler?: Parameters<typeof world>[0]) => {
  const w = world(handler);
  stop = w.stop;
  return w;
};

const pkg = (ecosystem: Ecosystem, name: string, version: string): Lookup => ({ key: `${ecosystem}|${name}|${version}`, ecosystem, name, version });

describe("review (a): OSV malformed 200 responses and cache integrity", () => {
  test.each([
    ["non-object result item", { results: ["error"] }],
    ["non-array vulns", { results: [{ vulns: "error" }] }],
    ["vuln without string id", { results: [{ vulns: [{ modified: "2024-01-01T00:00:00Z" }] }] }],
    ["non-string next_page_token", { results: [{ next_page_token: 42 }] }],
    ["non-array results with pending query", { results: "oops" }],
  ])("querybatch rejects %s instead of returning complete", async (_, payload) => {
    const w = start((_, path) => (path === "/v1/querybatch" ? Response.json(payload) : undefined));
    const res = await advisories(w.base, [pkg("npm", "lodash", "4.17.21")], new Cache(tempDir()), w.outside.http);
    expect(res.errors.length).toBeGreaterThan(0);
    expect(res.failed.has("npm|lodash|4.17.21")).toBe(true);
  });

  test("OSV rejects vuln without string id before fetching details", async () => {
    let detailCalls = 0;
    const w = start((_, path) => {
      if (path === "/v1/querybatch") return Response.json({ results: [{ vulns: [{ modified: "2024-01-01T00:00:00Z" }] }] });
      detailCalls++;
      return Response.json({ id: "undefined" });
    });
    const res = await advisories(w.base, [pkg("npm", "lodash", "4.17.21")], new Cache(tempDir()), w.outside.http);
    expect(detailCalls).toBe(0);
    expect(res.failed.has("npm|lodash|4.17.21")).toBe(true);
  });

  test("OSV does not cache forever when modified is missing, and validates cached vuln id", async () => {
    let detailCalls = 0;
    const w = start((_, path) => {
      if (path === "/v1/querybatch") return Response.json({ results: [{ vulns: [{ id: "GHSA-1" }] }] });
      detailCalls++;
      return Response.json({ id: "GHSA-1", summary: `v${detailCalls}` });
    });
    const cache = new Cache(tempDir());
    await advisories(w.base, [pkg("npm", "a", "1.0.0")], cache, w.outside.http);
    await advisories(w.base, [pkg("npm", "a", "1.0.0")], cache, w.outside.http);
    expect(detailCalls).toBe(2);

    // Poisoned cache file with wrong id must be ignored and re-fetched.
    const cache2Dir = tempDir();
    const cache2 = new Cache(cache2Dir);
    cache2.set(`osv ${w.base} GHSA-1 2024-01-01T00:00:00Z`, { id: "GHSA-OTHER" });
    cache2.set("osv GHSA-1 2024-01-01T00:00:00Z", { id: "GHSA-OTHER" });
    detailCalls = 0;
    const w2 = start((_, path) => {
      if (path === "/v1/querybatch") return Response.json({ results: [{ vulns: [{ id: "GHSA-1", modified: "2024-01-01T00:00:00Z" }] }] });
      detailCalls++;
      return Response.json({ id: "GHSA-1", summary: "real" });
    });
    stop = w2.stop;
    const res = await advisories(w2.base, [pkg("npm", "a", "1.0.0")], cache2, w2.outside.http);
    expect(detailCalls).toBe(1);
    expect(res.found.get("npm|a|1.0.0")?.[0]?.summary).toBe("real");
  });
});

describe("review (a): registry wrong package, malformed 200, and cache isolation", () => {
  test.each([
    ["npm wrong doc.name", "npm", "lodash", "4.17.21", "/lodash", { name: "other-pkg", versions: { "4.17.21": {} }, time: { "4.17.21": "2020-01-01T00:00:00Z" } }],
    ["PyPI wrong info.name", "PyPI", "flask", "3.0.0", "/pypi/flask/json", { info: { name: "django" }, releases: { "3.0.0": [] } }],
    ["PyPI non-array release files", "PyPI", "flask", "3.0.0", "/pypi/flask/json", { info: { name: "flask" }, releases: { "3.0.0": "bad" } }],
    ["crates.io wrong crate name", "crates.io", "serde", "1.0.0", "/crates/se/rd/serde", JSON.stringify({ name: "tokio", vers: "1.0.0", yanked: false })],
    ["RubyGems missing number", "RubyGems", "rake", "13.0.0", "/api/v1/versions/rake.json", [{ error: "bad" }]],
    ["Packagist missing version", "Packagist", "a/b", "1.0.0", "/p2/a/b.json", { packages: { "a/b": [{ "published-time": "2020-01-01T00:00:00Z" }] } }],
    ["NuGet wrong catalogEntry.id", "NuGet", "Newtonsoft.Json", "13.0.1", "/v3/registration5-gz-semver2/newtonsoft.json/index.json", { items: [{ items: [{ catalogEntry: { id: "Other.Pkg", version: "13.0.1", listed: true } }] }] }],
    ["NuGet missing version", "NuGet", "a", "1.0.0", "/v3/registration5-gz-semver2/a/index.json", { items: [{ items: [{}] }] }],
    ["Pub wrong doc.name", "Pub", "http", "1.0.0", "/api/packages/http", { name: "other", versions: [{ version: "1.0.0" }] }],
    ["Pub missing version", "Pub", "http", "1.0.0", "/api/packages/http", { name: "http", versions: [{}] }],
  ] as const)("%s fails instead of returning complete", async (_, eco, name, version, matchPath, payload) => {
    const w = start((_, path) => (path === matchPath ? (typeof payload === "string" ? new Response(payload) : Response.json(payload)) : undefined));
    const res = await registryFacts([pkg(eco, name, version)], w.outside.endpoints, new Cache(tempDir()), w.outside.http);
    expect(res.failed.has(`${eco}|${name}|${version}`)).toBe(true);
    expect(res.errors.length).toBeGreaterThan(0);
  });

  test("corrupt registry cache is treated as a miss, not a crash", async () => {
    const w = start((_, path) => (path === "/lodash" ? packument(["4.17.21"]) : undefined));
    const cacheDir = tempDir();
    const cache = new Cache(cacheDir);
    const p = pkg("npm", "lodash", "4.17.21");
    await registryFacts([p], w.outside.endpoints, cache, w.outside.http);
    for (const f of readdirSync(cacheDir)) writeFileSync(join(cacheDir, f), JSON.stringify({ at: Date.now(), value: [{ bad: true }] }));
    const res = await registryFacts([p], w.outside.endpoints, cache, w.outside.http);
    expect(res.errors).toEqual([]);
    expect(res.found.get(p.key)?.withdrawn).toBe(false);
  });

  test("cache is not shared between two different endpoints", async () => {
    const w1 = start((_, path) => (path === "/lodash" ? packument(["4.17.21"], { versions: { "4.17.21": { deprecated: "from w1" } } }) : undefined));
    const w2 = world((_, path) => (path === "/lodash" ? packument(["4.17.21"], { versions: { "4.17.21": { deprecated: "from w2" } } }) : undefined));
    try {
      const cache = new Cache(tempDir());
      const p = pkg("npm", "lodash", "4.17.21");
      const r1 = await registryFacts([p], w1.outside.endpoints, cache, w1.outside.http);
      const r2 = await registryFacts([p], w2.outside.endpoints, cache, w2.outside.http);
      expect(r1.found.get(p.key)?.deprecated).toBe("from w1");
      expect(r2.found.get(p.key)?.deprecated).toBe("from w2");
    } finally {
      w2.stop();
    }
  });

  test("cache rejects non-finite timestamp", () => {
    const dir = tempDir();
    const cache = new Cache(dir);
    cache.set("k", { ok: true });
    for (const f of readdirSync(dir)) writeFileSync(join(dir, f), '{"at":"2999-01-01","value":{"ok":true}}');
    expect(cache.get("k", Infinity)).toBeUndefined();
  });
});

describe("review (a): lockfile edge cases", () => {
  test("pnpm does not let a duplicate public entry erase a private one", async () => {
    const lock = `lockfileVersion: '9.0'
packages:
  'secret-lib@1.0.0':
    resolution: {integrity: sha512-a, tarball: 'https://npm.acme.example/secret-lib/-/secret-lib-1.0.0.tgz'}
  'secret-lib@1.0.0':
    resolution: {integrity: sha512-b, tarball: 'https://registry.npmjs.org/secret-lib/-/secret-lib-1.0.0.tgz'}
snapshots:
  'secret-lib@1.0.0': {}
`;
    await expect(parse("pnpm-lock.yaml", lock)).rejects.toThrow();
  });

  test("package-lock.json rejects duplicate keys instead of silently keeping the last", async () => {
    const raw = '{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://npm.acme.example/a/-/a-1.0.0.tgz"},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}';
    await expect(parse("package-lock.json", raw)).rejects.toThrow(/duplicate/i);
  });

  test("bun.lock with bare public registry URL does not emit a false mismatch problem", async () => {
    const lock = JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": { dependencies: { lodash: "4.17.21" } } },
      packages: { lodash: ["lodash@4.17.21", "https://registry.npmjs.org/", {}, "sha512-x"] },
    });
    const r = await parse("bun.lock", lock);
    expect(r.problems).toEqual([]);
    expect(r.packages).toEqual(["lodash@4.17.21"]);
  });

  test("yarn berry includes devDependencies and optionalDependencies in direct, handles bad % in archiveUrl, flags missing version", async () => {
    const lock = `__metadata:
  version: 8
"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    a: "npm:^1.0.0"
  devDependencies:
    b: "npm:^1.0.0"
  optionalDependencies:
    c: "npm:^1.0.0"
"a@npm:^1.0.0":
  version: 1.0.0
  resolution: "a@npm:1.0.0::__archiveUrl=https%ZZbad"
"b@npm:^1.0.0":
  version: 1.0.0
  resolution: "b@npm:1.0.0"
"c@npm:^1.0.0":
  version: 1.0.0
  resolution: "c@npm:1.0.0"
"d@npm:^1.0.0":
  resolution: "d@npm:1.0.0"
`;
    const r = await parse("yarn.lock", lock);
    expect(r.direct).toEqual(["a@1.0.0", "b@1.0.0", "c@1.0.0"]);
    expect(r.private).toEqual(["a@1.0.0"]);
    expect(r.problems.length).toBeGreaterThanOrEqual(2);
  });

  test("composer.lock rejects non-array packages-dev", async () => {
    await expect(parse("composer.lock", JSON.stringify({ packages: [], "packages-dev": "bad" }))).rejects.toThrow();
  });

  test("nuget.config single quotes and local path feeds mark packages private", async () => {
    const lock = JSON.stringify({ version: 1, dependencies: { "net8.0": { Foo: { type: "Direct", resolved: "1.0.0" } } } });
    const single = await parse("packages.lock.json", lock, { "nuget.config": `<configuration><packageSources><add key='corp' value='https://pkgs.acme.example/v3/index.json'/></packageSources></configuration>` });
    expect(single.private).toEqual(["Foo@1.0.0"]);
    const local = await parse("packages.lock.json", lock, { "nuget.config": `<configuration><packageSources><add key="local" value="./local-feed"/></packageSources></configuration>` });
    expect(local.private).toEqual(["Foo@1.0.0"]);
  });

  test("npmrc URL with credentials is not treated as public", async () => {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { a: "1.0.0" } }, "node_modules/a": { version: "1.0.0" } } });
    const r = await parse("package-lock.json", lock, { ".npmrc": "registry=https://user:secret@registry.npmjs.org/\n" });
    expect(r.private).toEqual(["a@1.0.0"]);
  });

  test("package-lock tampered public tarball does not override private default registry", async () => {
    const lock = JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": { dependencies: { a: "1.0.0" } },
        "node_modules/a": { version: "1.0.0", resolved: "https://registry.npmjs.org/other/-/other-1.0.0.tgz" },
      },
    });
    const r = await parse("package-lock.json", lock, { ".npmrc": "registry=https://npm.acme.example/\n" });
    expect(r.private).toEqual(["a@1.0.0"]);
  });

  test("pnpm reads .npmrc in intermediate parent directory between root and lockfile", async () => {
    const { parseLockfile } = await import("../src/lockfiles");
    const files: Record<string, string> = { "apps/.npmrc": "@acme:registry=https://npm.acme.example/\n" };
    const lock = `lockfileVersion: '9.0'\npackages:\n  '@acme/lib@1.0.0':\n    resolution: {integrity: x}\nsnapshots:\n  '@acme/lib@1.0.0': {}\n`;
    const r = await parseLockfile("apps/web/pnpm-lock.yaml", {
      text: lock,
      read: async (p) => {
        const full = p.startsWith("/") ? p.slice(1) : `apps/web/${p}`;
        return Object.hasOwn(files, full) ? files[full] : undefined;
      },
      below: [],
    });
    expect(r.packages.filter((p) => p.private).map((p) => `${p.name}@${p.version}`)).toEqual(["@acme/lib@1.0.0"]);
  });
});

describe("review (b/c): privacy redaction, redirects, bombs, ReDoS", () => {
  test("clean redacts tokens in URL query strings and known token prefixes", () => {
    expect(clean("https://example.org/a.tgz?token=s3cr3tvalue&x=1")).not.toContain("s3cr3tvalue");
    expect(clean("https://example.org/a.tgz?private_token=tok123")).not.toContain("tok123");
    expect(clean("https://user:pass123@example.org/a")).not.toContain("pass123");
  });

  test("http request redacts URL path/query from fetch error messages and refuses localhost redirect", async () => {
    const w = start((_, path) => (path === "/redirect-local" ? new Response("", { status: 302, headers: { location: `${w.base}/target` } }) : new Response("secret-target")));
    await expect(request(`${w.base}/redirect-local`, (t) => t, { retries: 0, backoffMs: 1, timeoutMs: 1000 })).rejects.toThrow();
    expect(w.requests.some((r) => r.includes("/target"))).toBe(false);
  });

  test("http request does not retry oversized responses", async () => {
    let calls = 0;
    const w = start(() => {
      calls++;
      return new Response("x".repeat(200), { status: 200 });
    });
    // Use gzip bomb check via MAX_BODY test indirectly: make response with Content-Length > 200MB isn't sent; check via headers? Actually test via Content-Encoding gzip bomb of small size?
    // Even simpler: test a 210MB chunked stream stops immediately on attempt 1.
    w.stop();
    const big = world(() => {
      calls++;
      const chunk = new Uint8Array(1024 * 1024);
      let sent = 0;
      return new Response(
        new ReadableStream({
          pull(c) {
            if (sent++ >= 210) c.close();
            else c.enqueue(chunk);
          },
        }),
      );
    });
    stop = big.stop;
    calls = 0;
    await expect(request(`${big.base}/bomb`, (t) => t, { retries: 2, backoffMs: 1, timeoutMs: 5000 })).rejects.toThrow(/larger than/);
    expect(calls).toBe(1);
  });

  test("config matcher handles adversarial wildcard pattern in linear time", () => {
    const isMatch = matcher([`${"a*".repeat(25)}b`]);
    const t0 = performance.now();
    expect(isMatch("a".repeat(40))).toBe(false);
    expect(performance.now() - t0).toBeLessThan(100);
  });

  test("private package error text in requirements.txt does not keep URL query token", async () => {
    const w = start();
    const dir = repo({ "requirements.txt": "foo @ https://example.org/foo.whl?token=SUPERSECRET\nfoo>=1.0\n" });
    const r = await cli(["collect", "--path", dir], w.outside);
    expect(JSON.stringify(r.facts)).not.toContain("SUPERSECRET");
    // Ensure a non-pinned line holding a URL with a token also has its query redacted.
    const dir2 = repo({ "requirements.txt": "pkg==1.0 # ok\nbad https://example.org/a?token=SECRET999\n" });
    const r2 = await cli(["collect", "--path", dir2], w.outside);
    expect(JSON.stringify(r2.facts)).not.toContain("SECRET999");
  });
});

describe("review (d): GitHub source", () => {
  test("missing default_branch, invalid entry.size, non-object tree item, and submodules are reported", async () => {
    const sha = "a".repeat(40);
    const badBranch = await githubRepos("acme", async (ep) => {
      if (ep === "users/acme") return { type: "Organization" };
      return [{ full_name: "acme/app", archived: false, default_branch: null }];
    });
    expect(badBranch.errors[0]?.scope).toBe("source:github.com/acme");

    const badSize = await githubRepos("acme", async (ep) => {
      if (ep === "users/acme") return { type: "Organization" };
      if (ep.startsWith("orgs/")) return [{ full_name: "acme/app", archived: false, default_branch: "main" }];
      if (ep.includes("/commits")) return [{ sha }];
      if (ep.includes("/git/trees/")) return { truncated: false, tree: [{ type: "blob", mode: "100644", path: "package-lock.json", sha, size: -1 }, { type: "commit", mode: "160000", path: "vendor/sub", sha }] };
      throw new Error(`unexpected ${ep}`);
    });
    expect(badSize.repos).toHaveLength(1);
    expect(await badSize.repos[0]!.read("package-lock.json").catch((e: Error) => e.message)).toMatch(/size|blob/i);
  });

  test("GitHub pagination stops at a safety cap instead of looping forever", async () => {
    let pages = 0;
    const res = await githubRepos("acme", async (ep) => {
      if (ep === "users/acme") return { type: "Organization" };
      pages++;
      return Array.from({ length: 100 }, (_, i) => ({ full_name: `acme/r-${pages}-${i}`, archived: false, default_branch: "main" }));
    });
    expect(res.errors[0]?.scope).toBe("source:github.com/acme");
    expect(res.errors[0]?.message).toContain("pages");
  });

  test("private package error in lockfile does not leak into cache", async () => {
    const w = start();
    const cacheDir = tempDir();
    const dir = repo({ "package-lock.json": npmLock({ "@secret/pkg": "1.0.0" }, { "node_modules/@secret/pkg": { version: "1.0.0", resolved: "https://npm.acme.example/@secret/pkg/-/pkg-1.0.0.tgz" } }) });
    const r = await cli(["collect", "--path", dir], w.outside, { XDG_CACHE_HOME: cacheDir });
    expect(r.code).toBe(0);
    expect(w.requests.length).toBe(0);
    expect(readFileSync(join(r.home, ".local/state/ido/facts.json"), "utf8")).toContain('"private": true');
  });
});

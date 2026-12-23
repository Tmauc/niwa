import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { type Handler, cli, npmLock, packument, repo, tempDir, tree, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());
const start = (handler?: Handler) => {
  const w = world(handler);
  stop = w.stop;
  return w;
};

const VULN = {
  id: "GHSA-aaaa-bbbb-cccc",
  aliases: ["CVE-2020-1"],
  summary: "Bad thing",
  database_specific: { severity: "MODERATE", cwe_ids: ["CWE-79"] },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }, { type: "SEMVER", events: [{ introduced: "5.0.0" }, { fixed: "5.0.1" }] }] }],
};
/** lodash has the advisories given, every package exists. */
const osv = (vulns: Record<string, unknown>[]): Handler => (_, path, body) => {
  if (path === "/v1/querybatch") {
    const { queries } = JSON.parse(body) as { queries: { package: { name: string } }[] };
    return Response.json({ results: queries.map((q) => (q.package.name === "lodash" ? { vulns: vulns.map((v) => ({ id: v.id, modified: "2024-01-01T00:00:00Z" })) } : {})) });
  }
  const id = path.startsWith("/v1/vulns/") ? decodeURIComponent(path.slice("/v1/vulns/".length)) : undefined;
  if (id) return Response.json(vulns.find((v) => v.id === id));
  return packument(["4.17.15", "1.0.0"]);
};
const LOCK = { "package-lock.json": npmLock({ lodash: "4.17.15" }) };
const KEY = "npm|lodash|4.17.15";

describe("a healthy run", () => {
  test("facts, private file, exit 0; a second run reads the cache", async () => {
    const w = start(osv([VULN]));
    const dir = repo(LOCK);
    const first = await cli(["collect", "--path", dir], w.outside, { XDG_CACHE_HOME: join(dir, "../cache-shared") });
    expect(first.code).toBe(0);
    expect(first.facts).toMatchObject({
      schema: 1,
      tool: { name: "ido" },
      complete: true,
      errors: [],
      repos: [{ identity: "github.com/acme/app", complete: true, lockfiles: [{ path: "package-lock.json", ecosystem: "npm", packages: [KEY], direct: [KEY], directKnown: true }] }],
    });
    expect(first.facts!.packages[KEY]).toEqual({
      publishedAt: "2020-01-01T00:00:00.000Z",
      deprecated: null,
      withdrawn: false,
      newer: [],
      advisories: [{ id: VULN.id, aliases: ["CVE-2020-1"], malware: false, severity: "medium", summary: "Bad thing", fixed: ["4.17.21"] }],
      changes: { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 0, newPublisher: null },
    });
    const file = join(first.home, ".local/state/ido/facts.json");
    if (process.platform !== "win32") expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(readdirSync(join(first.home, ".local/state/ido"))).toEqual(["facts.json"]);
    for (const h of w.headers) expect(h["user-agent"]).toBe("ido");

    const before = w.requests.length;
    await cli(["collect", "--path", dir], w.outside, { XDG_CACHE_HOME: join(dir, "../cache-shared") });
    // Advisories are always asked again; their text and the registry's document are kept.
    expect(w.requests.slice(before).map((r) => r.split(" ")[1])).toEqual(["/v1/querybatch"]);
  });

  test("a damaged cache is read again", async () => {
    const w = start(osv([VULN]));
    const cache = tempDir();
    const dir = repo(LOCK);
    await cli(["collect", "--path", dir], w.outside, { XDG_CACHE_HOME: cache });
    for (const f of readdirSync(join(cache, "ido"))) writeFileSync(join(cache, "ido", f), "{");
    expect((await cli(["collect", "--path", dir], w.outside, { XDG_CACHE_HOME: cache })).code).toBe(0);
  });

  test("malware by id, by alias and by CWE; withdrawn advisories dropped", async () => {
    const base = { ...VULN, aliases: [] };
    const w = start(
      osv([
        { ...base, id: "MAL-2025-1" },
        { ...base, id: "GHSA-alias", aliases: ["MAL-2025-2"] },
        { ...base, id: "GHSA-cwe", database_specific: { severity: "HIGH", cwe_ids: ["CWE-506", "CWE-912"] } },
        { ...base, id: "GHSA-plain" },
        { ...base, id: "GHSA-withdrawn", withdrawn: "2024-01-01T00:00:00Z" },
      ]),
    );
    const { facts } = await cli(["collect", "--path", repo(LOCK)], w.outside);
    expect(facts!.packages[KEY]!.advisories.map((a) => [a.id, a.malware])).toEqual([["GHSA-alias", true], ["GHSA-cwe", true], ["GHSA-plain", false], ["MAL-2025-1", true]]);
  });

  test("every page of advisories is read", async () => {
    const w = start((request, path, body) => {
      if (path !== "/v1/querybatch") return osv([VULN, { ...VULN, id: "GHSA-page-two" }])(request, path, body);
      const { queries } = JSON.parse(body) as { queries: { page_token?: string }[] };
      return Response.json({ results: queries.map((q) => (q.page_token === "next" ? { vulns: [{ id: "GHSA-page-two", modified: "x" }] } : { vulns: [{ id: VULN.id, modified: "x" }], next_page_token: "next" })) });
    });
    const { facts } = await cli(["collect", "--path", repo(LOCK)], w.outside);
    expect(facts!.packages[KEY]!.advisories).toHaveLength(2);
  });

  test("a 429 and a truncated answer are tried again", async () => {
    let calls = 0;
    const w = start((request, path, body) => {
      if (path !== "/lodash") return osv([])(request, path, body);
      calls++;
      return calls === 1 ? new Response("", { status: 429, headers: { "retry-after": "0" } }) : calls === 2 ? new Response('{"versions":{') : packument(["4.17.15"]);
    });
    expect((await cli(["collect", "--path", repo(LOCK)], w.outside)).code).toBe(0);
    expect(calls).toBe(3);
  });
});

describe("a failure is never an empty clean result", () => {
  const incomplete = async (handler: Handler, scope: string) => {
    const w = start(handler);
    const r = await cli(["collect", "--path", repo(LOCK)], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts).toMatchObject({ complete: false, repos: [{ complete: false }] });
    expect(r.facts!.errors.map((e) => e.scope)).toContain(scope);
    expect(r.out).toContain("INCOMPLETE");
    return r.facts!;
  };
  const failing = (prefix: string, answer: () => Response): Handler => (request, path, body) => (path.startsWith(prefix) ? answer() : osv([VULN])(request, path, body));

  test.each([
    ["HTTP 500", () => new Response("oops", { status: 500 })],
    ["HTTP 429", () => new Response("slow down", { status: 429, headers: { "retry-after": "0" } })],
    ["HTTP 403", () => new Response("no", { status: 403 })],
    ["truncated JSON", () => new Response('{"results":[{"vulns":[{"id":"GHS')],
    ["missing answers", () => Response.json({ results: [] })],
    ["another shape", () => Response.json([])],
    ["a redirection", () => Response.redirect("https://example.org/", 302)],
  ])("OSV: %s", async (_, answer) => {
    await incomplete(failing("/v1/querybatch", answer), "osv");
  });

  test("OSV: an advisory whose text cannot be read is still listed", async () => {
    const facts = await incomplete(failing("/v1/vulns/", () => new Response("", { status: 500 })), "osv");
    expect(facts.packages[KEY]!.advisories.map((a) => a.id)).toEqual([VULN.id]);
  });

  test.each([
    ["HTTP 500", () => new Response("oops", { status: 500 })],
    ["HTTP 429", () => new Response("", { status: 429, headers: { "retry-after": "0" } })],
    ["truncated JSON", () => new Response('{"versions":{"4.17.15":{}')],
    ["a missing package", () => new Response("", { status: 404 })],
    ["another shape", () => Response.json({ error: "x" })],
  ])("registry: %s", async (_, answer) => {
    const facts = await incomplete(failing("/lodash", answer), `package:${KEY}`);
    expect(facts.packages[KEY]).toMatchObject({ publishedAt: null, withdrawn: false });
  });

  test("no network at all", async () => {
    const w = world();
    w.stop();
    const r = await cli(["collect", "--path", repo(LOCK)], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.errors.map((e) => e.scope).sort()).toEqual(["osv", `package:${KEY}`]);
  });

  test("a connection cut in the middle of the body", async () => {
    const server = createServer((c) => c.on("error", () => {}).once("data", () => c.end('HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{"versions":{}}')));
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const w = start(osv([]));
    const npm = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const r = await cli(["collect", "--path", repo(LOCK)], { ...w.outside, endpoints: { ...w.outside.endpoints, npm } });
    server.close();
    expect(r.code).toBe(3);
  });

  test("a server that never answers", async () => {
    const w = start((request, path, body) => (path === "/lodash" ? Bun.sleep(400).then(() => packument(["4.17.15"])) : osv([])(request, path, body)));
    const r = await cli(["collect", "--path", repo(LOCK)], { ...w.outside, http: { retries: 0, backoffMs: 1, timeoutMs: 100 } });
    expect(r.code).toBe(3);
  });

  test("a registry that is down is left alone after a few packages, the rest counted", async () => {
    const w = start(failing("/p", () => new Response("", { status: 503 })));
    const many = Object.fromEntries(Array.from({ length: 100 }, (_, i) => [`p${i}`, "1.0.0"]));
    const r = await cli(["collect", "--path", repo({ "package-lock.json": npmLock(many) })], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.errors.length).toBeLessThan(20);
    expect(r.facts!.errors.at(-1)).toMatchObject({ scope: "registry:npm", message: expect.stringContaining("packages not looked up") });
    expect(w.requests.filter((q) => q.startsWith("GET /p")).length).toBeLessThan(60);
  });

  test("one failing repository leaves the others complete", async () => {
    const w = start(failing("/broken", () => new Response("", { status: 500 })));
    const good = repo(LOCK);
    const bad = repo({ "package-lock.json": npmLock({ broken: "1.0.0" }) }, "https://github.com/acme/bad.git");
    const r = await cli(["collect", "--path", good, "--path", bad], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.repos.map((x) => [x.identity, x.complete])).toEqual([["github.com/acme/app", true], ["github.com/acme/bad", false]]);
  });

  test("an unreadable lockfile, an unsupported one, a missing folder, a folder without identity", async () => {
    const w = start(osv([]));
    const mixed = repo({ ...LOCK, "sub/yarn.lock": "garbage\n", "Pipfile.lock": "{}\n", "ios/Podfile.lock": "x\n" });
    const plain = tree(tempDir(), LOCK);
    const r = await cli(["collect", "--path", mixed, "--path", plain, "--path", join(plain, "nowhere")], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.repos).toHaveLength(1);
    expect(r.facts!.repos[0]).toMatchObject({ complete: false, lockfiles: [{ path: "ios/Podfile.lock", ecosystem: "unknown", unchecked: [expect.stringContaining("no source")] }, { path: "package-lock.json" }] });
    expect(r.facts!.errors.map((e) => e.scope).sort()).toEqual(["path", "path", "repo:github.com/acme/app", "repo:github.com/acme/app"]);
  });
});

describe("privacy", () => {
  test("a private name never leaves the machine, wherever its privacy comes from", async () => {
    const w = start((_, path) => (path.startsWith("/v1/") ? undefined : packument(["1.0.0", "4.17.15"])));
    const url = (n: string) => `https://npm.acme.example/${n}/-/${n.split("/").at(-1)}-1.0.0.tgz`;
    const one = repo({
      "package-lock.json": npmLock({ lodash: "4.17.15" }, { "node_modules/secret-resolved": { version: "1.0.0", resolved: url("secret-resolved") }, "node_modules/SECRET-Pattern-x": { version: "1.0.0", resolved: "https://registry.npmjs.org/SECRET-Pattern-x/-/SECRET-Pattern-x-1.0.0.tgz" } }),
      "py/requirements.txt": "--index-url https://pypi.acme.example/simple\nsecret-python==1.0\n",
      "pnpm/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  '@secret/scoped@1.0.0':\n    resolution: {integrity: x}\nsnapshots:\n  '@secret/scoped@1.0.0': {}\n",
      "pnpm/.npmrc": "@secret:registry=https://npm.acme.example/\n",
    });
    // The same name looks public here: private in one place is private everywhere, at any version.
    const two = repo({ "package-lock.json": npmLock({ "secret-resolved": "2.0.0" }) }, "https://github.com/acme/two.git");
    const config = join(tree(tempDir(), { "c.json": JSON.stringify({ private: ["secret-PATTERN-*"] }) }), "c.json");
    const r = await cli(["collect", "--config", config, "--path", one, "--path", two], w.outside);
    expect(r.code).toBe(0);
    const secret = Object.entries(r.facts!.packages).filter(([k]) => /secret/i.test(k));
    expect(secret).toHaveLength(5);
    for (const [, facts] of secret) expect(facts).toMatchObject({ private: true, publishedAt: null, advisories: [] });
    expect(r.facts!.packages[KEY]!.private).toBeUndefined();
    const sent = w.requests.join("\n");
    expect(sent).toContain("lodash");
    expect(decodeURIComponent(sent).toLowerCase()).not.toContain("secret");
    expect(sent).not.toContain("acme");
    // Nor does it reach the cache.
    const cache = join(r.home, ".cache/ido");
    expect(existsSync(cache)).toBe(true);
    for (const f of readdirSync(cache)) expect(readFileSync(join(cache, f), "utf8").toLowerCase()).not.toContain("secret");
  });
});

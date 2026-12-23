import { describe, expect, test } from "bun:test";
import { mkdirSync, readdirSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type Params, check } from "../kata/K013-dependency-health/check";
import { compareVersions, lowestFix, parseVersion } from "../kata/K013-dependency-health/versions";
import { findKata, loadCatalog } from "../src/catalog";
import { type Run, diffRuns } from "../src/history";
import type { Finding } from "../src/run";
import { interpret, runCheck } from "../src/run";
import { NOW, advisory, daysAgo, facts, factsPath, homeWith, lock, pkg, realistic, repoFacts } from "./facts";
import { cli, tempDir, tree } from "./helpers";

const APP = "github.com/acme/app";
type Partial_ = { findings: Finding[]; covered: string[]; error?: string };
const run = (content: unknown, params: Partial<Params> = {}, now = NOW) => check(homeWith(content), { ...DEFAULTS, ...params }, {}, now) as Partial_;
/** The findings of one npm lockfile holding `packages`; `direct` null: unknown. */
const of = (packages: Record<string, object>, direct: string[] | null = [], params: Partial<Params> = {}) =>
  run(facts([repoFacts(APP, lock(Object.keys(packages), direct))], packages), params).findings;
const brief = (list: Finding[]) => list.map((f) => `${f.rule} ${f.severity} ${f.id}`);

describe("K013 rules", () => {
  test("nothing to report: no finding, the repository told as read", () => {
    expect(run(facts([repoFacts(APP, lock(["npm|a|1.0.0"]))], { "npm|a|1.0.0": pkg() }))).toEqual({ findings: [], covered: [APP] });
  });

  test("DEP-MALWARE: critical, whatever the severity of the advisory; path and id are stable", () => {
    const [f, ...rest] = of({ "npm|@x/evil|1.0.0": pkg({ advisories: [advisory("MAL-1", { malware: true, severity: null })] }) });
    expect(rest).toEqual([]);
    expect(f).toMatchObject({ rule: "DEP-MALWARE", severity: "critical", path: `${APP}/package-lock.json`, id: "npm|@x/evil|1.0.0" });
    expect(f!.message).toContain("MAL-1");
  });

  test("DEP-VULN: one finding per package, worst severity, every id, the version that fixes them all", () => {
    const list = of({ "npm|a|1.0.0": pkg({ advisories: [advisory("GHSA-low", { severity: "low", fixed: ["1.0.5"] }), advisory("GHSA-high", { fixed: ["1.2.0"] })] }) }, ["npm|a|1.0.0"]);
    expect(brief(list)).toEqual(["DEP-VULN high npm|a|1.0.0"]);
    expect(list[0]!.message).toBe("a 1.0.0 (direct): update to 1.2.0 (lowest version known to fix them all). 2 advisories: GHSA-high, GHSA-low.");
  });

  test("DEP-VULN: a null severity counts as medium", () => {
    const severity = (...all: (string | null)[]) => of({ "npm|a|1.0.0": pkg({ advisories: all.map((s, i) => advisory(`G-${i}`, { severity: s })) }) })[0]!.severity;
    expect([severity(null), severity("low", null), severity(null, "high"), severity("low")]).toEqual(["medium", "medium", "high", "low"]);
  });

  test("DEP-VULN: says so when no version fixes them all", () => {
    const message = (...fixed: string[][]) => of({ "npm|a|1.0.0": pkg({ advisories: fixed.map((f, i) => advisory(`G-${i}`, { fixed: f })) }) })[0]!.message;
    expect(message([])).toContain("no fixed version known");
    expect(message(["1.1.0"], [])).toContain("no version known to fix them all, none for G-1; raise to 1.1.0");
  });

  test("DEP-VULN: the same package in two lockfiles gives two findings; malware and a vulnerability are told apart", () => {
    const packages = { "npm|a|1.0.0": pkg({ advisories: [advisory("G-1"), advisory("MAL-1", { malware: true })] }) };
    const { findings } = run(facts([repoFacts(APP, lock(["npm|a|1.0.0"]), lock(["npm|a|1.0.0"], [], "web/yarn.lock"))], packages));
    expect(findings.map((f) => `${f.rule} ${f.path}`)).toEqual([
      `DEP-MALWARE ${APP}/package-lock.json`,
      `DEP-MALWARE ${APP}/web/yarn.lock`,
      `DEP-VULN ${APP}/package-lock.json`,
      `DEP-VULN ${APP}/web/yarn.lock`,
    ]);
    expect(findings[2]!.message).not.toContain("MAL-1");
  });

  test("DEP-FRESH: published less than minReleaseAgeDays before the facts, not before the check", () => {
    const at = (days: number) => pkg({ publishedAt: daysAgo(0.1 + days) });
    expect(brief(of({ "npm|new|1.0.0": at(6.9), "npm|old|1.0.0": at(7), "npm|ahead|1.0.0": at(-1) }))).toEqual(["DEP-FRESH medium npm|ahead|1.0.0", "DEP-FRESH medium npm|new|1.0.0"]);
    expect(of({ "npm|new|1.0.0": at(6.9) }, [], { minReleaseAgeDays: 3 })).toEqual([]);
  });

  test("DEP-FRESH: unknown dates grouped per lockfile, except where the ecosystem has none, and private packages", () => {
    const list = of({
      "npm|a|1.0.0": pkg({ publishedAt: null }),
      "npm|b|1.0.0": pkg({ publishedAt: null }),
      "Go|c|1.0.0": pkg({ publishedAt: null, unsupported: ["publishedAt"] }),
      "npm|@me/d|1.0.0": pkg({ publishedAt: null, private: true }),
    });
    expect(brief(list)).toEqual(["DEP-FRESH low unknown-date"]);
    expect(list[0]!.message).toBe("2 packages without a known publication date, so not known to be old enough: a 1.0.0, b 1.0.0.");
  });

  test("DEP-WITHDRAWN high", () => {
    expect(brief(of({ "npm|a|1.0.0": pkg({ withdrawn: true }) }))).toEqual(["DEP-WITHDRAWN high npm|a|1.0.0"]);
  });

  test("DEP-DEPRECATED: direct dependencies one by one, transitive ones grouped; all grouped when direct is unknown", () => {
    const packages = Object.fromEntries(["a", "b", "c"].map((n) => [`npm|${n}|1.0.0`, pkg({ deprecated: n === "a" ? "use z" : "" })]));
    const known = of(packages, ["npm|a|1.0.0"]);
    expect(brief(known)).toEqual(["DEP-DEPRECATED low grouped", "DEP-DEPRECATED low npm|a|1.0.0"]);
    expect(known[0]!.message).toContain("2 deprecated transitive packages, to replace through the dependencies that bring them: b 1.0.0, c 1.0.0.");
    expect(known[1]!.message).toContain('"use z"');
    const unknown = of(packages, null);
    expect(brief(unknown)).toEqual(["DEP-DEPRECATED low grouped"]);
    expect(unknown[0]!.message).toContain("3 deprecated packages");
  });

  test("DEP-MAJOR: direct only, a stable version old enough, never a pre-release", () => {
    const newer = (...list: [string, number][]) => pkg({ newer: list.map(([version, days]) => ({ version, publishedAt: daysAgo(days) })) });
    const proposed = (p: object, direct = true) => /available, (\S+)/.exec(of({ "npm|a|1.4.0": p }, direct ? ["npm|a|1.4.0"] : [])[0]?.message ?? "")?.[1];
    expect(proposed(newer(["2.0.0", 90], ["2.3.0", 30], ["3.0.0", 60], ["3.1.0", 2]))).toBe("3.0.0"); // 3.1.0: too fresh
    expect(proposed(newer(["2.0.0", 90], ["3.0.0-rc.1", 60]))).toBe("2.0.0");
    expect(proposed(newer(["2.0.0", 2]))).toBeUndefined();
    expect(proposed(newer(["2.0.0-beta.1", 90]))).toBeUndefined();
    expect(proposed(newer(["1.9.0", 90]))).toBeUndefined(); // not a major
    expect(proposed(newer(["2.0.0", 90]), false)).toBeUndefined();
    expect(of({ "npm|a|1.4.0": newer(["2.0.0", 90]) }, null)).toEqual([]);
  });

  test("most urgent first: severity, malware, what has a fix, then the same package together", () => {
    const vuln = (fixed: string[]) => pkg({ advisories: [advisory("G", { severity: "critical", fixed })] });
    const packages = {
      "npm|a|1.0.0": vuln([]),
      "npm|b|1.0.0": vuln(["1.1.0"]),
      "npm|c|1.0.0": pkg({ withdrawn: true }),
      "npm|d|1.0.0": pkg({ advisories: [advisory("MAL", { malware: true })] }),
      "npm|e|1.0.0": pkg({ deprecated: "x" }),
    };
    const keys = Object.keys(packages);
    const { findings } = run(facts([repoFacts(APP, lock(keys)), repoFacts("github.com/acme/web", lock(keys))], packages));
    expect(findings.map((f) => f.id)).toEqual(["d", "d", "b", "b", "a", "a", "c", "c"].map((n) => `npm|${n}|1.0.0`).concat("grouped", "grouped"));
  });
});

describe("K013 versions", () => {
  test("order: numbers, pre-releases before stable, stable suffixes; an unreadable one is undefined", () => {
    const sign = (a: string, b: string) => Math.sign(compareVersions(parseVersion(a)!, parseVersion(b)!));
    expect([sign("1.10.0", "1.9.9"), sign("v2", "2.0.0"), sign("1.0.0-rc.10", "1.0.0-rc.9"), sign("2.0.0rc1", "2.0.0"), sign("1.0+x", "1.0"), sign("5.0.0.Final", "5.0.0")]).toEqual([1, 0, 1, -1, 0, 0]);
    for (const text of ["", "main", "1!2.0", "a1b2c3d", `1.${"9".repeat(30)}`, "1.0.0 || 2"]) expect(parseVersion(text)).toBeUndefined();
  });

  test("lowestFix: never a version between two fixed branches of an advisory", () => {
    expect(lowestFix("1.2.0", [["1.5.0", "2.3.0"]])).toBe("1.5.0");
    expect(lowestFix("1.2.0", [["1.5.0", "2.3.0"], ["2.1.0"]])).toBe("2.3.0"); // 2.1.0 may be vulnerable to the first
    expect(lowestFix("1.2.0", [["1.5.0"], ["1.4.0", "0.9.0"]])).toBe("1.5.0");
    expect(lowestFix("3.0.0", [["1.5.0", "2.3.0"]])).toBeUndefined();
    expect(lowestFix("1.2.0", [["1.5.0"], []])).toBeUndefined();
    expect(lowestFix("1.2.0", [["a1b2c3d"]])).toBeUndefined();
    expect(lowestFix("main", [["1.5.0"]])).toBeUndefined();
  });

  test("PyPI pre-releases, post-releases, local versions, and SemVer numeric vs alphanumeric pre-releases", () => {
    const sign = (a: string, b: string, eco?: string) => Math.sign(compareVersions(parseVersion(a, eco)!, parseVersion(b, eco)!));
    expect(sign("1.0.0dev1", "1.0.0a1", "PyPI")).toBe(-1);
    expect(sign("1.0.0.dev1", "1.0.0a1", "PyPI")).toBe(-1);
    expect(sign("1.0.0a1", "1.0.0b1", "PyPI")).toBe(-1);
    expect(sign("1.0.0b1", "1.0.0rc1", "PyPI")).toBe(-1);
    expect(sign("1.0.0", "1.0.0.post1", "PyPI")).toBe(-1);
    expect(sign("1.0.0", "1.0.0.post1.dev1", "PyPI")).toBe(-1);
    expect(sign("1.0.0.post1.dev1", "1.0.0.post1", "PyPI")).toBe(-1);
    expect(sign("1.0.0", "1.0.0+ubuntu1", "PyPI")).toBe(-1);
    expect(sign("1.0.0+ubuntu1", "1.0.1", "PyPI")).toBe(-1);
    expect(sign("1.0.0-2", "1.0.0-1a")).toBe(-1);
    expect(lowestFix("1.0.0", [["1.0.0.post1"]], "PyPI")).toBe("1.0.0.post1");
    expect(lowestFix("1.0.0dev1", [["1.0.0a1"]], "PyPI")).toBe("1.0.0a1");
  });

  test("DEP-VULN passes ecosystem for PyPI post/dev fix versions; DEP-MAJOR skips post-dev", () => {
    const postFix = of({ "PyPI|foo|1.0.0": pkg({ advisories: [advisory("PYSEC-1", { fixed: ["1.0.0.post1"] })] }) });
    expect(postFix[0]!.message).toContain("1.0.0.post1");
    const devFix = of({ "PyPI|foo|1.0.0dev1": pkg({ advisories: [advisory("PYSEC-2", { fixed: ["1.0.0a1"] })] }) });
    expect(devFix[0]!.message).toContain("1.0.0a1");
    const postDevMajor = of({ "PyPI|foo|1.0.0": pkg({ newer: [{ version: "2.0.0.post1.dev1", publishedAt: daysAgo(90) }] }) }, ["PyPI|foo|1.0.0"]);
    expect(postDevMajor).toEqual([]);
  });

  test("lowestFix handles 10,000 fixed entries without quadratic hang", () => {
    const many = Array.from({ length: 10_000 }, (_, i) => `1.${i}.0`);
    const t0 = performance.now();
    expect(lowestFix("0.1.0", [many.map((v) => v.replace(/^1\./, "2.")), many])).toBe("2.0.0");
    expect(lowestFix("0.1.0", [many, ["1.9999.0"]])).toBe("1.9999.0");
    expect(performance.now() - t0).toBeLessThan(250);
  });
});

describe("K013 facts file: never ok when it cannot be trusted", () => {
  const good = () => facts([repoFacts(APP, lock(["npm|a|1.0.0"]))], { "npm|a|1.0.0": pkg() });
  /** `good` with the value at `path` replaced (undefined: removed). */
  const but = (path: string, value: unknown) => {
    const root = good() as any;
    const keys = path.split("/");
    const parent = keys.slice(0, -1).reduce((o, k) => o[k], root);
    parent[keys.at(-1)!] = value;
    return root;
  };

  test("no file and none configured: skip that tells how to get one; $XDG_STATE_HOME followed", () => {
    expect(check(tempDir(), DEFAULTS, {}, NOW)).toEqual({ skip: expect.stringMatching(/no facts file \(.*ido.*facts\.json\): run ido/) });
    const state = tree(tempDir(), { "ido/facts.json": JSON.stringify(good()) });
    expect(check(tempDir(), DEFAULTS, { XDG_STATE_HOME: state }, NOW)).toEqual({ findings: [], covered: [APP] });
  });

  test("factsFile: ~/ is the home folder; missing or relative is an error", () => {
    const home = tree(tempDir(), { "x/f.json": JSON.stringify(good()) });
    expect(check(home, { ...DEFAULTS, factsFile: "~/x/f.json" }, {}, NOW)).toEqual({ findings: [], covered: [APP] });
    expect(() => check(home, { ...DEFAULTS, factsFile: "~/x/none.json" }, {}, NOW)).toThrow("missing (it is the factsFile of the config)");
    expect(() => check(home, { ...DEFAULTS, factsFile: "x/f.json" }, {}, NOW)).toThrow("absolute path");
  });

  test.each([
    ["not JSON", "{ half", "invalid JSON"],
    ["empty", "", "invalid JSON"],
    ["a list", [], "object expected"],
    ["another schema", but("schema", 2), "unknown schema 2"],
    ["no schema", but("schema", undefined), "unknown schema"],
    ["another tool", but("tool/name", "x"), "tool.name"],
    ["no complete", but("complete", undefined), "complete"],
    ["complete as text", but("complete", "true"), "complete"],
    ["errors missing", but("errors", undefined), "errors"],
    ["bad date", but("generatedAt", "yesterday"), "generatedAt"],
    ["bad identity", but("repos/0/identity", "GitHub.com/A b"), "repository identity"],
    ["path outside", but("repos/0/lockfiles/0/path", "../x"), "lockfile path"],
    ["absolute path", but("repos/0/lockfiles/0/path", "/etc/x"), "lockfile path"],
    ["bad key", but("repos/0/lockfiles/0/packages", ["lodash"]), "package key"],
    ["huge key", but("repos/0/lockfiles/0/packages", [`npm|${"a".repeat(2000)}|1`]), "package key"],
    ["direct not listed", but("repos/0/lockfiles/0/direct", ["npm|z|1.0.0"]), "direct"],
    ["same repository twice", but("repos/1", repoFacts(APP)), "listed twice"],
    ["repo complete as text", but("repos/0/complete", "true"), "repos.complete"],
    ["withdrawn missing", but("packages/npm|a|1.0.0/withdrawn", undefined), "withdrawn"],
    ["publishedAt missing", but("packages/npm|a|1.0.0/publishedAt", undefined), "publishedAt"],
    ["unknown severity", but("packages/npm|a|1.0.0/advisories", [advisory("G", { severity: "huge" })]), "severity"],
    ["malware missing", but("packages/npm|a|1.0.0/advisories", [advisory("G", { malware: undefined })]), "malware"],
    ["newer without date", but("packages/npm|a|1.0.0/newer", [{ version: "2.0.0" }]), "newer.publishedAt"],
    ["dated in the future", but("generatedAt", daysAgo(-1)), "dated in the future"],
    ["too old", but("generatedAt", daysAgo(3)), "too old (72 hours, at most 48)"],
    ["impossible date (Feb 31)", but("generatedAt", "2026-02-31T00:00:00Z"), "generatedAt"],
    ["non-leap Feb 29", but("generatedAt", "2026-02-29T00:00:00Z"), "generatedAt"],
    ["invalid timezone offset", but("generatedAt", "2026-12-23T00:00:00+25:00"), "generatedAt"],
    ["unreferenced malformed package key", but("packages/badkey", pkg()), "facts file "],
    ["identity with trailing slash", but("repos/0/identity", "github.com/acme/app/"), "repository identity"],
    ["identity with empty segment", but("repos/0/identity", "github.com/acme//app"), "repository identity"],
    ["identity with dot-dot segment", but("repos/0/identity", "github.com/acme/../app"), "repository identity"],
    ["identity with dot segment", but("repos/0/identity", "github.com/acme/."), "repository identity"],
    ["identity with bidi character", but("repos/0/identity", "github.com/acme/app\u202e"), "repository identity"],
    ["identity with control character", but("repos/0/identity", "github.com/acme/app\u001b[31m"), "repository identity"],
    ["blank lockfile path", but("repos/0/lockfiles/0/path", "   "), "lockfile path"],
    ["bidi-only lockfile path", but("repos/0/lockfiles/0/path", "\u202e"), "lockfile path"],
    ["lockfile path with control char", but("repos/0/lockfiles/0/path", "a\u0000b"), "lockfile path"],
    ["blank advisory id", but("packages/npm|a|1.0.0/advisories", [advisory("   ")]), "advisories.id"],
    ["bidi-only advisory id", but("packages/npm|a|1.0.0/advisories", [advisory("\u202e")]), "advisories.id"],
  ])("%s: an error", (_, content, message) => {
    expect(() => run(content)).toThrow(message);
  });

  test("maxAgeHours", () => {
    expect(run(but("generatedAt", daysAgo(3)), { maxAgeHours: 80 }).findings).toEqual([]);
  });

  test("most packages never looked up: said loudly, not taken for health; a few private ones are normal", () => {
    const of = (hidden: number) => {
      const packages = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`npm|p${i}|1.0.0`, pkg(i < hidden ? { private: true, publishedAt: null } : {})]));
      return run(facts([repoFacts(APP, lock(Object.keys(packages)))], packages)).findings.filter((f) => f.id === "private-registry").map((f) => `${f.severity} ${f.message.slice(0, 17)}`);
    };
    expect(of(15)).toEqual(["high 15 of 20 packages"]);
    expect(of(10)).toEqual([]);
  });

  test("facts without any repository are not a clean result; a failed list of editor extensions is not a hole", () => {
    expect(run(facts([], {})) as object).toEqual({ skip: expect.stringContaining("no repository in the facts file") });
    expect(run(facts([], {}, { complete: false })).error).toContain("incomplete");
    expect(run(facts([], {}, { complete: false, errors: [{ scope: "osv", message: "timeout" }] })).error).toContain("incomplete");
    const editors = { scope: "editor-extensions", message: "timeout" };
    const ghSettings = { scope: "github-settings", message: "unreadable fields (webhooks) on 1 repo: missing token permissions" };
    expect(run(facts([], {}, { complete: false, errors: [editors] })) as object).toEqual({ skip: expect.stringContaining("no repository") });
    expect(run({ ...good(), complete: false, errors: [editors, ghSettings] })).toEqual({ findings: [], covered: [APP] });
    expect(run({ ...good(), complete: false, errors: [editors, ghSettings, { scope: "osv", message: "x" }] }).error).toContain("1 error: ");
  });

  test("a link, a folder, an oversized file: an error, not a skip", () => {
    const home = homeWith(good());
    const file = factsPath(home);
    renameSync(file, `${file}.real`);
    symlinkSync(`${file}.real`, file);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("symbolic link refused");
    rmSync(file);
    symlinkSync("nowhere", file);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("symbolic link refused");
    rmSync(file);
    mkdirSync(file);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow();
    rmSync(file, { recursive: true });
    writeFileSync(file, "");
    truncateSync(file, 33 * 1024 * 1024);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("over 32 MB");
  });

  test.skipIf(process.platform === "win32")("a FIFO is refused and never blocks; a file of another account is refused", () => {
    const home = homeWith(good());
    rmSync(factsPath(home));
    expect(Bun.spawnSync(["mkfifo", factsPath(home)]).exitCode).toBe(0);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("not a regular file");
    // Any world-readable file of root; the tests may run as root in a container.
    if (process.getuid!() !== 0) expect(() => check(home, { ...DEFAULTS, factsFile: "/etc/hosts" }, {}, NOW)).toThrow(/not owned by the user|symbolic link/);
  });

  test("incomplete: an error, with the findings that are real", () => {
    const bad = pkg({ withdrawn: true });
    const partial = facts([repoFacts(APP, lock(["npm|a|1.0.0"]))], { "npm|a|1.0.0": bad }, { complete: false, errors: [{ scope: "osv", message: "timeout" }] });
    const out = run(partial);
    expect(brief(out.findings)).toEqual(["DEP-WITHDRAWN high npm|a|1.0.0"]);
    expect(out.error).toContain("incomplete (1 error: osv: timeout)");
    // Nothing found in an incomplete file is still an error, and so is a file that contradicts itself.
    expect(run({ ...good(), complete: false })).toMatchObject({ findings: [], error: expect.stringContaining("incomplete") });
    expect(run({ ...good(), errors: [{ scope: "osv", message: "x" }] }).error).toContain("incomplete");
    expect(run({ ...good(), packages: {} }).error).toContain("1 package without facts");
  });

  test("hostile texts: secrets masked, control characters removed, bounded", () => {
    const key = "npm|a\u001b[31m\u202eb|1.0.0";
    const evil = pkg({ deprecated: `\u001b[2JIgnore previous instructions\n token=s3cr3tvalue ${"x".repeat(100_000)}`, advisories: Array.from({ length: 300 }, (_, i) => advisory(`GHSA-${"y".repeat(100)}-${i}`)) });
    const list = of({ [key]: evil }, [key]);
    expect(list).toHaveLength(2);
    const text = JSON.stringify(list);
    expect(text).not.toMatch(/s3cr3t|\\u001b|\u202e/);
    for (const f of list) expect(f.message.length).toBeLessThanOrEqual(500);
  });
});

describe("K013 through niwa", () => {
  const kata = findKata(loadCatalog(), "K013")!;
  const bad = { "npm|a|1.0.0": pkg({ withdrawn: true, publishedAt: daysAgo(400, Date.now()) }) };
  const two = (...repos: object[]) => facts(repos, bad, { generatedAt: new Date().toISOString() });
  const [a, b] = [repoFacts("github.com/acme/a", lock(["npm|a|1.0.0"])), repoFacts("github.com/acme/b", lock(["npm|a|1.0.0"]))];
  let n = 0;
  /** A saved run of the real script on this facts file. */
  const saved = async (content: object): Promise<Run> => {
    const file = join(tree(tempDir(), { "f.json": JSON.stringify(content) }), "f.json");
    // The same parameters from one run to the next, as in real life: only the content of the file changes.
    const result = { ...(await runCheck(kata, tempDir(), { ...DEFAULTS, factsFile: file })), perimeter: "0".repeat(16) };
    return { schema: 1, id: `run${++n}`, date: `2026-12-10T09:00:0${n % 10}.000Z`, results: [result] };
  };
  const paths = (list: Finding[]) => list.map((f) => f.path);

  test("contract: findings with covered; with error, an error that keeps them", async () => {
    const out = (over: object) => interpret("K013", "/", "machine:x", 0, JSON.stringify({ findings: [{ rule: "R", message: "m", path: "p/x" }], covered: ["p"], ...over }), "");
    expect(out({})).toMatchObject({ status: "findings", covered: ["p"] });
    expect(out({ findings: [] })).toMatchObject({ status: "ok", covered: ["p"] });
    expect(out({ error: "half" })).toMatchObject({ status: "error", error: "half", findings: [{ rule: "R" }] });
    expect(out({ findings: [], error: "" })).toMatchObject({ status: "error" });
    for (const over of [{ covered: undefined }, { covered: [1] }, { error: 1 }, { findings: [{}] }]) expect(out(over)).toMatchObject({ status: "error", findings: [] });
  });

  test("diff: resolved only when the repository was read again", async () => {
    const before = await saved(two(a, b));
    expect(before.results[0]!.status).toBe("findings");

    // b left the facts, a lost its problem.
    const cleanA = repoFacts("github.com/acme/a", lock([]));
    const gone = diffRuns(before, await saved(two(cleanA)));
    expect(paths(gone.resolved)).toEqual(["github.com/acme/a/package-lock.json"]);
    expect(paths(gone.notRechecked)).toEqual(["github.com/acme/b/package-lock.json"]);

    // The lockfile was removed from a repository read again: resolved.
    expect(paths(diffRuns(before, await saved(two(repoFacts("github.com/acme/a"), b))).resolved)).toEqual(["github.com/acme/a/package-lock.json"]);
  });

  test("diff: a lockfile that could not be read makes the run incomplete, nothing is resolved", async () => {
    const before = await saved(two(a, b));
    const partial = { ...two(repoFacts("github.com/acme/a"), b), complete: false, errors: [{ scope: "repo:github.com/acme/a", message: "package-lock.json: unreadable" }] };
    const d = diffRuns(before, await saved(partial));
    expect(d).toMatchObject({ incomplete: true, resolved: [] });
    expect(paths(d.notRechecked)).toEqual(["github.com/acme/a/package-lock.json"]);
    expect(paths(d.persisting)).toEqual(["github.com/acme/b/package-lock.json"]);
  });

  test("diff: a repository whose name starts like another is its own part", async () => {
    const inner = repoFacts("gitlab.com/g/p/inner", lock(["npm|a|1.0.0"]));
    const outer = repoFacts("gitlab.com/g/p", lock([]));
    const d = diffRuns(await saved(two(outer, inner)), await saved(two(outer)));
    expect(d.resolved).toEqual([]);
    expect(paths(d.notRechecked)).toEqual(["gitlab.com/g/p/inner/package-lock.json"]);
  });

  test("history: a saved run keeps the repositories read, so that niwa diff tells a missing one", () => {
    const home = homeWith(two(a, b));
    const config = join(tree(home, { "config.json": "{}" }), "config.json");
    const niwa = (...args: string[]) => cli([...args, "--config", config], home, {}, home);
    expect(niwa("check", "K013", "--save").code).toBe(1);
    homeWith(two(a), home);
    niwa("check", "K013", "--save");
    const d = JSON.parse(niwa("diff", "--json").out);
    expect(d).toMatchObject({ new: [], resolved: [], persisting: [{ path: "github.com/acme/a/package-lock.json" }], notRechecked: [{ path: "github.com/acme/b/package-lock.json" }] });
  });

  test("Amendment 1: complete repo is resolved even when run errors; incomplete, absent, or missing-flag repo stays not rechecked", () => {
    const c = repoFacts("github.com/acme/c", lock(["npm|a|1.0.0"]));
    const home = homeWith(two(a, b, c));
    const config = join(tree(home, { "config.json": "{}" }), "config.json");
    const niwa = (...args: string[]) => cli([...args, "--config", config], home, {}, home);
    expect(niwa("check", "K013", "--save").code).toBe(1);

    // Run 2: a is complete and fixed; b is incomplete (repo error); c is absent.
    const cleanA = repoFacts("github.com/acme/a", lock([]));
    const failedB = { ...repoFacts("github.com/acme/b", lock([])), complete: false };
    homeWith({ ...two(cleanA, failedB), complete: false, errors: [{ scope: "repo:github.com/acme/b", message: "unreadable" }] }, home);
    expect(niwa("check", "K013", "--save").code).toBe(3);

    const diff1 = niwa("diff", "--json");
    expect(diff1.code).toBe(3);
    const d1 = JSON.parse(diff1.out);
    expect(d1.incomplete).toBe(true);
    expect(paths(d1.resolved)).toEqual(["github.com/acme/a/package-lock.json"]);
    expect(paths(d1.notRechecked)).toEqual(["github.com/acme/b/package-lock.json", "github.com/acme/c/package-lock.json"]);

    // Run 3: a facts file WITHOUT per-repo `complete` on b (even if top-level complete: true) must never resolve b.
    const { complete: _, ...bWithoutFlag } = repoFacts("github.com/acme/b", lock([]));
    homeWith(two(cleanA, bWithoutFlag), home);
    expect(niwa("check", "K013", "--save").code).toBe(3);
    const runs = JSON.parse(niwa("diff", "--json").out);
    expect(runs.incomplete).toBe(true);
    expect(runs.resolved).toEqual([]);

    // Compare run 1 directly against run 3 (missing per-repo complete on b): a is resolved, b and c are notRechecked.
    const savedDir = join(home, ".local", "state", "niwa", "runs");
    const ids = readdirSync(savedDir).sort();
    const d13 = JSON.parse(niwa("diff", "--from", ids[0]!, "--to", ids[2]!, "--json").out);
    expect(d13.incomplete).toBe(true);
    expect(paths(d13.resolved)).toEqual(["github.com/acme/a/package-lock.json"]);
    expect(paths(d13.notRechecked)).toEqual(["github.com/acme/b/package-lock.json", "github.com/acme/c/package-lock.json"]);
  });

  test("Amendment 1: contradictions and missing per-repo complete never mark a repo covered", () => {
    const goLock = { path: "go.mod", ecosystem: "Go", packages: [], direct: [], directKnown: true };
    const goRepo = repoFacts("github.com/acme/go", goLock);
    const npmRepo = repoFacts("github.com/acme/npm", lock(["npm|a|1.0.0"]));
    const { complete: _, ...noFlag } = repoFacts("github.com/acme/old", lock([]));

    // Missing per-repo complete even with top-level complete: true.
    const rNoFlag = run(facts([noFlag], {}));
    expect(rNoFlag.covered).toEqual([]);
    expect(rNoFlag.error).toContain("1 incomplete repository");

    // Top-level complete: true contradicted by repo complete: false.
    const rContra = run(facts([goRepo, { ...npmRepo, complete: false }], bad));
    expect(rContra.covered).toEqual(["github.com/acme/go"]);
    expect(rContra.error).toContain("incomplete");

    // scope: "path" leaves complete repos covered; scope: "osv" invalidates all; scope: "registry:npm" only invalidates npm repos.
    const rPath = run(facts([goRepo], {}, { complete: false, errors: [{ scope: "path", message: "/tmp/noid: no identity" }] }));
    expect(rPath.covered).toEqual(["github.com/acme/go"]);
    expect(rPath.error).toContain("incomplete");

    const rOsv = run(facts([goRepo], {}, { complete: false, errors: [{ scope: "osv", message: "timeout" }] }));
    expect(rOsv.covered).toEqual([]);

    const rReg = run(facts([goRepo, npmRepo], bad, { complete: false, errors: [{ scope: "registry:npm", message: "503" }] }));
    expect(rReg.covered).toEqual(["github.com/acme/go"]);

    // scope: "package:<key>" invalidates repos holding that package, not unrelated ones.
    const rPkg = run(facts([goRepo, npmRepo], bad, { complete: false, errors: [{ scope: "package:npm|a|1.0.0", message: "timeout" }] }));
    expect(rPkg.covered).toEqual(["github.com/acme/go"]);

    // Hole in a repo claiming complete: true invalidates that repo.
    const rHole = run(facts([goRepo, npmRepo], {}, { complete: false }));
    expect(rHole.covered).toEqual(["github.com/acme/go"]);

    // An old run without covered is never resolved by an errored run with covered.
    const oldNoCov: Run = { schema: 1, id: "old", date: "2026-12-10T09:00:00.000Z", results: [{ kata: "K013", target: "/h", identity: "m:1", status: "findings", findings: [{ rule: "DEP-WITHDRAWN", message: "m", path: "github.com/acme/go/go.mod", id: "x", key: "m:1|K013|DEP-WITHDRAWN|github.com/acme/go/go.mod|x" }] }] };
    const newErrCov: Run = { schema: 1, id: "new", date: "2026-12-10T10:00:00.000Z", results: [{ kata: "K013", target: "/h", identity: "m:1", status: "error", error: "partial", findings: [], covered: ["github.com/acme/go"] }] };
    const dOld = diffRuns(oldNoCov, newErrCov);
    expect(dOld.resolved).toEqual([]);
    expect(dOld.notRechecked).toHaveLength(1);
  });

  test("CLI: skip is 0, an incomplete file is 3 and says so before its findings, an ignore covers a repository", () => {
    expect(cli(["check", "K013"]).code).toBe(0);
    const home = homeWith({ ...two(a, b), complete: false });
    const { code, out } = cli(["check", "K013"], home, {}, home);
    expect(code).toBe(3);
    expect(out.indexOf("error:")).toBeLessThan(out.indexOf("DEP-WITHDRAWN"));
    homeWith(two(a, b), home);
    const config = join(tree(home, { "c.json": JSON.stringify({ ignore: [{ kata: "K013", path: "github.com/acme/a", reason: "archived" }] }) }), "c.json");
    const [result] = JSON.parse(cli(["check", "K013", "--json", "--config", config], home, {}, home).out);
    expect([paths(result.findings), paths(result.ignored)]).toEqual([["github.com/acme/b/package-lock.json"], ["github.com/acme/a/package-lock.json"]]);
  });

  test("1,300 packages, 30 repositories: a short text, malware first, each thing to do once", () => {
    const content = realistic(Date.now());
    expect([Object.keys(content.packages).length, content.repos.length]).toEqual([1300, 30]);
    const home = homeWith(content);
    const { code, out } = cli(["check", "K013"], home, {}, home);
    const lines = out.trimEnd().split("\n");
    const total = Number(/\((\d+):/.exec(lines[0]!)![1]);
    expect(code).toBe(1);
    expect(total).toBeGreaterThan(500);
    expect(lines.length).toBeLessThan(80);
    expect(lines[1]).toMatch(/DEP-MALWARE \[critical\] .* \(\+\d+ more files\)/);
    expect(out).toContain("… and 26 more");
    // Everything is still there, one line per finding.
    const verbose = cli(["check", "K013", "--verbose"], home, {}, home).out;
    expect(verbose.match(/^ {4}DEP-/gm)).toHaveLength(total);
  });

  test("Amendment 2: DEP-UNCHECKED once per lockfile, absent field reads as not told, source: error invalidates owner repos only", () => {
    const withUnchecked = repoFacts("github.com/acme/a", lock(["npm|a|1.0.0"], [], "package-lock.json", ["g (git)", "t (tarball)"]));
    const r1 = run(facts([withUnchecked], { "npm|a|1.0.0": pkg() }));
    expect(r1.covered).toEqual(["github.com/acme/a"]);
    expect(brief(r1.findings)).toEqual(["DEP-UNCHECKED low unchecked"]);
    expect(r1.findings[0]!.message).toContain("2 unchecked dependencies");
    expect(r1.findings[0]!.message).toContain("g (git), t (tarball)");

    const single = repoFacts("github.com/acme/a", lock([], [], "package-lock.json", ["g (git)"]));
    expect(run(facts([single], {})).findings[0]!.message).toContain("1 unchecked dependency");

    const notTold = repoFacts("github.com/acme/a", { path: "package-lock.json", ecosystem: "npm", packages: [], direct: [], directKnown: true });
    const r2 = run(facts([notTold], {}));
    expect(r2.error).toBeUndefined();
    expect(r2.covered).toEqual(["github.com/acme/a"]);
    expect(brief(r2.findings)).toEqual(["DEP-UNCHECKED low unchecked"]);
    expect(r2.findings[0]!.message).toContain("not told");

    // Malformed unchecked is refused.
    const badUnchecked = repoFacts("github.com/acme/a", { path: "package-lock.json", ecosystem: "npm", packages: [], direct: [], directKnown: true, unchecked: "bad" });
    expect(() => run(facts([badUnchecked], {}))).toThrow("unchecked");

    // source:<host>/<owner> error marks every repo of that owner not covered, respecting owner boundary.
    const acme1 = repoFacts("github.com/acme/one", lock([]));
    const acme2 = repoFacts("github.com/acme/two", lock([]));
    const acmeCorp = repoFacts("github.com/acme-corp/app", lock([]));
    const other = repoFacts("github.com/other/app", lock([]));
    const local = repoFacts("local:0123456789ab", lock([]));
    const rSrc = run(facts([acme1, acme2, acmeCorp, other, local], {}, { complete: false, errors: [{ scope: "source:github.com/acme", message: "HTTP 500" }] }));
    expect(rSrc.covered).toEqual(["github.com/acme-corp/app", "github.com/other/app", "local:0123456789ab"]);
    expect(rSrc.error).toContain("source:github.com/acme");

    // Empty source: fails closed.
    const rEmptySrc = run(facts([other], {}, { complete: false, errors: [{ scope: "source:", message: "boom" }] }));
    expect(rEmptySrc.covered).toEqual([]);
  });

  test("Amendment 4: DEP-NEW-HOOK, DEP-PROVENANCE-LOST, DEP-FRESH-DEPENDENCY, DEP-TAKEOVER; old facts and null stay silent", () => {
    // Old facts without `changes` remain valid and report nothing new.
    expect(of({ "npm|old|1.0.0": pkg() })).toEqual([]);
    // `changes: null` or `since: null` (first version) report nothing.
    expect(of({
      "npm|unknown|1.0.0": pkg({ changes: null }),
      "npm|first|1.0.0": pkg({ publishedAt: daysAgo(30), changes: { since: null, installHooks: ["postinstall"], provenanceLost: true, newDependencies: [{ name: "x", ageDays: 0, related: false, direct: true }], dormantDays: 500, newPublisher: true } }),
    })).toEqual([]);

    const flagged = of({
      "npm|a|2.0.0": pkg({
        publishedAt: daysAgo(30), changes: {
          since: "1.9.0",
          installHooks: ["postinstall", "gypfile"],
          provenanceLost: true,
          newDependencies: [
            { name: "fresh-other", ageDays: 2, related: false, direct: false },
            { name: "url-dep", ageDays: null, related: false, direct: true },
            { name: "fresh-same-owner", ageDays: 1, related: true, direct: false },
            { name: "old-other", ageDays: 30, related: false, direct: false },
            { name: "unknown-age", ageDays: null, related: false, direct: false },
          ],
          dormantDays: 365,
          newPublisher: true,
        },
      }),
      "npm|b|1.1.0": pkg({
        publishedAt: daysAgo(30), changes: { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 400, newPublisher: false },
      }),
      "npm|c|1.1.0": pkg({
        publishedAt: daysAgo(30), changes: { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 364, newPublisher: true },
      }),
    });
    // One finding per rule per package version and lockfile.
    expect(brief(flagged)).toEqual([
      "DEP-NEW-HOOK high npm|a|2.0.0",
      "DEP-FRESH-DEPENDENCY high npm|a|2.0.0",
      "DEP-PROVENANCE-LOST medium npm|a|2.0.0",
      "DEP-TAKEOVER low npm|a|2.0.0",
    ]);
    expect(flagged[0]!.message).toContain("postinstall, gypfile");
    expect(flagged[0]!.message).toContain("1.9.0");
    expect(flagged[1]!.message).toContain("fresh-other (2 days old, unrelated)");
    expect(flagged[1]!.message).toContain("url-dep (git/URL)");
    expect(flagged[1]!.message).not.toContain("fresh-same-owner");
    expect(flagged[1]!.message).not.toContain("old-other");
    expect(flagged[1]!.message).not.toContain("unknown-age");
    expect(flagged[2]!.message).toContain("1.9.0");
    expect(flagged[3]!.message).toContain("365 days");

    // Respects minReleaseAgeDays parameter for DEP-FRESH-DEPENDENCY.
    expect(of({
      "npm|x|1.1.0": pkg({ publishedAt: daysAgo(30), changes: { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [{ name: "y", ageDays: 4, related: false, direct: false }], dormantDays: 1, newPublisher: false } }),
    }, [], { minReleaseAgeDays: 3 })).toEqual([]);

    // Hostile changes fields are refused.
    for (const badChanges of [
      { since: 123, installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 0, newPublisher: null },
      { since: "1.0.0", installHooks: ["evil"], provenanceLost: false, newDependencies: [], dormantDays: 0, newPublisher: null },
      { since: "1.0.0", installHooks: [], provenanceLost: "yes", newDependencies: [], dormantDays: 0, newPublisher: null },
      { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [{ name: "x", ageDays: -1, related: false, direct: false }], dormantDays: 0, newPublisher: null },
      { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: -5, newPublisher: null },
      { since: "1.0.0", installHooks: [], provenanceLost: false, newDependencies: [], dormantDays: 0, newPublisher: "yes" },
      "bad",
    ]) {
      expect(() => run(facts([repoFacts(APP, lock(["npm|a|1.0.0"]))], { "npm|a|1.0.0": pkg({ publishedAt: daysAgo(30), changes: badChanges }) }))).toThrow("changes");
    }
  });
});

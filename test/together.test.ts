// The four tools as one: what ido writes is what niwa reads, each launcher starts, and one Bun version serves them all.
import { afterEach, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { cli as ido, npmLock, packument, repo, world } from "../ido/test/helpers";
import type { CheckResult } from "../niwa/src/run";
import { repoIdentity } from "../niwa/src/identity";
import { WINDOWS, cli as niwa, tempDir, tree } from "../niwa/test/helpers";
import { resolveTool } from "../teire/src/config";

const ROOT = join(import.meta.dir, "..");
const TOOLS = ["niwa", "ido", "mon", "teire"];

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());

const VULN = {
  id: "GHSA-aaaa-bbbb-cccc",
  summary: "Bad thing",
  database_specific: { severity: "HIGH" },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
};
/** lodash is vulnerable, every other package is fine. */
const registries = () => {
  const w = world((_, path, body) => {
    if (path === "/v1/querybatch") {
      const { queries } = JSON.parse(body) as { queries: { package: { name: string } }[] };
      return Response.json({ results: queries.map((q) => (q.package.name === "lodash" ? { vulns: [{ id: VULN.id, modified: "2024-01-01T00:00:00Z" }] } : {})) });
    }
    return path.startsWith("/v1/vulns/") ? Response.json(VULN) : packument(["4.17.15", "1.0.0"]);
  });
  stop = w.stop;
  return w.outside;
};

test("niwa judges the facts that ido collected", async () => {
  const dir = repo({ "package-lock.json": npmLock({ lodash: "4.17.15", minimist: "1.0.0" }) });
  const collected = await ido(["collect", "--path", dir], registries());
  expect(collected.code).toBe(0);
  const checked = niwa(["check", "K013", "--json"], undefined, {}, collected.home);
  const [result] = JSON.parse(checked.out) as CheckResult[];
  expect(result).toMatchObject({ kata: "K013", status: "findings", covered: ["github.com/acme/app"] });
  expect(result!.findings.filter((f) => f.rule === "DEP-VULN").map((f) => `${f.rule} ${f.severity} ${f.id} ${f.path}`)).toEqual(["DEP-VULN high npm|lodash|4.17.15 github.com/acme/app/package-lock.json"]);
  expect(JSON.stringify(result!.findings)).toContain("update to 4.17.21");
});

test("a folder with neither commit nor remote: ido and niwa give it the same name, and niwa reads its facts", async () => {
  const dir = tree(tempDir(), { "package-lock.json": npmLock({ lodash: "4.17.15" }) });
  Bun.spawnSync(["git", "init", "-q", dir]);
  const collected = await ido(["collect", "--path", dir], registries());
  const [result] = JSON.parse(niwa(["check", "K013", "--json"], undefined, {}, collected.home).out) as CheckResult[];
  expect(result).toMatchObject({ status: "findings", covered: [repoIdentity(dir).id] });
});

test("facts that ido could not complete are never clean for niwa", async () => {
  const dir = repo({ "package-lock.json": npmLock({ lodash: "4.17.15" }) });
  const w = world(() => new Response("", { status: 500 }));
  stop = w.stop;
  const collected = await ido(["collect", "--path", dir], w.outside);
  expect(collected.code).toBe(3);
  expect(niwa(["check", "K013"], undefined, {}, collected.home).code).toBe(3);
});

test("teire finds niwa and ido next to it, and every launcher starts", () => {
  for (const tool of ["niwa", "ido"] as const) expect(resolveTool(tool, undefined, { PATH: "" })).toBe(join(ROOT, tool, `${tool}${WINDOWS ? ".cmd" : ""}`));
  for (const tool of TOOLS) {
    const { stdout, exitCode } = Bun.spawnSync([join(ROOT, tool, `${tool}${WINDOWS ? ".cmd" : ""}`), "--help"], { cwd: ROOT });
    expect([tool, exitCode]).toEqual([tool, 0]);
    expect(stdout.toString()).toContain(tool);
  }
});

test("one Bun version, the same install rules in each tool, no runtime dependency", () => {
  const read = (...path: string[]) => readFileSync(join(ROOT, ...path), "utf8");
  const pkg = JSON.parse(read("package.json")) as Record<string, any>;
  const version = read(".bun-version").trim();
  expect([pkg.packageManager, pkg.engines.bun, pkg.devEngines.packageManager.version]).toEqual([`bun@${version}`, version, version]);
  expect(pkg.dependencies).toBeUndefined();
  for (const tool of TOOLS) {
    // Beside each launcher, which gives it to Bun: the file of the folder it is called from is never read.
    expect(read(tool, "bunfig.toml")).toBe(read("bunfig.toml").split("\n[test]")[0]!);
    expect(readdirSync(join(ROOT, tool))).not.toContain("package.json");
  }
});

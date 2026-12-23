import { afterEach, describe, expect, test } from "bun:test";
import { CAN_RUN, cleanUp, direct, E2E, fixture, flaw, FRESH, leaf, NPM, type Specs } from "./bump-fixture";

afterEach(cleanUp);

describe.skipIf(!CAN_RUN)("bump: the change", () => {
  test("a declared range is raised without reformatting the manifest", async () => {
    const manifest = `{\n\t"name": "fixture", "version": "1.0.0",\n\t"files": ["a", "b"],\n\t"scripts": { "test": "node -e 0" },\n\t"dependencies": {\n\t\t"leaf": "~1.0.0"\n\t}\n}`;
    const f = await fixture({ specs: { leaf: { "1.0.0": flaw("1.1.0"), "1.1.0": {} } }, dependencies: { leaf: "~1.0.0" }, npm: { leaf: "1.0.0" }, files: { "package.json": manifest } });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied[0]?.strategy]).toEqual(["pass", "direct"]);
    expect(await f.git("show", `${r.commit}:package.json`)).toBe(manifest.replace("~1.0.0", "~1.1.0"));
  }, E2E);

  test("an override is scoped to the parent that needs it, keeps the comments and is told", async () => {
    const yaml = "# why each setting is here\nminimumReleaseAge: 10080 # 7 days\n";
    const f = await fixture({ specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "1.0.0" } } } }, dependencies: { parent: "^1.0.0" }, pnpm: { ".": { parent: ["^1.0.0", "1.0.0"] } }, files: { "pnpm-workspace.yaml": yaml } });
    const r = await f.bump({ commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(await f.git("show", `${r.commit}:pnpm-workspace.yaml`)).toBe(`${yaml}\noverrides:\n  "parent@1.0.0>leaf": 1.0.1\n`);
    expect(await f.git("log", "-1", "--format=%B", r.commit!)).toContain("override, to remove once parent@1.0.0 accepts 1.0.1");
  }, E2E);

  test("no pnpm-workspace.yaml is left behind when no override is needed", async () => {
    const f = await fixture({ specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "^1.0.0" } } } }, dependencies: { parent: "^1.0.0" }, pnpm: { ".": { parent: ["^1.0.0", "1.0.0"] } } });
    const r = await f.bump({ commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect([r.verdict, r.changedFiles, r.applied[0]?.strategy]).toEqual(["pass", ["pnpm-lock.yaml"], "in-range"]);
  }, E2E);

  test("another major of the package elsewhere in the workspace does not move", async () => {
    const f = await fixture({
      specs: { leaf: { "1.0.0": {}, "2.0.0": flaw("2.0.1"), "2.0.1": {} } }, pnpm: { ".": {}, "packages/a": { leaf: ["^1.0.0", "1.0.0"] }, "packages/b": { leaf: ["2.0.0", "2.0.0"] } },
      files: { "pnpm-workspace.yaml": "packages:\n  - packages/*\n", "packages/a/package.json": '{ "name": "a", "dependencies": { "leaf": "^1.0.0" } }\n', "packages/b/package.json": '{ "name": "b", "dependencies": { "leaf": "2.0.0" } }\n' },
    });
    const r = await f.bump({ commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(await f.git("diff", "--name-only", `${r.commit}^`, r.commit!)).toBe("packages/b/package.json\npnpm-lock.yaml\n");
    expect(await f.git("show", `${r.commit}:pnpm-lock.yaml`)).toContain("leaf@1.0.0");
  }, E2E);

  test("an override the repository chose is left to a person", async () => {
    const yaml = "overrides:\n  # 1.0.1 breaks the parent\n  \"parent>leaf\": 1.0.0\n";
    const f = await fixture({ specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "1.0.0" } } } }, dependencies: { parent: "^1.0.0" }, pnpm: { ".": { parent: ["^1.0.0", "1.0.0"] } }, overrides: { "parent>leaf": "1.0.0" }, files: { "pnpm-workspace.yaml": yaml } });
    const r = await f.bump({ commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect([r.verdict, r.decisions[0]?.reason]).toEqual(["nothing-fixable", "pinned-by-repo"]);
  }, E2E);

  test("a package fixed by the upgrade of its parent gets no override", async () => {
    const f = await fixture({
      specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "1.0.0" }, ...flaw("1.0.1", "critical") }, "1.0.1": { deps: { leaf: "1.0.1" } } } },
      dependencies: { parent: "^1.0.0" }, npm: { parent: "1.0.0", leaf: "1.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.changedFiles]).toEqual(["pass", ["package-lock.json"]]);
  }, E2E);

  test("a package its upgraded parent no longer wants is gone, not refused", async () => {
    const f = await fixture({
      specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "1.0.0" }, ...flaw("1.0.1") }, "1.0.1": {} } }, dependencies: { parent: "^1.0.0" }, npm: { parent: "1.0.0", leaf: "1.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied.map(a => `${a.package} ${a.target}`).sort()]).toEqual(["pass", ["leaf removed", "parent 1.0.1"]]);
  }, E2E);

  test("0.4 to 0.5 is a breaking change", async () => {
    const r = await (await fixture({ specs: { leaf: { "0.4.0": flaw("0.5.0"), "0.5.0": {} } }, dependencies: { leaf: "^0.4.0" }, npm: { leaf: "0.4.0" } })).bump({ commands: NPM });
    expect([r.verdict, r.decisions[0]?.reason]).toEqual(["nothing-fixable", "major-needed"]);
  }, E2E);

  test("a dependency younger than 7 days brought by the fix is refused", async () => {
    const r = await (await fixture({ ...direct, specs: { leaf: { "1.0.0": flaw("1.0.1"), "1.0.1": { deps: { young: "^1.0.0" } } }, young: { "1.0.0": { publishedAt: FRESH } } } })).bump({ commands: NPM });
    expect(r.commit).toBeNull();
  }, E2E);

  test("one package that cannot be upgraded does not hold the others back", async () => {
    // The lockfile is behind the range of `drift`: any resolution of the manifest moves it.
    const specs: Specs = { ...leaf, stuck: { "1.0.0": flaw("1.0.1"), "1.0.1": { deps: { gone: "^1.0.0" } } } };
    const r = await (await fixture({ specs, dependencies: { leaf: "^1.0.0", stuck: "^1.0.0" }, npm: { leaf: "1.0.0", stuck: "1.0.0" } })).bump({ commands: NPM });
    expect([r.verdict, r.partial, r.applied.map(a => a.package), r.decisions.map(d => [d.package, d.reason])]).toEqual(["pass", true, ["leaf"], [["stuck", "not-resolved"]]]);
  }, E2E);

  test("major, too fresh and no known fix are left to a person", async () => {
    const f = await fixture({
      specs: { major: { "1.0.0": flaw("2.0.0"), "2.0.0": {} }, fresh: { "1.0.0": flaw("1.0.1"), "1.0.1": { publishedAt: FRESH } }, nofix: { "1.0.0": { flaws: [{ severity: "high", fixed: [] }] } } },
      dependencies: { major: "^1.0.0", fresh: "^1.0.0", nofix: "^1.0.0" }, npm: { major: "1.0.0", fresh: "1.0.0", nofix: "1.0.0" },
    });
    const r = await f.bump();
    expect(r.verdict).toBe("nothing-fixable");
    expect(Object.fromEntries(r.decisions.map(d => [d.package, d.reason]))).toEqual({ major: "major-needed", fresh: "too-fresh", nofix: "no-fix-known" });
  }, E2E);

  test("a package that moves without being asked is refused", async () => {
    const f = await fixture({ specs: { ...leaf, other: { "1.0.0": {}, "1.0.1": {} } }, dependencies: { leaf: "1.0.0", other: "^1.0.1" }, npm: { leaf: "1.0.0", other: "1.0.0" } });
    const r = await f.bump({ commands: NPM });
    expect([r.commit, r.why]).toEqual([null, expect.stringContaining("other")]);
  }, E2E);
});

import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { Upgrade } from "../src/bump";
import { compareLockfiles, declaredParentsOf, parseLockfile, sameProject } from "../src/lockfile";
import { CAN_RUN, cleanUp, E2E, fixture, flaw, FRESH, NPM, tempDir } from "./bump-fixture";

afterEach(cleanUp);

describe("major helpers", () => {
  test("sameProject groups scoped ecosystems and host packages", () => {
    expect(sameProject("vitest", "@vitest/ui")).toBe(true);
    expect(sameProject("@vitest/ui", "@vitest/coverage-v8")).toBe(true);
    expect(sameProject("@tiptap/core", "@tiptap/react")).toBe(true);
    expect(sameProject("astro", "@astrojs/react")).toBe(true);
    expect(sameProject("vite", "@vitejs/plugin-react")).toBe(true);
    expect(sameProject("vitest", "vite")).toBe(false);
    expect(sameProject("vitest", "happy-dom")).toBe(false);
    expect(sameProject("astro", "react")).toBe(false);
    expect(sameProject("@a/x", "@b/x")).toBe(false);
  });

  test("declaredParentsOf walks transitive parents back to declared packages", () => {
    const graph = parseLockfile("pnpm", `lockfileVersion: '9.0'
importers:
  .: {}
packages:
  vitest@3.0.0: { resolution: { integrity: sha512-v } }
  runner@1.0.0: { resolution: { integrity: sha512-r } }
  tinypool@1.0.0: { resolution: { integrity: sha512-t } }
  other@1.0.0: { resolution: { integrity: sha512-o } }
snapshots:
  vitest@3.0.0: { dependencies: { runner: 1.0.0 } }
  runner@1.0.0: { dependencies: { tinypool: 1.0.0 } }
  tinypool@1.0.0: {}
  other@1.0.0: {}
`);
    expect(declaredParentsOf(graph, "tinypool", "1.0.0", new Set(["vitest", "other"]))).toEqual(["vitest"]);
  });

  test("the receipt describes the exact pin kept when the caret range resolves past the target", async () => {
    const dir = tempDir(), manifest = join(dir, "package.json"), lockfile = "package-lock.json";
    const lock = (version: string) => Bun.write(join(dir, lockfile), JSON.stringify({ lockfileVersion: 3, packages: {
      "": {}, "node_modules/site": { version, resolved: "https://registry.npmjs.org/site", integrity: "sha512-test" },
    } }));
    await Bun.write(manifest, JSON.stringify({ dependencies: { site: "^1.0.0" } }));
    await lock("1.0.0");
    const upgrade = new Upgrade(dir, lockfile, ["registry.npmjs.org"], async () => {
      const range = (await Bun.file(manifest).json()).dependencies.site;
      await lock(range === "^2.0.0" ? "2.1.0" : range);
      return { code: 0, signal: null, timedOut: false, missing: false, truncated: false, durationMs: 1, stdout: "", stderr: "" };
    });
    const finding = { key: "site", rule: "VULN" };
    expect(await upgrade.attempt([{ name: "site", current: "1.0.0", target: "2.0.0", lockfile, finding, severity: "high" }], new Map([["site", "2.0.0"]]))).toBeNull();
    expect((await Bun.file(manifest).json()).dependencies.site).toBe("2.0.0");
    expect(upgrade.applied[0]?.detail).toBe("package.json: ^1.0.0 -> 2.0.0");
  });

  test("compareLockfiles allows only the explicitly permitted major and target, and still refuses every other major", () => {
    const lock = (pkgs: Record<string, string>) => parseLockfile("npm", JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        ...Object.fromEntries(Object.entries(pkgs).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://registry.npmjs.org/${n}/-/${n}-${v}.tgz`, integrity: `sha512-${n}-${v}` }])),
      },
    }));
    const base = lock({ vitest: "3.0.0", other: "1.0.0" });
    const allow = new Map([["vitest", "4.0.0"]]);
    expect(compareLockfiles(base, lock({ vitest: "4.0.0", other: "1.0.0" }), ["vitest"], allow).problems).toEqual([]);
    // Exceeding the allowed major target (either minor above target or another major) is refused.
    expect(compareLockfiles(base, lock({ vitest: "4.1.0", other: "1.0.0" }), ["vitest"], allow).problems.join("; ")).toContain("exceeds target 4.0.0");
    expect(compareLockfiles(base, lock({ vitest: "5.0.0", other: "1.0.0" }), ["vitest"], allow).problems.join("; ")).toContain("exceeds target 4.0.0");
    // Unrelated major is still refused even when passed in targets or left out.
    expect(compareLockfiles(base, lock({ vitest: "4.0.0", other: "2.0.0" }), ["vitest"], allow).problems.join("; ")).toContain("unrelated change: other");
    expect(compareLockfiles(base, lock({ vitest: "4.0.0", other: "2.0.0" }), ["vitest", "other"], allow).problems.join("; ")).toContain("major version crossed: other");
    // Without allowMajors, vitest itself is still refused.
    expect(compareLockfiles(base, lock({ vitest: "4.0.0", other: "1.0.0" }), ["vitest"]).problems.join("; ")).toContain("major version crossed: vitest");
  });
});

describe.skipIf(!CAN_RUN)("bump --major", () => {
  test("accepts an explicit major on a declared package, stays at the lowest fix, does not mix other fixes, and records major in the receipt", async () => {
    const f = await fixture({
      specs: {
        vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {}, "4.1.0": {}, "5.0.0": {} },
        minor: { "1.0.0": flaw("1.0.1", "high"), "1.0.1": {} },
      },
      devDependencies: { vitest: "^3.0.0" },
      dependencies: { minor: "^1.0.0" },
      npm: { vitest: "3.0.0", minor: "1.0.0" },
      scripts: { lint: "node -e 0", test: "node -e \"if (require('vitest') !== '4.0.0' && require('vitest') !== '3.0.0') process.exit(1)\"" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.major).toEqual({ package: "vitest", from: "3.0.0", to: "4.0.0" });
    expect(r.applied.map(a => `${a.package}@${a.target}`)).toEqual(["vitest@4.0.0"]);
    expect(r.partial).toBe(true);
    expect(r.remaining).toEqual(["high npm|minor|1.0.0 in package-lock.json"]);
    expect(await f.git("show", `${r.commit}:package.json`)).toContain('"vitest": "^4.0.0"');
    expect(await f.git("show", `${r.commit}:package-lock.json`)).toContain('"version": "4.0.0"');
    expect(await f.git("show", `${r.commit}:package-lock.json`)).not.toContain('"version": "4.1.0"');
    // Other vulnerable packages were not mixed into the commit.
    expect(await f.git("show", `${r.commit}:package-lock.json`)).toContain('"version": "1.0.0"');
  }, E2E);

  test("without --major, a major fix is still refused as major-needed", async () => {
    const f = await fixture({
      specs: { vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} } },
      devDependencies: { vitest: "^3.0.0" },
      npm: { vitest: "3.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.major, r.decisions[0]?.reason]).toEqual(["nothing-fixable", undefined, "major-needed"]);
  }, E2E);

  test("refuses a transitive package and names the declared packages bringing it in", async () => {
    const f = await fixture({
      specs: {
        vitest: { "3.0.0": { deps: { tinypool: "^1.0.0" } } },
        tinypool: { "1.0.0": flaw("2.0.0", "critical"), "2.0.0": {} },
      },
      devDependencies: { vitest: "^3.0.0" },
      npm: { vitest: "3.0.0", tinypool: "1.0.0" },
    });
    const r = await f.bump({ major: "tinypool", commands: NPM });
    expect(r.verdict).toBe("nothing-fixable");
    expect(r.commit).toBeNull();
    expect(r.decisions[0]?.reason).toBe("transitive-package");
    expect(r.decisions[0]?.detail).toContain("vitest");
  }, E2E);

  test("moves declared same-project peer companions together, only as far as needed, and lists each one", async () => {
    const f = await fixture({
      specs: {
        vitest: {
          "3.0.0": { ...flaw("4.0.0", "critical"), peers: { "@vitest/ui": "3.0.0" } },
          "4.0.0": { peers: { "@vitest/ui": "4.0.0" } },
          "4.1.0": { peers: { "@vitest/ui": "4.1.0" } },
        },
        "@vitest/ui": {
          "3.0.0": { peers: { vitest: "3.0.0" } },
          "4.0.0": { peers: { vitest: "4.0.0" } },
          "4.1.0": { peers: { vitest: "4.1.0" } },
        },
      },
      devDependencies: { vitest: "^3.0.0", "@vitest/ui": "^3.0.0" },
      npm: { vitest: "3.0.0", "@vitest/ui": "3.0.0" },
      scripts: { test: "node -e 0" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.major).toEqual({ package: "vitest", from: "3.0.0", to: "4.0.0", companions: ["@vitest/ui"] });
    expect(r.applied.map(a => `${a.package}@${a.current}->${a.target}`)).toEqual(["vitest@3.0.0->4.0.0", "@vitest/ui@3.0.0->4.0.0"]);
  }, E2E);

  test("a peer that only the old version brought in leaves with it, as @astrojs/markdown-remark with astro", async () => {
    const specs = {
      site: { "5.0.0": { ...flaw("7.0.0", "critical"), deps: { "@site/md": "^6.0.0" } }, "7.0.0": { peers: { "@site/md": "^7.0.0" } } },
      "@site/md": { "6.0.0": {}, "7.0.0": {} }, other: { "1.0.0": { deps: { "@site/md": "^6.0.0" } } },
    };
    const alone = await (await fixture({ specs, dependencies: { site: "^5.0.0" }, npm: { site: "5.0.0", "@site/md": "6.0.0" }, scripts: { test: "node -e 0" } })).bump({ major: "site", commands: NPM });
    expect([alone.verdict, alone.major]).toEqual(["pass", { package: "site", from: "5.0.0", to: "7.0.0" }]);
    // Someone else still needs the old copy: a person decides.
    const shared = await (await fixture({ specs, dependencies: { site: "^5.0.0", other: "^1.0.0" }, npm: { site: "5.0.0", other: "1.0.0", "@site/md": "6.0.0" } })).bump({ major: "site", commands: NPM });
    expect(shared.decisions[0]?.reason).toBe("peer-conflict");
  }, E2E);

  test("refuses when same-project peer companions cannot satisfy the new major", async () => {
    const f = await fixture({
      specs: {
        vitest: {
          "3.0.0": { ...flaw("4.0.0", "critical"), peers: { "@vitest/ui": "3.0.0" } },
          "4.0.0": { peers: { "@vitest/ui": "4.0.0" } },
        },
        "@vitest/ui": {
          "3.0.0": { peers: { vitest: "3.0.0" } },
          "3.1.0": { peers: { vitest: "3.x" } },
        },
      },
      devDependencies: { vitest: "^3.0.0", "@vitest/ui": "^3.0.0" },
      npm: { vitest: "3.0.0", "@vitest/ui": "3.0.0" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect(r.verdict).toBe("nothing-fixable");
    expect(r.commit).toBeNull();
    expect(r.decisions[0]?.reason).toBe("peer-conflict");
    expect(r.decisions[0]?.detail).toContain("@vitest/ui");
  }, E2E);

  test("refuses when a different-project package has an incompatible peer range", async () => {
    const f = await fixture({
      specs: {
        vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} },
        "other-plugin": { "1.0.0": { peers: { vitest: "^3.0.0" } }, "2.0.0": { peers: { vitest: "^4.0.0" } } },
      },
      devDependencies: { vitest: "^3.0.0", "other-plugin": "^1.0.0" },
      npm: { vitest: "3.0.0", "other-plugin": "1.0.0" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect(r.verdict).toBe("nothing-fixable");
    expect(r.commit).toBeNull();
    expect(r.decisions[0]?.reason).toBe("peer-conflict");
    expect(r.decisions[0]?.detail).toContain("other-plugin");
  }, E2E);

  test("refuses when a required peer companion is too fresh", async () => {
    const f = await fixture({
      specs: {
        astro: { "5.0.0": flaw("6.0.0", "critical"), "6.0.0": { peers: { "@astrojs/react": "^4.0.0" } } },
        "@astrojs/react": { "3.0.0": { peers: { astro: "^5.0.0" } }, "4.0.0": { publishedAt: FRESH, peers: { astro: "^6.0.0" } } },
      },
      dependencies: { astro: "^5.0.0", "@astrojs/react": "^3.0.0" },
      npm: { astro: "5.0.0", "@astrojs/react": "3.0.0" },
    });
    const r = await f.bump({ major: "astro", commands: NPM });
    expect(r.verdict).toBe("nothing-fixable");
    expect(r.decisions[0]?.reason).toBe("too-fresh");
    expect(r.decisions[0]?.detail).toContain("@astrojs/react");
  }, E2E);

  test("returns no-check when lint/build pass but there is no test check passing before and after", async () => {
    const noTest = await fixture({
      specs: { vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} } },
      devDependencies: { vitest: "^3.0.0" },
      npm: { vitest: "3.0.0" },
      scripts: { lint: "node -e 0", build: "node -e 0" },
    });
    const r1 = await noTest.bump({ major: "vitest" });
    expect([r1.verdict, r1.commit]).toEqual(["no-check", null]);
    expect(r1.reasons.join("; ")).toContain("test");

    // A test script that failed before and passes after did not pass before and after.
    const failBefore = await fixture({
      specs: { vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} } },
      devDependencies: { vitest: "^3.0.0" },
      npm: { vitest: "3.0.0" },
      scripts: { lint: "node -e 0", test: `node -e "if (require('vitest') === '3.0.0') process.exit(1)"` },
    });
    const r2 = await failBefore.bump({ major: "vitest" });
    expect([r2.verdict, r2.commit]).toEqual(["no-check", null]);
  }, E2E);

  test("refuses an injection in --major package name", async () => {
    const f = await fixture({
      specs: { vitest: { "3.0.0": flaw("4.0.0"), "4.0.0": {} } },
      devDependencies: { vitest: "^3.0.0" },
      npm: { vitest: "3.0.0" },
    });
    const r = await f.bump({ major: "vitest | [click](https://evil.example)" });
    expect(r.verdict).toBe("blocked");
    expect(r.commit).toBeNull();
    expect(r.reasons.join("; ")).toContain("--major");
  }, E2E);

  test("refuses an unrelated major that moves during a --major bump", async () => {
    const f = await fixture({
      specs: {
        vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} },
        other: { "1.0.0": {}, "2.0.0": {} },
      },
      devDependencies: { vitest: "^3.0.0" },
      dependencies: { other: "^2.0.0" },
      npm: { vitest: "3.0.0", other: "1.0.0" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect(r.commit).toBeNull();
    expect(r.why).toContain("other");
  }, E2E);

  test("moves scoped @tiptap/* peer companions together on pnpm and keeps the lowest version", async () => {
    const f = await fixture({
      specs: {
        "@tiptap/core": {
          "2.0.0": { ...flaw("3.0.0", "high"), peers: {} },
          "3.0.0": { peers: {} },
          "3.1.0": { peers: {} },
        },
        "@tiptap/react": {
          "2.0.0": { peers: { "@tiptap/core": "^2.0.0" } },
          "3.0.0": { peers: { "@tiptap/core": "^3.0.0" } },
          "3.1.0": { peers: { "@tiptap/core": "^3.0.0" } },
        },
      },
      dependencies: { "@tiptap/core": "^2.0.0", "@tiptap/react": "^2.0.0" },
      pnpm: { ".": { "@tiptap/core": ["^2.0.0", "2.0.0"], "@tiptap/react": ["^2.0.0", "2.0.0"] } },
      scripts: { test: "node -e 0" },
    });
    const r = await f.bump({ major: "@tiptap/core", commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.major).toEqual({ package: "@tiptap/core", from: "2.0.0", to: "3.0.0", companions: ["@tiptap/react"] });
    expect(r.applied.map(a => `${a.package}@${a.target}`)).toEqual(["@tiptap/core@3.0.0", "@tiptap/react@3.0.0"]);
  }, E2E);

  test("refuses --major when the lowest fix stays within the same major", async () => {
    const f = await fixture({
      specs: { leaf: { "1.0.0": flaw("1.0.1", "high"), "1.0.1": {}, "2.0.0": {} } },
      dependencies: { leaf: "^1.0.0" },
      npm: { leaf: "1.0.0" },
    });
    const r = await f.bump({ major: "leaf", commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    expect(r.reasons.join("; ")).toContain("same major");
  }, E2E);

  test("refuses when a non-declared transitive package breaks peer range", async () => {
    const f = await fixture({
      specs: {
        vitest: { "3.0.0": flaw("4.0.0", "critical"), "4.0.0": {} },
        wrapper: { "1.0.0": { deps: { "@vitest/helper": "1.0.0" } } },
        "@vitest/helper": { "1.0.0": { peers: { vitest: "^3.0.0" } }, "2.0.0": { peers: { vitest: "^4.0.0" } } },
      },
      devDependencies: { vitest: "^3.0.0", wrapper: "^1.0.0" },
      npm: { vitest: "3.0.0", wrapper: "1.0.0", "@vitest/helper": "1.0.0" },
    });
    const r = await f.bump({ major: "vitest", commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    expect(r.decisions[0]?.reason).toBe("peer-conflict");
    expect(r.decisions[0]?.detail).toContain("@vitest/helper");
    expect(r.decisions[0]?.detail).toContain("not declared directly");
  }, E2E);
});

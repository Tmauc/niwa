import { describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { failureLines, inspectRepoPolicy, judge, lowestFix } from "../src/bump";
import { setKey } from "../src/edit";
import { branchOf, compareLockfiles, parentsOf, parseLockfile, versionsOf } from "../src/lockfile";
import type { Execution } from "../src/process";

test("lowestFix follows the rule of niwa's K013", () => {
  expect(lowestFix("7.0.6", [["7.1.0"], ["7.1.0"], ["7.1.1"]])).toBe("7.1.1");
  expect(lowestFix("1.0.0", [["1.5.0", "2.3.0"], ["2.0.0"]])).toBe("2.3.0");
  expect(lowestFix("1.0.0", [["1.0.0"]])).toBeUndefined();
  expect(lowestFix("1.0.0", [["1.0.1"], []])).toBeUndefined();
  expect(lowestFix("1.0.0", [])).toBeUndefined();
  expect(lowestFix("not-a-ver", [["1.0.0"]])).toBeUndefined();
  expect([branchOf("1.4.0"), branchOf("0.4.1"), branchOf("0.0.3")]).toEqual(["1", "0.4", "0.0"]);
});

describe("configuration of the repository", () => {
  const policy = (files: Record<string, string>, link?: [string, string]) => {
    const dir = mkdtempSync(join(tmpdir(), "teire-policy-"));
    try {
      for (const [path, text] of Object.entries(files)) { mkdirSync(dirname(join(dir, path)), { recursive: true }); writeFileSync(join(dir, path), text); }
      if (link) symlinkSync(link[0], join(dir, link[1]));
      return inspectRepoPolicy(dir, ["app"]);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  };
  test.each([
    [".pnpmfile.cjs", "module.exports = {};", ".pnpmfile.cjs"],
    [".npmrc", "registry=https://evil.example/npm/", "non-public registry"],
    [".npmrc", "@acme:registry=https://evil.example/", "non-public registry"],
    [".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}", "auth credentials"],
    [".npmrc", "script-shell=/tmp/pwn", "script-shell"],
    ["app/.npmrc", "node-options=--require ./x.js", "node-options"],
    ["pnpm-workspace.yaml", "pnpmfile: tools/hooks.cjs", "pnpmfile"],
    ["pnpm-workspace.yaml", "configDependencies: { hooks: 1.0.0 }", "configDependencies"],
    ["pnpm-workspace.yaml", "registries: { default: https://evil.example/ }", "non-public registry"],
    ["pnpm-workspace.yaml", "a: [", "hostile"],
    ["bunfig.toml", 'preload = ["./evil.ts"]', "preload"],
    ["bunfig.toml", '[install.scopes]\nacme = { url = "https://evil.example/" }', "non-public registry"],
  ])("%s: %s is refused", (file, text, why) => expect(policy({ [file]: text }).blocked).toContain(why));
  test("a linked configuration is refused", () => expect(policy({}, ["/etc/hostname", ".npmrc"]).blocked).toContain("link"));
  test("the age rule may only get stricter", () => {
    expect(policy({ "pnpm-workspace.yaml": "minimumReleaseAge: 0\n" })).toMatchObject({ minAgeDays: 7, warnings: [expect.stringContaining("younger")] });
    expect(policy({ "pnpm-workspace.yaml": "minimumReleaseAge: 20160\n" }).minAgeDays).toBe(14);
    expect(policy({ "app/bunfig.toml": "[install]\nminimumReleaseAge = 864000\n" }).minAgeDays).toBe(10);
    expect(policy({ ".npmrc": "min-release-age=9\nminimum-release-age=600\n" }).minAgeDays).toBe(9);
  });
});

describe("lockfiles", () => {
  const pnpm = (packages: Record<string, { deps?: string; resolution?: string; peers?: string }>) => parseLockfile("pnpm", `lockfileVersion: '9.0'
importers:
  .: {}
packages:
${Object.entries(packages).map(([id, p]) => `  ${id}:\n    resolution: ${p.resolution ?? `{integrity: sha512-${id}}`}\n    peerDependencies: ${p.peers ?? "{}"}`).join("\n")}
snapshots:
${Object.entries(packages).map(([id, p]) => `  ${id}:\n    dependencies: ${p.deps ?? "{}"}`).join("\n")}
`);
  const app = { "app@1.0.0": { deps: "{leaf: 1.0.0}" }, "leaf@1.0.0": {}, "other@1.0.0": {} };
  const compare = (next: Parameters<typeof pnpm>[0], base: Parameters<typeof pnpm>[0] = app) => compareLockfiles(pnpm(base), pnpm(next), ["leaf"]).problems.join("; ");

  test("a targeted package may move, with its dependencies", () => {
    expect(compare({ "app@1.0.0": { deps: "{leaf: 1.0.1}" }, "leaf@1.0.1": { deps: "{new: 1.0.0}" }, "new@1.0.0": {}, "other@1.0.0": {} })).toBe("");
  });
  test.each([
    ["unrelated change", { "app@1.0.0": {}, "leaf@1.0.0": {}, "other@1.0.1": {} }],
    ["downgrade", { "app@1.0.0": {}, "leaf@0.9.0": {}, "other@1.0.0": {} }],
    ["major version crossed", { "app@1.0.0": {}, "leaf@2.0.0": {}, "other@1.0.0": {} }],
    ["another origin or integrity", { ...app, "other@1.0.0": { resolution: "{integrity: sha512-changed}" } }],
    ["public registry", { "app@1.0.0": {}, "leaf@1.0.1": { resolution: "{integrity: sha512-x, tarball: 'https://evil.example/leaf.tgz'}" }, "other@1.0.0": {} }],
    ["public registry", { "app@1.0.0": {}, "leaf@1.0.1": { resolution: "{type: git, repo: x, commit: y}" }, "other@1.0.0": {} }],
  ])("%s is a problem", (problem, next) => expect(compare(next)).toContain(problem));
  test("a duplicate that goes away is fine, unless the newest copy or all of them go", () => {
    const twins = { ...app, "other@1.1.0": {} }, { "other@1.0.0": _, ...newest } = twins, { "other@1.1.0": __, ...none } = newest;
    expect(compare(newest, twins)).toBe("");
    expect(compare(app, twins)).toContain("unrelated change: other 1.0.0, 1.1.0 -> 1.0.0");
    expect(compare(none, twins)).toContain("unrelated change: other 1.0.0, 1.1.0 -> (none)");
  });
  test("a peer that no longer fits is a problem, one that never did is not", () => {
    const friend = { "friend@1.0.0": { peers: "{leaf: ~1.0.0}" } };
    expect(compare({ ...friend, "leaf@1.1.0": {} }, { ...friend, "leaf@1.0.0": {} })).toBe("peer broken: friend wants leaf ~1.0.0, installed: 1.1.0");
    expect(compare({ ...friend, "leaf@1.2.0": {} }, { ...friend, "leaf@1.1.0": {} })).toContain("peer broken");
    expect(compare({ ...friend, "leaf@1.1.0": {}, "x@1.0.0": {} }, { ...friend, "leaf@1.1.0": {}, "x@1.0.0": {} })).toBe("");
  });
  test("another lockfile format is a problem", () => {
    const [one, three] = [1, 3].map(v => parseLockfile("bun", `{ "lockfileVersion": ${v}, "workspaces": {}, "packages": {} }`));
    expect(compareLockfiles(one!, three!, []).problems).toEqual(["lockfile format 1 became 3"]);
  });
  test("a peer is not a parent: the package that provides it decides", () => {
    const friend = { "friend@1.0.0": { peers: "{leaf: '*'}", deps: "{leaf: 1.0.0}" }, "leaf@1.0.0": {} };
    const names = (graph: Parameters<typeof parentsOf>[0]) => parentsOf(graph, "leaf", "1.0.0").map(p => p.name);
    expect(names(pnpm({ ...friend, "app@1.0.0": { deps: "{leaf: 1.0.0}" } }))).toEqual(["app"]);
    // As vite with vitest: nobody provides it, pnpm installed it for the peer.
    expect(names(pnpm(friend))).toEqual(["friend"]);
  });
  test("every document of a pnpm lockfile is read", () => {
    const doc = (id: string) => `lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages:\n  ${id}: {resolution: {integrity: sha512-x}}\n`;
    expect([...parseLockfile("pnpm", `${doc("tool@1.0.0")}---\n${doc("app@1.0.0")}`).packages.keys()]).toEqual(["tool@1.0.0", "app@1.0.0"]);
  });
  test("npm workspace packages use their local dependencies before the root copies", () => {
    const graph = parseLockfile("npm", JSON.stringify({ lockfileVersion: 3, packages: {
      "": {}, "packages/app": {}, "node_modules/leaf": { version: "1.0.0" },
      "node_modules/shared": { version: "1.0.0" },
      "packages/app/node_modules/leaf": { version: "2.0.0" },
      "packages/app/node_modules/parent": { version: "1.0.0", dependencies: { leaf: "^2", shared: "^1" } },
    } }));
    expect(versionsOf(graph, "leaf")).toEqual(["1.0.0", "2.0.0"]);
    expect(parentsOf(graph, "leaf", "2.0.0").map(p => p.name)).toEqual(["parent"]);
    expect(parentsOf(graph, "leaf", "1.0.0")).toEqual([]);
    expect(parentsOf(graph, "shared", "1.0.0").map(p => p.name)).toEqual(["parent"]);
  });
  test("bun and npm: each parent gets the copy it really uses", () => {
    const bun = parseLockfile("bun", `{ "lockfileVersion": 1, "workspaces": { "": {}, "packages/x": {} }, "packages": {
      "a": ["a@1.0.0", "", { "dependencies": { "@s/b": "^2.0.0" } }, "sha512-a"], "@s/b": ["@s/b@1.0.0", "", {}, "sha512-b"],
      "a/@s/b": ["@s/b@2.0.0", "", {}, "sha512-c"], "c": ["c@1.0.0", "", { "dependencies": { "@s/b": "1" } }, "sha512-d"], "x": ["x@workspace:packages/x"] } }`);
    const npm = parseLockfile("npm", JSON.stringify({ lockfileVersion: 3, packages: {
      "": {}, "packages/x": {}, "node_modules/x": { link: true }, "node_modules/a": { version: "1.0.0", dependencies: { "@s/b": "^2.0.0" } }, "node_modules/@s/b": { version: "1.0.0" },
      "node_modules/a/node_modules/@s/b": { version: "2.0.0" }, "node_modules/c": { version: "1.0.0", dependencies: { "@s/b": "1" } } } }));
    for (const graph of [bun, npm]) {
      expect(versionsOf(graph, "@s/b")).toEqual(["1.0.0", "2.0.0"]);
      expect(parentsOf(graph, "@s/b", "2.0.0").map(p => p.name)).toEqual(["a"]);
      expect(parentsOf(graph, "@s/b", "1.0.0").map(p => p.name)).toEqual(["c"]);
      expect(graph.importers).toEqual([".", "packages/x"]);
    }
  });
});

describe("setKey", () => {
  test("JSON: replaces the right occurrence and keeps the layout", () => {
    const text = '{\n    "a": { "leaf": "1.0.0" },\n    "files": ["x", "y"],\n    "b": { "leaf": "1.0.0" }\n}';
    expect(setKey(text, ["b", "leaf"], "2.0.0", "json")).toBe('{\n    "a": { "leaf": "1.0.0" },\n    "files": ["x", "y"],\n    "b": { "leaf": "2.0.0" }\n}');
  });
  test("JSON: creates what is missing", () => {
    const one = setKey('{\n  "name": "x"\n}\n', ["overrides", "parent", "leaf"], "1.0.1", "json");
    expect(one).toBe('{\n  "name": "x",\n  "overrides": {\n    "parent": {\n      "leaf": "1.0.1"\n    }\n  }\n}\n');
    expect(JSON.parse(setKey(one, ["overrides", "parent", "other"], "2.0.0", "json")).overrides).toEqual({ parent: { leaf: "1.0.1", other: "2.0.0" } });
    expect(() => setKey('{ "overrides": { "parent": "1.0.0" } }', ["overrides", "parent", "leaf"], "1.0.1", "json")).toThrow("not a map");
  });
  test("YAML: keeps comments, adds next to its siblings", () => {
    const text = "overrides: # chosen\n    # why\n    cross-spawn: 7.1.2\nother: 1 # last\n";
    expect(setKey(text, ["overrides", "a@1.0.0>b"], "1.0.1", "yaml")).toBe('overrides: # chosen\n    "a@1.0.0>b": 1.0.1\n    # why\n    cross-spawn: 7.1.2\nother: 1 # last\n');
    expect(setKey(text, ["overrides", "cross-spawn"], "7.1.3", "yaml")).toBe(text.replace("7.1.2", "7.1.3"));
    expect(setKey("overrides: {}\n", ["overrides", "a"], "1.0.1", "yaml")).toBe('overrides:\n  "a": 1.0.1\n');
  });
});

describe("judge", () => {
  const ran = (code: number | null, stdout = "", timedOut = false) => ({ code, stdout, stderr: "", timedOut }) as Execution;
  const one = (base: Execution, next: Execution, command = "pnpm run test") => judge([{ dir: ".", command, hollow: false }], [base], [next], ["/t/base", "/t/next"]);
  test("times, hashes and folders do not make a new failure", () => {
    expect([...failureLines("\u001b[31mError\u001b[0m in /t/base/a.js 1.2s 0123456789abcdef\n○ /_error 255 B\nall good\nhttp-errors@2.0.1\nall good", "/t/base")]).toEqual(["Error in ./a.js T H"]);
    expect(one(ran(1, "Error: x /t/base 12ms"), ran(1, "Error: x /t/next 48ms"))).toMatchObject({ regressions: [], preExisting: ["pnpm run test"], proven: [] });
  });
  test("a timeout on both sides proves nothing", () => {
    expect(one(ran(null, "", true), ran(null, "", true))).toMatchObject({ regressions: [], proven: [] });
    expect(one(ran(0), ran(null, "", true)).regressions).toEqual(["pnpm run test: passed before, now timeout"]);
  });
  test("quoted source and advice are not failures", () => {
    expect([...failureLines("  21 | return json({ error: \"Image not found\" });\n> 22 | throw new Error(x)\nThis can slow down deployments or lead to failures when size limits are exceeded.\nModule level directives cause errors when bundled\n2 failures\nBuild error occurred", "/t")]).toEqual(["2 failures", "Build error occurred"]);
  });
  test("a check stopped by the network on both sides is not proven, and not a regression", () => {
    const offline = ran(1, "Error: next/font: error:\nFailed to fetch Geist from Google Fonts.");
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), offline)).toMatchObject({ regressions: [], preExisting: ["pnpm run test"], proven: [] });
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), ran(1, "Warning: Error while requesting resource\nFailed to fetch Geist")).regressions).toEqual([]);
    expect(one(ran(1, "Error: old"), offline).regressions).toHaveLength(1);
    expect(one(ran(0), offline).regressions).toHaveLength(1);
  });
  test("network, advice, install and stream boundaries cannot hide real regressions", () => {
    // Offline on both sides must not hide a real non-network error in next
    const mixed = ran(1, "Error: leaf broke\nFailed to fetch Geist from Google Fonts.");
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), mixed).regressions).toHaveLength(1);
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), ran(1, "TypeError: x is not a function\ngetaddrinfo ENOTFOUND fonts.example")).regressions).toHaveLength(1);
    // New timeout or signal while mentioning ENOTFOUND is a regression
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), ran(null, "getaddrinfo ENOTFOUND fonts.example", true)).regressions).toHaveLength(1);
    expect(one(ran(1, "getaddrinfo ENOTFOUND fonts.example"), { code: null, signal: "SIGKILL", stdout: "getaddrinfo ENOTFOUND fonts.example", stderr: "", timedOut: false } as Execution).regressions).toHaveLength(1);
    // Quoted source mentioning Failed to fetch must not count as offline
    expect(one(ran(1, '  12 | throw new Error("Failed to fetch")\nError: old'), ran(1, '  12 | throw new Error("Failed to fetch")\nError: new')).regressions).toHaveLength(1);
    // Real error lines containing advice phrasing are still failures
    expect([...failureLines("Error: upgrading leaf causes errors when parsing JSON\nFAIL: auth leads to failures when verifying", "/t")]).toEqual([
      "Error: upgrading leaf causes errors when parsing JSON",
      "FAIL: auth leads to failures when verifying",
    ]);
    // Compound install && test command must not suppress regressions
    expect(one(ran(0, "ok"), ran(0, "Error: leaf broke"), "pnpm install --frozen-lockfile && pnpm test").regressions).toHaveLength(1);
    // stdout without trailing newline must not merge with stderr
    const split = { code: 1, stdout: "ok", stderr: "Error: boom", timedOut: false, signal: null } as Execution;
    expect(one(ran(1, "ok"), split).regressions).toHaveLength(1);
  });
  test("an install, or a runner that ran nothing, proves nothing", () => {
    expect(one(ran(0), ran(0), "pnpm install --frozen-lockfile").proven).toEqual([]);
    expect(one(ran(0), ran(0, "No tasks were executed as part of this run.")).proven).toEqual([]);
    expect(one(ran(0), ran(0, "3 pass")).proven).toEqual(["pnpm run test"]);
  });
});

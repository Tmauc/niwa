import { describe, expect, test } from "bun:test";
import { npmLock, parse } from "./helpers";

const I = "resolution: {integrity: sha512-x}";
const V9 = `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: ^4
        version: 4.17.21
      nice:
        specifier: npm:real-pkg@^1
        version: real-pkg@1.2.3(react@19.0.0)
      ui:
        specifier: workspace:*
        version: link:packages/ui
    devDependencies:
      '@babel/core':
        specifier: ^7
        version: 7.21.3
  packages/ui:
    dependencies:
      react:
        specifier: ^19
        version: 19.0.0

packages:

  '@babel/core@7.21.3':
    ${I}
  lodash@4.17.21:
    ${I}
  react@19.0.0:
    ${I}
  real-pkg@1.2.3:
    ${I}
  semver@7.0.0-rc.1:
    ${I}
  from-git@https://codeload.github.com/a/b/tar.gz/0123456:
    resolution: {tarball: https://codeload.github.com/a/b/tar.gz/0123456}
    version: 1.0.0
  local@file:vendor/local:
    resolution: {directory: vendor/local, type: directory}

snapshots:

  '@babel/core@7.21.3': {}
  lodash@4.17.21: {}
  react@19.0.0: {}
  real-pkg@1.2.3(react@19.0.0): {}
  semver@7.0.0-rc.1: {}
  from-git@https://codeload.github.com/a/b/tar.gz/0123456: {}
  local@file:vendor/local: {}
`;

describe("pnpm-lock.yaml", () => {
  test("v9: aliases under their real name, peers dropped, git, file and link entries left out", async () => {
    const r = await parse("pnpm-lock.yaml", V9);
    expect(r).toMatchObject({ ecosystem: "npm", problems: [], private: [] });
    expect(r.packages).toEqual(["@babel/core@7.21.3", "lodash@4.17.21", "react@19.0.0", "real-pkg@1.2.3", "semver@7.0.0-rc.1"]);
    expect(r.direct).toEqual(["@babel/core@7.21.3", "lodash@4.17.21", "react@19.0.0", "real-pkg@1.2.3"]);
  });

  test("several documents: pnpm's own tools and the project are both read", async () => {
    const tools = `---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: 12.22.0\n        version: 12.22.0\npackages:\n  pnpm@12.22.0:\n    ${I}\nsnapshots:\n  pnpm@12.22.0: {}\n`;
    const r = await parse("pnpm-lock.yaml", `${tools}---\n${V9}`);
    expect(r.packages).toHaveLength(6);
    expect(r.direct).toContain("pnpm@12.22.0");
    expect(r.direct).toContain("lodash@4.17.21");
  });

  test("v6: leading slash, scoped names, doubled peers, a registry host is private", async () => {
    const text = `lockfileVersion: '6.0'
dependencies:
  '@babel/parser':
    specifier: ^7
    version: 7.21.3
  nice:
    specifier: npm:real-pkg@^1
    version: /real-pkg@1.2.3
devDependencies:
  vite:
    specifier: ^4
    version: 4.3.1(@types/node@16.18.11)(terser@5.16.2)
packages:
  /@babel/parser@7.21.3:
    ${I}
  /real-pkg@1.2.3:
    ${I}
  /vite@4.3.1(@types/node@16.18.11)(terser@5.16.2):
    ${I}
  npm.acme.example/@acme/ui@2.0.0:
    ${I}
  github.com/a/b/0123456:
    resolution: {tarball: https://codeload.github.com/a/b/tar.gz/0123456}
    name: b
    version: 1.0.0
`;
    const r = await parse("pnpm-lock.yaml", text);
    expect(r.packages).toEqual(["@acme/ui@2.0.0", "@babel/parser@7.21.3", "real-pkg@1.2.3", "vite@4.3.1"]);
    expect(r.direct).toEqual(["@babel/parser@7.21.3", "real-pkg@1.2.3", "vite@4.3.1"]);
    expect(r.private).toEqual(["@acme/ui@2.0.0"]);
    expect(r.problems).toEqual([]);
  });

  test("a key above 1024 characters, written in two lines", async () => {
    const peers = `(${"p".repeat(1100)}@1.0.0)`;
    const text = `lockfileVersion: '6.0'\npackages:\n  /lodash@4.17.21:\n    ${I}\n  ? /vite@4.3.1${peers}\n  : ${I}\n    hasBin: true\n  /zod@3.0.0:\n    ${I}\n`;
    expect((await parse("pnpm-lock.yaml", text)).packages).toEqual(["lodash@4.17.21", "vite@4.3.1", "zod@3.0.0"]);
  });

  test("a cut file is a problem, never a shorter list", async () => {
    const cut = await parse("pnpm-lock.yaml", V9.slice(0, V9.indexOf("  react@19.0.0:\n")));
    expect(cut.problems.join("\n")).toContain("truncated lockfile");
  });

  test("an unknown version or an empty file is refused", async () => {
    for (const text of ["lockfileVersion: '13.0'\n", "lockfileVersion: 5.4\n", "", "a: 1\n"]) expect(parse("pnpm-lock.yaml", text)).rejects.toThrow();
  });
});

describe("bun.lock", () => {
  const text = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "lodash": "^4", "nice": "npm:real-pkg@1", }, "devDependencies": { "ui": "workspace:*" } },
    "packages/ui": { "name": "ui", "dependencies": { "lodash": "^3" } },
  },
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-x"],
    "ui/lodash": ["lodash@3.10.1", "", {}, "sha512-x"],
    "nice": ["real-pkg@1.2.3", "", {}, "sha512-x"],
    "deep": ["deep@1.0.0", "", {}, "sha512-x"],
    "@acme/ui": ["@acme/ui@2.0.0", "https://npm.acme.example/@acme/ui/-/ui-2.0.0.tgz", {}, "sha512-x"],
    "ui": ["ui@workspace:packages/ui"],
    "forked": ["forked@github:a/forked#0123456", {}, "a-forked-0123456"],
    "ssh": ["ssh@git+ssh://git@github.com/a/ssh.git#0123456", {}, "x"],
    "tar": ["tar@https://example.org/tar.tgz", {}, "x"],
    "local": ["local@file:vendor/local", {}],
  }
}`;
  test("aliases, a workspace's own version, git, file and workspace entries left out, private registry", async () => {
    const r = await parse("bun.lock", text);
    expect(r.packages).toEqual(["@acme/ui@2.0.0", "deep@1.0.0", "lodash@3.10.1", "lodash@4.17.21", "real-pkg@1.2.3"]);
    expect(r.direct).toEqual(["lodash@3.10.1", "lodash@4.17.21", "real-pkg@1.2.3"]);
    expect(r.private).toEqual(["@acme/ui@2.0.0"]);
    expect(r.problems).toEqual([]);
  });
  test("an unknown version or a cut file is refused", async () => {
    expect(parse("bun.lock", '{"lockfileVersion": 9, "packages": {}}')).rejects.toThrow("not supported");
    expect(parse("bun.lock", text.slice(0, 700))).rejects.toThrow();
  });
});

describe("package-lock.json", () => {
  const text = npmLock(
    { lodash: "4.17.21" },
    {
      "packages/ui": { name: "ui", version: "1.0.0", dependencies: { lodash: "^3", deep: "^1" } },
      "packages/ui/node_modules/lodash": { version: "3.10.1", resolved: "https://registry.npmjs.org/lodash/-/lodash-3.10.1.tgz" },
      "node_modules/ui": { resolved: "packages/ui", link: true },
      "node_modules/nice": { name: "real-pkg", version: "1.2.3", resolved: "https://registry.npmjs.org/real-pkg/-/real-pkg-1.2.3.tgz" },
      "node_modules/deep": { version: "1.0.0", resolved: "https://registry.npmjs.org/deep/-/deep-1.0.0.tgz" },
      "node_modules/deep/node_modules/@s/inner": { version: "1.0.0", inBundle: true },
      "node_modules/forked": { version: "1.0.0", resolved: "git+ssh://git@github.com/a/forked.git#0123456" },
      "node_modules/local": { version: "1.0.0", resolved: "file:vendor/local.tgz" },
      "node_modules/@acme/ui": { version: "2.0.0", resolved: "https://npm.acme.example/@acme/ui/-/ui-2.0.0.tgz" },
    },
  );
  test.each([2, 3])("v%d: aliases, nested and bundled packages, workspaces, git, file and links left out", async (version) => {
    const r = await parse("package-lock.json", text.replace('"lockfileVersion":3', `"lockfileVersion":${version}`));
    expect(r.packages).toEqual(["@acme/ui@2.0.0", "@s/inner@1.0.0", "deep@1.0.0", "lodash@3.10.1", "lodash@4.17.21", "real-pkg@1.2.3"]);
    expect(r.direct).toEqual(["deep@1.0.0", "lodash@3.10.1", "lodash@4.17.21"]);
    expect(r.private).toEqual(["@acme/ui@2.0.0"]);
    expect(r.problems).toEqual([]);
  });
  test("a public tarball of another package is a problem", async () => {
    const r = await parse("package-lock.json", npmLock({}, { "node_modules/lodash": { version: "4.17.21", resolved: "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz" } }));
    expect(r.problems).toEqual(["lodash@4.17.21 resolves to another package: /evil/-/evil-1.0.0.tgz"]);
  });
  test("version 1, no packages, cut or empty: refused", async () => {
    for (const bad of ['{"lockfileVersion":1,"dependencies":{}}', '{"lockfileVersion":3}', text.slice(0, 200), "", "[]"]) expect(parse("package-lock.json", bad)).rejects.toThrow();
  });
});

describe("yarn.lock", () => {
  const y = (name: string, version: string) => `  version "${version}"\n  resolved "https://registry.yarnpkg.com/${name}/-/${name.split("/").at(-1)}-${version}.tgz#abc"\n  integrity sha512-x\n`;
  const classic = `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
${y("@babel/core", "7.21.3")}  dependencies:
    lodash "^4.0.0"

lodash@^4.0.0:
${y("lodash", "4.17.21")}
"nice@npm:real-pkg@^1":
${y("real-pkg", "1.2.3")}
"local@file:./vendor/local":
  version "1.0.0"

"forked@git+https://github.com/a/forked.git":
  version "1.0.0"
  resolved "git+https://github.com/a/forked.git#0123456"

short@a/short:
  version "1.0.0"
  resolved "https://codeload.github.com/a/short/tar.gz/0123456"

"@acme/ui@^2":
  version "2.0.0"
  resolved "https://npm.acme.example/@acme/ui/-/ui-2.0.0.tgz#abc"
`;
  test("v1: aliases, git, file and shorthand entries left out, private registry; direct from the manifests", async () => {
    const r = await parse("yarn.lock", classic, {
      "package.json": JSON.stringify({ workspaces: ["packages/*"], dependencies: { "@babel/core": "^7.0.0" } }),
      "packages/ui/package.json": JSON.stringify({ dependencies: { nice: "npm:real-pkg@^1" } }),
      "other/package.json": JSON.stringify({ dependencies: { lodash: "^4.0.0" } }),
    });
    expect(r.packages).toEqual(["@acme/ui@2.0.0", "@babel/core@7.21.3", "lodash@4.17.21", "real-pkg@1.2.3"]);
    expect(r.direct).toEqual(["@babel/core@7.21.3", "real-pkg@1.2.3"]);
    expect(r.private).toEqual(["@acme/ui@2.0.0"]);
    expect(r.problems).toEqual([]);
    expect((await parse("yarn.lock", classic)).direct).toBeUndefined();
  });
  test("berry: long keys, aliases, patches once, workspaces left out, custom archive private", async () => {
    const r = await parse(
      "yarn.lock",
      `__metadata:
  version: 8

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."
  dependencies:
    lodash: "npm:^4.0.0"
    nice: "npm:real-pkg@^1"
    typescript: "npm:^5"
  languageName: unknown

? "lodash@npm:^4.0.0, lodash@npm:^4.17.0"
:
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"

"nice@npm:real-pkg@^1":
  version: 1.2.3
  resolution: "real-pkg@npm:1.2.3"

"typescript@npm:^5":
  version: 5.9.3
  resolution: "typescript@npm:5.9.3"

"typescript@patch:typescript@npm%3A^5#optional!builtin<compat/typescript>":
  version: 5.9.3
  resolution: "typescript@patch:typescript@npm%3A5.9.3#optional!builtin<compat/typescript>::version=5.9.3&hash=abc"

"@acme/ui@npm:^2":
  version: 2.0.0
  resolution: "@acme/ui@npm:2.0.0::__archiveUrl=https%3A%2F%2Fnpm.acme.example%2F%40acme%2Fui%2F-%2Fui-2.0.0.tgz"

"forked@https://github.com/a/forked.git":
  version: 1.0.0
  resolution: "forked@https://github.com/a/forked.git#commit=0123456"
`,
    );
    expect(r.packages).toEqual(["@acme/ui@2.0.0", "lodash@4.17.21", "real-pkg@1.2.3", "typescript@5.9.3"]);
    expect(r.direct).toEqual(["lodash@4.17.21", "real-pkg@1.2.3", "typescript@5.9.3"]);
    expect(r.private).toEqual(["@acme/ui@2.0.0"]);
    expect(r.problems).toEqual([]);
  });
  test("a conflict marker, a cut entry or another file is refused", async () => {
    for (const bad of [`${classic}<<<<<<< HEAD\n`, `${classic}\nlast@^1:\n`, "", "hello\n"]) expect(parse("yarn.lock", bad)).rejects.toThrow();
  });
});

describe("registries of the repository", () => {
  const lock = `lockfileVersion: '9.0'\npackages:\n  '@acme/ui@2.0.0':\n    ${I}\n  lodash@4.17.21:\n    ${I}\nsnapshots:\n  '@acme/ui@2.0.0': {}\n  lodash@4.17.21: {}\n`;
  test.each([
    [".npmrc", "@acme:registry=https://npm.acme.example/\n//npm.acme.example/:_authToken=${T}\n"],
    ["/.npmrc", "@acme:registry = https://npm.acme.example/\n"],
    [".yarnrc", '"@acme:registry" "https://npm.acme.example/"\n'],
    [".yarnrc.yml", "npmScopes:\n  acme:\n    npmRegistryServer: https://npm.acme.example\n"],
    ["pnpm-workspace.yaml", "registries:\n  '@acme': https://npm.acme.example\n"],
    ["bunfig.toml", '[install.scopes]\nacme = { url = "https://npm.acme.example", token = "$T" }\n'],
  ])("a scope declared in %s is private, the rest is not", async (file, text) => {
    expect((await parse("pnpm-lock.yaml", lock, { [file]: text })).private).toEqual(["@acme/ui@2.0.0"]);
  });
  test.each([
    [".npmrc", "registry=https://npm.acme.example/\n"],
    [".npmrc", "registry=${NPM_REGISTRY}\n"],
    ["bunfig.toml", '[install]\nregistry = "https://npm.acme.example"\n'],
    [".yarnrc.yml", "npmRegistryServer: https://npm.acme.example\n"],
  ])("another default registry in %s makes everything private: %s", async (file, text) => {
    expect((await parse("pnpm-lock.yaml", lock, { [file]: text })).private).toHaveLength(2);
  });
  test("the public registry written down changes nothing", async () => {
    expect((await parse("pnpm-lock.yaml", lock, { ".npmrc": "registry=https://registry.npmjs.org/\n" })).private).toEqual([]);
  });
});

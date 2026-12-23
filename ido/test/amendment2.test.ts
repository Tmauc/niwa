import { afterEach, describe, expect, test } from "bun:test";
import { parseLockfile } from "../src/lockfiles";
import { cli, npmLock, packument, repo, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => {
  stop?.();
  stop = undefined;
});

const uncheckedOf = async (path: string, text: string, others: Record<string, string> = {}) => {
  const parsed = await parseLockfile(path, { text, path, read: async (p) => (Object.hasOwn(others, p) ? others[p] : undefined), below: Object.keys(others) });
  return parsed.unchecked ?? [];
};

describe("Amendment 2", () => {
  test("Go packages list withdrawn in unsupported", async () => {
    const w = world((_, path) => (path.startsWith("/v1/") ? undefined : undefined));
    stop = w.stop;
    const dir = repo({ "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/sys v0.20.0\n" });
    const r = await cli(["collect", "--path", dir], w.outside);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["Go|golang.org/x/sys|v0.20.0"]?.unsupported).toEqual(["publishedAt", "deprecated", "withdrawn", "newer"]);
    expect(r.facts!.repos[0]!.lockfiles[0]!.unchecked).toEqual([]);
  });

  test("source:<host>/<owner> error marks every repo of that owner incomplete, even from another source", async () => {
    const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["4.17.21"])));
    stop = w.stop;
    const localCopy = repo({ "package-lock.json": npmLock({ lodash: "4.17.21" }) }, "https://github.com/acme/local-app.git");
    const otherOwner = repo({ "package-lock.json": npmLock({ lodash: "4.17.21" }) }, "https://github.com/other/app.git");
    const failingGh = async () => {
      throw new Error("GitHub API: HTTP 500");
    };
    const r = await cli(["collect", "--path", localCopy, "--path", otherOwner, "--github", "acme"], { ...w.outside, github: failingGh });
    expect(r.code).toBe(3);
    expect(r.facts!.errors.some((e) => e.scope === "source:github.com/acme")).toBe(true);
    const byId = Object.fromEntries(r.facts!.repos.map((x) => [x.identity, x.complete]));
    expect(byId).toEqual({ "github.com/acme/local-app": false, "github.com/other/app": true });
  });

  test("unchecked lists git, tarball URL and external file dependencies as name (kind), never with URLs or tokens", async () => {
    // npm package-lock.json
    const npmUnchecked = await uncheckedOf(
      "package-lock.json",
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { a: "1.0.0" } },
          "node_modules/a": { version: "1.0.0", resolved: "git+https://user:SECRET@github.com/org/a.git#deadbeef" },
          "node_modules/b": { version: "1.0.0", resolved: "https://codeload.github.com/org/b/tar.gz/main?token=SECRET2" },
          "node_modules/c": { link: true, resolved: "../outside-c" },
          "node_modules/ws": { link: true, resolved: "packages/ws" },
          "packages/ws": { name: "ws", version: "1.0.0" },
        },
      }),
    );
    expect(npmUnchecked).toEqual(["a (git)", "b (git)", "c (file)"]);
    expect(npmUnchecked.join(" ")).not.toContain("SECRET");

    // pnpm-lock.yaml
    const pnpmUnchecked = await uncheckedOf(
      "pnpm-lock.yaml",
      `lockfileVersion: '9.0'
packages:
  'git-pkg@git+https://user:TOK@example.com/repo.git':
    resolution: {type: git, repo: 'https://example.com/repo.git', commit: abc}
  'dir-pkg@file:../outside':
    resolution: {type: directory, directory: '../outside'}
  'tgz-pkg@https://example.com/pkg.tgz?token=TOK2':
    resolution: {tarball: 'https://example.com/pkg.tgz?token=TOK2'}
snapshots:
  'git-pkg@git+https://user:TOK@example.com/repo.git': {}
  'dir-pkg@file:../outside': {}
  'tgz-pkg@https://example.com/pkg.tgz?token=TOK2': {}
`,
    );
    expect(pnpmUnchecked).toEqual(["dir-pkg (file)", "git-pkg (git)", "tgz-pkg (tarball)"]);
    expect(pnpmUnchecked.join(" ")).not.toContain("TOK");

    // bun.lock
    const bunUnchecked = await uncheckedOf(
      "bun.lock",
      JSON.stringify({
        lockfileVersion: 1,
        workspaces: { "": {} },
        packages: {
          g: ["g@github:org/g#abc123", ""],
          f: ["f@file:../local-f", ""],
          t: ["t@https://example.com/t.tgz?token=TOK3", ""],
          ws: ["ws@workspace:packages/ws", ""],
        },
      }),
    );
    expect(bunUnchecked).toEqual(["f (file)", "g (git)", "t (tarball)"]);

    // uv.lock
    const uvUnchecked = await uncheckedOf(
      "uv.lock",
      `version = 1
[[package]]
name = "My_Git"
version = "0.1.0"
source = { git = "https://user:TOK@github.com/org/mygit.git#abc" }
[[package]]
name = "my-whl"
version = "0.1.0"
source = { url = "https://example.com/my.whl?token=TOK4" }
[[package]]
name = "my-path"
version = "0.1.0"
source = { path = "../local" }
`,
    );
    expect(uvUnchecked).toEqual(["my-git (git)", "my-path (file)", "my-whl (tarball)"]);

    // Cargo.lock
    const cargoUnchecked = await uncheckedOf(
      "Cargo.lock",
      `version = 4
[[package]]
name = "git-crate"
version = "0.1.0"
source = "git+https://github.com/org/crate?token=TOK5#abc"
`,
    );
    expect(cargoUnchecked).toEqual(["git-crate (git)"]);

    // go.mod
    const goUnchecked = await uncheckedOf("go.mod", "module example.com/app\n\ngo 1.22\n\nrequire example.com/local v0.0.0\nreplace example.com/local => ../local\n");
    expect(goUnchecked).toEqual(["example.com/local (file)"]);

    // Gemfile.lock
    const gemUnchecked = await uncheckedOf("Gemfile.lock", "GIT\n  remote: https://example.com/r.git\n  specs:\n    mygem (1.0)\nPATH\n  remote: ../p\n  specs:\n    localgem (0.1)\n");
    expect(gemUnchecked).toEqual(["localgem (file)", "mygem (git)"]);

    // composer.lock
    const phpUnchecked = await uncheckedOf("composer.lock", JSON.stringify({ packages: [{ name: "a/branch", version: "dev-main" }, { name: "a/path", version: "1.0.0", dist: { type: "path" } }] }));
    expect(phpUnchecked).toEqual(["a/branch (git)", "a/path (file)"]);

    // pubspec.lock
    const pubUnchecked = await uncheckedOf("pubspec.lock", "packages:\n  g:\n    source: git\n    version: '0.0.0'\n  p:\n    source: path\n    version: '0.0.0'\n  flutter:\n    source: sdk\n    version: '0.0.0'\n");
    expect(pubUnchecked).toEqual(["g (git)", "p (file)"]);

    // requirements.txt
    const reqUnchecked = await uncheckedOf("requirements.txt", "foo @ git+https://user:TOK@github.com/a/foo.git\nbar @ https://example.com/bar.whl?token=TOK\n./local-dir\n-e git+https://github.com/a/b#egg=my_egg\n");
    expect(reqUnchecked).toEqual(["bar (tarball)", "foo (git)", "local (file)", "my-egg (git)"]);
    expect(reqUnchecked.join(" ")).not.toContain("TOK");
  });
});

test("a source ido does not know is a problem, never a package left out in silence", async () => {
  const problems = async (path: string, text: string) => (await parseLockfile(path, { text, path, read: async () => undefined, below: [] })).problems;
  expect(await problems("uv.lock", 'version = 1\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = { ipfs = "x" }\n')).toEqual(["source not understood: foo"]);
  expect(await problems("Cargo.lock", 'version = 4\n[[package]]\nname = "foo"\nversion = "1.0.0"\nsource = "custom+https://example.com"\n')).toEqual(["source not understood: foo"]);
  expect(await problems("yarn.lock", '__metadata:\n  version: 8\n"foo@jsr:1.0.0":\n  version: 1.0.0\n  resolution: "foo@jsr:1.0.0"\n')).toEqual(["source not understood: foo"]);
});

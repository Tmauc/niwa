import { describe, expect, test } from "bun:test";
import { realpathSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { MAX_DEPTH, findRepos, uniqueRepos } from "../src/discover";
import { cli, git, repo, slashes, tempDir, tree } from "./helpers";

/** a and b: two clones of one remote; c: local, with a worktree wt and a nested repository; d, e: never entered. */
function roots() {
  const root = tempDir();
  const a = repo({ "x.txt": "x" }, "git@github.com:acme/app.git", join(root, "a"));
  git(a, "clone", "-q", a, join(root, "group", "b"));
  git(join(root, "group", "b"), "remote", "set-url", "origin", "https://github.com/acme/app.git");
  const c = repo({ "y.txt": "y" }, undefined, join(root, "c"));
  repo({ "z.txt": "z" }, undefined, join(c, "nested"));
  git(c, "worktree", "add", "-q", join(root, "wt"), "-b", "wt");
  repo({ "z.txt": "z" }, undefined, join(root, "node_modules", "d"));
  repo({ "z.txt": "z" }, undefined, join(root, ".hidden", "e"));
  tree(root, { "plain/readme.md": "not a repo" });
  return root;
}

describe("repository discovery", () => {
  test("repositories under the roots, not inside one, nor in node_modules or hidden folders; one per identity", () => {
    const root = roots();
    expect(findRepos([root]).map((d) => slashes(d.slice(root.length + 1)))).toEqual(["a", "c", "group/b", "wt"]);
    expect(uniqueRepos(findRepos([root])).map((r) => r.dir.slice(root.length + 1))).toEqual(["a", "c"]);
    expect(findRepos([join(root, "missing")])).toEqual([]);
  });

  test("niwa check runs the repo kata on each repository found, --repo on that one only", () => {
    const root = roots();
    const config = join(tree(tempDir(), { "config.json": JSON.stringify({ roots: [root] }) }), "config.json");
    const all = JSON.parse(cli(["check", "K004", "--json", "--config", config], tempDir()).out);
    expect(all.map((r: { identity: string; findings: { rule: string }[] }) => [r.identity, r.findings.map((f) => f.rule)])).toEqual([
      ["github.com/acme/app", []],
      [expect.stringMatching(/^local:/), ["NO-REMOTE"]],
    ]);
    const one = JSON.parse(cli(["check", "K004", "--json", "--config", config, "--repo", join(root, "c")], tempDir()).out);
    expect(one).toHaveLength(1);
    const text = cli(["check", "K004", "--config", config], tempDir()).out;
    expect(text).toContain("K004 Repository hygiene: uncommitted or unpushed work, detached HEAD, repository without remote: 2 targets (1: medium 1)");
    expect(text).toContain("    1 compliant");
  });

  test("another project under a copied remote address does not hide the real one", () => {
    const root = tempDir(), at = (name: string) => join(root, name);
    const real = repo({ a: "real" }, "https://github.com/acme/app.git", at("real"));
    repo({ a: "evil" }, "https://github.com/acme/app.git", at("aaa-evil"));
    git(real, "clone", "-q", real, at("zzz-clone"));
    git(at("zzz-clone"), "remote", "set-url", "origin", "https://github.com/acme/app.git");
    const found = uniqueRepos(findRepos([root]));
    expect(found.map((r) => r.dir.slice(root.length + 1))).toContain("real");
    expect(found).toHaveLength(2);
    expect(found[1]!.identity).toMatchObject({ id: expect.stringMatching(/^path:/), label: expect.stringContaining("same remote as aaa-evil") });
  });

  test("a kata of both scopes runs on the machine, then on each repository", () => {
    const root = roots();
    const config = join(tree(tempDir(), { "config.json": JSON.stringify({ roots: [root] }) }), "config.json");
    const results = JSON.parse(cli(["check", "K012", "--json", "--config", config], tempDir()).out);
    expect(results.map((r: { identity: string }) => r.identity)).toEqual([expect.stringMatching(/^machine:/), "github.com/acme/app", expect.stringMatching(/^local:/)]);
  });
});

describe("discovery depth", () => {
  test("repositories at most MAX_DEPTH folders below a root", () => {
    const root = tempDir();
    const deep = (n: number) => join(root, ...Array.from({ length: n }, (_, i) => `d${i}`));
    repo({}, undefined, deep(MAX_DEPTH));
    repo({}, undefined, join(root, "x", ...Array.from({ length: MAX_DEPTH }, (_, i) => `e${i}`)));
    expect(findRepos([root])).toEqual([deep(MAX_DEPTH)]);
  });
});

describe("exclusions", () => {
  const names = (root: string, exclude: string[]) => findRepos([root], exclude).map((d) => slashes(d.slice(root.length + 1)));

  test("an excluded folder is neither listed nor entered", () => {
    const root = roots();
    expect(names(root, [join(root, "c")])).toEqual(["a", "group/b", "wt"]);
    expect(names(root, [join(root, "group")])).toEqual(["a", "c", "wt"]);
    expect(names(root, [root])).toEqual([]);
  });

  test("a folder under an exclusion is left out, a sibling with the same prefix is not", () => {
    const root = tempDir();
    for (const dir of ["old/x/app", "old/y/lib", "older/app"]) repo({}, undefined, join(root, dir));
    expect(names(root, [join(root, "old")])).toEqual(["older/app"]);
    expect(names(root, [join(root, "old", "x")])).toEqual(["old/y/lib", "older/app"]);
  });

  test("an exclusion through a symbolic link excludes the real folder, and a root through a link is compared on its real path", () => {
    const root = tempDir();
    repo({}, undefined, join(root, "work", "other", "app"));
    repo({}, undefined, join(root, "work", "mine"));
    symlinkSync(join(root, "work", "other"), join(root, "link"));
    expect(names(join(root, "work"), [join(root, "link")])).toEqual(["mine"]);
    symlinkSync(join(root, "work"), join(root, "work-link"));
    expect(findRepos([join(root, "work-link")], [join(root, "work", "other")])).toEqual([join(root, "work-link", "mine")]);
  });

  test("a missing exclusion has no effect", () => {
    const root = roots();
    expect(names(root, [join(root, "missing"), "/no/such/folder"])).toEqual(["a", "c", "group/b", "wt"]);
  });

  test("--repo and the folder called from are checked even under an exclusion; the others under it are not", () => {
    const root = roots();
    const config = join(tree(tempDir(), { "config.json": JSON.stringify({ roots: [root], exclude: [join(root, "c")] }) }), "config.json");
    const ids = (args: string[], from = tempDir()) => JSON.parse(cli(["check", "K004", "--json", "--config", config, ...args], from).out).map((r: { target: string }) => r.target);
    // wt, a worktree of c outside the exclusion, is a folder of its own: still checked.
    expect(ids([])).toEqual([join(root, "a"), join(root, "wt")]);
    expect(ids(["--repo", join(root, "c")])).toEqual([join(root, "c")]);
    // The folder called from comes as a real path (/private/var on macOS).
    expect(ids([], join(root, "c"))).toEqual([realpathSync(join(root, "c")), join(root, "a")]);
  });

  test("a missing exclusion with .. excludes nothing", () => {
    const root = roots();
    expect(names(root, ["/nonexistent/..", `${root}/nope/..`])).toEqual(["a", "c", "group/b", "wt"]);
  });

  test("--repo under an exclusion is checked, its sibling under the same exclusion is not", () => {
    const root = tempDir();
    repo({ "x.txt": "x" }, "git@github.com:acme/a.git", join(root, "a"));
    const one = repo({ "x.txt": "x" }, "git@github.com:acme/one.git", join(root, "ex", "one"));
    repo({ "x.txt": "x" }, "git@github.com:acme/two.git", join(root, "ex", "two"));
    const config = join(tree(tempDir(), { "config.json": JSON.stringify({ roots: [root], exclude: [join(root, "ex")] }) }), "config.json");
    const ids = (args: string[], from = tempDir()) => JSON.parse(cli(["check", "K004", "--json", "--config", config, ...args], from).out).map((r: { target: string }) => r.target);
    expect(ids([])).toEqual([join(root, "a")]);
    expect(ids(["--repo", one])).toEqual([one]);
    expect(ids([], one)).toEqual([realpathSync(one), join(root, "a")]);
  });
});

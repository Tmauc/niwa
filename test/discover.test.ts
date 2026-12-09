import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { MAX_DEPTH, findRepos, uniqueRepos } from "../src/discover";
import { cli, git, repo, tempDir, tree } from "./helpers";

/** a and b: two clones of one remote; c: local, with a worktree wt and a nested repository; d, e: never entered. */
function roots() {
  const root = tempDir();
  repo({ "x.txt": "x" }, "git@github.com:acme/app.git", join(root, "a"));
  repo({ "x.txt": "x" }, "https://github.com/acme/app.git", join(root, "group", "b"));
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
    expect(findRepos([root]).map((d) => d.slice(root.length + 1))).toEqual(["a", "c", "group/b", "wt"]);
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

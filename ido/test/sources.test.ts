import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { GithubError, type GithubGet, ghApi, githubRepos, localRepos } from "../src/sources";
import { cli, git, npmLock, packument, repo, tempDir, tree, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());
const LOCK = npmLock({ lodash: "4.17.15" });
const healthy = (github?: GithubGet) => {
  const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["4.17.15"])), github);
  stop = w.stop;
  return w.outside;
};

describe("local repositories", () => {
  test("the commit is given only when it holds what was read", async () => {
    const dir = repo({ "package-lock.json": LOCK, "README.md": "a\n" });
    const collect = async () => (await cli(["collect", "--path", dir], healthy())).facts!.repos[0]!.commit;
    expect(await collect()).toBe(git(dir, "rev-parse", "HEAD"));
    writeFileSync(join(dir, "README.md"), "changed\n"); // not read: the facts still hold for the commit
    expect(await collect()).toBe(git(dir, "rev-parse", "HEAD"));
    writeFileSync(join(dir, "package-lock.json"), `${LOCK}\n`);
    expect(await collect()).toBeNull();
    git(dir, "checkout", "-q", "package-lock.json");
    tree(dir, { "new/package-lock.json": LOCK });
    expect(await collect()).toBeNull();
    rmSync(join(dir, "new"), { recursive: true });
    rmSync(join(dir, "package-lock.json"));
    expect(await collect()).toBeNull();
  });

  test("a folder of repositories: one entry per identity, ignored files left out", async () => {
    const root = tempDir();
    repo({ "package-lock.json": LOCK, ".gitignore": "ignored/\n", "ignored/keep": "" }, "git@github.com:Acme/App.git", join(root, "org/app"));
    tree(join(root, "org/app"), { "ignored/yarn.lock": "garbage" });
    repo({ "package-lock.json": LOCK }, "https://github.com/acme/app", join(root, "copy"));
    repo({ "a.txt": "a" }, null, join(root, "local"));
    const { code, facts } = await cli(["collect", "--path", root], healthy());
    expect(code).toBe(0);
    expect(facts!.repos.map((r) => r.identity)).toEqual(["github.com/acme/app", expect.stringMatching(/^local:[0-9a-f]{12}$/)]);
  });

  test("a repository without commit nor remote is read like any other, under the name of its folder", () => {
    const dir = tempDir();
    git(dir, "init", "-q");
    expect(localRepos(dir)).toMatchObject({ repos: [{ identity: expect.stringMatching(/^path:[0-9a-f]{12}$/) }], errors: [] });
  });

  test("links leading outside are not read", async () => {
    if (process.platform === "win32") return;
    const outsideFolder = tree(tempDir(), { "package-lock.json": LOCK });
    const dir = repo({ "a/package-lock.json": LOCK, "b.txt": "" });
    symlinkSync(join(outsideFolder, "package-lock.json"), join(dir, "package-lock.json"));
    rmSync(join(dir, "a"), { recursive: true });
    symlinkSync(outsideFolder, join(dir, "a"));
    const { code, facts } = await cli(["collect", "--path", dir], healthy());
    expect(code).toBe(3);
    expect(facts!.packages).toEqual({});
    expect(facts!.errors.map((e) => e.message)).toEqual([expect.stringContaining("not a regular file"), expect.stringContaining("not a regular file")]);
  });
});

const SHA = "a".repeat(40);
const BLOB = "b".repeat(40);
/** A GitHub API answering from a table; anything else is a 404. */
const api = (table: Record<string, unknown>, asked: string[] = []): GithubGet => async (endpoint) => {
  asked.push(endpoint);
  if (!Object.hasOwn(table, endpoint)) throw Object.assign(new Error("GitHub API: HTTP 404"), { status: 404 });
  const value = table[endpoint];
  if (value instanceof Error) throw value;
  return value;
};
const repository = (name: string, more = {}) => ({ full_name: `acme/${name}`, archived: false, default_branch: "main", ...more });
const TABLE: Record<string, unknown> = {
  "users/acme": { type: "Organization" },
  "orgs/acme/repos?type=all&per_page=100&page=1": [repository("App", { default_branch: "feat/x&y" }), repository("old", { archived: true })],
  "repos/acme/App/commits?sha=feat%2Fx%26y&per_page=1": [{ sha: SHA }],
  [`repos/acme/App/git/trees/${SHA}?recursive=1`]: {
    truncated: false,
    tree: [
      { type: "blob", mode: "100644", path: "web/package-lock.json", sha: BLOB, size: Buffer.byteLength(LOCK) },
      { type: "blob", mode: "120000", path: "package-lock.json", sha: BLOB, size: 5 },
      { type: "tree", mode: "040000", path: "web", sha: BLOB },
    ],
  },
  [`repos/acme/App/git/blobs/${BLOB}`]: { encoding: "base64", content: Buffer.from(LOCK).toString("base64").replace(/(.{60})/g, "$1\n") },
};

describe("GitHub", () => {
  test("repositories are read without a clone, archived ones left out", async () => {
    const asked: string[] = [];
    const { code, facts } = await cli(["collect", "--github", "acme"], healthy(api(TABLE, asked)));
    expect(code).toBe(0);
    expect(facts!.repos).toEqual([{ identity: "github.com/acme/app", commit: SHA, complete: true, lockfiles: [expect.objectContaining({ path: "web/package-lock.json", packages: ["npm|lodash|4.17.15"] })] }]);
    expect(asked.join()).not.toContain("old");
  });

  test.each([
    ["a tree cut by GitHub", { [`repos/acme/App/git/trees/${SHA}?recursive=1`]: { truncated: true, tree: [] } }],
    ["a refused repository", { "repos/acme/App/commits?sha=feat%2Fx%26y&per_page=1": new Error("GitHub API: HTTP 403") }],
    ["a cut file", { [`repos/acme/App/git/blobs/${BLOB}`]: { encoding: "base64", content: Buffer.from(LOCK.slice(0, 50)).toString("base64") } }],
  ])("%s is an error of that repository", async (_, change) => {
    const { code, facts } = await cli(["collect", "--github", "acme"], healthy(api({ ...TABLE, ...change })));
    expect(code).toBe(3);
    expect(facts!.errors).toHaveLength(1);
    expect(facts!.errors[0]!.scope).toBe("repo:github.com/acme/app");
    for (const r of facts!.repos) expect(r.complete).toBe(false);
  });

  describe("a fork: only what its owner changed", () => {
    const sha = (c: string) => c.repeat(40);
    const [TIP, START, HEAD, SAME, THEIRS, OURS] = ["1", "2", "3", "4", "5", "6"].map(sha) as [string, string, string, string, string, string];
    const theirs = npmLock({ lodash: "4.17.15", minimist: "1.0.0" });
    const ours = npmLock({ lodash: "4.17.15", minimist: "1.2.8", leftpad: "1.0.0" });
    const entry = (path: string, blob: string, text: string) => ({ type: "blob", mode: "100644", path, sha: blob, size: Buffer.byteLength(text) });
    const blob = (text: string) => ({ encoding: "base64", content: Buffer.from(text).toString("base64") });
    const compared = (ahead: number, start = START) => ({ ahead_by: ahead, merge_base_commit: { sha: start }, base_commit: { sha: TIP } });
    const FORK: Record<string, unknown> = {
      "users/acme": { type: "User" },
      user: { login: "acme" },
      "user/repos?affiliation=owner&per_page=100&page=1": [repository("Tool", { fork: true })],
      "repos/acme/Tool": { default_branch: "main", parent: { full_name: "Origin/Tool", default_branch: "dev" } },
      "repos/acme/Tool/activity?actor=acme&per_page=100": [{ ref: "refs/heads/my/work" }, { ref: "refs/heads/my/work" }, { ref: "refs/heads/gone" }, { ref: "refs/tags/v1" }],
      "repos/Origin/Tool/compare/dev...acme:main?per_page=1&page=2": compared(0, TIP),
      "repos/Origin/Tool/compare/dev...acme:my%2Fwork?per_page=1&page=2": compared(3),
      "repos/acme/Tool/commits?sha=my%2Fwork&per_page=1": [{ sha: HEAD }],
      [`repos/acme/Tool/commits?sha=${START}&per_page=1`]: [{ sha: START }],
      [`repos/acme/Tool/git/trees/${HEAD}?recursive=1`]: { tree: [entry("package-lock.json", OURS, ours), entry("docs/package-lock.json", SAME, LOCK)] },
      [`repos/acme/Tool/git/trees/${START}?recursive=1`]: { tree: [entry("package-lock.json", THEIRS, theirs), entry("docs/package-lock.json", SAME, LOCK)] },
      [`repos/acme/Tool/git/blobs/${OURS}`]: blob(ours),
      [`repos/acme/Tool/git/blobs/${THEIRS}`]: blob(theirs),
    };
    // A GithubError, as gh answers: a deleted branch is told apart by its status.
    const get = (table: Record<string, unknown>, asked: string[] = []): GithubGet => async (endpoint) => {
      asked.push(endpoint);
      if (!Object.hasOwn(table, endpoint)) throw new GithubError("GitHub API: HTTP 404", 404);
      return table[endpoint];
    };
    const collect = async (table: Record<string, unknown>, asked: string[] = []) => {
      const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["4.17.15", "1.0.0", "1.2.8"])), get(table, asked));
      stop = w.stop;
      return cli(["collect", "--github", "acme"], w.outside);
    };

    test("its packages and versions are kept, those of the original project left out", async () => {
      const asked: string[] = [];
      const { code, facts } = await collect(FORK, asked);
      expect(facts!.errors).toEqual([]);
      expect(code).toBe(0);
      expect(facts!.repos).toEqual([{ identity: "github.com/acme/tool", commit: HEAD, complete: true, lockfiles: [expect.objectContaining({ path: "package-lock.json", packages: ["npm|leftpad|1.0.0", "npm|minimist|1.2.8"] })] }]);
      expect(Object.keys(facts!.packages)).toEqual(["npm|leftpad|1.0.0", "npm|minimist|1.2.8"]);
      expect(facts!.forks).toEqual([{ identity: "github.com/acme/tool", parent: "github.com/origin/tool", bases: [TIP, START] }]);
      expect(asked.join()).not.toContain(SAME); // the same lockfile on both sides is not even read
    });

    test("a lockfile moved by the owner is compared with those of the original project", async () => {
      const { facts } = await collect({ ...FORK, [`repos/acme/Tool/git/trees/${HEAD}?recursive=1`]: { tree: [entry("app/package-lock.json", OURS, ours)] } });
      expect(facts!.repos[0]!.lockfiles).toEqual([expect.objectContaining({ path: "app/package-lock.json", packages: ["npm|leftpad|1.0.0", "npm|minimist|1.2.8"] })]);
    });

    test("a new lockfile keeps packages that exist in an untouched original lockfile", async () => {
      const other = npmLock({ lodash: "4.17.15", leftpad: "1.0.0" });
      const added = npmLock({ leftpad: "1.0.0", extra: "1.0.0" });
      const [OTHER, ADDED] = ["7", "8"].map(sha) as [string, string];
      const { code, facts } = await collect({
        ...FORK,
        "repos/Origin/Tool/compare/dev...acme:my%2Fwork?per_page=1&page=2": compared(0),
        "repos/Origin/Tool/compare/dev...acme:main?per_page=1&page=2": compared(1),
        "repos/acme/Tool/commits?sha=main&per_page=1": [{ sha: HEAD }],
        [`repos/acme/Tool/git/trees/${START}?recursive=1`]: { tree: [entry("other/package-lock.json", OTHER, other), entry("broken/package-lock.json", SAME, "{bad")] },
        [`repos/acme/Tool/git/trees/${HEAD}?recursive=1`]: { tree: [entry("other/package-lock.json", OTHER, other), entry("broken/package-lock.json", SAME, "{bad"), entry("new/package-lock.json", ADDED, added)] },
        [`repos/acme/Tool/git/blobs/${OTHER}`]: blob(other),
        [`repos/acme/Tool/git/blobs/${ADDED}`]: blob(added),
      });
      expect(code).toBe(0);
      expect(facts!.repos[0]!.complete).toBe(true);
      expect(facts!.repos[0]!.lockfiles).toEqual([expect.objectContaining({ path: "new/package-lock.json", packages: ["npm|extra|1.0.0", "npm|leftpad|1.0.0"] })]);
    });

    test("a moved lockfile is compared only with removed originals, not untouched ones", async () => {
      const lockA = npmLock({ lodash: "4.17.15" });
      const lockC = npmLock({ minimist: "1.2.8" });
      const lockB = npmLock({ lodash: "4.17.15", minimist: "1.2.8" });
      const [A, C, B] = ["7", "8", "9"].map(sha) as [string, string, string];
      const { code, facts } = await collect({
        ...FORK,
        [`repos/acme/Tool/git/trees/${START}?recursive=1`]: { tree: [entry("a/package-lock.json", A, lockA), entry("c/package-lock.json", C, lockC)] },
        [`repos/acme/Tool/git/trees/${HEAD}?recursive=1`]: { tree: [entry("b/package-lock.json", B, lockB), entry("c/package-lock.json", C, lockC)] },
        [`repos/acme/Tool/git/blobs/${A}`]: blob(lockA),
        [`repos/acme/Tool/git/blobs/${C}`]: blob(lockC),
        [`repos/acme/Tool/git/blobs/${B}`]: blob(lockB),
      });
      expect(code).toBe(0);
      expect(facts!.repos[0]!.lockfiles).toEqual([expect.objectContaining({ path: "b/package-lock.json", packages: ["npm|minimist|1.2.8"] })]);
    });

    test("an organization fork follows pushed branches without actor filter", async () => {
      const { code, facts } = await collect({
        ...FORK,
        "users/acme": { type: "Organization" },
        "orgs/acme/repos?type=all&per_page=100&page=1": [repository("Tool", { fork: true })],
        "repos/acme/Tool/activity?per_page=100": [{ ref: "refs/heads/my/work" }],
      });
      expect(code).toBe(0);
      expect(facts!.repos[0]!.lockfiles).toEqual([expect.objectContaining({ path: "package-lock.json", packages: ["npm|leftpad|1.0.0", "npm|minimist|1.2.8"] })]);
    });

    test("nothing changed by the owner: nothing to check, and complete", async () => {
      const { code, facts } = await collect({ ...FORK, "repos/Origin/Tool/compare/dev...acme:my%2Fwork?per_page=1&page=2": compared(0) });
      expect(code).toBe(0);
      expect(facts!.repos).toEqual([{ identity: "github.com/acme/tool", commit: null, complete: true, lockfiles: [] }]);
    });

    test("a non-main branch deleted between compare and commit fetch is skipped", async () => {
      const { "repos/acme/Tool/commits?sha=my%2Fwork&per_page=1": _, ...deleted } = FORK;
      const { code, facts } = await collect(deleted);
      expect(code).toBe(0);
      expect(facts!.errors).toEqual([]);
    });

    test.each([
      ["no original project", { "repos/acme/Tool": { default_branch: "main" } }],
      ["a fork naming itself as original", {
        "repos/acme/Tool": { default_branch: "main", parent: { full_name: "Acme/tool", default_branch: "main" } },
        "repos/Acme/tool/compare/main...acme:main?per_page=1&page=2": { ahead_by: 0, merge_base_commit: { sha: HEAD }, base_commit: { sha: HEAD } },
        "repos/Acme/tool/compare/main...acme:my%2Fwork?per_page=1&page=2": { ahead_by: 0, merge_base_commit: { sha: HEAD }, base_commit: { sha: HEAD } },
      }],
      ["an activity the token may not read", { "repos/acme/Tool/activity?actor=acme&per_page=100": { message: "no" } }],
      ["a comparison without its commits", { "repos/Origin/Tool/compare/dev...acme:main?per_page=1&page=2": { ahead_by: 0 } }],
      ["a negative ahead_by", {
        "repos/Origin/Tool/compare/dev...acme:main?per_page=1&page=2": compared(-1),
        "repos/acme/Tool/commits?sha=main&per_page=1": [{ sha: HEAD }],
        [`repos/acme/Tool/git/trees/${HEAD}?recursive=1`]: { tree: [] },
        [`repos/acme/Tool/git/trees/${START}?recursive=1`]: { tree: [] },
      }],
    ])("%s is an error of that fork, never clean facts", async (_, change) => {
      const { code, facts } = await collect({ ...FORK, ...change });
      expect(code).toBe(3);
      expect(facts!.errors.map((e) => e.scope)).toEqual(["repo:github.com/acme/tool"]);
      expect(facts!.repos).toEqual([]);
    });
  });

  test("an owner that cannot be listed, or an answer about someone else, is an error", async () => {
    for (const table of [{}, { ...TABLE, "orgs/acme/repos?type=all&per_page=100&page=1": [{ full_name: "evil/../x" }] }]) {
      expect(await githubRepos("acme", api(table))).toMatchObject({ repos: [], errors: [{ scope: "source:github.com/acme" }] });
    }
  });

  test("several pages; the holder of the token also gets its private repositories", async () => {
    const page = (n: number, count: number) => Array.from({ length: count }, (_, i) => repository(`r${n}-${i}`, { archived: true }));
    const asked: string[] = [];
    const found = await githubRepos("acme", api({ "users/acme": { type: "User" }, user: { login: "Acme" }, "user/repos?affiliation=owner&per_page=100&page=1": page(1, 100), "user/repos?affiliation=owner&per_page=100&page=2": page(2, 3) }, asked));
    expect(found).toEqual({ repos: [], forks: [], errors: [] });
    expect(asked).toHaveLength(4);
  });

  test("gh: its answer, its HTTP status, its absence; the endpoint is one argument", async () => {
    if (process.platform === "win32") return;
    const bin = tempDir();
    writeFileSync(join(bin, "gh"), `#!/bin/sh\nfor last; do :; done\ncase "$last" in\n  ok*) printf '{"asked":"%s","token":"%s"}' "$last" "$GH_TOKEN";;\n  missing) echo 'gh: Not Found (HTTP 404)' >&2; exit 1;;\n  cut) printf '{"a":';;\n  *) echo 'To get started, run: gh auth login' >&2; exit 4;;\nesac\n`);
    chmodSync(join(bin, "gh"), 0o755);
    const get = ghApi({ PATH: `${bin}:${process.env.PATH}`, GH_TOKEN: "t0" }, 1);
    expect(await get("ok?a=$(id)&b=1 2")).toEqual({ asked: "ok?a=$(id)&b=1 2", token: "t0" });
    expect(get("missing")).rejects.toMatchObject({ status: 404 });
    expect(get("cut")).rejects.toThrow("invalid JSON");
    expect(get("other")).rejects.toThrow("no login");
    expect(ghApi({ PATH: tempDir() }, 1)("ok")).rejects.toThrow("gh not found");
  });
});

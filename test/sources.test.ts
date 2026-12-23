import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type GithubGet, ghApi, githubRepos, localRepos } from "../src/sources";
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

  test("a repository without commit nor remote has no identity: an error", () => {
    const dir = tempDir();
    git(dir, "init", "-q");
    expect(localRepos(dir)).toMatchObject({ repos: [], errors: [{ scope: "path", message: expect.stringContaining("no commit") }] });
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
  "orgs/acme/repos?type=all&per_page=100&page=1": [repository("App", { default_branch: "feat/x&y" }), repository("old", { archived: true }), repository("fork", { fork: true })],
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

  test("an owner that cannot be listed, or an answer about someone else, is an error", async () => {
    for (const table of [{}, { ...TABLE, "orgs/acme/repos?type=all&per_page=100&page=1": [{ full_name: "evil/../x" }] }]) {
      expect(await githubRepos("acme", api(table))).toMatchObject({ repos: [], errors: [{ scope: "source:github.com/acme" }] });
    }
  });

  test("several pages; the holder of the token also gets its private repositories", async () => {
    const page = (n: number, count: number) => Array.from({ length: count }, (_, i) => repository(`r${n}-${i}`, { archived: true }));
    const asked: string[] = [];
    const found = await githubRepos("acme", api({ "users/acme": { type: "User" }, user: { login: "Acme" }, "user/repos?affiliation=owner&per_page=100&page=1": page(1, 100), "user/repos?affiliation=owner&per_page=100&page=2": page(2, 3) }, asked));
    expect(found).toEqual({ repos: [], errors: [] });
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

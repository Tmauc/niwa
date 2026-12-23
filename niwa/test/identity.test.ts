import { describe, expect, test } from "bun:test";
import { basename, join } from "node:path";
import { pathToFileURL } from "node:url";
import { machineIdentity, normalizeRemote, repoIdentity } from "../src/identity";
import { tempDir } from "./helpers";

const git = (dir: string, ...args: string[]) => {
  const proc = Bun.spawnSync(["git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", ...args], { stdout: "pipe", stderr: "pipe" });
  if (proc.exitCode !== 0) throw new Error(proc.stderr.toString());
  return proc.stdout.toString().trim();
};
const commit = (dir: string, date: string) => {
  Bun.spawnSync(["git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", date], {
    env: { ...process.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date },
  });
  return git(dir, "rev-parse", "HEAD");
};
const repo = () => {
  const dir = tempDir();
  git(dir, "init", "-q", "-b", "main");
  return dir;
};

describe("remote URL normalization", () => {
  test.each([
    ["git@github.com:Acme/niwa.git", "github.com/acme/niwa"],
    ["https://github.com/Acme/niwa", "github.com/acme/niwa"],
    ["https://github.com/Acme/niwa.git/", "github.com/acme/niwa"],
    ["https://oauth2:glpat-SECRET@gitlab.corp.example/team/front/monorepo.git", "gitlab.corp.example/team/front/monorepo"],
    ["https://user@github.com/o/r?token=SECRET#x", "github.com/o/r"],
    ["ssh://git@host.example:2222/group/sub/repo.git", "host.example/group/sub/repo"],
    ["git@github.com:Acme/acme.github.io.git", "github.com/acme/acme.github.io"],
    ["/srv/git/x", undefined],
    ["../x", undefined],
    ["file:///srv/git/x.git", undefined],
    ["~/x", undefined],
    ["https://github.com/o/r|x", undefined],
    // No secret whatever the shape of the URL.
    ["https://user:SECRET@host", undefined],
    ["https://user:SECRET@host:8443", undefined],
    ["ssh://git:SECRET@host:2222", undefined],
    ["http://token:SECRET@gitlab.internal?x=1", undefined],
    ["git::https://oauth2:SECRET@gitlab.com/a/b.git", undefined],
    ["user:p@SECRET@github.com:org/repo.git", undefined],
    ["https://user:sec/SECRET@github.com/org/repo.git", undefined],
    ["https://user:1/SECRET@github.com/org/repo.git", undefined],
    ["https://us:SECRET@github.com/o/r", "github.com/o/r"],
  ])("%s → %s", (url, id) => {
    expect(normalizeRemote(url)).toBe(id);
    expect(normalizeRemote(url) ?? "").not.toContain("secret"); // ids are lower case
  });
});

describe("repo identity", () => {
  test("origin first, else the only remote; a local remote falls back to the root commit", () => {
    const dir = repo();
    const root = commit(dir, "2020-01-01T00:00:00Z");
    git(dir, "remote", "add", "upstream", "git@github.com:Other/Up.git");
    expect(repoIdentity(dir)).toEqual({ id: "github.com/other/up", label: "github.com/other/up" });
    git(dir, "remote", "add", "fork", "git@github.com:Me/Fork.git");
    expect(repoIdentity(dir)).toMatchObject({ id: `local:${root.slice(0, 12)}` }); // two remotes, no origin: no guess
    git(dir, "remote", "add", "origin", "https://github.com/Acme/Niwa.git");
    expect(repoIdentity(dir)).toMatchObject({ id: "github.com/acme/niwa" });
    git(dir, "remote", "set-url", "origin", "/srv/git/niwa");
    expect(repoIdentity(dir)).toMatchObject({ id: `local:${root.slice(0, 12)}` });
  });

  test("without remote: the oldest root commit of HEAD, labelled with the folder name", () => {
    const dir = repo();
    const old = commit(dir, "2020-01-01T00:00:00Z");
    git(dir, "checkout", "-q", "--orphan", "other");
    commit(dir, "2024-01-01T00:00:00Z");
    git(dir, "checkout", "-q", "main");
    git(dir, "merge", "-q", "--allow-unrelated-histories", "-m", "merge", "other");
    const id = repoIdentity(dir);
    expect(id).toEqual({ id: `local:${old.slice(0, 12)}`, label: `${basename(dir)} (local · ${old.slice(0, 6)})` });
    git(dir, "checkout", "-q", "--orphan", "fresh"); // unborn HEAD: falls back to --all, same oldest root
    expect(repoIdentity(dir)).toEqual(id);
  });

  test("no commit, or a shallow clone without remote: named by its folder", () => {
    const empty = repo(), id = repoIdentity(empty);
    expect(id).toEqual({ id: expect.stringMatching(/^path:[0-9a-f]{12}$/), label: expect.stringContaining(`${basename(empty)} (no commit yet · `) });
    expect(repoIdentity(empty)).toEqual(id);
    expect(repoIdentity(repo()).id).not.toBe(id.id);
    const source = repo();
    commit(source, "2020-01-01T00:00:00Z");
    commit(source, "2021-01-01T00:00:00Z");
    const shallow = join(tempDir(), "shallow");
    git(source, "clone", "-q", "--depth", "1", pathToFileURL(source).href, shallow);
    git(shallow, "remote", "remove", "origin");
    expect(repoIdentity(shallow)).toMatchObject({ id: expect.stringMatching(/^path:/), label: expect.stringContaining("shallow clone without remote") });
  });

  test("not a git repository: an error, not an identity", () => {
    expect(() => repoIdentity(tempDir())).toThrow();
  });
});

describe("machine identity", () => {
  test("machine:<slug>, lower case, no space nor separator", () => {
    expect((machineIdentity() as { id: string }).id).toMatch(/^machine:[a-z0-9-]+$/);
    expect(machineIdentity("Test Studio")).toEqual({ id: "machine:test-studio", label: "machine:test-studio" });
  });

  test("without a macOS LocalHostName, falls back on the host name", () => {
    const fallback = (machineIdentity("") as { id: string }).id;
    expect(fallback).toMatch(/^machine:[a-z0-9-]+$/);
    expect(fallback).not.toBe("machine:");
  });
});

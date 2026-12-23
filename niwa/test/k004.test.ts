import { describe, expect, test } from "bun:test";
import { chmodSync, utimesSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, check } from "../kata/K004-repo-hygiene/check";
import { git, gitEnv, repo, tempDir, tree } from "./helpers";

const LATER = Date.now() + 30 * 86_400_000; // a month from now: everything done today is 30 days old
const rules = (dir: string, now = LATER) => check(dir, DEFAULTS, gitEnv, now).map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`);
/** A repository pushed to a local bare remote (no network). */
function pushed(): string {
  const bare = tempDir();
  git(bare, "init", "-q", "--bare");
  const dir = repo({ "a.txt": "a" }, bare);
  git(dir, "push", "-q", "-u", "origin", "main");
  return dir;
}

describe("K004 repo-hygiene", () => {
  test("a pushed, clean repository has nothing", () => {
    expect(rules(pushed())).toEqual([]);
  });

  test("STALE-CHANGES: changes older than staleDays, not newer ones", () => {
    const dir = pushed();
    tree(dir, { "a.txt": "changed", "new.txt": "new" });
    expect(rules(dir)).toEqual(["STALE-CHANGES"]);
    expect(check(dir, DEFAULTS, gitEnv, LATER)[0]?.message).toContain("2 file(s)");
    expect(rules(dir, Date.now())).toEqual([]);
  });

  test("UNPUSHED: commits ahead of the upstream, older than unpushedDays", () => {
    const dir = pushed();
    tree(dir, { "b.txt": "b" });
    git(dir, "add", "b.txt");
    git(dir, "commit", "-q", "-m", "b");
    expect(rules(dir)).toEqual(["UNPUSHED main"]);
    expect(check(dir, DEFAULTS, gitEnv, LATER)[0]?.message).toContain("git push origin main");
    expect(rules(dir, Date.now())).toEqual([]);
  });

  test("NO-UPSTREAM: a branch with commits on no remote; a branch already pushed elsewhere is fine", () => {
    const dir = pushed();
    git(dir, "switch", "-q", "-c", "feature");
    expect(rules(dir)).toEqual([]); // no commit of its own
    tree(dir, { "c.txt": "c" });
    git(dir, "add", "c.txt");
    git(dir, "commit", "-q", "-m", "c");
    expect(rules(dir)).toEqual(["NO-UPSTREAM feature"]);
  });

  test("DETACHED: HEAD on a commit", () => {
    const dir = pushed();
    git(dir, "switch", "-q", "--detach", "HEAD");
    expect(rules(dir)).toEqual(["DETACHED"]);
  });

  test("many commits on no remote are high, unless the branch was deleted there", () => {
    const severity = (dir: string) => check(dir, DEFAULTS, gitEnv, LATER).map((f) => `${f.rule} ${f.severity}`);
    const commits = (dir: string, n: number) => {
      for (let i = 0; i < n; i++) git(dir, "commit", "-q", "--allow-empty", "-m", `c${i}`);
    };
    const ahead = pushed();
    commits(ahead, 9);
    expect(severity(ahead)).toEqual(["UNPUSHED medium"]);
    commits(ahead, 1);
    expect(severity(ahead)).toEqual(["UNPUSHED high"]);
    const feature = pushed();
    git(feature, "switch", "-q", "-c", "feature");
    commits(feature, 10);
    expect(severity(feature)).toEqual(["NO-UPSTREAM high"]);
    git(feature, "push", "-q", "-u", "origin", "feature");
    git(feature, "push", "-q", "origin", "--delete", "feature");
    expect(severity(feature)).toEqual(["NO-UPSTREAM medium"]);
    const alone = repo({ "a.txt": "a" });
    expect(severity(alone)).toEqual(["NO-REMOTE medium"]);
    commits(alone, 9);
    expect(severity(alone)).toEqual(["NO-REMOTE high"]);
    expect(check(alone, DEFAULTS, gitEnv, LATER)[0]?.message).toContain("10 commits");
    expect(severity(repo())).toEqual(["NO-REMOTE medium"]);
    expect(check(repo())[0]!.message).toContain("(no commit yet)");
  });

  test("NO-REMOTE: no remote at all, and no branch rule then", () => {
    expect(rules(repo({ "a.txt": "a" }))).toEqual(["NO-REMOTE"]);
  });
});

describe("K004 edge cases", () => {
  const at = (path: string, daysAgo: number) => {
    const t = new Date(Date.now() - daysAgo * 86_400_000);
    utimesSync(path, t, t);
  };

  test("STALE-CHANGES dates the files of an untracked folder, not the folder", () => {
    const dir = pushed();
    tree(dir, { "wip/old.ts": "x", "wip2/new.ts": "y" });
    at(join(dir, "wip/old.ts"), 30); // the folder itself was just touched
    at(join(dir, "wip2"), 30); // an old folder, a file edited today
    const found = check(dir, DEFAULTS, gitEnv);
    expect(found.map((f) => f.rule)).toEqual(["STALE-CHANGES"]);
    expect(found[0]!.message).toContain("1 file(s)");
    expect(found[0]!.message).toContain("wip/old.ts");
  });

  test("a branch following a local branch is not pushed anywhere", () => {
    const dir = pushed();
    git(dir, "switch", "-q", "-c", "feat", "--track", "main");
    tree(dir, { "f.txt": "f" });
    git(dir, "add", "f.txt");
    git(dir, "commit", "-q", "-m", "f");
    const found = check(dir, DEFAULTS, gitEnv, LATER);
    expect(found.map((f) => `${f.rule} ${f.id}`)).toEqual(["NO-UPSTREAM feat"]);
    expect(found[0]!.message).toContain("git push -u origin feat");
  });

  test("a detached HEAD holding commits on no branch is medium", () => {
    const dir = pushed();
    git(dir, "switch", "-q", "--detach", "HEAD");
    tree(dir, { "d.txt": "d" });
    git(dir, "add", "d.txt");
    git(dir, "commit", "-q", "-m", "d");
    expect(check(dir, DEFAULTS, gitEnv, LATER)).toMatchObject([{ rule: "DETACHED", severity: "medium" }]);
  });

  test("a git failure is an error, never a silent pass", () => {
    expect(() => check(tempDir(), DEFAULTS, gitEnv)).toThrow("git");
  });
});

describe("K004 unreadable files", () => {
  test("a changed tracked file nobody may read counts as changed, no error", () => {
    const dir = pushed();
    tree(dir, { "a.txt": "changed" });
    chmodSync(join(dir, "a.txt"), 0o000);
    try {
      expect(rules(dir)).toEqual(["STALE-CHANGES"]);
    } finally {
      chmodSync(join(dir, "a.txt"), 0o644);
    }
  });
});

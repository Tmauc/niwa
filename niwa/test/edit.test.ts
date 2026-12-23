// The write engine of niwa apply (src/edit.ts), on real files and with the real K001 check.
import { describe, expect, test } from "bun:test";
import { chmodSync, linkSync, readFileSync, readdirSync, renameSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { plan, unexpected } from "../kata/K001-install-hardening/apply";
import { DEFAULTS, check } from "../kata/K001-install-hardening/check";
import { type Edit, diffText, readText, writeVerified } from "../src/edit";
import { findKata, loadCatalog } from "../src/catalog";
import { runCheck } from "../src/run";
import { BUN, apply, result, snapshot, text, workflow } from "./apply-helpers";
import { git, repo, tempDir } from "./helpers";

const K001 = findKata(loadCatalog(), "K001")!;

describe("writing", () => {
  const files = { ...BUN, "bunfig.toml": "[install]\nignoreScripts = true\n" };

  test("everything is put back when a finding stays, a new one appears, the check breaks or a write fails", async () => {
    const attempt = async (edits: (good: Edit[]) => Edit[]) => {
      const dir = repo({ ...files, ".github/workflows/ci.yml": workflow("make") });
      const before = snapshot(dir);
      const found = check(dir);
      const { edits: good, fixed } = plan(dir, DEFAULTS, result(dir), []);
      expect(good.map((e) => e.path)).toEqual(["bunfig.toml", ".github/dependabot.yml"]);
      const problems = await writeVerified(dir, edits(good), async () => {
        expect(snapshot(dir)).not.toEqual(before);
        return unexpected(found, fixed, await runCheck(K001, dir));
      });
      expect(snapshot(dir)).toEqual(before);
      return problems.join("\n");
    };
    const swap = (path: string, after: string) => (good: Edit[]) => good.map((e) => (e.path === path ? { ...e, after } : e));
    expect(await attempt(swap("bunfig.toml", "[install]\nignoreScripts = true\nminimumReleaseAge = 60\n"))).toContain("still there: BUN-AGE bunfig.toml");
    expect(await attempt(swap("bunfig.toml", "[install]\nminimumReleaseAge = 604800\n"))).toContain("new finding: BUN-BUILDS bunfig.toml");
    expect(await attempt((good) => [...good, { path: "package.json", before: BUN["package.json"], after: "{ nope" }])).toContain("the check no longer runs");
    expect(await attempt((good) => [...good, { path: "bun.lock", before: "something else", after: "x" }])).toContain("bun.lock: changed meanwhile");
    expect(await attempt((good) => [...good, { path: "../out.txt", before: undefined, after: "x" }])).toContain("outside the repository");
  });

  test("a file changed by someone else during the check is not overwritten by the restore", async () => {
    const dir = repo(files);
    const { edits } = plan(dir, DEFAULTS, result(dir), []);
    const problems = await writeVerified(dir, edits, async () => {
      writeFileSync(join(dir, "bunfig.toml"), "theirs\n");
      return ["wrong"];
    });
    expect(problems).toEqual(["wrong", "bunfig.toml not restored: changed meanwhile"]);
    expect(text(dir, "bunfig.toml")).toBe("theirs\n");
  });

  test("the mode is kept and no temporary file stays", () => {
    const dir = repo(files);
    chmodSync(join(dir, "bunfig.toml"), 0o664);
    expect(apply(dir, ["--write"]).code).toBe(0);
    if (process.platform !== "win32") expect(statSync(join(dir, "bunfig.toml")).mode & 0o777).toBe(0o664);
    expect(readdirSync(dir).filter((f) => f.includes("niwa"))).toEqual([]);
  });

  test("a hard link is left intact on both sides", () => {
    const dir = repo(files);
    const outside = join(tempDir(), "linked.toml");
    linkSync(join(dir, "bunfig.toml"), outside);
    expect(apply(dir, ["--write"]).out).toContain("hard link");
    expect(readFileSync(outside, "utf8")).toBe(files["bunfig.toml"]);
    expect(statSync(outside).nlink).toBe(2);
  });

  test("a linked repository root is left alone", () => {
    const dir = repo(files);
    const alias = join(tempDir(), "alias");
    symlinkSync(dir, alias, "junction");
    apply(alias, ["--write"]);
    expect(text(dir, "bunfig.toml")).toBe(files["bunfig.toml"]);
  });

  test("no Dependabot file is created inside a nested repository", () => {
    const parent = repo({ "README.md": "outer" });
    repo({ "workflows/ci.yml": workflow("make") }, undefined, join(parent, ".github"));
    const before = snapshot(parent);
    apply(parent, ["--write"]);
    expect(snapshot(parent)).toEqual(before);
  });

  test.skipIf(process.platform === "win32")("an uncommitted executable bit in the tree or index blocks writing", () => {
    for (const staged of [false, true]) {
      const dir = repo(files);
      if (staged) git(dir, "update-index", "--chmod=+x", "bunfig.toml");
      else chmodSync(join(dir, "bunfig.toml"), 0o755);
      expect(apply(dir, ["--write"]).code).toBe(1);
      expect(text(dir, "bunfig.toml")).toBe(files["bunfig.toml"]);
    }
  });

  test("a later precondition failure leaves earlier files untouched, including their inode", async () => {
    const dir = repo(files);
    const file = join(dir, "bunfig.toml");
    const stat = statSync(file);
    const { edits } = plan(dir, DEFAULTS, result(dir), []);
    const problems = await writeVerified(dir, [...edits, { path: "bun.lock", before: "stale", after: "x" }], async () => []);
    expect(problems.join()).toContain("changed meanwhile");
    expect(statSync(file).ino).toBe(stat.ino);
    expect(statSync(file).ctimeMs).toBe(stat.ctimeMs);
  });

  test("rollback preserves a concurrent replacement even with identical text", async () => {
    const dir = repo(files);
    const file = join(dir, "bunfig.toml");
    const { edits } = plan(dir, DEFAULTS, result(dir), []);
    const problems = await writeVerified(dir, edits, async () => {
      const replacement = join(dir, "replacement");
      writeFileSync(replacement, edits[0]!.after);
      renameSync(replacement, file);
      return ["wrong"];
    });
    expect(problems.join()).toContain("not restored");
    expect(text(dir, "bunfig.toml")).toBe(edits[0]!.after);
  });

  test.skipIf(process.platform === "win32")("SIGINT and SIGTERM during verification restore the batch", () => {
    for (const signal of ["SIGINT", "SIGTERM"]) {
      const dir = repo({ a: "old" });
      const code = `
        import { writeVerified } from ${JSON.stringify(join(import.meta.dir, "../src/edit.ts"))};
        const problems = await writeVerified(${JSON.stringify(dir)}, [
          { path: "a", before: "old", after: "new" },
          { path: "b", before: undefined, after: "added" }
        ], async () => {
          process.kill(process.pid, "${signal}");
          await Bun.sleep(75);
          return [];
        });
        console.log(problems);
      `;
      const proc = Bun.spawnSync([process.execPath, "--no-env-file", "-e", code]);
      expect(snapshot(dir)).toEqual({ a: "old" });
      expect(proc.stdout.toString()).toContain(signal);
    }
  });

  test("an unmerged index is refused even if its final stage matches HEAD", () => {
    const dir = repo(files);
    const oid = git(dir, "rev-parse", "HEAD:bunfig.toml");
    const other = git(dir, "rev-parse", "HEAD:bun.lock");
    git(dir, "update-index", "--force-remove", "bunfig.toml");
    const entries = `100644 ${other} 2\tbunfig.toml\n100644 ${oid} 3\tbunfig.toml\n`;
    const update = Bun.spawnSync(["git", "-C", dir, "update-index", "--index-info"], { stdin: Buffer.from(entries) });
    expect(update.exitCode).toBe(0);
    expect(git(dir, "ls-files", "-u")).toContain("bunfig.toml");
    expect(apply(dir, ["--write"]).code).toBe(1);
    expect(text(dir, "bunfig.toml")).toBe(files["bunfig.toml"]);
  });

  test("a deletion under another spelling on a case-insensitive checkout blocks creation", () => {
    const dir = repo({ ...BUN, "Bunfig.toml": "[install]\n" });
    git(dir, "config", "core.ignorecase", "true");
    unlinkSync(join(dir, "Bunfig.toml"));
    expect(apply(dir, ["--write"]).code).toBe(1);
    expect(snapshot(dir)).toEqual(BUN);
  });

  test("a successful check cannot approve files changed during verification", async () => {
    const dir = repo({ ...files, ".github/workflows/ci.yml": workflow("make") });
    const { edits } = plan(dir, DEFAULTS, result(dir), []);
    const problems = await writeVerified(dir, edits, async () => {
      writeFileSync(join(dir, "bunfig.toml"), "theirs\n");
      return [];
    });
    expect(problems.join()).toContain("bunfig.toml not restored");
    expect(text(dir, "bunfig.toml")).toBe("theirs\n");
    expect(readdirSync(join(dir, ".github"))).toEqual(["workflows"]);
  });

  test("a linked ancestor of the selected repository is left alone", () => {
    const parent = tempDir();
    const dir = repo(files, undefined, join(parent, "repo"));
    const alias = join(tempDir(), "alias");
    symlinkSync(parent, alias, "junction");
    apply(join(alias, "repo"), ["--write"]);
    expect(text(dir, "bunfig.toml")).toBe(files["bunfig.toml"]);
  });

  test.skipIf(process.platform === "win32")("special file mode bits are never silently dropped or copied to new content", () => {
    const dir = repo(files);
    const file = join(dir, "bunfig.toml");
    Bun.spawnSync(["chmod", "4644", file]); // chmodSync of Bun 1.3 drops the special bits
    expect(statSync(file).mode & 0o7777).toBe(0o4644);
    apply(dir, ["--write"]);
    expect(statSync(file).mode & 0o7777).toBe(0o4644);
    expect(text(dir, "bunfig.toml")).toBe(files["bunfig.toml"]);
  });

  test("a checkout with CRLF of a blob with LF (core.autocrlf) is not a change, and stays CRLF", () => {
    const dir = repo(files);
    writeFileSync(join(dir, "bunfig.toml"), files["bunfig.toml"].replaceAll("\n", "\r\n"));
    expect(apply(dir, ["--write"]).code).toBe(0);
    expect(text(dir, "bunfig.toml")).toBe("[install]\r\nminimumReleaseAge = 604800\r\nignoreScripts = true\r\n");
  });

  test("a file that is not UTF-8 is not edited", () => {
    const dir = tempDir();
    writeFileSync(join(dir, "x"), Buffer.from([0x61, 0xe9, 0x0a]));
    expect(() => readText(dir, "x")).toThrow("not UTF-8");
  });

  test("the diff shows no secret nor terminal sequence of the file", () => {
    const line = `token = "ghp_${"a".repeat(36)}" # \x1b[2Jx\u202ey\n`;
    const out = diffText([{ path: "a/b.toml", before: line, after: `${line}c = 1\n` }], process.env);
    expect(out).toContain("--- a/a/b.toml");
    expect(out).toContain("+c = 1");
    expect(out).not.toMatch(/ghp_a|[\x1b\u202e]/);
  });
});

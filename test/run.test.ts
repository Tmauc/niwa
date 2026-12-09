import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { type Kata, findKata, loadCatalog } from "../src/catalog";
import { exitCode, interpret, runCheck } from "../src/run";
import { tempDir, tree } from "./helpers";

const CLI = join(import.meta.dir, "..", "src", "index.ts");
const cli = (args: string[], cwd = process.cwd()) => {
  const proc = Bun.spawnSync([process.execPath, CLI, ...args], { cwd });
  return { code: proc.exitCode, out: proc.stdout.toString() };
};
const kataWith = (script: string, scope: Kata["scope"] = "machine"): Kata => {
  const dir = tree(tempDir(), { "check.ts": script });
  return { id: "K999", title: "test", scope, dir, check: join(dir, "check.ts") };
};

describe("catalog", () => {
  test("every kata has a unique id, existing scripts and a KATA.md", () => {
    const catalog = loadCatalog();
    expect(catalog.map((k) => k.id)).toEqual(["K001", "K010", "K011"]);
    for (const kata of catalog) {
      expect(existsSync(kata.check)).toBe(true);
      if (kata.apply) expect(existsSync(kata.apply)).toBe(true);
      expect(existsSync(join(kata.dir, "KATA.md"))).toBe(true);
    }
    expect(findKata(catalog, "k010")?.scope).toBe("claude");
  });
});

describe("check contract", () => {
  test("an array of findings gives ok or findings, with a key without line number", () => {
    expect(interpret("K1", "/r", "id", 0, "[]", "").status).toBe("ok");
    const result = interpret("K1", "/r", "github.com/o/r", 0, '[{"rule":"R","message":"m","path":"a/b","line":3,"severity":"high","id":"x@1"}]', "");
    expect(result.status).toBe("findings");
    expect(result.findings[0]?.key).toBe("github.com/o/r|K1|R|a/b|x@1");
    expect(interpret("K1", "/r", "id", 0, '[{"rule":"R","message":"m"}]', "").findings[0]?.key).toBe("id|K1|R||");
  });

  test('{"skip": reason} gives skipped with the reason', () => {
    expect(interpret("K1", "/r", "id", 0, '{"skip":"no JS"}', "")).toMatchObject({ status: "skipped", reason: "no JS" });
  });

  test.each([
    ["non-zero exit", 1, "[]"],
    ["exit 1 with findings (old contract)", 1, '[{"rule":"R","message":"m"}]'],
    ["killed or timed out", null, ""],
    ["unreadable output", 0, "Traceback (most recent call last)"],
    ["empty output", 0, ""],
    ["object that is not a skip", 0, '{"ok":true}'],
    ["finding without message", 0, '[{"rule":"R"}]'],
    ["unknown severity", 0, '[{"rule":"R","message":"m","severity":"huge"}]'],
    ["id that is not a string", 0, '[{"rule":"R","message":"m","id":3}]'],
    ["two findings with the same key", 0, '[{"rule":"R","message":"a","path":"p"},{"rule":"R","message":"b","path":"p"}]'],
  ])("%s is an error, never ok", (_, code, stdout) => {
    expect(interpret("K1", "/r", "id", code, stdout, "boom").status).toBe("error");
  });

  test("a missing target, a non-git repo target and a crashing script are errors", async () => {
    const ok = kataWith("console.log('[]');");
    expect((await runCheck(ok, "/no/such/dir")).status).toBe("error");
    expect((await runCheck(ok, tempDir())).status).toBe("ok");
    expect((await runCheck({ ...ok, scope: "repo" }, tempDir())).error).toContain("not a git repository");
    const crash = await runCheck(kataWith("throw new Error('kaboom');"), tempDir());
    expect(crash.status).toBe("error");
    expect(crash.error).toContain("kaboom");
  });

  test("CLI exit code: 3 on any error, over 1 for findings; 0 for ok and skipped", () => {
    const r = (status: "ok" | "findings" | "skipped" | "error") => ({ kata: "K", target: "/", identity: null, status, findings: [] });
    expect(exitCode([r("ok"), r("skipped")])).toBe(0);
    expect(exitCode([r("ok"), r("findings")])).toBe(1);
    expect(exitCode([r("findings"), r("error")])).toBe(3);
  });
});

describe("CLI", () => {
  test("usage errors exit 2", () => {
    expect(cli(["check", "--bogus"]).code).toBe(2);
    expect(cli(["check", "K999"]).code).toBe(2);
    expect(cli(["frobnicate"]).code).toBe(2);
    expect(cli([]).code).toBe(2);
    expect(cli(["apply"]).code).toBe(2);
    expect(cli(["--help"]).code).toBe(0);
  });

  test("a missing repo is an error (exit 3), shown in the JSON", () => {
    const { code, out } = cli(["check", "K001", "--repo", "/no/such/repo", "--json"]);
    expect(code).toBe(3);
    expect(JSON.parse(out)[0]).toMatchObject({ kata: "K001", status: "error" });
  });

  test("a repo kata without a repo is skipped with its reason, also in JSON", () => {
    const { code, out } = cli(["check", "K001", "--json"], tempDir());
    expect(code).toBe(0);
    expect(JSON.parse(out)[0]).toMatchObject({ kata: "K001", target: null, status: "skipped" });
    expect(JSON.parse(out)[0].reason).toContain("--repo");
  });

  test("a conforming repo is ok (exit 0), with its identity", () => {
    const repo = tempDir();
    Bun.spawnSync(["git", "init", "-q", repo]);
    Bun.spawnSync(["git", "-C", repo, "remote", "add", "origin", "git@github.com:example/Demo.git"]);
    const { code, out } = cli(["check", "K001", "--repo", repo, "--json"]);
    expect(JSON.parse(out)[0]).toMatchObject({ status: "ok", identity: "github.com/example/demo" });
    expect(code).toBe(0);
  });

  test("a repo without commit nor remote is skipped (no stable identity)", () => {
    const repo = tempDir();
    Bun.spawnSync(["git", "init", "-q", repo]);
    const { code, out } = cli(["check", "K001", "--repo", repo, "--json"]);
    expect(JSON.parse(out)[0]).toMatchObject({ status: "skipped", identity: null, reason: "no commit" });
    expect(code).toBe(0);
  });
});

// Real repositories of this Mac, read only; skipped elsewhere.
const REAL = ["tools/app-a", "web/app-b", "web/app-c", "web/app-d"].map((r) => join(homedir(), "Repo", "Personal", r));
describe("finding keys on real repositories", () => {
  test.skipIf(!REAL.every(existsSync))("no duplicate key on app-a and 3 repos with findings sharing rule and path", async () => {
    const k001 = findKata(loadCatalog(), "K001")!;
    for (const repo of REAL) {
      const result = await runCheck(k001, repo);
      expect(result.status).toBe("findings"); // an error would also mean a duplicate key
      const keys = result.findings.map((f) => f.key);
      expect(new Set(keys).size).toBe(keys.length);
      expect(result.identity).toMatch(/^github\.com\/example\//);
    }
  });
});

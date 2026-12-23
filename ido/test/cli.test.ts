import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { UsageError, loadConfig, matcher } from "../src/config";
import { normalizeRemote, repoIdentity } from "../src/identity";
import { cli, git, npmLock, packument, repo, tempDir, tree, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());
const healthy = () => {
  const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["1.0.0"])));
  stop = w.stop;
  return w.outside;
};
const ROOT = join(import.meta.dir, "..");

describe("command line", () => {
  test("a wrong use exits 2 and writes nothing", async () => {
    for (const args of [[], ["collect"], ["collect", "extra"], ["show"], ["collect", "--nope"], ["collect", "--path", ""], ["collect", "--github", "a/../b"], ["collect", "--github=-x"], ["collect", "--config", "/nowhere.json"], ["show", "npm|a|1"]]) {
      const r = await cli(args, healthy());
      expect([args, r.code]).toEqual([args, 2]);
      expect(r.err).not.toBe("");
      expect(existsSync(join(r.home, ".local"))).toBe(false);
    }
    expect((await cli(["--help"], healthy())).code).toBe(0);
  });

  test("paths are resolved from the folder ido was called from; show reads what collect wrote", async () => {
    const dir = repo({ "package-lock.json": npmLock({ good: "1.0.0" }) });
    const env = { IDO_CWD: dir };
    expect((await cli(["collect", "--path", ".", "--out", "out/facts.json"], healthy(), env)).code).toBe(0);
    const shown = await cli(["show", "npm|good|1.0.0", "--out", "out/facts.json"], healthy(), env);
    expect(shown.code).toBe(0);
    expect(JSON.parse(shown.out)).toMatchObject({ key: "npm|good|1.0.0", complete: true, usedBy: ["github.com/acme/app/package-lock.json (direct)"], withdrawn: false });
    expect((await cli(["show", "__proto__", "--out", "out/facts.json"], healthy(), env)).code).toBe(1);
  });

  test("the sources of the config, replaced by the command line", async () => {
    const a = repo({ "package-lock.json": npmLock({ good: "1.0.0" }) });
    const b = repo({ "package-lock.json": npmLock({ good: "1.0.0" }) }, "https://github.com/acme/b.git");
    const config = join(tree(tempDir(), { "c.json": JSON.stringify({ paths: [a], private: ["good"] }) }), "c.json");
    const byConfig = (await cli(["collect", "--config", config], healthy())).facts!;
    expect(byConfig.repos.map((r) => r.identity)).toEqual(["github.com/acme/app"]);
    const byFlag = (await cli(["collect", "--config", config, "--path", b], healthy())).facts!;
    expect(byFlag.repos.map((r) => r.identity)).toEqual(["github.com/acme/b"]);
    expect(byFlag.packages["npm|good|1.0.0"]!.private).toBe(true);
  });

  test("the launcher runs in ido's folder, not with the settings of the folder it is called from", () => {
    if (process.platform === "win32") return;
    const dir = tree(tempDir(), { "bunfig.toml": 'preload = ["./evil.ts"]\n', "evil.ts": "console.log('EVIL')", ".env": "IDO_CWD=/nowhere\n" });
    const proc = Bun.spawnSync([join(ROOT, "ido"), "--help"], { cwd: dir, env: { PATH: `${join(process.execPath, "..")}:${process.env.PATH}`, HOME: tempDir() } });
    expect(proc.exitCode).toBe(0);
    expect(proc.stdout.toString()).toStartWith("ido:");
    expect(proc.stdout.toString()).not.toContain("EVIL");
  });
});

test("the config is strictly validated", () => {
  const load = (value: unknown) => loadConfig(join(tree(tempDir(), { "c.json": typeof value === "string" ? value : JSON.stringify(value) }), "c.json"), { HOME: "/home/x" });
  expect(load({ paths: ["~/dev"], github: ["acme"], private: ["@acme/*"] })).toEqual({ paths: [join("/home/x", "dev")], github: ["acme"], private: ["@acme/*"] });
  for (const bad of ["{", "[]", { nope: [] }, { __proto__x: [] }, { paths: "x" }, { paths: [""] }, { paths: ["relative"] }, { private: [1] }, { github: ["a/b"] }]) expect(() => load(bad)).toThrow(UsageError);
  expect(loadConfig(undefined, { HOME: tempDir() })).toEqual({ paths: [], github: [], private: [] });
});

test("private patterns: whole name, any case, * for any text", () => {
  const m = matcher(["@acme/*", "inner", "*-secret", "a.b"]);
  expect(["@acme/ui", "@ACME/a/b", "Inner", "my-secret", "a.b"].every(m)).toBe(true);
  expect(["@acme2/ui", "inner2", "secret-x", "axb"].some(m)).toBe(false);
  expect(matcher([])("x")).toBe(false);
});

describe("identity, as niwa computes it", () => {
  test("remotes", () => {
    for (const url of ["https://github.com/Acme/App.git", "git@github.com:acme/app.git", "ssh://git@github.com:22/acme/app", "https://user:secret@github.com/acme/app/?x#y"]) expect(normalizeRemote(url)).toBe("github.com/acme/app");
    for (const url of ["/srv/app.git", "file:///srv/app", "C:\\repo", "git::https://github.com/a/b", "../app"]) expect(normalizeRemote(url)).toBeUndefined();
  });
  test("origin first, else the oldest root commit", () => {
    const dir = repo({ a: "a" }, null);
    expect(repoIdentity(dir)).toMatchObject({ id: `local:${git(dir, "rev-parse", "HEAD").slice(0, 12)}` });
    git(dir, "remote", "add", "source", "https://source.example/a/b");
    expect(repoIdentity(dir)).toMatchObject({ id: "source.example/a/b" });
    git(dir, "remote", "add", "origin", "git@github.com:Acme/App.git");
    expect(repoIdentity(dir)).toMatchObject({ id: "github.com/acme/app" });
  });
});

test("the Bun version is the same everywhere, and there is no runtime dependency", () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8")) as Record<string, any>;
  const version = readFileSync(join(ROOT, ".bun-version"), "utf8").trim();
  expect([pkg.packageManager, pkg.engines.bun, pkg.devEngines.packageManager.version]).toEqual([`bun@${version}`, version, version]);
  expect(pkg.dependencies).toBeUndefined();
});

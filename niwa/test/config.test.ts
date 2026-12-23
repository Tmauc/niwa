import { describe, expect, test } from "bun:test";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { loadCatalog } from "../src/catalog";
import { ConfigError, applyIgnores, configPath, loadConfig, parseConfig, today } from "../src/config";
import type { CheckResult } from "../src/run";
import { cli, tempDir, tree } from "./helpers";

const catalog = loadCatalog();
const parse = (raw: unknown) => parseConfig(raw, catalog);

describe("config file", () => {
  test("path: --config, else NIWA_CONFIG, else XDG_CONFIG_HOME or ~/.config", () => {
    expect(configPath("/a.json", { NIWA_CONFIG: "/b.json" })).toEqual({ path: resolve("/a.json"), explicit: true });
    expect(configPath(undefined, { NIWA_CONFIG: "/b.json" })).toEqual({ path: resolve("/b.json"), explicit: true });
    expect(configPath(undefined, { XDG_CONFIG_HOME: "/x" })).toEqual({ path: join("/x", "niwa", "config.json"), explicit: false });
    expect(configPath(undefined, {}).path).toEndWith(join(".config", "niwa", "config.json"));
    // --config "" is refused, not silently replaced by the default path
    expect(() => configPath("", { NIWA_CONFIG: "/a.json" })).toThrow("--config: empty path");
    // Bun starts in niwa's folder, so a relative path is resolved against the folder niwa was called from.
    expect(configPath("cfg.json", { NIWA_CWD: "/work" }).path).toBe(resolve("/work", "cfg.json"));
    expect(configPath(undefined, { NIWA_CONFIG: "../c.json", NIWA_CWD: "/work/repo" }).path).toBe(resolve("/work", "c.json"));
  });

  test("absent: empty config at the default path, an error when given explicitly", () => {
    const missing = join(tempDir(), "config.json");
    expect(loadConfig(missing, false, catalog)).toEqual({ config: { roots: [], exclude: [], kata: {}, ignore: [] }, file: null });
    expect(() => loadConfig(missing, true, catalog)).toThrow(ConfigError);
  });

  test("valid: roots expanded, kata ids normalized, params and ignores kept", () => {
    const config = parse({
      roots: ["/srv/code", "~/code"],
      kata: { k001: { minReleaseAgeDays: 14, checks: ["js"] }, K011: { enabled: false } },
      ignore: [{ kata: "K001", rule: "DEPS-BOT", path: ".github/", reason: "Renovate", until: "2030-01-31" }],
    });
    expect(config.roots[0]).toBe("/srv/code");
    expect(config.roots[1]).toEndWith(join("", "code"));
    expect(config.kata).toEqual({ K001: { enabled: true, params: { minReleaseAgeDays: 14, checks: ["js"] } }, K011: { enabled: false, params: {} } });
    expect(config.ignore).toEqual([{ kata: "K001", rule: "DEPS-BOT", path: ".github", reason: "Renovate", until: "2030-01-31" }]);
    expect(parse({ kata: { K011: { commands: { gh: ["workflow run"] } } } }).kata.K011?.params).toEqual({ commands: { gh: ["workflow run"] } });
    expect(parse({ stateDir: "~/st", keepRuns: 5 })).toMatchObject({ stateDir: join(homedir(), "st"), keepRuns: 5 });
    // A leading ./ is dropped, as finding paths have none.
    expect(parse({ ignore: [{ kata: "K001", path: "./.github/workflows", reason: "r" }] }).ignore[0]?.path).toBe(".github/workflows");
  });

  test("valid: exclude, folders expanded like roots", () => {
    expect(parse({ roots: ["~/Repo"], exclude: ["/srv/old", "~/Repo/other"] }).exclude).toEqual(["/srv/old", join(homedir(), "Repo", "other")]);
    expect(parse({}).exclude).toEqual([]);
    const file = join(tree(tempDir(), { "config.json": JSON.stringify({ exclude: ["old"] }) }), "config.json");
    expect(cli(["check", "--config", file])).toMatchObject({ code: 2, err: expect.stringContaining("exclude[0]: absolute path") });
  });

  test("a . or .. segment in roots, exclude or stateDir is refused before any normalization (code 2)", () => {
    for (const raw of [{ exclude: ["~/nope/.."] }, { exclude: ["/nonexistent/.."] }, { roots: ["/srv/./x"] }, { stateDir: "~/.." }]) expect(() => parse(raw)).toThrow("segment . or .. refused");
    expect(parse({ exclude: ["~/..hidden", "/srv/x..y"] }).exclude).toEqual([join(homedir(), "..hidden"), "/srv/x..y"]);
    const file = join(tree(tempDir(), { "config.json": JSON.stringify({ exclude: ["~/nope/.."] }) }), "config.json");
    expect(cli(["check", "K011", "--json", "--config", file])).toMatchObject({ code: 2, err: expect.stringContaining("exclude[0]: segment . or .. refused") });
  });

  test.each([
    ["not an object", [], "JSON object expected"],
    ["exclude not a list", { exclude: "/x" }, "exclude: list of folders expected"],
    ["relative exclude", { exclude: ["old"] }, "exclude[0]: absolute path"],
    ["blank exclude", { exclude: ["/x", " "] }, "exclude[1]: non-blank text"],
    ["unknown top-level key", { profiles: {} }, "profiles: unknown key"],
    ["roots not a list", { roots: "/x" }, "roots: list"],
    ["relative root", { roots: ["code"] }, "roots[0]: absolute path"],
    ["relative stateDir", { stateDir: "state" }, "stateDir: absolute path"],
    ["keepRuns zero", { keepRuns: 0 }, "keepRuns: integer"],
    ["keepRuns not an integer", { keepRuns: 2.5 }, "keepRuns: integer"],
    ["unknown kata", { kata: { K999: {} } }, "kata.K999: unknown kata"],
    ["enabled not a boolean", { kata: { K001: { enabled: "no" } } }, "kata.K001.enabled"],
    ["unknown param", { kata: { K001: { minAge: 3 } } }, "kata.K001.minAge: unknown parameter"],
    ["param of the wrong type", { kata: { K001: { minReleaseAgeDays: "7" } } }, "kata.K001.minReleaseAgeDays: same type"],
    ["negative number", { kata: { K001: { minReleaseAgeDays: -5 } } }, "kata.K001.minReleaseAgeDays"],
    ["fractional number", { kata: { K001: { minReleaseAgeDays: 1.5 } } }, "kata.K001.minReleaseAgeDays"],
    ["blank text in a map", { kata: { K011: { commands: { git: ["  "] } } } }, "kata.K011.commands"],
    ["ignore path / hides everything", { ignore: [{ kata: "K011", path: "/", reason: "r" }] }, "ignore[0].path: precise path"],
    ["ignore path .", { ignore: [{ kata: "K011", path: "./", reason: "r" }] }, "ignore[0].path: precise path"],
    ["empty key in a map param", { kata: { K011: { commands: { "": ["push"] } } } }, "kata.K011.commands"],
    ["list param with a wrong element", { kata: { K001: { checks: ["js", 3] } } }, "kata.K001.checks"],
    ["map param with a wrong value", { kata: { K011: { commands: { gh: "pr create" } } } }, "kata.K011.commands"],
    ["ignore not a list", { ignore: {} }, "ignore: list"],
    ["ignore without reason", { ignore: [{ kata: "K001" }] }, "ignore[0].reason"],
    ["ignore with an unknown key", { ignore: [{ kata: "K001", reason: "r", rules: "X" }] }, "ignore[0].rules: unknown key"],
    ["ignore of an unknown kata", { ignore: [{ kata: "K999", reason: "r" }] }, "ignore[0].kata: unknown kata"],
    ["ignore with a blank id", { ignore: [{ kata: "K001", id: " ", reason: "r" }] }, "ignore[0].id: non-blank text"],
    ["ignore with a fingerprint that is not a text", { ignore: [{ kata: "K003", fingerprint: 12, reason: "r" }] }, "ignore[0].fingerprint: non-blank text"],
    ["ignore with a bad date", { ignore: [{ kata: "K001", reason: "r", until: "2030-02-30" }] }, "ignore[0].until: date"],
  ])("invalid: %s", (_, raw, message) => {
    expect(() => parse(raw)).toThrow(message);
  });

  test("invalid JSON is a config error naming the file", () => {
    const file = join(tree(tempDir(), { "c.json": "{ roots: " }), "c.json");
    expect(() => loadConfig(file, true, catalog)).toThrow(/c\.json: unreadable JSON/);
  });
});

describe("ignores", () => {
  const finding = (rule: string, path?: string) => ({ rule, message: "m", ...(path ? { path } : {}), key: `id|K001|${rule}|${path ?? ""}|` });
  const result: CheckResult = { kata: "K001", target: "/r", identity: "id", status: "findings", findings: [finding("CI-PIN", ".github/workflows/ci.yml"), finding("JS-AGE", "package.json")] };

  test("an active ignore moves matching findings to ignored, with its reason", () => {
    const out = applyIgnores(result, [{ kata: "K001", path: ".github", reason: "CI tierce", until: "2026-12-31" }], "2026-12-31");
    expect(out.findings.map((f) => f.rule)).toEqual(["JS-AGE"]);
    expect(out.ignored).toEqual([{ ...finding("CI-PIN", ".github/workflows/ci.yml"), reason: "CI tierce" }]);
    expect(out.expiredIgnores).toBeUndefined();
    const all = applyIgnores(result, [{ kata: "K001", reason: "archived repository" }]);
    expect(all).toMatchObject({ status: "ok", findings: [] });
    expect(applyIgnores(result, [{ kata: "K011", reason: "other kata" }]).findings).toHaveLength(2);
    expect(applyIgnores(result, [{ kata: "K001", path: ".git", reason: "partial prefix" }]).findings).toHaveLength(2);
    // An ignore can target one repository by its identity
    expect(applyIgnores(result, [{ kata: "K001", identity: "id", reason: "this repository" }]).findings).toHaveLength(0);
    expect(applyIgnores(result, [{ kata: "K001", identity: "github.com/acme/other", reason: "other repository" }]).findings).toHaveLength(2);
    // Windows separators in a finding path match too.
    const win = { ...result, findings: [finding("CI-PIN", ".github\\workflows\\ci.yml")] };
    expect(applyIgnores(win, [{ kata: "K001", path: ".github", reason: "r" }]).findings).toHaveLength(0);
  });

  test("an ignore by id covers that exact finding only; one with a fingerprint needs its fingerprint", () => {
    const at = (id: string, fingerprint?: string) => ({ ...finding("R", "f"), id, ...(fingerprint ? { fingerprint } : {}) });
    const left = (ignore: object, ...findings: ReturnType<typeof at>[]) =>
      applyIgnores({ ...result, findings }, parseConfig({ ignore: [{ kata: "K001", reason: "r", ...ignore }] }, catalog).ignore).findings.map((f) => `${f.id} ${f.fingerprint ?? ""}`.trim());
    expect(left({ id: "a@v1" }, at("a@v1"), at("a@v1#2"), at("a@v10"), at("b"))).toEqual(["a@v1#2", "a@v10", "b"]);
    expect(left({ id: "key" }, at("key", "aaaaaa"))).toEqual(["key aaaaaa"]);
    expect(left({ fingerprint: "aaaaaa" }, at("key", "bbbbbb"), at("key, #2", "aaaaaa"), at("other"))).toEqual(["key bbbbbb", "other"]);
    // Without id nor fingerprint, an ignore covers what it always did.
    expect(left({ rule: "R", path: "f" }, at("key", "aaaaaa"), at("x"))).toEqual([]);
  });

  test("an expired ignore no longer applies and is reported", () => {
    const expired = { kata: "K001", rule: "JS-AGE", reason: "migration en cours", until: "2026-12-08" };
    const out = applyIgnores(result, [expired], "2026-12-09");
    expect(out.status).toBe("findings");
    expect(out.findings).toHaveLength(2);
    expect(out.expiredIgnores).toEqual([expired]);
  });

  test("an expired ignore is reported only where it would still hide a finding", () => {
    const expired = { kata: "K001", identity: "github.com/acme/a", reason: "r", until: "2026-12-08" };
    expect(applyIgnores(result, [expired], "2026-12-09").expiredIgnores).toBeUndefined();
    expect(applyIgnores({ ...result, identity: "github.com/acme/a" }, [expired], "2026-12-09").expiredIgnores).toEqual([expired]);
    expect(applyIgnores(result, [{ kata: "K001", rule: "DOCKER-PIN", reason: "r", until: "2026-12-08" }], "2026-12-09").expiredIgnores).toBeUndefined();
  });
});

describe("CLI with a config", () => {
  const repo = () => {
    const dir = tree(tempDir(), { "package.json": "{}" });
    Bun.spawnSync(["git", "init", "-q", dir]);
    Bun.spawnSync(["git", "-C", dir, "remote", "add", "origin", "https://github.com/acme/demo.git"]);
    return dir;
  };
  const withConfig = (config: unknown) => join(tree(tempDir(), { "config.json": JSON.stringify(config) }), "config.json");

  test("without config: works, and says only the machine and the target repo are inspected", () => {
    const { code, out, err } = cli(["check", "K001", "K011", "--json"], tempDir());
    expect(code).toBe(0);
    expect(JSON.parse(out).map((r: CheckResult) => r.status)).toEqual(["skipped", "ok"]);
    expect(err).toContain("no config");
  });

  test("several repositories, text output details critical and high only, the rest summed up per kata and severity", () => {
    const root = tempDir();
    const mk = (name: string, files: Record<string, string>) => {
      const dir = tree(join(root, name), files);
      Bun.spawnSync(["git", "init", "-q", dir]);
      Bun.spawnSync(["git", "-C", dir, "remote", "add", "origin", `https://github.com/acme/${name}.git`]);
    };
    mk("a", { "package.json": "{}" }); // medium and low only
    mk("b", { "package.json": "{}", Dockerfile: "FROM node:22.1.0\nRUN curl -s https://x.example/i.sh | sh\n" }); // one high
    const { code, out } = cli(["check", "K001", "--config", withConfig({ roots: [root] })], tempDir());
    expect(code).toBe(1);
    const lines = out.trim().split("\n");
    expect(lines[0]).toMatch(/^! K001 .*: 2 targets \(\d+: high 1, medium \d+, low \d+\)$/);
    expect(lines.filter((l) => l.includes("[high]"))).toEqual([expect.stringContaining("DOCKER-PIPE [high] Dockerfile:2")]);
    expect(out).not.toContain("[medium]");
    expect(out).not.toContain("github.com/acme/a");
    expect(out).toMatch(/findings across 2 targets, not detailed \(medium \d+, low \d+\)/);
    expect(lines.length).toBeLessThanOrEqual(4);
  });

  test("several kata, text output: what to do first, then one line per kata; --verbose keeps every finding", () => {
    const root = tempDir();
    for (const name of ["a", "b"]) {
      const dir = tree(join(root, name), { "package.json": "{}", Dockerfile: "FROM node:22.1.0\nRUN curl -s https://x.example/i.sh | sh\nRUN curl -s https://x.example/j.sh | sh\n" });
      Bun.spawnSync(["git", "init", "-q", dir]);
      Bun.spawnSync(["git", "-C", dir, "remote", "add", "origin", `https://github.com/acme/${name}.git`]);
    }
    const args = ["check", "K001", "K004", "K013", "--config", withConfig({ roots: [root] })];
    const { code, out } = cli(args, tempDir());
    expect(code).toBe(1);
    expect(out.split("\n\n").map((s) => s.split("\n")[0])).toEqual([
      "To look at first:", "Less urgent:", "Nothing to report:", "Skipped:", expect.stringMatching(/^No check failed, some were skipped\. \d+ findings: high 4, medium \d+, low \d+\.$/),
    ]);
    // Same rule, same file: shown once, with how many more.
    expect(out.split("\n").filter((l) => l.includes("[high]"))).toEqual(["a", "b"].map((name) => `  [high] K001 DOCKER-PIPE  github.com/acme/${name} Dockerfile:2`));
    expect(out).toContain("and 1 more of this rule there (high 1): niwa check K001");
    expect(out).toMatch(/\n {2}K001 Hardened install baseline {2}medium \d+, low \d+\n/);
    expect(out).toContain("\n  K004 Repository hygiene\n");
    expect(out).toContain("\n  K013 Dependency health: no facts file");
    expect(out).not.toContain("✗");
    expect(cli([...args, "--verbose"], tempDir()).out).toContain("[medium]");
  });

  test("an invalid config exits 2 with a clear message, from --config or NIWA_CONFIG", () => {
    const bad = withConfig({ roots: "/x" });
    expect(cli(["check", "--config", bad])).toMatchObject({ code: 2, err: expect.stringContaining("roots: list of folders expected") });
    expect(cli(["check"], process.cwd(), { NIWA_CONFIG: bad }).code).toBe(2);
    expect(cli(["check", "--config", "/no/such/config.json"]).code).toBe(2);
  });

  test("a config under the simulated ~/.config is found", () => {
    const home = tree(tempDir(), { ".config/niwa/config.json": JSON.stringify({ kata: { K011: { enabled: false } } }) });
    const { out } = cli(["check", "K011", "--json"], tempDir(), {}, home);
    expect(JSON.parse(out)[0]).toMatchObject({ status: "skipped", reason: "disabled in the config" });
  });

  test("params reach the kata; active ignores give exit 0, expired ones are reported", () => {
    const dir = repo();
    const base = { kata: { K001: { checks: ["js"] } } };
    const plain = cli(["check", "K001", "--repo", dir, "--json", "--config", withConfig(base)]);
    expect(plain.code).toBe(1);
    expect(new Set(JSON.parse(plain.out)[0].findings.map((f: { rule: string }) => f.rule))).toEqual(new Set(["JS-LOCK", "JS-PIN", "JS-NPM", "JS-NODE", "JS-AGE"]));

    const active = cli(["check", "K001", "--repo", dir, "--json", "--config", withConfig({ ...base, ignore: [{ kata: "K001", reason: "demo", until: "2999-12-31" }] })]);
    expect(active.code).toBe(0);
    expect(JSON.parse(active.out)[0]).toMatchObject({ status: "ok", findings: [] });
    expect(JSON.parse(active.out)[0].ignored).toHaveLength(5);

    const expired = cli(["check", "K001", "--repo", dir, "--config", withConfig({ ...base, ignore: [{ kata: "K001", reason: "demo", until: "2000-01-01" }] })]);
    expect(expired.code).toBe(1);
    expect(expired.out).toContain("ignore expired on 2000-01-01");
  });

  test("a missing root makes K011 an error (exit 3), never a silent ok", () => {
    const { code, out } = cli(["check", "K011", "--json", "--config", withConfig({ roots: ["/no/such/root"] })], tempDir());
    expect(code).toBe(3);
    expect(JSON.parse(out)[0]).toMatchObject({ status: "error", error: expect.stringContaining("missing or unreadable root: /no/such/root") });
  });

  test("an unknown K001 family is an error, not a silent cut; list works with a broken config", () => {
    const { code, out } = cli(["check", "K001", "--repo", repo(), "--json", "--config", withConfig({ kata: { K001: { checks: ["pyton"] } } })]);
    expect(code).toBe(3);
    expect(JSON.parse(out)[0].error).toContain("unknown family pyton");
    expect(cli(["list", "--config", withConfig({ roots: "/x" })]).code).toBe(0);
  });

  test("today is the local date as YYYY-MM-DD", () => {
    expect(today(new Date(2026, 0, 5, 23, 59))).toBe("2026-01-05");
  });

  test("K011 reads project settings under the configured roots only", () => {
    const home = tree(tempDir(), {
      ".claude/settings.json": JSON.stringify({ permissions: { ask: [] } }),
      "code/app/.claude/settings.local.json": JSON.stringify({ permissions: { allow: ["Bash(git push:*)"] } }),
    });
    const rules = (config: unknown) => JSON.parse(cli(["check", "K011", "--json", "--config", withConfig(config)], tempDir(), {}, home).out)[0].findings.map((f: { rule: string; path: string }) => `${f.rule} ${f.path}`);
    expect(rules({})).toEqual(["CLAUDE-NO-ASK-PUSH .claude/settings.json"]);
    expect(rules({ roots: ["~/code"] })).toEqual(["CLAUDE-NO-ASK-PUSH .claude/settings.json", "CLAUDE-ALLOW code/app/.claude/settings.local.json"]);
  });

  test("text output: a summary per severity and per file, high in detail; --verbose shows all; JSON keeps every finding", () => {
    const allow = ["Bash(git push:*)", "Bash(npx tsc:*)", 'Bash(echo "a;b")'];
    const home = tree(tempDir(), { ".claude/settings.json": JSON.stringify({ permissions: { allow, ask: ["Bash(git push origin:*)"] } }) });
    const run = (...args: string[]) => cli(["check", "K011", ...args], tempDir(), {}, home);
    const { code, out } = run();
    expect(code).toBe(1);
    expect(out).toContain("(4: high 1, medium 1, low 2)");
    expect(out).toContain("    not detailed, by file or rule:\n      .claude/settings.json  3 (medium 1, low 2)");
    expect(out).toContain("CLAUDE-ALLOW [high] .claude/settings.json:1");
    expect(out).not.toContain("[medium]");
    expect(out).not.toContain("[low]");
    expect(out).toContain("3 findings not detailed (medium 1, low 2): --verbose");
    const verbose = run("--verbose").out;
    for (const level of ["[high]", "[medium]", "[low]"]) expect(verbose).toContain(level);
    expect(verbose).not.toContain("by file");
    expect(run("-v").out).toBe(verbose);
    const json = JSON.parse(run("--json").out)[0].findings;
    expect(json.map((f: { severity: string }) => f.severity)).toEqual(["high", "medium", "low", "low"]);
    expect(Object.keys(json[0]).sort()).toEqual(["id", "key", "line", "message", "path", "rule", "severity"]);
    // minSeverity from the config.
    expect(JSON.parse(cli(["check", "K011", "--json", "--config", withConfig({ kata: { K011: { minSeverity: "medium" } } })], tempDir(), {}, home).out)[0].findings).toHaveLength(2);
  });
});

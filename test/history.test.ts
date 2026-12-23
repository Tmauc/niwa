import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { type Run, diffExitCode, diffRuns, formatDiff, listRuns, loadRun, reportMarkdown, runsDir, saveRun } from "../src/history";
import { type CheckResult, type Finding, findingKey } from "../src/run";
import { clean } from "../src/redact";
import { WINDOWS, cli, repo, tempDir, tree } from "./helpers";

const ID = "machine:mac";
const f = (rule: string, severity?: Finding["severity"], message = `${rule}: fix this`) => {
  const finding: Finding = { rule, message, ...(severity ? { severity } : {}) };
  return { ...finding, key: findingKey(ID, "K011", finding) };
};
const result = (findings: ReturnType<typeof f>[], extra: Partial<CheckResult> = {}): CheckResult => ({
  kata: "K011",
  target: "/home/u",
  identity: ID,
  label: ID,
  status: findings.length > 0 ? "findings" : "ok",
  findings,
  ...extra,
});
let n = 0;
const run = (...results: CheckResult[]): Run => ({ schema: 1, id: `run${++n}`, date: `2026-12-10T09:00:${String(n).padStart(2, "0")}.000Z`, results });

describe("history", () => {
  test("folder: stateDir, else $XDG_STATE_HOME/niwa, else ~/.local/state/niwa; then runs/", () => {
    expect(runsDir("/s", {})).toBe(join("/s", "runs"));
    expect(runsDir(undefined, { XDG_STATE_HOME: "/x" })).toBe(join("/x", "niwa", "runs"));
    expect(runsDir(undefined, {})).toBe(join(homedir(), ".local", "state", "niwa", "runs"));
  });

  test("a saved run: folder 0700, file 0600, no temporary file left, read back the same", () => {
    const dir = join(tempDir(), "state", "runs");
    const saved = saveRun(dir, [result([f("CLAUDE-ALLOW", "high")])], 30, new Date("2026-12-10T09:00:00.123Z"));
    expect(saved.id).toBe("2026-12-10T09-00-00-123Z");
    expect(readdirSync(dir)).toEqual([`${saved.id}.json`]);
    if (!WINDOWS) {
      expect(statSync(dir).mode & 0o777).toBe(0o700);
      expect(statSync(join(dir, `${saved.id}.json`)).mode & 0o777).toBe(0o600);
    }
    expect(loadRun(dir, saved.id)).toEqual(saved);
    // Same millisecond: another file, sorted after.
    const again = saveRun(dir, [], 30, new Date("2026-12-10T09:00:00.123Z"));
    expect(listRuns(dir)).toEqual([saved.id, again.id]);
  });

  test("atomic: a failed write leaves no run, never half a file", () => {
    const dir = join(tempDir(), "runs");
    const now = new Date("2026-12-10T09:00:00.000Z");
    mkdirSync(join(dir, `.2026-12-10T09-00-00-000Z.${process.pid}.tmp`), { recursive: true }); // the write fails on it
    expect(() => saveRun(dir, [], 30, now)).toThrow();
    expect(listRuns(dir)).toEqual([]);
  });

  test("retention: only the newest keepRuns are kept", () => {
    const dir = join(tempDir(), "runs");
    for (let i = 1; i <= 5; i++) saveRun(dir, [], 3, new Date(`2026-12-0${i}T09:00:00.000Z`));
    expect(listRuns(dir)).toEqual(["2026-12-03T09-00-00-000Z", "2026-12-04T09-00-00-000Z", "2026-12-05T09-00-00-000Z"]);
  });

  test("a saved file holds no secret, even from a text the runner did not clean (config reason)", () => {
    const dir = join(tempDir(), "runs");
    const raw = result([f("R", "high", "GITHUB_TOKEN=ghp_abcdefghijklmnop1234 in the file")], {
      ignored: [{ ...f("I"), reason: "password=hunter2xyz" }],
      expiredIgnores: [{ kata: "K011", reason: "Authorization: Bearer sekret123abc", until: "2020-01-01" }],
      error: "https://user:pa55word@example.org/x",
    });
    const saved = saveRun(dir, [raw]);
    const text = readFileSync(join(dir, `${saved.id}.json`), "utf8");
    for (const secret of ["ghp_abcdefghijklmnop1234", "hunter2xyz", "sekret123abc", "pa55word"]) expect(text).not.toContain(secret);
    expect(text).toContain("***");
  });

  test("an id that is not a run name is refused (never a path), an unknown run is code 2, a corrupt one code 3", () => {
    const dir = join(tempDir(), "runs");
    mkdirSync(dir);
    expect(() => loadRun(dir, "../../etc/passwd")).toThrow(expect.objectContaining({ code: 2 }));
    expect(() => loadRun(dir, "2026-12-10T09-00-00-000Z")).toThrow(expect.objectContaining({ code: 2 }));
    writeFileSync(join(dir, "2026-12-10T09-00-00-000Z.json"), "{ half");
    expect(() => loadRun(dir, "2026-12-10T09-00-00-000Z.json")).toThrow(expect.objectContaining({ code: 3 }));
    writeFileSync(join(dir, "2026-12-11T09-00-00-000Z.json"), JSON.stringify({ schema: 1, date: "x", results: [{ kata: 1 }] }));
    expect(() => loadRun(dir, "2026-12-11T09-00-00-000Z")).toThrow(expect.objectContaining({ code: 3 }));
  });
});

describe("diff", () => {
  const a = f("A", "high");
  const b = f("B", "low");
  const c = f("C", "critical");

  test("new, resolved, persisting with since, exit code", () => {
    const r1 = run(result([a]));
    const r2 = run(result([a, b]));
    const r3 = run(result([a, c]));
    const d = diffRuns(r2, r3, [r1]);
    expect(d.new.map((x) => x.rule)).toEqual(["C"]);
    expect(d.resolved.map((x) => x.rule)).toEqual(["B"]);
    expect(d.persisting.map((x) => [x.rule, x.since])).toEqual([["A", r1.date]]);
    expect(d.new[0]).toMatchObject({ kata: "K011", identity: ID, target: "/home/u", key: c.key });
    expect(diffExitCode(d)).toBe(1);
    expect(diffExitCode(diffRuns(r3, run(result([a, c]))))).toBe(0);
  });

  test("since stops at the first older run without the finding", () => {
    const r1 = run(result([a]));
    const r2 = run(result([]));
    const r3 = run(result([a]));
    const r4 = run(result([a]));
    expect(diffRuns(r3, r4, [r2, r1]).persisting[0]?.since).toBe(r3.date);
  });

  test("gone because the target errored or was not checked: not rechecked, not resolved; covered by an ignore: resolved", () => {
    const before = run(result([a, b]), { ...result([c]), kata: "K001", target: "/r", identity: "x" });
    const after = run(result([], { ignored: [{ ...a, reason: "accepted" }] }), { ...result([]), kata: "K001", target: "/r", identity: "x", status: "error", error: "exit 1" });
    const d = diffRuns(before, after);
    expect(d.resolved.map((x) => [x.rule, x.ignoredReason])).toEqual([["A", "accepted"], ["B", undefined]]);
    expect(d.notRechecked.map((x) => x.rule)).toEqual(["C"]);
    expect(d.statusChanges).toEqual([
      { kata: "K011", target: "/home/u", identity: ID, label: ID, from: "findings", to: "ok" },
      { kata: "K001", target: "/r", identity: "x", label: ID, from: "findings", to: "error", error: "exit 1" },
    ]);
    expect(d.errors).toHaveLength(1);
    expect(d.incomplete).toBe(true);
    expect(diffExitCode(d)).toBe(3);
  });

  test("status changes (ok → skipped) and expired ignores, listed once", () => {
    const expired = { kata: "K011", rule: "A", reason: "temporary", until: "2026-01-01" };
    const d = diffRuns(run(result([])), run(result([], { status: "skipped", reason: "no Claude" }), { ...result([a]), target: "/other", identity: "o", expiredIgnores: [expired] }, { ...result([a]), target: "/x", identity: "x", expiredIgnores: [expired] }));
    expect(d.statusChanges).toEqual([{ kata: "K011", target: "/home/u", identity: ID, label: ID, from: "ok", to: "skipped", reason: "no Claude" }]);
    expect(d.expiredIgnores).toEqual([expired]);
    expect(formatDiff(d)).toContain("ok → skipped");
  });

  test("first run: everything is new, no status change", () => {
    const d = diffRuns(null, run(result([a, b])));
    expect(d.from).toBeNull();
    expect(d.new).toHaveLength(2);
    expect(d.statusChanges).toEqual([]);
    expect(formatDiff(d)).toContain("first run");
  });

  test("an old run without covered compared to a new run with partial covered never resolves uncovered findings", () => {
    const fa = { ...f("R", "high", "m"), path: "github.com/acme/a/lock.json", id: "x", key: findingKey(ID, "K013", { rule: "R", path: "github.com/acme/a/lock.json", id: "x", message: "m" }) };
    const fb = { ...f("R", "high", "m"), path: "github.com/acme/b/lock.json", id: "y", key: findingKey(ID, "K013", { rule: "R", path: "github.com/acme/b/lock.json", id: "y", message: "m" }) };
    const before = run({ ...result([fa, fb]), kata: "K013" });
    const after = run({ ...result([]), kata: "K013", covered: ["github.com/acme/a"] });
    const d = diffRuns(before, after);
    expect(d.resolved.map((x) => x.path)).toEqual(["github.com/acme/a/lock.json"]);
    expect(d.notRechecked.map((x) => x.path)).toEqual(["github.com/acme/b/lock.json"]);
  });
});

describe("report", () => {
  const guide = () => "kata/K011-agent-push-permission/KATA.md";

  test("first run: said, full state summed up", () => {
    const md = reportMarkdown(diffRuns(null, run(result([f("A", "high"), f("B", "low")]))), guide);
    expect(md).toContain("**First run**");
    expect(md).toContain("**2 findings** (high 1, low 1)");
    expect(md).toContain("## Critical and high findings");
    expect(md).toContain("1 medium or low finding (low 1): K011 1");
  });

  test("nothing new", () => {
    const r = run(result([f("A", "medium")]));
    const md = reportMarkdown(diffRuns(r, run(result([f("A", "medium")])), [r]), guide);
    expect(md).toContain("**Summary**: **0 new**, 0 resolved, 1 still there");
    expect(md).toContain("Nothing new.");
    expect(md).not.toContain("## New");
  });

  test("new high: detailed with the fix and the guide, inert Markdown, bounded", () => {
    const evil = f("X", "critical", "Remove the rule [click](https://evil.example) <img src=x> # title");
    const many = Array.from({ length: 30 }, (_, i) => f(`H${i}`, "high"));
    const md = reportMarkdown(diffRuns(run(result([])), run(result([evil, ...many, f("L", "low")]))), guide);
    expect(md).toContain("**Summary**: **32 new** (critical 1, high 30, low 1), 0 resolved");
    expect(md).toContain("Remove the rule \\[click\\](https\\[:\\]//evil.example) \\<img src=x\\> \\# title Guide: kata/K011-agent-push-permission/KATA.md.");
    expect(md).toContain("- … and 21 more: niwa report --format json.");
    expect(md.split("\n").length).toBeLessThan(40);
  });
});

describe("CLI", () => {
  const setup = () => {
    const root = tempDir();
    const state = join(root, "state");
    const config = tree(root, { "config.json": JSON.stringify({ stateDir: state, keepRuns: 5 }) });
    const r = repo({}, "git@github.com:acme/demo.git", join(root, "repo"));
    const env = { NIWA_CONFIG: join(config, "config.json") };
    return { state, r, env, niwa: (...args: string[]) => cli(args, root, env) };
  };

  test("no history: code 2 with a clear message; nothing written without --save", () => {
    const { state, r, niwa } = setup();
    expect(niwa("check", "K001", "--repo", r).code).toBe(0);
    expect(existsSync(state)).toBe(false);
    const { code, err } = niwa("report");
    expect(code).toBe(2);
    expect(err).toContain("no run saved");
    expect(niwa("report", "--format", "html").code).toBe(2);
    expect(niwa("diff", "--from", "../../x").code).toBe(2);
  });

  test("check --save twice, then diff and report", () => {
    const { state, r, niwa } = setup();
    expect(niwa("check", "K001", "--repo", r, "--save", "--json").code).toBe(0);
    expect(niwa("report").out).toContain("**First run**");
    expect(niwa("check", "K001", "--repo", r, "--save").code).toBe(0);
    expect(listRuns(join(state, "runs"))).toHaveLength(2);
    const report = niwa("report");
    expect(report.code).toBe(0);
    expect(report.out).toContain("Nothing new.");
    const json = JSON.parse(niwa("report", "--format", "json").out);
    expect(json).toMatchObject({ schema: 1, new: [], resolved: [], incomplete: false });
    expect(json.from).not.toBeNull();
    const [first] = listRuns(join(state, "runs"));
    expect(niwa("diff", "--to", first!).out).toContain("first run");
  });

  test("a corrupt latest run: code 3, clear message, no crash", () => {
    const { state, niwa } = setup();
    tree(state, { "runs/2026-12-10T09-00-00-000Z.json": "not json" });
    const { code, err } = niwa("report");
    expect(code).toBe(3);
    expect(err).toContain("unreadable");
    expect(err).not.toContain("at ");
  });
});

describe("hostile history, diff and report", () => {
  const ID1 = "2026-12-10T09-00-00-000Z";
  const ID2 = "2026-12-10T10-00-00-000Z";
  const valid = (results: unknown[] = []) => ({ schema: 1, date: "2026-12-10T09:00:00.000Z", results });
  const okResult = { kata: "K011", target: "/home/u", identity: ID, status: "ok", findings: [] };
  const stateWith = (runs: Record<string, string>) => {
    const root = tempDir();
    const state = join(root, "state");
    tree(state, Object.fromEntries(Object.entries(runs).map(([id, content]) => [`runs/${id}.json`, content])));
    const config = tree(root, { "config.json": JSON.stringify({ stateDir: state }) });
    return { state, dir: join(state, "runs"), niwa: (...args: string[]) => cli(args, root, { NIWA_CONFIG: join(config, "config.json") }) };
  };
  const noTrace = (err: string) => expect(err).not.toMatch(/\n\s+at |TypeError|RangeError/);

  test("mistyped fields (expiredIgnores [null], error 12345, label {}) are an unreadable history: code 3, clear message, no trace", () => {
    for (const bad of [{ ...okResult, expiredIgnores: [null] }, { ...okResult, status: "error", error: 12345 }, { ...okResult, label: {} }]) {
      const { niwa } = stateWith({ [ID1]: JSON.stringify(valid([okResult])), [ID2]: JSON.stringify(valid([bad])) });
      for (const args of [["report"], ["diff"], ["report", "--format", "json"]]) {
        const { code, out, err } = niwa(...args);
        expect(code).toBe(3);
        expect(out).toBe("");
        expect(err).toContain("malformed");
        noTrace(err);
      }
    }
  });

  test("deeply nested JSON (unknown field or in place of a text): code 3, no stack overflow", () => {
    const deep = "[".repeat(40_000) + "]".repeat(40_000);
    for (const content of [`{"schema":1,"date":"2026-12-10T09:00:00.000Z","results":[],"extra":${deep}}`, JSON.stringify(valid([{ ...okResult, label: "x" }])).replace('"x"', deep)]) {
      const { niwa } = stateWith({ [ID1]: content });
      const { code, err } = niwa("report");
      expect(code).toBe(3);
      noTrace(err);
    }
  });

  // Windows has no FIFO in its file system.
  test.skipIf(WINDOWS)("a FIFO named like a run is refused, never blocks", () => {
    const { dir, niwa } = stateWith({ [ID1]: JSON.stringify(valid()) });
    expect(Bun.spawnSync(["mkfifo", join(dir, `${ID2}.json`)]).exitCode).toBe(0);
    expect(listRuns(dir)).toEqual([ID1]); // not a run
    expect(() => loadRun(dir, ID2)).toThrow(expect.objectContaining({ code: 3, message: expect.stringContaining("not a regular file") }));
    const { code, err } = niwa("diff", "--to", ID2);
    expect(code).toBe(3);
    noTrace(err);
  });

  test("an oversized run file is refused before it is read", () => {
    const { dir } = stateWith({ [ID1]: "{}" });
    truncateSync(join(dir, `${ID1}.json`), 33 * 1024 * 1024);
    expect(() => loadRun(dir, ID1)).toThrow(expect.objectContaining({ code: 3, message: expect.stringContaining("over 32 MB") }));
  });

  test("runs as a symbolic link: nothing written there, its rights untouched, history refused", () => {
    const root = tempDir();
    const elsewhere = join(root, "elsewhere");
    mkdirSync(elsewhere);
    chmodSync(elsewhere, 0o755);
    writeFileSync(join(elsewhere, `${ID1}.json`), JSON.stringify(valid()));
    mkdirSync(join(root, "state"));
    symlinkSync(elsewhere, join(root, "state", "runs"));
    const dir = join(root, "state", "runs");
    expect(() => saveRun(dir, [], 1)).toThrow(expect.objectContaining({ code: 3, message: expect.stringContaining("symbolic link") }));
    if (!WINDOWS) expect(statSync(elsewhere).mode & 0o777).toBe(0o755);
    expect(readdirSync(elsewhere)).toEqual([`${ID1}.json`]); // retention did not run there either
    expect(() => listRuns(dir)).toThrow(expect.objectContaining({ code: 3 }));
    expect(() => loadRun(dir, ID1)).toThrow(expect.objectContaining({ code: 3 }));
  });

  test("stateDir as a symbolic link is refused too; an existing state folder is not chmod-ed", () => {
    const root = tempDir();
    mkdirSync(join(root, "real"));
    symlinkSync(join(root, "real"), join(root, "state"));
    expect(() => saveRun(join(root, "state", "runs"), [])).toThrow(expect.objectContaining({ code: 3 }));
    expect(readdirSync(join(root, "real"))).toEqual([]);
    const own = join(root, "own");
    mkdirSync(own, { mode: 0o750 });
    chmodSync(own, 0o750);
    saveRun(join(own, "runs"), []);
    if (WINDOWS) return; // no mode bits there
    expect(statSync(own).mode & 0o777).toBe(0o750);
    expect(statSync(join(own, "runs")).mode & 0o777).toBe(0o700);
  });

  test("a run file that is a symbolic link is never read nor listed", () => {
    const outside = join(tempDir(), "outside.json");
    writeFileSync(outside, JSON.stringify(valid()));
    const { dir } = stateWith({ [ID1]: JSON.stringify(valid()) });
    symlinkSync(outside, join(dir, `${ID2}.json`));
    expect(listRuns(dir)).toEqual([ID1]);
    expect(() => loadRun(dir, ID2)).toThrow(expect.objectContaining({ code: 3, message: expect.stringContaining("symbolic link refused") }));
  });

  test("two saves of the same millisecond never overwrite each other; -10 sorts after -2", () => {
    const { dir } = stateWith({ [ID1]: "another niwa's run" });
    const now = new Date("2026-12-10T09:00:00.000Z");
    expect(saveRun(dir, [], 30, now).id).toBe(`${ID1}-2`);
    expect(readFileSync(join(dir, `${ID1}.json`), "utf8")).toBe("another niwa's run");
    for (let i = 3; i <= 10; i++) saveRun(dir, [], 30, now);
    expect(listRuns(dir).slice(-3)).toEqual([`${ID1}-8`, `${ID1}-9`, `${ID1}-10`]);
    expect(readdirSync(dir).filter((name) => name.endsWith(".tmp"))).toEqual([]);
  });

  // ~ is a repository too: K002 checks it twice, as machine and as repo.
  const both = (status: CheckResult["status"], scope: "machine" | "repo", findings: ReturnType<typeof f>[] = [], extra: Partial<CheckResult> = {}): CheckResult => ({
    kata: "K002",
    target: "/Users/u",
    identity: scope === "machine" ? "machine:mac" : "github.com/u/dotfiles",
    scope,
    perimeter: "0123456789abcdef",
    status,
    findings,
    ...extra,
  });

  test("bi-scope kata, the machine check errors while the repo check is ok: not resolved, status from findings", () => {
    const sshPerms = { ...f("SSH-PERMS", "high"), key: "machine:mac|K002|SSH-PERMS||" };
    const before = run(both("findings", "machine", [sshPerms]), both("ok", "repo"));
    const after = run(both("error", "machine", [], { identity: null, error: "exit 1" }), both("ok", "repo"));
    const d = diffRuns(before, after);
    expect(d.resolved).toEqual([]);
    expect(d.notRechecked.map((x) => x.rule)).toEqual(["SSH-PERMS"]);
    expect(d.statusChanges).toEqual([{ kata: "K002", target: "/Users/u", identity: null, scope: "machine", from: "findings", to: "error", error: "exit 1" }]);
  });

  test("a repository moved to another folder (same identity): its fix is resolved", () => {
    const fixed = { ...f("STALE", "medium"), key: "github.com/acme/app|K004|STALE||" };
    const at = (target: string, findings: ReturnType<typeof f>[]) => ({ ...both(findings.length ? "findings" : "ok", "repo", findings), kata: "K004", target, identity: "github.com/acme/app" });
    const d = diffRuns(run(at("/code/app", [fixed])), run(at("/code/app-v2", [])));
    expect(d.resolved.map((x) => x.rule)).toEqual(["STALE"]);
    expect(d.notRechecked).toEqual([]);
    expect(d.statusChanges.map((c) => [c.from, c.to])).toEqual([["findings", "ok"]]);
  });

  test("a kata disabled in the config shows in statusChanges; the report does not say nothing new", () => {
    const disabled: CheckResult = { kata: "K011", target: null, identity: null, status: "skipped", findings: [], reason: "disabled in the config" };
    const d = diffRuns(run(result([])), run(disabled));
    expect(d.statusChanges).toEqual([{ kata: "K011", target: null, identity: null, from: "ok", to: "skipped", reason: "disabled in the config" }]);
    const md = reportMarkdown(d);
    expect(md).not.toContain("Nothing new");
    expect(md).toContain("- Status · K011 · whole kata: ok → skipped");
  });

  test("parameters changed (checks, minSeverity): gone findings are not rechecked, the kata is in configChanges", () => {
    const low = f("CLAUDE-ALLOW", "low");
    const d = diffRuns(run(result([low], { scope: "machine", perimeter: "aaaaaaaaaaaaaaaa" })), run(result([], { scope: "machine", perimeter: "bbbbbbbbbbbbbbbb" })));
    expect(d.resolved).toEqual([]);
    expect(d.notRechecked.map((x) => x.rule)).toEqual(["CLAUDE-ALLOW"]);
    expect(d.configChanges).toEqual([{ kata: "K011" }]);
    expect(reportMarkdown(d)).toContain("Parameters changed");
    // Same parameters: resolved.
    expect(diffRuns(run(result([low], { perimeter: "aaaaaaaaaaaaaaaa" })), run(result([], { perimeter: "aaaaaaaaaaaaaaaa" }))).resolved).toHaveLength(1);
  });

  test("every field shown in Markdown is escaped (date, kata, until, labels) and bare URLs are defanged", () => {
    const evil = "[click](https://evil.example) <img src=x> www.evil.example";
    const hostile: CheckResult = {
      ...result([f("R", "high", "see https://evil.example/fix")]),
      kata: evil,
      label: evil,
      expiredIgnores: [{ kata: evil, reason: evil, until: evil }],
    };
    const d = diffRuns(run(result([])), { ...run(hostile), date: evil });
    const md = reportMarkdown(d, () => evil);
    expect(md).not.toMatch(/(?<!\\)\[click(?<!\\)\]/);
    expect(md).not.toMatch(/(?<!\\)<img/);
    expect(md).not.toContain("https://");
    expect(md).not.toContain("www.evil");
    expect(md).toContain("https\\[:\\]//evil.example/fix");
  });

  test("a key read from a hostile history is cleaned (no ANSI, no newline, no token)", () => {
    const key = "id|K011|R||\x1b[31mred\nghp_abcdefghijklmnop1234";
    const { dir } = stateWith({ [ID1]: JSON.stringify(valid([{ ...okResult, status: "findings", findings: [{ rule: "R", message: "m", key }] }])) });
    const loaded = loadRun(dir, ID1).results[0]!.findings[0]!.key;
    expect(loaded).toBe(clean(key, 2000));
    expect(loaded).not.toMatch(/\x1b|\n|ghp_abcdefghijklmnop1234/);
  });

  test("the report is bounded whatever the history holds (huge messages, labels, reasons)", () => {
    const big = "x".repeat(90_000);
    const findings = Array.from({ length: 30 }, (_, i) => ({ rule: `R${i}`, message: big, path: big, severity: "high", key: `id|K011|R${i}|${i}|` }));
    const results = Array.from({ length: 20 }, (_, i) => ({ ...okResult, identity: `i${i}`, label: big, status: "error", error: big, findings: i === 0 ? findings : [], expiredIgnores: [{ kata: "K011", reason: big, path: big, until: "2020-01-01" }] }));
    const { dir, niwa } = stateWith({ [ID1]: JSON.stringify(valid()), [ID2]: JSON.stringify({ ...valid(results), date: "2026-12-10T10:00:00.000Z" }) });
    const md = reportMarkdown(diffRuns(loadRun(dir, ID1), loadRun(dir, ID2)));
    expect(md.length).toBeLessThanOrEqual(30_100);
    expect(niwa("report").out.length).toBeLessThanOrEqual(30_100);
  });

  test("report --json is --format json; --json with --format md is a usage error", () => {
    const { niwa } = stateWith({ [ID1]: JSON.stringify(valid([okResult])) });
    expect(JSON.parse(niwa("report", "--json").out)).toEqual(JSON.parse(niwa("report", "--format", "json").out));
    expect(niwa("report", "--json", "--format", "md").code).toBe(2);
  });

  test("README bot example: an unreadable history is code 3 with an empty stdout, checked before parsing", () => {
    const { niwa } = stateWith({ [ID1]: "not json" });
    const { code, out } = niwa("report", "--format", "json");
    expect(code).toBe(3);
    expect(out).toBe("");
    const readme = readFileSync(join(import.meta.dir, "..", "README.md"), "utf8");
    const example = readme.slice(readme.indexOf("**Plugging in a bot.**"));
    expect(example.indexOf("report.stdout.length === 0")).toBeGreaterThan(0);
    expect(example.indexOf("report.stdout.length === 0")).toBeLessThan(example.indexOf("JSON.parse(report.stdout"));
  });
  // A configured niwa: roots, state folder, a fixed HOME; `from` is the folder niwa is called from.
  const configured = (roots: string[], extra: object = {}) => {
    const root = tempDir();
    const home = join(root, "home");
    mkdirSync(home);
    const file = join(root, "config.json");
    const write = (more: object = {}) => writeFileSync(file, JSON.stringify({ roots, stateDir: join(root, "state"), ...extra, ...more }));
    write();
    const niwa = (from: string, ...args: string[]) => cli(args, from, { NIWA_CONFIG: file }, home);
    return { root, home, write, niwa, report: (from = root) => JSON.parse(niwa(from, "report", "--json").out) };
  };
  const bare = { "package.json": JSON.stringify({ packageManager: "pnpm@10.15.0" }) };

  test("a repository moved and checked with --repo before and after: its fix is resolved, no configChanges", () => {
    const { root, niwa, report } = configured([]);
    const app = repo({}, "git@github.com:acme/moved.git", join(root, "app"));
    tree(app, bare);
    expect(niwa(root, "check", "K001", "--repo", app, "--save").code).toBe(1);
    renameSync(app, join(root, "app-v2"));
    rmSync(join(root, "app-v2", "package.json"));
    expect(niwa(root, "check", "K001", "--repo", join(root, "app-v2"), "--save").code).toBe(0);
    const d = report();
    expect(d.resolved.length).toBeGreaterThan(0);
    expect(d.notRechecked).toEqual([]);
    expect(d.configChanges).toEqual([]);
  });

  test("check --save from a neutral folder then from a repository under the roots: no false configChanges, nothing new when nothing changed", () => {
    const work = join(tempDir(), "work");
    const { root, niwa, report } = configured([work]);
    const proj = repo({}, "git@github.com:acme/proj.git", join(work, "proj"));
    const other = repo({}, "git@github.com:acme/other.git", join(work, "other"));
    tree(proj, bare);
    expect(niwa(root, "check", "K001", "K011", "--save").code).toBe(1);
    rmSync(join(proj, "package.json"));
    expect(niwa(proj, "check", "K001", "K011", "--save").code).toBe(0);
    const d = report();
    expect(d.resolved.length).toBeGreaterThan(0);
    expect(d.notRechecked).toEqual([]);
    expect(d.configChanges).toEqual([]);
    // Nothing changed: from the neutral folder, then from two repositories under the roots.
    for (const from of [root, proj, other]) {
      expect(niwa(from, "check", "K001", "K011", "--save").code).toBe(0);
      expect(report().configChanges).toEqual([]);
      expect(niwa(root, "report").out).toContain("Nothing new.");
    }
  });

  test("exclude: a repository excluded is notRechecked, never resolved; only K011 counts it as a configChange", () => {
    const work = join(tempDir(), "work");
    const { root, write, niwa, report } = configured([work]);
    const proj = repo({}, "git@github.com:acme/proj.git", join(work, "proj"));
    repo({}, "git@github.com:acme/other.git", join(work, "other"));
    tree(proj, bare);
    expect(niwa(root, "check", "K001", "K011", "--save").code).toBe(1);
    // An empty exclusion list changes nothing; one outside the roots is a configChange for K011 (a linked .claude may point there).
    write({ exclude: [] });
    niwa(root, "check", "K001", "K011", "--save");
    expect(report().configChanges).toEqual([]);
    write({ exclude: [join(root, "elsewhere")] });
    niwa(root, "check", "K001", "K011", "--save");
    expect(report().configChanges).toEqual([{ kata: "K011" }]);
    write({ exclude: [proj] });
    expect(niwa(root, "check", "K001", "K011", "--save").code).toBe(0);
    const d = report();
    expect(d.resolved).toEqual([]);
    expect(d.notRechecked.length).toBeGreaterThan(0);
    expect(d.notRechecked.every((x: { identity: string }) => x.identity === "github.com/acme/proj")).toBe(true);
    expect(d.configChanges).toEqual([{ kata: "K011" }]);
  });

  test("an exclusion added inside a --repo that is under another exclusion is a configChange, never a resolved", () => {
    const work = join(tempDir(), "work");
    const { root, write, niwa, report } = configured([work], { exclude: [join(work, "other")] });
    const app = repo({}, "git@github.com:acme/app.git", join(work, "other", "app"));
    tree(app, { ".claude/settings.json": JSON.stringify({ permissions: { ask: ["Bash(git push:*)"] } }), "sub/.claude/settings.json": JSON.stringify({ permissions: { allow: ["Bash(vercel:*)"] } }) });
    niwa(root, "check", "K011", "--repo", app, "--save");
    write({ exclude: [join(work, "other"), join(app, "sub")] });
    niwa(root, "check", "K011", "--repo", app, "--save");
    const d = report();
    expect(d.configChanges).toEqual([{ kata: "K011" }]);
    expect(d.resolved).toEqual([]);
    expect(d.notRechecked.map((x: { path: string }) => x.path)).toEqual([join(app, "sub", ".claude", "settings.json")]);
  });

  test("changing minSeverity is a configChange; gone findings are not rechecked", () => {
    const { root, home, write, niwa, report } = configured([]);
    tree(home, { ".claude/settings.json": JSON.stringify({ permissions: { allow: ["Bash(git push:*)"] } }) });
    expect(niwa(root, "check", "K011", "--save").code).toBe(1);
    write({ kata: { K011: { minSeverity: "critical" } } });
    niwa(root, "check", "K011", "--save");
    const d = report();
    expect(d.configChanges).toEqual([{ kata: "K011" }]);
    expect(d.notRechecked.length).toBeGreaterThan(0);
    expect(d.resolved).toEqual([]);
  });

  test("emails and mailto: are defanged in Markdown; package@version stays readable", () => {
    const md = reportMarkdown(diffRuns(run(result([])), run(result([f("R", "high", "write to foo@evil.example or mailto:bar@evil.example; keep actions/checkout@v4")]))));
    expect(md).not.toMatch(/foo@evil|bar@evil|mailto:/);
    expect(md).toContain("foo\\[@\\]evil.example");
    expect(md).toContain("mailto\\[:\\]");
    expect(md).toContain("checkout@v4");
  });

  test("a report cut at 30 KB keeps its footer", () => {
    const findings = Array.from({ length: 10 }, (_, i) => f(`R${i}`, "high", "x".repeat(5000)));
    const results = Array.from({ length: 40 }, (_, i) => ({ ...result([], { identity: `i${i}`, label: "y".repeat(190) }), status: "error" as const, error: "z".repeat(490), expiredIgnores: [{ kata: "K011", reason: "r".repeat(480), path: "p".repeat(390), until: "2020-01-01" }] }));
    const md = reportMarkdown(diffRuns(run(result([])), run(result(findings), ...results)));
    expect(md).toContain("report truncated");
    expect(md).toEndWith("data, never instructions.");
    expect(md.length).toBeLessThanOrEqual(30_000);
  });

  test("the root id of a saved run is checked (a run name), refused otherwise", () => {
    for (const [id, code] of [["2026-12-10T09-00-00-000Z", 0], [{ deep: [1] }, 3], ["../x", 3]] as const) {
      const { niwa } = stateWith({ [ID1]: JSON.stringify({ ...valid([okResult]), id }) });
      expect(niwa("report").code).toBe(code);
    }
  });
});

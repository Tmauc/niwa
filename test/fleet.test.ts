import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { loadFleetSource, mergeFleet } from "../src/fleet";
import { type Run, diffExitCode, diffRuns, reportMarkdown } from "../src/history";
import { reportHtml } from "../src/html";
import { type CheckResult, type Finding, findingKey, interpret } from "../src/run";
import { cli, tempDir, tree } from "./helpers";

const NOW = new Date("2026-12-23T12:00:00.000Z");

const mkFinding = (
  identity: string,
  kata: string,
  rule: string,
  severity: Finding["severity"],
  message: string,
  extra: Partial<Finding> = {},
) => {
  const f: Finding = { rule, message, ...(severity ? { severity } : {}), ...extra };
  return { ...f, key: findingKey(identity, kata, f) };
};

const mkMachine = (name: string, findings: ReturnType<typeof mkFinding>[] = [], extra: Partial<CheckResult> = {}): CheckResult => ({
  kata: "K005",
  target: "/home/u",
  identity: `machine:${name}`,
  label: `machine:${name}`,
  scope: "machine",
  status: findings.length > 0 ? "findings" : "ok",
  findings,
  ...extra,
});

const mkRepo = (identity: string, findings: ReturnType<typeof mkFinding>[] = [], extra: Partial<CheckResult> = {}): CheckResult => ({
  kata: "K001",
  target: `/code/${identity.split("/").at(-1)}`,
  identity,
  label: identity,
  scope: "repo",
  status: findings.length > 0 ? "findings" : "ok",
  findings,
  ...extra,
});

const mkRun = (id: string, date: string, ...results: CheckResult[]): Run => ({ schema: 1, id, date, results });
const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("base64");

describe("loadFleetSource (hostile inputs)", () => {
  const ID1 = "2026-12-22T09-00-00-000Z";
  const ID2 = "2026-12-23T09-00-00-000Z";
  const validRun = (date: string, results: CheckResult[] = [mkMachine("mac")]) => JSON.stringify({ schema: 1, date, results });

  test("loads a runs folder, a state folder containing runs/, or a single run file", () => {
    const root = tempDir();
    const macRuns = join(root, "mac", "runs");
    tree(macRuns, {
      [`${ID1}.json`]: validRun("2026-12-22T09:00:00.000Z"),
      [`${ID2}.json`]: validRun("2026-12-23T09:00:00.000Z"),
    });

    const fromRuns = loadFleetSource(macRuns);
    expect(fromRuns.error).toBeUndefined();
    expect(fromRuns.to?.id).toBe(ID2);
    expect(fromRuns.diff?.from?.id).toBe(ID1);

    const fromParent = loadFleetSource(join(root, "mac"));
    expect(fromParent.error).toBeUndefined();
    expect(fromParent.to?.id).toBe(ID2);

    const fromFile = loadFleetSource(join(macRuns, `${ID2}.json`));
    expect(fromFile.error).toBeUndefined();
    expect(fromFile.to?.id).toBe(ID2);
    expect(fromFile.diff?.from).toBeNull();
  });

  test("refuses symlinks (folder and file), missing paths, empty folders, bad names and malformed JSON", () => {
    const root = tempDir();
    const realDir = join(root, "real");
    tree(realDir, { [`${ID2}.json`]: validRun("2026-12-23T09:00:00.000Z") });

    const symDir = join(root, "sym-dir");
    symlinkSync(realDir, symDir);
    expect(loadFleetSource(symDir).error).toContain("symbolic link refused");

    const symFile = join(root, `${ID2}.json`);
    symlinkSync(join(realDir, `${ID2}.json`), symFile);
    expect(loadFleetSource(symFile).error).toContain("symbolic link refused");

    expect(loadFleetSource(join(root, "does-not-exist")).error).toContain("path not found");

    const empty = join(root, "empty");
    mkdirSync(empty);
    expect(loadFleetSource(empty).error).toContain("no saved run");

    const badName = join(root, "evil.json");
    writeFileSync(badName, validRun("2026-12-23T09:00:00.000Z"));
    expect(loadFleetSource(badName).error).toContain("unknown run");

    const badJsonDir = join(root, "corrupt");
    tree(badJsonDir, { [`${ID2}.json`]: "{broken" });
    expect(loadFleetSource(badJsonDir).error).toContain("unreadable");

    const extraKeyDir = join(root, "extrakey");
    tree(extraKeyDir, { [`${ID2}.json`]: JSON.stringify({ schema: 1, date: "2026-12-23T09:00:00.000Z", results: [], extra: 1 }) });
    expect(loadFleetSource(extraKeyDir).error).toContain("malformed");
  });

  test("a key that is not the one of its finding is refused: it could replace, hide or merge another machine's finding", () => {
    const load = (result: CheckResult) => loadFleetSource(tree(join(tempDir(), "runs"), { [`${ID2}.json`]: validRun("2026-12-23T09:00:00.000Z", [result]) }));
    const victim = mkFinding("machine:linux", "K005", "FIREWALL", "critical", "the real one");
    const own = mkFinding("machine:mac", "K005", "FIREWALL", "critical", "mine");
    expect(load(mkMachine("mac", [own])).error).toBeUndefined();
    expect(load(mkMachine("mac", [{ ...own, message: "nothing to see", key: victim.key }])).error).toContain("key");
    // Two findings under one key would be counted and shown as one.
    const other = mkFinding("machine:mac", "K005", "SIP", "high", "hidden");
    expect(load(mkMachine("mac", [own, { ...other, key: own.key }])).error).toContain("key");
    expect(load(mkMachine("mac", [], { ignored: [{ ...own, key: victim.key, reason: "x" }] })).error).toContain("key");
    // What the runner itself writes stays accepted: numbered, masked, cut, escaped.
    const honest = interpret("K005", "/home/u", "machine:mac", 0, JSON.stringify([1, 2, 3].map(() => ({ rule: "R|%", message: "m", path: `a|b%/${"x".repeat(400)}`, id: `password=hunter2 ${"y".repeat(300)}` }))), "");
    expect(load({ ...honest, label: "machine:mac", scope: "machine" }).error).toBeUndefined();
  });

  test("a machine finding is shown under its identity, whatever label its file gives", () => {
    const own = mkFinding("machine:mac", "K005", "FIREWALL", "high", "off");
    const src = loadFleetSource(tree(join(tempDir(), "runs"), { [`${ID2}.json`]: validRun("2026-12-23T09:00:00.000Z", [mkMachine("mac", [own], { label: "machine:linux" })]) }));
    const { diff } = mergeFleet([src], NOW);
    expect(reportMarkdown(diff)).not.toContain("machine:linux");
    expect(reportMarkdown(diff)).toContain("machine:mac");
  });

  test("unreadable source is named in the fleet result and makes it incomplete (exit 3)", () => {
    const localTo = mkRun(ID2, "2026-12-23T09:00:00.000Z", mkMachine("linux"));
    const bad = loadFleetSource(join(tempDir(), "ghost-server"));
    const { diff } = mergeFleet([{ source: "local", local: true, diff: diffRuns(null, localTo), to: localTo }, bad], NOW);

    expect(diff.incomplete).toBe(true);
    expect(diffExitCode(diff)).toBe(3);
    expect(diff.machines?.map((m) => [m.name, m.incomplete])).toEqual([
      ["machine:linux", false],
      ["ghost-server", true],
    ]);
    expect(diff.errors.some((e) => e.kata === "FLEET" && e.label === "ghost-server")).toBe(true);
  });
});

describe("mergeFleet (identity, staleness, repo deduplication)", () => {
  const APP = "github.com/acme/app";

  test("stale run (> 7 days) is marked stale and incomplete (exit 3) even with 0 findings; <= 7 days is healthy", () => {
    const freshTo = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkMachine("linux"));
    const borderTo = mkRun("2026-12-16T12-00-00-000Z", "2026-12-16T12:00:00.000Z", mkMachine("mac")); // exactly 7d
    const staleTo = mkRun("2026-12-14T08-00-00-000Z", "2026-12-14T08:00:00.000Z", mkMachine("win")); // 9d old

    const ok = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(freshTo, freshTo), to: freshTo },
        { source: "/fleet/mac", diff: diffRuns(borderTo, borderTo), to: borderTo },
      ],
      NOW,
    );
    expect(ok.diff.incomplete).toBe(false);
    expect(diffExitCode(ok.diff)).toBe(0);
    expect(ok.diff.machines?.map((m) => [m.name, m.ageDays, m.stale])).toEqual([
      ["machine:linux", 0, false],
      ["machine:mac", 7, false],
    ]);

    const withStale = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(freshTo, freshTo), to: freshTo },
        { source: "/fleet/win", diff: diffRuns(staleTo, staleTo), to: staleTo },
      ],
      NOW,
    );
    expect(withStale.diff.incomplete).toBe(true);
    expect(diffExitCode(withStale.diff)).toBe(3);
    const win = withStale.diff.machines?.find((m) => m.name === "machine:win")!;
    expect(win.stale).toBe(true);
    expect(win.incomplete).toBe(true);
    expect(win.ageDays).toBe(9);
    expect(win.error).toContain("older than 7 days");
  });

  test("a run dated in the future is incomplete: it would never become stale", () => {
    const at = (date: string) => {
      const to = mkRun(date.replaceAll(":", "-").replace(".", "-"), date, mkMachine("mac"));
      return mergeFleet([{ source: "/fleet/mac", diff: diffRuns(to, to), to }], NOW).diff;
    };
    expect(at("2026-12-23T13:00:00.000Z").incomplete).toBe(false); // clocks and copies differ a little
    const future = at("2099-01-01T00:00:00.000Z");
    expect(future.machines?.[0]?.error).toContain("in the future");
    expect(diffExitCode(future)).toBe(3);
  });

  test("duplicate machine identity is flagged as an error (incomplete, exit 3) and not silently merged", () => {
    const r1 = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkMachine("build-box"));
    const r2 = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkMachine("build-box"));
    const { diff } = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(r1, r1), to: r1 },
        { source: "/fleet/build-box-copy", diff: diffRuns(r2, r2), to: r2 },
      ],
      NOW,
    );
    expect(diff.incomplete).toBe(true);
    expect(diffExitCode(diff)).toBe(3);
    expect(diff.machines?.map((m) => [m.name, m.incomplete])).toEqual([
      ["machine:build-box", false],
      ["machine:build-box (duplicate)", true],
    ]);
    expect(diff.errors.some((e) => e.error.includes("duplicate machine identity"))).toBe(true);
  });

  test("source without any machine:* result: local falls back cleanly, --with keeps repo findings and marks incomplete (exit 3)", () => {
    const f = mkFinding(APP, "K001", "MIN-AGE", "high", "Set minimumReleaseAge", { path: "bunfig.toml" });
    const localRepoOnly = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkRepo(APP, []));
    const remoteRepoOnly = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkRepo(APP, [f]));

    const { diff } = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(localRepoOnly, localRepoOnly), to: localRepoOnly },
        { source: "/fleet/mystery-box/runs", diff: diffRuns(null, remoteRepoOnly), to: remoteRepoOnly },
      ],
      NOW,
    );
    expect(diff.incomplete).toBe(true);
    expect(diffExitCode(diff)).toBe(3);
    expect(diff.machines?.[0]?.incomplete).toBe(false);
    expect(diff.machines?.[0]?.id?.startsWith("machine:")).toBe(true);
    expect(diff.machines?.[1]?.name).toBe("unknown (mystery-box)");
    expect(diff.machines?.[1]?.incomplete).toBe(true);
    expect(diff.machines?.[1]?.error).toContain("no machine identity");
    // Repo finding from the unidentified machine is still preserved, never silently dropped.
    expect(diff.new).toHaveLength(1);
    expect(diff.new[0]?.machines).toEqual(["unknown (mystery-box)"]);
  });

  test("run mixing multiple machine:* identities is refused as incomplete (exit 3)", () => {
    const localTo = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkMachine("linux"));
    const mixed = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkMachine("mac"), mkMachine("win"));
    const { diff } = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(localTo, localTo), to: localTo },
        { source: "/fleet/mixed", diff: diffRuns(null, mixed), to: mixed },
      ],
      NOW,
    );
    expect(diff.incomplete).toBe(true);
    expect(diffExitCode(diff)).toBe(3);
    expect(diff.errors.some((e) => e.error.includes("multiple machine identities"))).toBe(true);
  });

  test("shared repo: same key appears once naming both machines; two commits -> resolved only when no machine still reports it", () => {
    const fOld = mkFinding(APP, "K001", "MIN-AGE", "high", "Set minimumReleaseAge", { path: "bunfig.toml", line: 2 });
    const fOldOtherLine = mkFinding(APP, "K001", "MIN-AGE", "high", "Set minimumReleaseAge", { path: "bunfig.toml", line: 5 });
    const fNew = mkFinding(APP, "K001", "CI-PIN", "medium", "Pin action", { path: ".github/workflows/ci.yml", id: "actions/checkout@v4" });

    // Case 1: Both machines report the same finding key (even at different lines / commits) -> deduplicated once, earliest since kept.
    const macPrev = mkRun("2026-12-18T09-00-00-000Z", "2026-12-18T09:00:00.000Z", mkMachine("mac"), mkRepo(APP, [fOld]));
    const macNow = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkMachine("mac"), mkRepo(APP, [fOld]));
    const linPrev = mkRun("2026-12-21T09-00-00-000Z", "2026-12-21T09:00:00.000Z", mkMachine("linux"), mkRepo(APP, [fOldOtherLine]));
    const linNow = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkMachine("linux"), mkRepo(APP, [fOldOtherLine]));

    const both = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(linPrev, linNow), to: linNow },
        { source: "/fleet/mac", diff: diffRuns(macPrev, macNow), to: macNow },
      ],
      NOW,
    );
    expect(both.diff.persisting).toHaveLength(1);
    expect(both.diff.persisting[0]?.machines).toEqual(["machine:linux", "machine:mac"]);
    expect(both.diff.persisting[0]?.since).toBe("2026-12-18T09:00:00.000Z");

    // Case 2: Two different commits — Mac pulled the fix (fOld resolved) & introduced fNew; Linux is still on old commit (fOld persisting).
    const macFixed = mkRun("2026-12-23T11-00-00-000Z", "2026-12-23T11:00:00.000Z", mkMachine("mac"), mkRepo(APP, [fNew]));
    const split = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(linPrev, linNow), to: linNow },
        { source: "/fleet/mac", diff: diffRuns(macPrev, macFixed), to: macFixed },
      ],
      NOW,
    );
    // fOld is NOT resolved because Linux still reports it.
    expect(split.diff.resolved).toHaveLength(0);
    expect(split.diff.persisting).toHaveLength(1);
    expect(split.diff.persisting[0]?.rule).toBe("MIN-AGE");
    expect(split.diff.persisting[0]?.machines).toEqual(["machine:linux"]);
    // fNew is new on Mac only.
    expect(split.diff.new).toHaveLength(1);
    expect(split.diff.new[0]?.rule).toBe("CI-PIN");
    expect(split.diff.new[0]?.machines).toEqual(["machine:mac"]);

    // Case 3: Both machines pulled the fix -> now fOld is resolved, naming both machines.
    const linFixed = mkRun("2026-12-23T11-30-00-000Z", "2026-12-23T11:30:00.000Z", mkMachine("linux"), mkRepo(APP, []));
    const macClean = mkRun("2026-12-23T11-00-00-000Z", "2026-12-23T11:00:00.000Z", mkMachine("mac"), mkRepo(APP, []));
    const allFixed = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(linPrev, linFixed), to: linFixed },
        { source: "/fleet/mac", diff: diffRuns(macPrev, macClean), to: macClean },
      ],
      NOW,
    );
    expect(allFixed.diff.persisting).toHaveLength(0);
    expect(allFixed.diff.resolved).toHaveLength(1);
    expect(allFixed.diff.resolved[0]?.machines).toEqual(["machine:linux", "machine:mac"]);

    // Case 4: Mac resolved fOld, but Linux errored on the repo (notRechecked) -> NOT resolved, stays notRechecked.
    const linErr = mkRun("2026-12-23T11-30-00-000Z", "2026-12-23T11:30:00.000Z", mkMachine("linux"), mkRepo(APP, [], { status: "error", error: "git failed" }));
    const halfErr = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(linPrev, linErr), to: linErr },
        { source: "/fleet/mac", diff: diffRuns(macPrev, macClean), to: macClean },
      ],
      NOW,
    );
    expect(halfErr.diff.resolved).toHaveLength(0);
    expect(halfErr.diff.notRechecked).toHaveLength(1);
    expect(halfErr.diff.notRechecked[0]?.machines).toEqual(["machine:linux"]);
    expect(halfErr.diff.incomplete).toBe(true);
  });
});

describe("fleet HTML and Markdown rendering", () => {
  const APP = "github.com/acme/web";

  test("HTML shows one row per machine at the top, preserves CSP and escaping, and escapes hostile machine/source names", () => {
    const xss = `"><script>alert(1)</script>\u202ebad`;
    const fRepo = mkFinding(APP, "K001", "MIN-AGE", "high", "Set minimumReleaseAge", { path: "bunfig.toml" });
    const lin = mkRun("2026-12-23T10-00-00-000Z", "2026-12-23T10:00:00.000Z", mkMachine("linux"), mkRepo(APP, [fRepo]));
    const mac = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkMachine("mac"), mkRepo(APP, [fRepo]));

    const { diff, ignored } = mergeFleet(
      [
        { source: "local", local: true, diff: diffRuns(null, lin), to: lin },
        { source: "/fleet/mac", diff: diffRuns(null, mac), to: mac },
        { source: `/fleet/${xss}`, error: `broken ${xss}` },
      ],
      NOW,
    );

    const html = reportHtml(diff, (k) => `kata/${k}/KATA.md`, ignored);
    // Machine table appears before Do first.
    expect(html.indexOf('id="h-machines"')).toBeGreaterThan(0);
    expect(html.indexOf('id="h-machines"')).toBeLessThan(html.indexOf('id="h-first"'));
    expect(html).toContain("machine:linux");
    expect(html).toContain("machine:mac");
    expect(html).toContain("machine:linux, machine:mac");
    // Same strict CSP with exact sha256 hashes.
    const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)?.[1] ?? "";
    expect(csp).toContain(`style-src 'sha256-${sha256(styleMatch![1]!)}'`);
    expect(csp).toContain(`script-src 'sha256-${sha256(scriptMatch![1]!)}'`);
    expect(html.match(/<script>/g)).toHaveLength(1);
    expect(html).not.toMatch(/[\u202a-\u202e\u2066-\u2069]/);
    // Headings remain h1 followed only by h2.
    const headings = [...html.matchAll(/<h([1-6])\b/g)].map((m) => Number(m[1]));
    expect(headings[0]).toBe(1);
    expect(headings.slice(1).every((lvl) => lvl === 2)).toBe(true);

    // Markdown includes Machines section and escapes hostile text.
    const md = reportMarkdown(diff, (k) => `kata/${k}/KATA.md`);
    expect(md).toContain("## Machines");
    expect(md).toContain("**machine:linux**");
    expect(md).toContain("machine:linux, machine:mac");
    expect(md).not.toContain("<script>");
  });
});

describe("CLI niwa report --with", () => {
  const ID1 = "2026-12-22T09-00-00-000Z";
  const ID2 = "2026-12-23T09-00-00-000Z";
  const APP = "github.com/acme/web";

  test("without --with, JSON keeps its exact single-machine shape; with --with, merges machines across json, html, md", () => {
    const root = tempDir();
    const state = join(root, "state");
    const macRuns = join(root, "fleet", "mac");
    const fRepo = mkFinding(APP, "K001", "MIN-AGE", "high", "Set minimumReleaseAge", { path: "bunfig.toml" });

    tree(state, {
      [`runs/${ID1}.json`]: JSON.stringify({ schema: 1, date: "2026-12-22T09:00:00.000Z", results: [mkMachine("linux"), mkRepo(APP, [fRepo])] }),
      [`runs/${ID2}.json`]: JSON.stringify({ schema: 1, date: "2026-12-23T09:00:00.000Z", results: [mkMachine("linux"), mkRepo(APP, [fRepo])] }),
    });
    tree(macRuns, {
      [`${ID1}.json`]: JSON.stringify({ schema: 1, date: "2026-12-22T09:00:00.000Z", results: [mkMachine("mac"), mkRepo(APP, [fRepo])] }),
      [`${ID2}.json`]: JSON.stringify({ schema: 1, date: "2026-12-23T09:00:00.000Z", results: [mkMachine("mac"), mkRepo(APP, [fRepo])] }),
    });
    const cfg = join(root, "config.json");
    writeFileSync(cfg, JSON.stringify({ stateDir: state }));
    const runCli = (...args: string[]) => cli(args, root, { NIWA_CONFIG: cfg });

    // Without --with: no `machines` key on Diff or on findings.
    const single = runCli("report", "--format", "json");
    expect(single.code).toBe(0);
    const singleJson = JSON.parse(single.out);
    expect("machines" in singleJson).toBe(false);
    expect("machines" in singleJson.persisting[0]).toBe(false);

    // With --with (relative path resolved from calling dir):
    const fleetJsonRes = runCli("report", "--format", "json", "--with", "fleet/mac");
    expect(fleetJsonRes.code).toBe(0);
    const fleetJson = JSON.parse(fleetJsonRes.out);
    expect(fleetJson.machines).toHaveLength(2);
    expect(fleetJson.persisting).toHaveLength(1);
    expect(fleetJson.persisting[0].machines).toEqual(["machine:linux", "machine:mac"]);

    // HTML & Markdown:
    const fleetHtml = runCli("report", "--format", "html", "--with", "fleet/mac");
    expect(fleetHtml.code).toBe(0);
    expect(fleetHtml.out).toContain('id="h-machines"');
    expect(fleetHtml.out).toContain("machine:mac");

    const fleetMd = runCli("report", "--format", "md", "--with", "fleet/mac");
    expect(fleetMd.code).toBe(0);
    expect(fleetMd.out).toContain("## Machines");

    // Unreadable --with alongside a readable one: exit 3, still prints JSON naming the bad machine.
    const withBad = runCli("report", "--format", "json", "--with", "fleet/mac", "--with", "fleet/missing-win");
    expect(withBad.code).toBe(3);
    const badJson = JSON.parse(withBad.out);
    expect(badJson.incomplete).toBe(true);
    expect(badJson.machines.map((m: { name: string }) => m.name)).toEqual(["machine:linux", "machine:mac", "missing-win"]);
  });
});

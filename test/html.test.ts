import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { type Diff, type Run, diffRuns } from "../src/history";
import { type IgnoredFinding, reportHtml } from "../src/html";
import { type CheckResult, type Finding, findingKey } from "../src/run";
import { cli, tempDir, tree } from "./helpers";

const ID = "github.com/acme/web";
const mkFinding = (
  rule: string,
  severity: Finding["severity"],
  message: string,
  extra: Partial<Finding> = {},
  identity = ID,
  kata = "K001",
) => {
  const f: Finding = { rule, message, ...(severity ? { severity } : {}), ...extra };
  return { ...f, key: findingKey(identity, kata, f) };
};

const mkResult = (
  findings: ReturnType<typeof mkFinding>[],
  extra: Partial<CheckResult> = {},
): CheckResult => ({
  kata: "K001",
  target: "/code/web",
  identity: ID,
  label: ID,
  scope: "repo",
  status: findings.length > 0 ? "findings" : "ok",
  findings,
  ...extra,
});

const mkRun = (id: string, date: string, ...results: CheckResult[]): Run => ({ schema: 1, id, date, results });

const sha256 = (s: string) => createHash("sha256").update(s, "utf8").digest("base64");

describe("reportHtml", () => {
  test("verdict, do first (new + persisting grouped with age), closed targets, resolved, not rechecked, ignored, expired", () => {
    const fPersist = mkFinding("MIN-AGE", "high", "Set minimumReleaseAge to 604800 in bunfig.toml", { path: "bunfig.toml", line: 3 });
    const fResolved = mkFinding("LOCKFILE", "medium", "Use --frozen-lockfile", { path: "Makefile" });
    const fNotRechecked = mkFinding("SECRET", "critical", "Rotate token", { path: ".env" }, "github.com/acme/api", "K003");
    const fNewCrit1 = mkFinding("MALWARE", "critical", "Remove evil-pkg immediately", { path: "apps/a/bun.lock", id: "evil-pkg@1.0.0" });
    const fNewCrit2 = mkFinding("MALWARE", "critical", "Remove evil-pkg immediately", { path: "apps/b/bun.lock", id: "evil-pkg@1.0.0" });
    const fLow = mkFinding("DEPS-BOT", "low", "Add dependabot.yml", { path: ".github/dependabot.yml" });
    const fIgnored = { ...mkFinding("CI-PIN", "medium", "Pin action", { path: ".github/workflows/ci.yml" }), reason: "tracked in ticket-42" };

    const r0 = mkRun("2026-12-10T09-00-00-000Z", "2026-12-10T09:00:00.000Z", mkResult([fPersist]));
    const r1 = mkRun(
      "2026-12-20T09-00-00-000Z",
      "2026-12-20T09:00:00.000Z",
      mkResult([fPersist, fResolved]),
      mkResult([fNotRechecked], { kata: "K003", target: "/code/api", identity: "github.com/acme/api", label: "github.com/acme/api" }),
    );
    const r2 = mkRun(
      "2026-12-23T09-00-00-000Z",
      "2026-12-23T09:00:00.000Z",
      mkResult([fPersist, fNewCrit1, fNewCrit2, fLow], {
        ignored: [fIgnored],
        expiredIgnores: [{ kata: "K001", rule: "OLD-RULE", reason: "temporary", until: "2026-12-01" }],
      }),
      mkResult([], { kata: "K003", target: "/code/api", identity: "github.com/acme/api", label: "github.com/acme/api", status: "error", error: "gitleaks timed out" }),
    );

    const diff = diffRuns(r1, r2, [r0]);
    const activeIgnored: IgnoredFinding[] = [{ ...fIgnored, kata: "K001", target: "/code/web", identity: ID, label: ID, scope: "repo" }];
    const html = reportHtml(diff, (k) => `kata/${k}/KATA.md`, activeIgnored);

    expect(html).toContain('<html lang="en">');
    expect(html).toContain("4 open findings (critical 2, high 1, low 1) on 2026-12-23 09:00 UTC.");
    expect(html).toContain("Compared to 2026-12-20 09:00 UTC: 3 new, 1 resolved, 1 still open, 1 not rechecked.");
    // Incomplete banner names what failed.
    expect(html).toContain('role="alert"');
    expect(html).toContain("Incomplete run: 1 check failed");
    expect(html).toContain("gitleaks timed out");
    // Do first: grouped (+1 more file), NEW badge, persisting age (13d since 2026-12-10), fix message, guide.
    expect(html).toContain("(+1 more file)");
    expect(html).toContain("badge-new\">NEW</span>");
    expect(html).toContain("open 13d (since 2026-12-10)");
    expect(html).toContain("Set minimumReleaseAge to 604800 in bunfig.toml");
    expect(html).toContain("Guide: kata/K001/KATA.md");
    // Target block is closed by default (<details class="block target"> without open).
    expect(html).toContain('<details class="block target">');
    expect(html).not.toContain('<details class="block target" open');
    // Sections: resolved, not rechecked, ignored with reason, expired ignores.
    expect(html).toContain("LOCKFILE Makefile");
    expect(html).toContain("SECRET .env");
    expect(html).toContain("tracked in ticket-42");
    expect(html).toContain("expired 2026-12-01");
    expect(html).toContain("OLD-RULE");
    // Headings in order: h1 followed only by h2 (no skipped levels).
    const headings = [...html.matchAll(/<h([1-6])\b/g)].map((m) => Number(m[1]));
    expect(headings[0]).toBe(1);
    expect(headings.slice(1).every((lvl) => lvl === 2)).toBe(true);
  });

  test("CSP meta hashes match the exact inline style and script blocks, no external requests, no innerHTML", () => {
    const d = diffRuns(null, mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([mkFinding("R", "high", "fix it")])));
    const html = reportHtml(d);

    const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    const cspMatch = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/);
    expect(styleMatch).not.toBeNull();
    expect(scriptMatch).not.toBeNull();
    expect(cspMatch).not.toBeNull();

    const styleHash = sha256(styleMatch![1]!);
    const scriptHash = sha256(scriptMatch![1]!);
    const csp = cspMatch![1]!;
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain(`style-src 'sha256-${styleHash}'`);
    expect(csp).toContain(`script-src 'sha256-${scriptHash}'`);
    expect(csp).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");

    // Only one <style> and one <script>, no inline event handlers or style attributes, no innerHTML.
    expect(html.match(/<style\b/g)).toHaveLength(1);
    expect(html.match(/<script\b/g)).toHaveLength(1);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    expect(scriptMatch![1]).not.toContain("innerHTML");
    expect(scriptMatch![1]).not.toContain("outerHTML");
    // Flat solid colours: no gradients in CSS.
    expect(styleMatch![1]).not.toMatch(/gradient\(/i);
    // No external links or external resource references.
    expect(html).not.toMatch(/<(a|img|link|iframe|object|embed)\b/i);
  });

  test("hostile payloads in every field: HTML tags, quotes in attributes, bidi chars, </script>, javascript: links", () => {
    const xss = `"><img src=x onerror=alert(1)></script><script>alert(2)</script>'javascript:alert(3)\u202eevil\u2066`;
    const hostileFinding = {
      rule: xss,
      message: `Click javascript:alert(1) or <a href="javascript:alert(2)">here</a> ${xss}`,
      path: `src/${xss}.ts`,
      line: 7,
      severity: "critical" as const,
      id: `pkg@${xss}`,
      key: `id|kata|${xss}`,
      kata: xss,
      identity: xss,
      target: xss,
      scope: "repo" as const,
      label: xss,
      since: xss,
      ignoredReason: xss,
    };
    const diff: Diff = {
      schema: 1,
      from: { id: xss, date: xss },
      to: { id: xss, date: xss },
      incomplete: true,
      new: [hostileFinding],
      resolved: [hostileFinding],
      persisting: [{ ...hostileFinding, key: "p2" }],
      notRechecked: [hostileFinding],
      statusChanges: [{ kata: xss, target: xss, identity: xss, label: xss, from: "ok", to: "error", error: xss, reason: xss }],
      configChanges: [{ kata: xss }],
      expiredIgnores: [{ kata: xss, identity: xss, rule: xss, path: xss, id: xss, reason: xss, until: xss }],
      errors: [{ kata: xss, target: xss, identity: xss, label: xss, error: xss }],
    };
    const ignored: IgnoredFinding[] = [{ ...hostileFinding, reason: xss }];
    const html = reportHtml(diff, () => xss, ignored);

    // Exactly one <script> and one </script> (our own inline script only).
    expect(html.match(/<script>/g)).toHaveLength(1);
    expect(html.match(/<\/script>/g)).toHaveLength(1);
    // No unescaped tags or dangerous attributes on any HTML element.
    expect(html).not.toContain("<img ");
    expect(html).not.toContain("<a ");
    expect(html).not.toMatch(/<[^>]*\sonerror=/i);
    // No href attributes on any HTML element (no link built from findings).
    expect(html).not.toMatch(/<[^>]*\shref=/i);
    // Bidi control characters stripped.
    expect(html).not.toMatch(/[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/);
    // Escaped payload text is present as inert text.
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain("&lt;/script&gt;");
    expect(html).toContain("&#39;javascript:alert(3)");
  });

  test("empty run renders cleanly with no filters and all clear verdict", () => {
    const r1 = mkRun("2026-12-22T09-00-00-000Z", "2026-12-22T09:00:00.000Z", mkResult([]));
    const r2 = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([]));
    const html = reportHtml(diffRuns(r1, r2));

    expect(html).toContain("All clear: 0 open findings on 2026-12-23 09:00 UTC.");
    expect(html).toContain("No critical or high findings.");
    expect(html).toContain("No open findings on any target.");
    expect(html).not.toContain('role="alert"');
    expect(html).not.toContain('id="filters"');
  });

  test("an incomplete run without findings is never all clear, an ignored finding is never called fixed", () => {
    const f = mkFinding("CI-PIN", "medium", "Pin action", { path: "ci.yml" });
    const before = mkRun("2026-12-22T09-00-00-000Z", "2026-12-22T09:00:00.000Z", mkResult([f]));
    const failed = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([], { status: "error", error: "timeout" }));
    expect(reportHtml(diffRuns(null, failed))).not.toContain("All clear");
    const ignored = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([], { ignored: [{ ...f, reason: "accepted" }] }));
    expect(reportHtml(diffRuns(before, ignored))).not.toContain(">FIXED<");
    expect(reportHtml(diffRuns(before, mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([]))))).toContain(">FIXED<");
  });

  test("first run without a previous one states it clearly", () => {
    const r1 = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", mkResult([mkFinding("A", "medium", "fix a")]));
    const html = reportHtml(diffRuns(null, r1));

    expect(html).toContain("First run: no previous run to compare against");
    expect(html).toContain("1 open finding (medium 1)");
    expect(html).toContain("No critical or high findings.");
  });

  test("scale: 900 findings across 30 repositories render under 1 MB and fast", () => {
    const sevs: Finding["severity"][] = ["critical", "high", "medium", "low"];
    const results: CheckResult[] = [];
    for (let r = 0; r < 30; r++) {
      const identity = `github.com/acme/service-${String(r + 1).padStart(2, "0")}`;
      const findings = Array.from({ length: 30 }, (_, i) =>
        mkFinding(
          `RULE-${i}`,
          sevs[(r + i) % sevs.length],
          `Update configuration in packages/module-${i}/config.json to satisfy hardening baseline rule ${i}`,
          { path: `packages/module-${i}/sub/config.json`, line: i + 1, id: `pkg-${i}@1.2.${r}` },
          identity,
          i % 2 === 0 ? "K001" : "K012",
        ),
      );
      results.push(mkResult(findings, { target: `/code/service-${r + 1}`, identity, label: identity }));
    }
    const prev = mkRun("2026-12-22T09-00-00-000Z", "2026-12-22T09:00:00.000Z", ...results.slice(0, 15));
    const curr = mkRun("2026-12-23T09-00-00-000Z", "2026-12-23T09:00:00.000Z", ...results);
    const diff = diffRuns(prev, curr);

    const start = performance.now();
    const html = reportHtml(diff);
    const elapsed = performance.now() - start;
    const bytes = Buffer.byteLength(html, "utf8");

    expect(bytes).toBeLessThan(1024 * 1024);
    expect(elapsed).toBeLessThan(500);
    expect(html).toContain("900 open findings");
    expect(html).toContain("30 targets");
  });
});

describe("CLI niwa report --format html", () => {
  const setup = (runs: Record<string, unknown>) => {
    const root = tempDir();
    const state = join(root, "state");
    tree(state, Object.fromEntries(Object.entries(runs).map(([id, data]) => [`runs/${id}.json`, typeof data === "string" ? data : JSON.stringify(data)])));
    const config = tree(root, { "config.json": JSON.stringify({ stateDir: state }) });
    return (...args: string[]) => cli(args, root, { NIWA_CONFIG: join(config, "config.json") });
  };

  test("exit codes match report (0 nothing new, 1 new findings, 2 usage/no history, 3 incomplete/corrupt)", () => {
    const ID1 = "2026-12-22T09-00-00-000Z";
    const ID2 = "2026-12-23T09-00-00-000Z";
    const f1 = mkFinding("R1", "high", "Fix R1");
    const fIgn = { ...mkFinding("R2", "low", "Fix R2"), reason: "accepted risk" };
    const ok = mkResult([], { ignored: [fIgn] });

    // Exit 0: nothing new, active ignores included.
    const run0 = setup({
      [ID1]: { schema: 1, date: "2026-12-22T09:00:00.000Z", results: [ok] },
      [ID2]: { schema: 1, date: "2026-12-23T09:00:00.000Z", results: [ok] },
    });
    const res0 = run0("report", "--format", "html");
    expect(res0.code).toBe(0);
    expect(res0.out).toStartWith("<!DOCTYPE html>");
    expect(res0.out).toContain("accepted risk");
    // Usage errors: --json with --format html, unknown format.
    expect(run0("report", "--json", "--format", "html").code).toBe(2);
    expect(run0("report", "--format", "xml").code).toBe(2);

    // Exit 1: new finding.
    const run1 = setup({
      [ID1]: { schema: 1, date: "2026-12-22T09:00:00.000Z", results: [ok] },
      [ID2]: { schema: 1, date: "2026-12-23T09:00:00.000Z", results: [mkResult([f1])] },
    });
    const res1 = run1("report", "--format", "html");
    expect(res1.code).toBe(1);
    expect(res1.out).toContain("Fix R1");

    // Exit 3: incomplete run still outputs HTML with alert banner.
    const run3 = setup({
      [ID1]: { schema: 1, date: "2026-12-22T09:00:00.000Z", results: [mkResult([], { status: "error", error: "boom" })] },
    });
    const res3 = run3("report", "--format", "html");
    expect(res3.code).toBe(3);
    expect(res3.out).toContain("Incomplete run");
    expect(res3.out).toContain("boom");

    // Exit 3: corrupt run outputs nothing on stdout.
    const runCorrupt = setup({ [ID1]: "{broken" });
    const resCorrupt = runCorrupt("report", "--format", "html");
    expect(resCorrupt.code).toBe(3);
    expect(resCorrupt.out).toBe("");
  });
});

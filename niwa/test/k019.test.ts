import { describe, expect, test } from "bun:test";
import { mkdirSync, renameSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type Params, check } from "../kata/K019-github-settings/check";
import { findKata, loadCatalog } from "../src/catalog";
import { ConfigError, parseConfig } from "../src/config";
import { type Run, diffRuns } from "../src/history";
import { type Finding, interpret, runCheck } from "../src/run";
import { NOW, daysAgo, facts, factsPath, homeWith } from "./facts";
import { cli, tempDir, tree } from "./helpers";

type Partial_ = { findings: Finding[]; covered: string[]; error?: string };

const repoSettings = (identity: string, over: Record<string, unknown> = {}) => ({
  identity,
  visibility: "public",
  archived: false,
  fork: false,
  pushedAt: daysAgo(10, NOW),
  defaultBranch: "main",
  unreadable: [],
  protection: {
    pullRequestRequired: false,
    statusChecks: [],
    forcePushAllowed: false,
    deletionAllowed: false,
    adminsBound: false,
  },
  actions: {
    enabled: true,
    allowed: "all",
    tokenDefault: "read",
    canApprovePullRequests: false,
    shaPinningRequired: true,
  },
  secretScanning: true,
  pushProtection: true,
  dependabotAlerts: true,
  automatedSecurityFixes: true,
  privateVulnerabilityReporting: true,
  deployKeys: [],
  webhooks: [],
  collaborators: [],
  ...over,
});

const gsFacts = (repos: object[], gsOver: Record<string, unknown> = {}, topOver: Record<string, unknown> = {}) =>
  facts([], {}, {
    generatedAt: daysAgo(0.1, NOW),
    githubSettings: {
      checkedAt: daysAgo(0.1, NOW),
      owner: "acme",
      complete: true,
      repos,
      ...gsOver,
    },
    ...topOver,
  });

const run = (content: unknown, params: Partial<Params> = {}, now = NOW) =>
  check(homeWith(content), { ...DEFAULTS, ...params }, {}, now) as Partial_;

const brief = (list: Finding[]) => list.map((f) => `${f.rule} ${f.severity} ${f.id}`);

describe("K019 rules", () => {
  test("clean repo gives no findings and marks owner and repo as covered", () => {
    const res = run(gsFacts([repoSettings("github.com/acme/app")]));
    expect(res).toEqual({
      findings: [],
      covered: ["github.com/acme", "github.com/acme/app"],
    });
  });

  test("archived repositories and forks are skipped even with unsafe settings", () => {
    const unsafe = {
      protection: null,
      actions: { enabled: true, allowed: "all", tokenDefault: "write", canApprovePullRequests: true, shaPinningRequired: false },
      secretScanning: false,
      pushProtection: false,
      dependabotAlerts: false,
      deployKeys: [{ title: "old", readOnly: false, createdAt: daysAgo(500, NOW) }],
      webhooks: [{ host: "hooks.example.com", insecureSsl: true, active: true }],
      collaborators: [{ login: "mallory", role: "admin", outside: true }],
    };
    const res = run(gsFacts([
      repoSettings("github.com/acme/archived-repo", { ...unsafe, archived: true }),
      repoSettings("github.com/acme/fork-repo", { ...unsafe, fork: true }),
    ]));
    expect(res.findings).toEqual([]);
  });

  test("branch protection: public or recently pushed is medium; stale private is low; partial protection passes", () => {
    const pub = repoSettings("github.com/acme/pub", { protection: null, visibility: "public", pushedAt: daysAgo(500, NOW) });
    const privRecent = repoSettings("github.com/acme/priv-recent", {
      protection: { pullRequestRequired: false, statusChecks: [], forcePushAllowed: true, deletionAllowed: true, adminsBound: false },
      visibility: "private",
      pushedAt: daysAgo(30, NOW),
    });
    const privStale = repoSettings("github.com/acme/priv-stale", {
      protection: null,
      visibility: "private",
      pushedAt: daysAgo(300, NOW),
    });
    const protectedOne = repoSettings("github.com/acme/safe", {
      protection: { pullRequestRequired: false, statusChecks: [], forcePushAllowed: false, deletionAllowed: true, adminsBound: false },
      visibility: "public",
    });
    const res = run(gsFacts([pub, privRecent, privStale, protectedOne]));
    expect(brief(res.findings)).toEqual([
      "GH-BRANCH-PROTECTION medium unprotected-active",
      "GH-BRANCH-PROTECTION low unprotected-stale",
    ]);
    expect(res.findings[0]!.message).toContain("pub");
    expect(res.findings[0]!.message).toContain("priv-recent");
    expect(res.findings[0]!.message).not.toContain("safe");
    expect(res.findings[0]!.message).toContain("Settings -> Rules -> Rulesets");
    expect(res.findings[0]!.message).toContain("Do not require approving PR reviews on a solo repo");
    expect(res.findings[0]!.message).toContain('{"type":"non_fast_forward"}]}');
    expect(res.findings[1]!.message).toContain("priv-stale");
    // Single repo uses exact slug in command without truncation.
    const single = run(gsFacts([repoSettings("github.com/acme/one", { protection: null })]));
    expect(single.findings[0]!.message).toContain("repos/acme/one/rulesets");
    expect(single.findings[0]!.message).toContain('{"type":"non_fast_forward"}]}');
  });

  test("Actions write/approve is medium; unpinned all-actions is low; disabled Actions is ignored", () => {
    const write = repoSettings("github.com/acme/w", {
      actions: { enabled: true, allowed: "all", tokenDefault: "write", canApprovePullRequests: false, shaPinningRequired: false },
    });
    const approve = repoSettings("github.com/acme/a", {
      actions: { enabled: true, allowed: "selected", tokenDefault: "read", canApprovePullRequests: true, shaPinningRequired: null },
    });
    const disabled = repoSettings("github.com/acme/off", {
      actions: { enabled: false, allowed: "all", tokenDefault: "write", canApprovePullRequests: true, shaPinningRequired: false },
    });
    const res = run(gsFacts([write, approve, disabled]));
    expect(brief(res.findings)).toEqual([
      "GH-ACTIONS-WRITE medium workflow-permissions",
      "GH-ACTIONS-UNPINNED low actions-pinning",
    ]);
    expect(res.findings[0]!.message).toContain("Settings -> Actions -> General -> Workflow permissions");
    expect(res.findings[0]!.message).toContain("default write token on w");
    expect(res.findings[0]!.message).toContain("approve PRs on a");
    expect(res.findings[0]!.message).toContain("default_workflow_permissions=read");
    expect(res.findings[1]!.message).toContain("sha_pinning_required=true");
  });

  test("secret scanning / push protection flagged on public repos only; Dependabot alerts off is low", () => {
    const pub = repoSettings("github.com/acme/pub", { secretScanning: false, pushProtection: true, dependabotAlerts: false });
    const priv = repoSettings("github.com/acme/priv", { visibility: "private", secretScanning: false, pushProtection: false, dependabotAlerts: true });
    const res = run(gsFacts([pub, priv]));
    expect(brief(res.findings)).toEqual([
      "GH-SECRET-SCANNING medium secret-scanning",
      "GH-DEPENDABOT-OFF low dependabot-alerts",
    ]);
    expect(res.findings[0]!.message).toContain("pub (secret scanning)");
    expect(res.findings[0]!.message).not.toContain("priv");
    expect(res.findings[0]!.message).toContain("gh api -X PATCH repos/acme/pub");
    expect(res.findings[1]!.message).toContain("gh api -X PUT repos/acme/pub/vulnerability-alerts");
  });

  test("automated security fixes: flagged low only when alerts are on; missing field is accepted and never clean", () => {
    const off = repoSettings("github.com/acme/off", { dependabotAlerts: true, automatedSecurityFixes: false });
    const alertsOff = repoSettings("github.com/acme/no-alerts", { dependabotAlerts: false, automatedSecurityFixes: false });
    const alertsUnknown = repoSettings("github.com/acme/unknown-alerts", { dependabotAlerts: null, automatedSecurityFixes: false });
    const res = run(gsFacts([off, alertsOff, alertsUnknown]));
    expect(brief(res.findings)).toEqual([
      "GH-DEPENDABOT-OFF low dependabot-alerts",
      "GH-DEPENDABOT-AUTO-OFF low automated-security-fixes",
    ]);
    expect(res.findings[1]!.message).toContain("off");
    expect(res.findings[1]!.message).not.toContain("no-alerts");
    expect(res.findings[1]!.message).not.toContain("unknown-alerts");
    expect(res.findings[1]!.message).toContain("gh api -X PUT repos/acme/off/automated-security-fixes");

    const oldRepo = repoSettings("github.com/acme/off") as Record<string, unknown>;
    delete oldRepo.automatedSecurityFixes;
    const oldRes = run(gsFacts([oldRepo]));
    expect(oldRes.error).toBeUndefined();
    expect(oldRes.findings).toEqual([]);
    expect(oldRes.covered).toEqual([]);

    const unreadableRepo = repoSettings("github.com/acme/unr", { automatedSecurityFixes: null, unreadable: ["automatedSecurityFixes"] });
    const unrRes = run(gsFacts([unreadableRepo], { complete: false }));
    expect(brief(unrRes.findings)).toEqual(["GH-UNREADABLE low unreadable-fields"]);
    expect(unrRes.findings[0]!.message).toContain("Administration (read)");

    expect(() => run(gsFacts([repoSettings("github.com/acme/bad", { automatedSecurityFixes: "yes" })]))).toThrow("malformed");
  });

  test("deploy keys (old high, recent medium), insecure webhooks (high), outside collaborators (medium) have no gh api command", () => {
    const r = repoSettings("github.com/acme/app", {
      deployKeys: [
        { title: "ro", readOnly: true, createdAt: daysAgo(900, NOW) },
        { title: "old-rw", readOnly: false, createdAt: daysAgo(400, NOW) },
        { title: "new-rw", readOnly: false, createdAt: daysAgo(10, NOW) },
      ],
      webhooks: [
        { host: "ok.example.com", insecureSsl: false, active: true },
        { host: "bad.example.com", insecureSsl: true, active: true },
        { host: "old.example.com", insecureSsl: true, active: false },
      ],
      collaborators: [
        { login: "member", role: "admin", outside: false },
        { login: "reader", role: "read", outside: true },
        { login: "contractor", role: "write", outside: true },
      ],
    });
    const res = run(gsFacts([r]));
    expect(brief(res.findings)).toEqual([
      "GH-WEBHOOK-INSECURE high insecure-ssl",
      "GH-DEPLOY-KEY-WRITE high write-keys-old",
      "GH-DEPLOY-KEY-WRITE medium write-keys",
      "GH-OUTSIDE-COLLAB medium outside-collaborators",
    ]);
    for (const f of res.findings) expect(f.message).not.toContain("gh api");
    expect(res.findings[0]!.message).toContain("bad.example.com");
    expect(res.findings[0]!.message).toContain("old.example.com, inactive");
    expect(res.findings[1]!.message).toContain("old-rw");
    expect(res.findings[2]!.message).toContain("new-rw");
    expect(res.findings[3]!.message).toContain("contractor: write");
    expect(res.findings[3]!.message).not.toContain("reader");
    expect(res.findings[3]!.message).not.toContain("member");
  });

  test("unreadable fields give one low finding naming missing permissions and never a clean result", () => {
    const r = repoSettings("github.com/acme/app", {
      protection: null,
      webhooks: null,
      unreadable: ["protection", "webhooks"],
    });
    const res = run(
      gsFacts(
        [r],
        { complete: false },
        {
          complete: false,
          errors: [{ scope: "github-settings", message: "unreadable fields (protection, webhooks) on 1 repo: missing token permissions" }],
        },
      ),
    );
    expect(res.error).toBeUndefined();
    expect(brief(res.findings)).toEqual(["GH-UNREADABLE low unreadable-fields"]);
    expect(res.findings[0]!.message).toContain("Administration (read)");
    expect(res.findings[0]!.message).toContain("Webhooks (read)");
    expect(res.covered).toEqual([]);
  });

  test("a private repository on a free plan: said once, with no command that GitHub would refuse", () => {
    const repo = repoSettings("github.com/acme/priv", { visibility: "private", protection: null, secretScanning: null, pushProtection: null, notOffered: ["protection", "pushProtection", "secretScanning"] });
    const { findings } = run(gsFacts([repo, repoSettings("github.com/acme/open", { protection: null })])) as { findings: { rule: string; severity: string; message: string }[] };
    expect(findings.map((f) => `${f.rule} ${f.severity}`)).toEqual(["GH-BRANCH-PROTECTION medium", "GH-PLAN low"]);
    expect(findings[0]!.message).toContain("open"); expect(findings[0]!.message).not.toContain("priv");
    expect(findings[1]!.message).toStartWith("1 private repository cannot"); expect(findings[1]!.message).not.toContain("gh api");
  });

  test("forty repositories with every issue collapse into a handful of findings", () => {
    const repos = Array.from({ length: 40 }, (_, i) =>
      repoSettings(`github.com/acme/repo-${String(i).padStart(2, "0")}`, {
        visibility: i % 2 === 0 ? "public" : "private",
        pushedAt: i % 4 === 1 ? daysAgo(400, NOW) : daysAgo(10, NOW),
        protection: null,
        actions: { enabled: true, allowed: "all", tokenDefault: "write", canApprovePullRequests: true, shaPinningRequired: false },
        secretScanning: false,
        pushProtection: false,
        dependabotAlerts: false,
        deployKeys: [{ title: `k-${i}`, readOnly: false, createdAt: daysAgo(i % 2 === 0 ? 500 : 20, NOW) }],
        webhooks: [{ host: `h${i}.example.com`, insecureSsl: true, active: true }],
        collaborators: [{ login: `ext-${i}`, role: "write", outside: true }],
        unreadable: ["privateVulnerabilityReporting"],
      }),
    );
    const res = run(gsFacts(repos, { complete: false }));
    expect(res.findings.length).toBeLessThanOrEqual(11);
    expect(res.findings.some((f) => f.rule === "GH-BRANCH-PROTECTION" && f.severity === "medium")).toBe(true);
    expect(res.findings.some((f) => f.rule === "GH-BRANCH-PROTECTION" && f.severity === "low")).toBe(true);
    expect(res.findings.some((f) => f.rule === "GH-UNREADABLE")).toBe(true);
  });
});

describe("K019 facts file safety, freshness and diff coverage", () => {
  test("missing default file or absent githubSettings skips; configured missing file errors", () => {
    expect(check(tempDir(), DEFAULTS, {}, NOW)).toEqual({ skip: expect.stringContaining("no facts file") });
    expect(run(facts([], {})) as object).toEqual({ skip: expect.stringContaining("no githubSettings section") });
    expect(() => check(tempDir(), { ...DEFAULTS, factsFile: join(tempDir(), "missing.json") }, {}, NOW)).toThrow("missing");
  });

  test("hostile, malformed, stale, future, symlinked, and oversized facts files fail with error", () => {
    const home = homeWith(gsFacts([repoSettings("github.com/acme/app")]));
    const file = factsPath(home);
    renameSync(file, `${file}.real`);
    symlinkSync(`${file}.real`, file);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("symbolic link refused");
    rmSync(file);
    mkdirSync(file);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow();
    rmSync(file, { recursive: true });
    writeFileSync(file, "");
    truncateSync(file, 33 * 1024 * 1024);
    expect(() => check(home, DEFAULTS, {}, NOW)).toThrow("over 32 MB");

    expect(() => run("{bad")).toThrow("invalid JSON");
    expect(() => run({ schema: 2 })).toThrow("unknown schema");
    expect(() => run(gsFacts([], { checkedAt: daysAgo(-1, NOW) }))).toThrow("future");
    expect(() => run(gsFacts([], { checkedAt: daysAgo(3, NOW) }))).toThrow("too old");
    expect(() => run(gsFacts([repoSettings("github.com/acme/../evil")]))).toThrow("malformed");
    expect(() => run(gsFacts([repoSettings("github.com/acme/dup"), repoSettings("github.com/acme/dup")]))).toThrow("listed twice");
    expect(() =>
      run(facts([], {}, { complete: false, errors: [{ scope: "github-settings", message: "listing failed" }] })),
    ).toThrow("githubSettings missing");
  });

  test("fatal github-settings error returns error while keeping findings and clearing covered", () => {
    const res = run(
      gsFacts(
        [repoSettings("github.com/acme/app", { protection: null })],
        { complete: false },
        { complete: false, errors: [{ scope: "github-settings", message: "repo github.com/acme/bad: HTTP 500" }] },
      ),
    );
    expect(res.error).toContain("HTTP 500");
    expect(res.covered).toEqual([]);
    expect(res.findings).toHaveLength(1);
  });

  test("complete: false with no unreadable fields returns error (never silently ok)", () => {
    const res = run(gsFacts([repoSettings("github.com/acme/app")], { complete: false }));
    expect(res.error).toContain("incomplete");
  });

  test("hostile text in deploy key title / login / webhook host is sanitized", () => {
    const r = repoSettings("github.com/acme/app", {
      deployKeys: [{ title: "bad\x1b[31m\u202ekey", readOnly: false, createdAt: daysAgo(10, NOW) }],
      webhooks: [{ host: "evil\x1b[2J.example.com", insecureSsl: true, active: true }],
      collaborators: [{ login: "u\u202e1", role: "write", outside: true }],
    });
    const res = run(gsFacts([r]));
    const all = res.findings.map((f) => f.message).join("\n");
    expect(all).not.toContain("\x1b");
    expect(all).not.toContain("\u202e");
  });

  test("niwa diff marks fixed finding resolved when complete, notRechecked when unreadable", () => {
    const asRun = (date: string, res: Partial_): Run => {
      const interpreted = {
        ...interpret("K019", "/home", "machine:dev", 0, JSON.stringify(res), ""),
        scope: "machine" as const,
        perimeter: "0123456789abcdef",
      };
      return { schema: 1, id: date, date, results: [interpreted] };
    };
    const r1 = asRun("2026-12-22T08:00:00.000Z", run(gsFacts([repoSettings("github.com/acme/app", { dependabotAlerts: false })])));
    const r2Fixed = asRun("2026-12-23T08:00:00.000Z", run(gsFacts([repoSettings("github.com/acme/app", { dependabotAlerts: true })])));
    const d1 = diffRuns(r1, r2Fixed);
    expect(d1.resolved.map((f) => f.rule)).toEqual(["GH-DEPENDABOT-OFF"]);
    expect(d1.notRechecked).toEqual([]);

    const r2Unreadable = asRun(
      "2026-12-23T08:00:00.000Z",
      run(gsFacts([repoSettings("github.com/acme/app", { dependabotAlerts: null, unreadable: ["dependabotAlerts"] })], { complete: false })),
    );
    const d2 = diffRuns(r1, r2Unreadable);
    expect(d2.resolved).toEqual([]);
    expect(d2.notRechecked.map((f) => f.rule)).toEqual(["GH-DEPENDABOT-OFF"]);

    const rAuto1 = asRun(
      "2026-12-22T08:00:00.000Z",
      run(gsFacts([repoSettings("github.com/acme/app", { dependabotAlerts: true, automatedSecurityFixes: false })])),
    );
    const oldRepo = repoSettings("github.com/acme/app", { dependabotAlerts: true }) as Record<string, unknown>;
    delete oldRepo.automatedSecurityFixes;
    const rAutoOld = asRun("2026-12-23T08:00:00.000Z", run(gsFacts([oldRepo])));
    const d3 = diffRuns(rAuto1, rAutoOld);
    expect(d3.resolved).toEqual([]);
    expect(d3.notRechecked.map((f) => f.rule)).toEqual(["GH-DEPENDABOT-AUTO-OFF"]);
  });
});

describe("K019 through niwa CLI", () => {
  test("catalog lists K019 as machine scope, niwa list includes it, and config params are validated", () => {
    const catalog = loadCatalog();
    expect(findKata(catalog, "K019")?.scopes).toEqual(["machine"]);
    expect(cli(["list"]).out).toContain("K019");
    expect(() => parseConfig({ kata: { K019: { maxAgeHours: -1 } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K019: { recentPushDays: -5 } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K019: { oldDeployKeyDays: -1 } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K019: { unknown: true } } }, catalog)).toThrow(ConfigError);
  });

  test("niwa check K019 --json works end to end", () => {
    const home = tempDir();
    const factsFile = join(home, "facts.json");
    const fresh = facts([], {}, {
      generatedAt: new Date().toISOString(),
      githubSettings: {
        checkedAt: new Date().toISOString(),
        owner: "acme",
        complete: true,
        repos: [repoSettings("github.com/acme/app", { dependabotAlerts: false })],
      },
    });
    writeFileSync(factsFile, JSON.stringify(fresh));
    const cfg = join(tree(tempDir(), { "niwa.json": JSON.stringify({ kata: { K019: { factsFile } } }) }), "niwa.json");
    const res = cli(["check", "K019", "--config", cfg, "--json"], home, {}, home);
    expect(res.code).toBe(1);
    const parsed = JSON.parse(res.out) as { kata: string; status: string; findings: Finding[] }[];
    const r = parsed.find((x) => x.kata === "K019")!;
    expect(r.status).toBe("findings");
    expect(r.findings.map((f) => f.rule)).toEqual(["GH-DEPENDABOT-OFF"]);
  });

  test("runCheck executes kata/K019-github-settings/check.ts cleanly", async () => {
    const kata = findKata(loadCatalog(), "K019")!;
    const nowIso = new Date().toISOString();
    const home = homeWith(gsFacts([repoSettings("github.com/acme/app")], { checkedAt: nowIso }, { generatedAt: nowIso }));
    const result = await runCheck(kata, home, { ...DEFAULTS, factsFile: factsPath(home) }, { scope: "machine", identity: { id: "machine:dev", label: "machine:dev" } });
    expect(result.status).toBe("ok");
    expect(result.kata).toBe("K019");
  });
});

test("an accepted group has a fingerprint: it moves with what is in the group, not with the days", () => {
  const print = (rule: string, over: Record<string, unknown>, now = NOW) => {
    const res = run(gsFacts([repoSettings("github.com/acme/a", over)]), {}, now) as Partial_;
    const f = res.findings.find((x) => x.rule === rule)!;
    return `${f.id} ${f.fingerprint}`;
  };
  const people = (...logins: string[]) => ({ collaborators: logins.map((login) => ({ login, role: "write", outside: true })) });
  expect(print("GH-OUTSIDE-COLLAB", people("bob", "eve"))).toBe(print("GH-OUTSIDE-COLLAB", people("eve", "bob")));
  expect(print("GH-OUTSIDE-COLLAB", people("bob"))).not.toBe(print("GH-OUTSIDE-COLLAB", people("bob", "eve")));
  const key = (title: string) => ({ deployKeys: [{ title, readOnly: false, createdAt: daysAgo(400.95, NOW) }] });
  expect(print("GH-DEPLOY-KEY-WRITE", key("ci"))).toBe(print("GH-DEPLOY-KEY-WRITE", key("ci"), NOW + 3 * 3_600_000));
  expect(print("GH-DEPLOY-KEY-WRITE", key("ci"))).not.toBe(print("GH-DEPLOY-KEY-WRITE", key("other")));
});

import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { collectGithubSettings, webhookHost } from "../src/github-settings";
import { type GithubGet, ghApi } from "../src/sources";
import { cli, npmLock, packument, tempDir, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());

const LOCK = npmLock({ lodash: "4.17.15" });
const SHA = "a".repeat(40);
const BLOB = "b".repeat(40);

const healthy = (github?: GithubGet) => {
  const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["4.17.15"])), github);
  stop = w.stop;
  return w.outside;
};

const httpError = (status: number, detail = "Not Found") =>
  Object.assign(new Error(`GitHub API: HTTP ${status}`), { status, detail });

const api = (table: Record<string, unknown>, asked: string[] = []): GithubGet => async (endpoint) => {
  asked.push(endpoint);
  if (!Object.hasOwn(table, endpoint)) throw httpError(404, "Not Found");
  const value = table[endpoint];
  if (value instanceof Error) throw value;
  return typeof value === "function" ? (value as () => unknown)() : value;
};

const repoEntry = (name: string, more: Record<string, unknown> = {}) => ({
  full_name: `acme/${name}`,
  visibility: "public",
  private: false,
  archived: false,
  fork: false,
  pushed_at: "2026-12-20T10:00:00Z",
  default_branch: "main",
  ...more,
});

const repoDetail = (name: string, more: Record<string, unknown> = {}) => ({
  ...repoEntry(name),
  security_and_analysis: {
    secret_scanning: { status: "enabled" },
    secret_scanning_push_protection: { status: "disabled" },
  },
  ...more,
});

const lockfileRoutes = (name: string, branch = "main") => ({
  [`repos/acme/${name}/commits?sha=${encodeURIComponent(branch)}&per_page=1`]: [{ sha: SHA }],
  [`repos/acme/${name}/git/trees/${SHA}?recursive=1`]: {
    truncated: false,
    tree: [{ type: "blob", mode: "100644", path: "package-lock.json", sha: BLOB, size: Buffer.byteLength(LOCK) }],
  },
  [`repos/acme/${name}/git/blobs/${BLOB}`]: {
    encoding: "base64",
    content: Buffer.from(LOCK).toString("base64"),
  },
});

const fullOrgTable = (name = "app", detailOver: Record<string, unknown> = {}, branch = "main"): Record<string, unknown> => {
  const enc = encodeURIComponent(branch);
  return {
    "users/acme": { type: "Organization" },
    "orgs/acme/repos?type=all&per_page=100&page=1": [repoEntry(name, { default_branch: branch })],
    ...lockfileRoutes(name, branch),
    [`repos/acme/${name}`]: repoDetail(name, { default_branch: branch, ...detailOver }),
    [`repos/acme/${name}/branches/${enc}/protection`]: {
      required_pull_request_reviews: { required_approving_review_count: 1 },
      required_status_checks: { contexts: ["ci/test"], checks: [{ context: "ci/lint" }, { context: "ci/test" }] },
      allow_force_pushes: { enabled: true },
      allow_deletions: { enabled: false },
      enforce_admins: { enabled: true },
    },
    [`repos/acme/${name}/rules/branches/${enc}?per_page=100&page=1`]: [
      { type: "non_fast_forward" },
      { type: "required_status_checks", parameters: { required_status_checks: [{ context: "ci/build" }] } },
    ],
    [`repos/acme/${name}/actions/permissions`]: { enabled: true, allowed_actions: "all", sha_pinning_required: false },
    [`repos/acme/${name}/actions/permissions/workflow`]: { default_workflow_permissions: "write", can_approve_pull_request_reviews: true },
    [`repos/acme/${name}/vulnerability-alerts`]: null,
    [`repos/acme/${name}/automated-security-fixes`]: { enabled: true, paused: false },
    [`repos/acme/${name}/private-vulnerability-reporting`]: { enabled: true },
    [`repos/acme/${name}/keys?per_page=100&page=1`]: [
      { title: "deploy-ci", read_only: false, created_at: "2024-01-01T00:00:00Z", key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAASECRETKEY" },
    ],
    [`repos/acme/${name}/hooks?per_page=100&page=1`]: [
      { active: true, config: { url: "https://user:pass@hooks.example.com:8443/webhook/path?token=HOOKSECRET", insecure_ssl: "1", secret: "RAWSECRET" } },
    ],
    [`repos/acme/${name}/collaborators?affiliation=all&per_page=100&page=1`]: [
      { login: "alice", role_name: "admin", email: "alice@corp.test" },
      { login: "bob", role_name: "write", email: "bob@external.test" },
    ],
    [`repos/acme/${name}/collaborators?affiliation=outside&per_page=100&page=1`]: [
      { login: "bob", role_name: "write", email: "bob@external.test" },
    ],
  };
};

describe("ido --settings", () => {
  test("without --settings: no settings endpoint is called and githubSettings is omitted", async () => {
    const asked: string[] = [];
    const { code, facts } = await cli(["collect", "--github", "acme"], healthy(api(fullOrgTable(), asked)));
    expect(code).toBe(0);
    expect(facts!.githubSettings).toBeUndefined();
    expect(asked.some((e) => /\/protection|\/rules\/|\/actions\/|\/hooks|\/keys|\/collaborators|\/vulnerability-alerts|\/automated-security-fixes/.test(e))).toBe(false);
  });

  test("--settings without --github exits 2", async () => {
    const res = await cli(["collect", "--settings"], healthy());
    expect(res.code).toBe(2);
    expect(res.err).toContain("--settings requires --github");
  });

  test("full reading merges classic protection + rulesets and strips all secrets/keys/emails/paths", async () => {
    const { code, facts, out } = await cli(["collect", "--github", "acme", "--settings"], healthy(api(fullOrgTable("app", {}, "release/v1"))));
    expect(code).toBe(0);
    expect(out).toContain("github settings (acme): 1 repo (complete)");
    const gs = facts!.githubSettings!;
    expect(gs.complete).toBe(true);
    expect(gs.owner).toBe("acme");
    expect(gs.repos).toHaveLength(1);
    expect(gs.repos[0]).toEqual({
      identity: "github.com/acme/app",
      visibility: "public",
      archived: false,
      fork: false,
      pushedAt: "2026-12-20T10:00:00Z",
      defaultBranch: "release/v1",
      unreadable: [],
      notOffered: [],
      protection: {
        pullRequestRequired: true,
        statusChecks: ["ci/build", "ci/lint", "ci/test"],
        // classic allowed force push, ruleset added non_fast_forward => blocked
        forcePushAllowed: false,
        deletionAllowed: false,
        adminsBound: true,
      },
      actions: {
        enabled: true,
        allowed: "all",
        tokenDefault: "write",
        canApprovePullRequests: true,
        shaPinningRequired: false,
      },
      secretScanning: true,
      pushProtection: false,
      dependabotAlerts: true,
      automatedSecurityFixes: true,
      privateVulnerabilityReporting: true,
      deployKeys: [{ title: "deploy-ci", readOnly: false, createdAt: "2024-01-01T00:00:00Z" }],
      webhooks: [{ host: "hooks.example.com", insecureSsl: true, active: true }],
      collaborators: [
        { login: "alice", role: "admin", outside: false },
        { login: "bob", role: "write", outside: true },
      ],
    });

    const serialized = JSON.stringify(facts);
    for (const leaked of ["SECRETKEY", "ssh-ed25519", "HOOKSECRET", "RAWSECRET", "/webhook/path", "user:pass", "alice@corp.test", "bob@external.test"]) {
      expect(serialized).not.toContain(leaked);
    }
  });

  test("protection: classic only, rulesets only, neither (404 Branch not protected), and plan limit 403", async () => {
    const classicOnly = fullOrgTable();
    classicOnly["repos/acme/app/rules/branches/main?per_page=100&page=1"] = [];
    const r1 = await collectGithubSettings(["acme"], api(classicOnly));
    expect(r1.facts.complete).toBe(true);
    expect(r1.facts.repos[0]!.protection).toEqual({
      pullRequestRequired: true,
      statusChecks: ["ci/lint", "ci/test"],
      forcePushAllowed: true,
      deletionAllowed: false,
      adminsBound: true,
    });

    const rulesetOnly = fullOrgTable();
    rulesetOnly["repos/acme/app/branches/main/protection"] = httpError(404, "Branch not protected");
    rulesetOnly["repos/acme/app/rules/branches/main?per_page=100&page=1"] = [{ type: "deletion" }, { type: "pull_request" }];
    const r2 = await collectGithubSettings(["acme"], api(rulesetOnly));
    expect(r2.facts.complete).toBe(true);
    expect(r2.facts.repos[0]!.protection).toEqual({
      pullRequestRequired: true,
      statusChecks: [],
      forcePushAllowed: true,
      deletionAllowed: false,
      adminsBound: false,
    });

    const none = fullOrgTable();
    none["repos/acme/app/branches/main/protection"] = httpError(404, "Branch not protected");
    none["repos/acme/app/rules/branches/main?per_page=100&page=1"] = [];
    const r3 = await collectGithubSettings(["acme"], api(none));
    expect(r3.facts.complete).toBe(true);
    expect(r3.facts.repos[0]!.protection).toBeNull();

    const planLimit = fullOrgTable("priv", { visibility: "private", private: true });
    planLimit["orgs/acme/repos?type=all&per_page=100&page=1"] = [repoEntry("priv", { visibility: "private", private: true })];
    planLimit["repos/acme/priv/branches/main/protection"] = httpError(403, "Upgrade to GitHub Pro or make this repository public to enable this feature.");
    planLimit["repos/acme/priv/rules/branches/main?per_page=100&page=1"] = httpError(403, "Upgrade to GitHub Pro or make this repository public to enable this feature.");
    const r4 = await collectGithubSettings(["acme"], api(planLimit));
    expect(r4.facts.complete).toBe(true);
    expect(r4.facts.repos[0]!.protection).toBeNull();
    expect(r4.facts.repos[0]!.unreadable).toEqual([]);
    expect(r4.facts.repos[0]!.notOffered).toEqual(["protection"]);
    // The real answer for a private repository on a free plan: nothing at all, even to its owner. Without that right, it stays unknown.
    for (const admin of [true, false]) {
      planLimit["repos/acme/priv"] = { ...(planLimit["repos/acme/priv"] as object), security_and_analysis: null, permissions: { admin } };
      const { repos } = (await collectGithubSettings(["acme"], api(planLimit))).facts;
      expect(repos[0]!.notOffered).toEqual(admin ? ["protection", "pushProtection", "secretScanning"] : ["protection"]);
      expect(repos[0]!.unreadable).toEqual(admin ? [] : ["pushProtection", "secretScanning"]);
    }
    // Private repo must not query private-vulnerability-reporting.
    expect(r4.facts.repos[0]!.privateVulnerabilityReporting).toBeNull();
  });

  test("404 semantics: 'not configured' vs 'no right', and missing permissions mark unreadable + incomplete", async () => {
    const t = fullOrgTable();
    t["repos/acme/app/branches/main/protection"] = httpError(404, "Not Found");
    t["repos/acme/app/vulnerability-alerts"] = httpError(404, "Vulnerability alerts are disabled.");
    t["repos/acme/app/hooks?per_page=100&page=1"] = httpError(404, "Not Found");
    t["repos/acme/app/keys?per_page=100&page=1"] = httpError(403, "Resource not accessible by personal access token");
    t["repos/acme/app/actions/permissions/workflow"] = httpError(403, "Forbidden");
    t["repos/acme/app/collaborators?affiliation=all&per_page=100&page=1"] = httpError(403, "Forbidden");
    t["repos/acme/app"] = { ...repoDetail("app"), security_and_analysis: undefined };

    const res = await collectGithubSettings(["acme"], api(t));
    expect(res.facts.complete).toBe(false);
    expect(res.facts.repos[0]!.dependabotAlerts).toBe(false);
    expect(res.facts.repos[0]!.protection).toBeNull();
    expect(res.facts.repos[0]!.unreadable).toEqual([
      "actions",
      "collaborators",
      "deployKeys",
      "protection",
      "pushProtection",
      "secretScanning",
      "webhooks",
    ]);
    expect(res.errors).toHaveLength(1);
    expect(res.errors[0]).toEqual({
      scope: "github-settings",
      message: "unreadable fields (actions, collaborators, deployKeys, protection, pushProtection, secretScanning, webhooks) on 1 repo: missing token permissions",
    });

    // vulnerability-alerts 404 with generic "Not Found" MUST be unreadable, not false.
    const t2 = fullOrgTable();
    t2["repos/acme/app/vulnerability-alerts"] = httpError(404, "Not Found");
    const r2 = await collectGithubSettings(["acme"], api(t2));
    expect(r2.facts.repos[0]!.dependabotAlerts).toBeNull();
    expect(r2.facts.repos[0]!.unreadable).toEqual(["dependabotAlerts"]);
  });

  test("automated-security-fixes: paused counts as false, 404/403 are unreadable, plan 403 is notOffered, bad body errors", async () => {
    const paused = fullOrgTable();
    paused["repos/acme/app/automated-security-fixes"] = { enabled: true, paused: true };
    const rPaused = await collectGithubSettings(["acme"], api(paused));
    expect(rPaused.facts.complete).toBe(true);
    expect(rPaused.facts.repos[0]!.automatedSecurityFixes).toBe(false);

    const disabled = fullOrgTable();
    disabled["repos/acme/app/automated-security-fixes"] = { enabled: false, paused: false };
    const rDisabled = await collectGithubSettings(["acme"], api(disabled));
    expect(rDisabled.facts.complete).toBe(true);
    expect(rDisabled.facts.repos[0]!.automatedSecurityFixes).toBe(false);

    const notFound = fullOrgTable();
    notFound["repos/acme/app/automated-security-fixes"] = httpError(404, "Not Found");
    const r404 = await collectGithubSettings(["acme"], api(notFound));
    expect(r404.facts.complete).toBe(false);
    expect(r404.facts.repos[0]!.automatedSecurityFixes).toBeNull();
    expect(r404.facts.repos[0]!.unreadable).toEqual(["automatedSecurityFixes"]);

    const forbidden = fullOrgTable();
    forbidden["repos/acme/app/automated-security-fixes"] = httpError(403, "Forbidden");
    const r403 = await collectGithubSettings(["acme"], api(forbidden));
    expect(r403.facts.complete).toBe(false);
    expect(r403.facts.repos[0]!.automatedSecurityFixes).toBeNull();
    expect(r403.facts.repos[0]!.unreadable).toEqual(["automatedSecurityFixes"]);

    const plan = fullOrgTable();
    plan["repos/acme/app/automated-security-fixes"] = httpError(403, "Upgrade to GitHub Pro to enable this feature.");
    const rPlan = await collectGithubSettings(["acme"], api(plan));
    expect(rPlan.facts.complete).toBe(true);
    expect(rPlan.facts.repos[0]!.automatedSecurityFixes).toBeNull();
    expect(rPlan.facts.repos[0]!.notOffered).toEqual(["automatedSecurityFixes"]);

    const badBody = fullOrgTable();
    badBody["repos/acme/app/automated-security-fixes"] = { enabled: true };
    const rBad = await collectGithubSettings(["acme"], api(badBody));
    expect(rBad.facts.complete).toBe(false);
    expect(rBad.facts.repos[0]!.automatedSecurityFixes).toBeNull();
    expect(rBad.facts.repos[0]!.unreadable).toEqual(["automatedSecurityFixes"]);
    expect(rBad.errors.some((e) => e.message.includes("unexpected automated-security-fixes response"))).toBe(true);
  });

  test("archived repos and forks are kept with metadata only and never queried for settings", async () => {
    const asked: string[] = [];
    const t: Record<string, unknown> = {
      "users/acme": { type: "Organization" },
      "orgs/acme/repos?type=all&per_page=100&page=1": [
        repoEntry("old", { archived: true }),
        repoEntry("their-fork", { fork: true }),
      ],
    };
    const res = await collectGithubSettings(["acme"], api(t, asked));
    expect(res.facts.complete).toBe(true);
    expect(res.facts.repos.map((r) => [r.identity, r.archived, r.fork])).toEqual([
      ["github.com/acme/old", true, false],
      ["github.com/acme/their-fork", false, true],
    ]);
    expect(asked).toHaveLength(2);
  });

  test("user account detects outside collaborators without affiliation=outside, and disabled Actions skips workflow endpoint", async () => {
    const asked: string[] = [];
    const t: Record<string, unknown> = {
      "users/alice": { type: "User" },
      user: { login: "alice" },
      "user/repos?affiliation=owner&per_page=100&page=1": [{ ...repoEntry("solo"), full_name: "alice/solo" }],
      "repos/alice/solo": { ...repoDetail("solo"), full_name: "alice/solo" },
      "repos/alice/solo/branches/main/protection": httpError(404, "Branch not protected"),
      "repos/alice/solo/rules/branches/main?per_page=100&page=1": [],
      "repos/alice/solo/actions/permissions": { enabled: false, sha_pinning_required: true },
      "repos/alice/solo/vulnerability-alerts": null,
      "repos/alice/solo/automated-security-fixes": { enabled: true, paused: false },
      "repos/alice/solo/private-vulnerability-reporting": { enabled: false },
      "repos/alice/solo/keys?per_page=100&page=1": [],
      "repos/alice/solo/hooks?per_page=100&page=1": [],
      "repos/alice/solo/collaborators?affiliation=all&per_page=100&page=1": [
        { login: "Alice", permissions: { admin: true } },
        { login: "contractor", permissions: { push: true } },
      ],
    };
    const res = await collectGithubSettings(["alice"], api(t, asked));
    expect(res.facts.complete).toBe(true);
    expect(res.facts.repos[0]!.actions).toEqual({
      enabled: false,
      allowed: "all",
      tokenDefault: "read",
      canApprovePullRequests: false,
      shaPinningRequired: true,
    });
    expect(res.facts.repos[0]!.collaborators).toEqual([
      { login: "Alice", role: "admin", outside: false },
      { login: "contractor", role: "write", outside: true },
    ]);
    expect(asked.some((e) => e.includes("affiliation=outside"))).toBe(false);
    expect(asked.some((e) => e.includes("/actions/permissions/workflow"))).toBe(false);
  });

  test("pagination collects multiple pages of keys, hooks, rules, and collaborators", async () => {
    const t = fullOrgTable();
    t["repos/acme/app/keys?per_page=100&page=1"] = Array.from({ length: 100 }, (_, i) => ({ title: `k-${i}`, read_only: true, created_at: "2026-01-01T00:00:00Z" }));
    t["repos/acme/app/keys?per_page=100&page=2"] = [{ title: "k-last", read_only: false, created_at: "2025-01-01T00:00:00Z" }];
    t["repos/acme/app/hooks?per_page=100&page=1"] = Array.from({ length: 100 }, (_, i) => ({ active: true, config: { url: `https://h${i}.example.com/hook`, insecure_ssl: "0" } }));
    t["repos/acme/app/hooks?per_page=100&page=2"] = [{ active: true, config: { url: "https://last.example.com/hook?a=1", insecure_ssl: "1" } }];
    t["repos/acme/app/rules/branches/main?per_page=100&page=1"] = Array.from({ length: 100 }, () => ({ type: "non_fast_forward" }));
    t["repos/acme/app/rules/branches/main?per_page=100&page=2"] = [{ type: "deletion" }];
    t["repos/acme/app/collaborators?affiliation=all&per_page=100&page=1"] = Array.from({ length: 100 }, (_, i) => ({ login: `u${i}`, role_name: "read" }));
    t["repos/acme/app/collaborators?affiliation=all&per_page=100&page=2"] = [{ login: "ext", role_name: "admin" }];
    t["repos/acme/app/collaborators?affiliation=outside&per_page=100&page=1"] = [{ login: "ext", role_name: "admin" }];

    const res = await collectGithubSettings(["acme"], api(t));
    expect(res.facts.complete).toBe(true);
    expect(res.facts.repos[0]!.deployKeys).toHaveLength(101);
    expect(res.facts.repos[0]!.deployKeys![100]).toEqual({ title: "k-last", readOnly: false, createdAt: "2025-01-01T00:00:00Z" });
    expect(res.facts.repos[0]!.webhooks).toHaveLength(101);
    expect(res.facts.repos[0]!.webhooks![100]).toEqual({ host: "last.example.com", insecureSsl: true, active: true });
    expect(res.facts.repos[0]!.protection!.deletionAllowed).toBe(false);
    expect(res.facts.repos[0]!.collaborators).toHaveLength(101);
    expect(res.facts.repos[0]!.collaborators![100]).toEqual({ login: "ext", role: "admin", outside: true });
  });

  test("hostile characters in titles, checks, branch names, and webhook URLs are sanitized", async () => {
    const t = fullOrgTable("app", { default_branch: "main\x1b[31m\u202e" }, "main\x1b[31m\u202e");
    t["orgs/acme/repos?type=all&per_page=100&page=1"] = [repoEntry("app", { default_branch: "main\x1b[31m\u202e" })];
    t[`repos/acme/app/keys?per_page=100&page=1`] = [{ title: "bad\x1b[2J\u202ekey\nname", read_only: true, created_at: "not-a-date" }];
    t[`repos/acme/app/hooks?per_page=100&page=1`] = [{ active: true, config: { url: "not a url /secret?token=abc", insecure_ssl: true } }];
    const res = await collectGithubSettings(["acme"], api(t));
    const r = res.facts.repos[0]!;
    expect(r.defaultBranch).toBe("main");
    expect(r.deployKeys![0]).toEqual({ title: "bad key name", readOnly: true, createdAt: null });
    expect(r.webhooks![0]).toEqual({ host: "", insecureSsl: true, active: true });
    expect(webhookHost("https://user:pw@ci.example.com/a/b?sig=1#frag")).toBe("ci.example.com");
    expect(webhookHost("garbage")).toBe("");
  });

  test("500 error marks githubSettings incomplete and records a real error", async () => {
    const t = fullOrgTable();
    t["repos/acme/app/hooks?per_page=100&page=1"] = httpError(500, "Internal Server Error");
    const res = await collectGithubSettings(["acme"], api(t));
    expect(res.facts.complete).toBe(false);
    expect(res.facts.repos[0]!.unreadable).toEqual(["webhooks"]);
    expect(res.errors.some((e) => e.message.includes("HTTP 500"))).toBe(true);
  });

  test("ghApi accepts HTTP 204 empty stdout and extracts JSON error message into detail", async () => {
    if (process.platform === "win32") return;
    const bin = tempDir();
    writeFileSync(
      join(bin, "gh"),
      `#!/bin/sh
for last; do :; done
case "$last" in
  no-content) exit 0;;
  unprotected) printf '{"message":"Branch not protected"}'; echo 'gh: Branch not protected (HTTP 404)' >&2; exit 1;;
  denied) printf '{"message":"Not Found"}'; echo 'gh: Not Found (HTTP 404)' >&2; exit 1;;
  *) echo 'boom' >&2; exit 1;;
esac
`,
    );
    chmodSync(join(bin, "gh"), 0o755);
    const get = ghApi({ PATH: `${bin}:${process.env.PATH}` }, 1);
    expect(await get("no-content")).toBeNull();
    await expect(get("unprotected")).rejects.toMatchObject({ status: 404, detail: "Branch not protected" });
    await expect(get("denied")).rejects.toMatchObject({ status: 404, detail: "Not Found" });
  });
});

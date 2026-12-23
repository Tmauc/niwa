import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { advise, daily, summarize, type Daily } from "../src/daily";
import type { Env } from "../src/process";
import type { PrReceipt } from "../src/pr";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, fakeGithubToken, writeTeireConfig } from "./config-fixture";

const NIWA = TEST_NIWA;
const SHA = "a".repeat(40), TOKEN = fakeGithubToken();
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** The real niwa on a disposable repository; gh and ido, which need the network, are scripts. */
function setup(options: { ido?: string; prs?: object[]; runs?: object[]; gh?: string; lang?: "en" | "fr" } = {}) {
  const root = mkdtempSync(join(tmpdir(), "teire-daily-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state");
  for (const d of [repo, bin, state, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const script = (name: string, body: string) => { writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, name), 0o755); return join(bin, name); };
  writeFileSync(join(root, "prs.json"), JSON.stringify(options.prs ?? [])); writeFileSync(join(root, "runs.json"), JSON.stringify({ check_runs: options.runs ?? [] }));
  script("gh", options.gh ?? `echo "$@" >> ${root}/gh.log\ncase "$*" in search*) cat ${root}/prs.json;; *check-runs*) cat ${root}/runs.json;; */commits/*/status*) echo '{"state":"pending","total_count":0,"statuses":[]}';; */pulls/*/commits*) echo '[{"author":{"login":"dependabot[bot]"},"committer":{"login":"web-flow"}}]';; *pulls*) echo '{"state":"open","draft":false,"user":{"login":"dependabot[bot]","type":"Bot"},"head":{"sha":"${SHA}"},"commits":1}';; *) exit 1;; esac`);
  const ido = script("ido", options.ido ?? "exit 0");
  const env: Env = { PATH: `${bin}:${process.env.PATH}`, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"),
    TEIRE_CONFIG: writeTeireConfig(root, { ido, lang: options.lang ?? "fr" }), GH_TOKEN: TOKEN };
  // Machine kata off: this test is about the chain, not about the machine it runs on.
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");
  const tested: number[] = [];
  const checkPr = (verdict: PrReceipt["verdict"], head = SHA) => async (p: { repo?: string; pr: number }) => { tested.push(p.pr); return { version: 1, repo: p.repo!, pr: p.pr, head, checkedAt: "", verdict, steps: [] } as PrReceipt; };
  const run = (github = true, verdict: PrReceipt["verdict"] = "pass", maxPrs = 10, head?: string) => daily({ github, maxPrs, prBudgetMs: 60_000 }, env, checkPr(verdict, head));
  return { root, repo, state, env, run, tested, ido };
}
const pr = (number: number, title = "Bump x") => ({ number, title, url: "https://evil.example/", repository: { name: "demo" } });

test.skipIf(!HAS_NIWA)("the first run is a starting point, the second one says nothing is new", async () => {
  const s = setup();
  const first = await s.run();
  expect(first.missing).toEqual([]); expect(first.baseline).toBe(true); expect(first.summary).toContain("Premier passage");
  expect(first.lots).toHaveLength(1); expect(first.lots[0]).toMatchObject({ repo: "demo", kata: "K001" });
  expect(readFileSync(first.lots[0]!.keys, "utf8")).toContain(`github.com/${TEST_OWNER}/demo|K001|BUN-AGE|`);
  expect(readFileSync(first.report!, "utf8")).toStartWith("<!DOCTYPE html>");
  const second = await s.run();
  expect(second).toMatchObject({ baseline: false, new: 0, resolved: 0 }); expect(second.summary).toStartWith("Rien de neuf");
}, 60_000);

test.skipIf(!HAS_NIWA)("ido, gh or a kata that fails is named first, and the rest is still read", async () => {
  const s = setup({ ido: `echo "OSV unreachable with ${TOKEN}" >&2; exit 3`, gh: "echo 'HTTP 403' >&2; exit 1" });
  const d = await s.run();
  expect(d.missing).toHaveLength(2);
  expect(d.missing[0]).toContain("OSV unreachable"); expect(d.missing[1]).toContain("HTTP 403");
  expect(d.summary).toStartWith("**RELEVÉ INCOMPLET"); expect(d.lots).toHaveLength(1);
  expect(JSON.stringify(d)).not.toContain(TOKEN);
  expect(readFileSync(join(s.state, "teire/daily/last.json"), "utf8")).not.toContain(TOKEN);
}, 60_000);

test.skipIf(!HAS_NIWA)("a crash of niwa is an error, never yesterday's report", async () => {
  const s = setup(); await s.run(false);
  writeFileSync(join(s.root, "bin/niwa"), `#!/bin/sh\nif [ "$1" = check ]; then echo 'SyntaxError' >&2; exit 1; fi\nexec ${NIWA} "$@"\n`); chmodSync(join(s.root, "bin/niwa"), 0o755);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: join(s.root, "bin/niwa"), ido: s.ido, lang: "fr" });
  expect(s.run(false)).rejects.toThrow("SyntaxError");
}, 60_000);

test.skipIf(!HAS_NIWA)("a finding about a repository names it, even when the machine kata found it", async () => {
  const s = setup();
  const finding = { kata: "K013", identity: "machine:x", label: "machine:x", rule: "DEP-VULN", severity: "critical", message: "update", key: "k" };
  const savedId = "2026-12-23T00-00-00-000Z";
  const report = { from: {}, to: { id: savedId, date: "2026-12-23T00:00:00.000Z" }, incomplete: false, new: [{ ...finding, path: `github.com/${TEST_OWNER}/web/pnpm-lock.yaml` }, { ...finding, path: ".gemini/config.json" }], resolved: [], persisting: [], notRechecked: [], errors: [] };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  writeFileSync(join(s.root, "bin/niwa"), `#!/bin/sh\ncase "$*" in check*) echo '[]'; echo 'niwa: run saved: /tmp/${savedId}.json' >&2;; *json*) cat ${s.root}/report.json;; *html*) echo '<!DOCTYPE html><html></html>';; esac\n`); chmodSync(join(s.root, "bin/niwa"), 0o755);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: join(s.root, "bin/niwa"), ido: s.ido, lang: "fr" });
  expect((await s.run(false)).urgent.map(u => u.target)).toEqual([`github.com/${TEST_OWNER}/web/pnpm-lock.yaml`, "machine:x"]);
}, 60_000);

test.skipIf(!HAS_NIWA)("without --github, ido only fetches the editor lists, without the token, and gh is not called", async () => {
  const s = setup({ ido: 'echo "$@ token=$GH_TOKEN" > "$XDG_STATE_HOME/ido.log"' });
  expect((await s.run(false)).missing).toEqual([]);
  expect(readFileSync(join(s.state, "ido.log"), "utf8")).toBe("collect --editors token=\n");
  expect(existsSync(join(s.root, "gh.log"))).toBe(false);
}, 60_000);

test.skipIf(!HAS_NIWA)("a PR is tested once per commit; the link is rebuilt, never copied", async () => {
  const s = setup({ prs: [pr(1)], runs: [{ status: "completed", conclusion: "success" }] });
  const a = await s.run(), b = await s.run();
  expect(s.tested).toEqual([1]);
  for (const d of [a, b]) expect(d.pullRequests).toMatchObject([{ number: 1, advice: "merge", url: `https://github.com/${TEST_OWNER}/demo/pull/1` }]);
  expect(a.summary).toContain(`[demo#1](https://github.com/${TEST_OWNER}/demo/pull/1)`);
}, 60_000);

test.skipIf(!HAS_NIWA)("the drafts teire opened are named, with a rebuilt link", async () => {
  const d = await setup({ prs: [pr(1), pr(7, "fix(deps): next and 2 more (security)")] }).run();
  expect(d.proposals).toEqual([{ repo: "demo", number: 7, url: `https://github.com/${TEST_OWNER}/demo/pull/7` }]);
  expect(d.summary).toContain(`à relire** (brouillons ouverts par teire ; les fusionner règle une partie des constats) : [demo#7](https://github.com/${TEST_OWNER}/demo/pull/7)`);
}, 60_000);

test.skipIf(!HAS_NIWA)("over the limit, blocked, or moved during the test: never called ready, tried again next time", async () => {
  const over = setup({ prs: [pr(1), pr(2)] });
  const d = await over.run(true, "pass", 1);
  expect(d.pullRequests.map(p => p.number)).toEqual([1]); expect(d.missing).toEqual([]); expect(d.waiting).toBe(1); expect(d.summary).toContain("1 PR reste à tester"); expect(d.summary).not.toContain("INCOMPLET");
  const blocked = setup({ prs: [pr(1)] });
  expect((await blocked.run(true, "blocked")).pullRequests[0]!.advice).toBe("check by hand");
  await blocked.run(true, "blocked"); expect(blocked.tested).toEqual([1, 1]);
  const moved = setup({ prs: [pr(1)] });
  expect((await moved.run(true, "pass", 10, "b".repeat(40))).pullRequests).toEqual([]);
}, 60_000);

test("advice: a failure anywhere wins, and nothing is ready without a proof", () => {
  expect(advise("pass", "red")).toBe("failing"); expect(advise("fail", "green")).toBe("check by hand"); expect(advise("fail", "none")).toBe("failing");
  expect(advise("pass", "pending")).toBe("wait"); expect(advise("pass", "none")).toBe("merge");
  expect(advise("no-check", "none")).toBe("check by hand"); expect(advise("no-check", "green")).toBe("merge");
});

test.skipIf(!HAS_NIWA)("two runs at once are refused, a crashed one does not block for ever", async () => {
  const s = setup(), lock = join(s.state, "teire/daily/lock");
  mkdirSync(join(s.state, "teire/daily"), { recursive: true }); writeFileSync(lock, "");
  expect(s.run(false)).rejects.toThrow("in progress");
  spawnSync("touch", ["-d", "4 hours ago", lock]);
  expect((await s.run(false)).missing).toEqual([]); expect(existsSync(lock)).toBe(false);
}, 60_000);

test("quoted text cannot format the summary (en and fr)", () => {
  const d: Omit<Daily, "summary"> = { date: "", missing: [], baseline: false, open: { critical: 1 }, new: 1, resolved: 0, lots: [], pullRequests: [], waiting: 0, report: null,
    urgent: [{ target: "x", kata: "K013", rule: "R", severity: "critical", message: "a`\n# Titre [clic](https://evil.example) @everyone", key: "k" }] };
  expect(summarize(d, "fr").split("\n").at(-1)).toBe("- **critique** · `x` : `a' # Titre [clic](https://evil.example) @everyone`");
  expect(summarize(d, "en").split("\n").at(-1)).toBe("- **critical** · `x`: `a' # Titre [clic](https://evil.example) @everyone`");
  expect(summarize(d)).toBe(summarize(d, "en"));
});

test("summarize renders complete English and French summaries with all sections", () => {
  const prItem = (number: number, local: Daily["pullRequests"][number]["local"], github: Daily["pullRequests"][number]["github"], advice: Daily["pullRequests"][number]["advice"]) => ({
    repo: "demo", number, title: "Bump", url: `https://github.com/${TEST_OWNER}/demo/pull/${number}`, head: SHA, local, github, advice,
  });
  const d: Omit<Daily, "summary"> = {
    date: "", missing: ["missing-a"], baseline: false, open: { critical: 2, high: 1 }, new: 2, resolved: 1,
    urgent: [{ target: "demo", kata: "K013", rule: "DEP-VULN", severity: "critical", message: "boom", key: "k1" }],
    lots: [{ repo: "demo", kata: "K001", findings: 2, keys: "/tmp/keys" }],
    pullRequests: [
      prItem(1, "pass", "green", "merge"),
      prItem(2, "pass", "unreadable", "check by hand"),
      prItem(3, "fail", "green", "check by hand"),
      prItem(4, "fail", "red", "failing"),
    ],
    waiting: 2, report: "/tmp/report.html",
  };
  const en = summarize(d, "en"), fr = summarize(d, "fr");
  for (const s of ["**INCOMPLETE RUN:**", "2 new, 1 resolved", "**New and severe**", "**PRs ready to merge**", "**PRs passing locally, check on GitHub**", "**PRs green on GitHub but failing locally**", "**Failing PRs**", "2 PRs remain to test", "**Fixable without an agent**", "Full report:"]) {
    expect(en).toContain(s);
  }
  for (const s of ["**RELEVÉ INCOMPLET :**", "2 nouveaux, 1 réglé", "**Nouveaux et graves**", "**PR prêtes à fusionner**", "**PR qui passent ici, à vérifier sur GitHub**", "**PR vertes sur GitHub mais en échec ici**", "**PR en échec**", "2 PR restent à tester", "**Corrigeable sans IA**", "Rapport complet :"]) {
    expect(fr).toContain(s);
  }
});

test("the same flaw in several places is said once, critical first, then the widest", () => {
  const f = (target: string, message: string, severity = "critical") => ({ target, kata: "K013", rule: "DEP-VULN", severity, message, key: target + message });
  const d: Omit<Daily, "summary"> = { date: "", missing: [], baseline: true, open: { critical: 4, high: 3 }, new: 7, resolved: 0, lots: [], pullRequests: [], waiting: 0, report: null,
    urgent: [f("a", "one"), f("b", "two"), f("c", "two"), f("d", "two"), f("e", "three", "high"), f("f", "three", "high"), f("g", "three", "high")] };
  expect(summarize(d, "fr").split("\n").filter(l => l.startsWith("- "))).toEqual(["- **critique** · `b` et 2 autres endroits : `two`", "- **critique** · `a` : `one`", "- **élevé** · `e` et 2 autres endroits : `three`"]);
  expect(summarize(d, "en").split("\n").filter(l => l.startsWith("- "))).toEqual(["- **critical** · `b` and 2 other places: `two`", "- **critical** · `a`: `one`", "- **high** · `e` and 2 other places: `three`"]);
});

test.skipIf(!HAS_NIWA)("a token that may not read the checks is said once; the PR is tested, never called ready", async () => {
  const s = setup({ prs: [pr(1), pr(2)] });
  const gh = readFileSync(join(s.root, "bin/gh"), "utf8");
  writeFileSync(join(s.root, "bin/gh"), gh.replace('case "$*" in', 'case "$*" in *check-runs*|*/status*) echo "gh: Resource not accessible by personal access token (HTTP 403)" >&2; exit 1;;'));
  const d = await s.run();
  expect(d.missing).toEqual([]); expect(s.tested).toEqual([1, 2]);
  expect(d.pullRequests.map(p => [p.local, p.github, p.advice])).toEqual([["pass", "unreadable", "check by hand"], ["pass", "unreadable", "check by hand"]]);
  expect(d.summary).not.toContain("prêtes"); expect(d.summary.match(/Commit statuses/g)).toHaveLength(1);
}, 60_000);

test.skipIf(!HAS_NIWA)("without the right to read check runs, Actions, statuses and GitHub's own summary decide, never a guess", async () => {
  const cases: [string, string, string, string, string][] = [
    ["clean", "success", "success", "green", "merge"], ["clean", "failure", "success", "red", "failing"], ["unstable", "success", "success", "unreadable", "check by hand"],
    ["blocked", "success", "success", "unreadable", "check by hand"], ["clean", "success", "failure", "red", "failing"],
  ];
  for (const [mergeable, run, status, github, advice] of cases) {
    const s = setup({ prs: [pr(1)] });
    const gh = readFileSync(join(s.root, "bin/gh"), "utf8");
    writeFileSync(join(s.root, "bin/gh"), gh.replace('case "$*" in', `case "$*" in
      *check-runs*) echo "gh: Resource not accessible by personal access token (HTTP 403)" >&2; exit 1;;
      *actions/runs*) echo '{"total_count":1,"workflow_runs":[{"status":"completed","conclusion":"${run}"}]}'; exit 0;;
      */status*) echo '{"state":"${status}","total_count":1}'; exit 0;;`).replace('"commits":1', `"commits":1,"mergeable_state":"${mergeable}"`).replace(`{"head":{"sha":"${SHA}"}`, `{"mergeable_state":"${mergeable}","head":{"sha":"${SHA}"}`));
    const d = await s.run();
    expect([mergeable, run, status, d.pullRequests[0]?.github, d.pullRequests[0]?.advice]).toEqual([mergeable, run, status, github, advice]);
  }
}, 60_000);

test.skipIf(!HAS_NIWA)("green on GitHub and failing here is said as it is, neither ready nor simply failing", async () => {
  const s = setup({ prs: [pr(1)], runs: [{ status: "completed", conclusion: "success" }] });
  const d = await s.run(true, "fail");
  expect(d.summary).toContain("vertes sur GitHub mais en échec ici"); expect(d.summary).not.toContain("prêtes"); expect(d.summary).not.toContain("**PR en échec**");
}, 60_000);

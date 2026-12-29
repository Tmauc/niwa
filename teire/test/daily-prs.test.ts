import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { daily } from "../src/daily";
import { nullDevice, type Env } from "../src/process";
import type { PrReceipt } from "../src/pr";
import { HAS_NIWA, TEST_OWNER, writeFakeTool, writeTeireConfig } from "./config-fixture";

const SHA = "a".repeat(40);
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup(routes: {
  pull?: object;
  commits?: object[];
  checkRunsPage1?: object;
  checkRunsPage2?: object;
  status?: object;
}) {
  const root = mkdtempSync(join(tmpdir(), "teire-atk02-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state");
  for (const d of [repo, bin, state, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const pull = routes.pull ?? { state: "open", draft: false, user: { login: "dependabot[bot]", type: "Bot" }, head: { sha: SHA }, commits: (routes.commits ?? [{}]).length };
  const commits = routes.commits ?? [{ author: { login: "dependabot[bot]" }, committer: { login: "web-flow" } }];
  const page1 = routes.checkRunsPage1 ?? { total_count: 1, check_runs: [{ status: "completed", conclusion: "success" }] };
  const page2 = routes.checkRunsPage2 ?? { total_count: 0, check_runs: [] };
  const status = routes.status ?? { state: "pending", total_count: 0, statuses: [] };
  writeFileSync(join(root, "prs.json"), JSON.stringify([{ number: 1, title: "Bump x", url: `https://github.com/${TEST_OWNER}/demo/pull/1`, repository: { name: "demo" } }]));
  writeFileSync(join(root, "pull.json"), JSON.stringify(pull));
  writeFileSync(join(root, "commits.json"), JSON.stringify(commits));
  writeFileSync(join(root, "runs1.json"), JSON.stringify(page1));
  writeFileSync(join(root, "runs2.json"), JSON.stringify(page2));
  writeFileSync(join(root, "status.json"), JSON.stringify(status));
  writeFakeTool(bin, "gh", `
import { readFileSync } from "node:fs";
const root = ${JSON.stringify(root)};
const joined = process.argv.slice(2).join(" ");
const send = (name: string) => process.stdout.write(readFileSync(root + "/" + name, "utf8"));
if (joined.startsWith("search")) send("prs.json");
else if (joined.includes("check-runs") && joined.includes("page=2")) send("runs2.json");
else if (joined.includes("check-runs")) send("runs1.json");
else if (/\\/commits\\/.*\\/status/.test(joined)) send("status.json");
else if (/\\/pulls\\/.*\\/commits/.test(joined)) send("commits.json");
else if (joined.includes("/pulls/")) send("pull.json");
else process.exit(1);
`);
  const ido = writeFakeTool(bin, "ido", "process.exit(0);\n");
  const env: Env = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root, { ido, lang: "fr" }) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013", "K014", "K015", "K016", "K017", "K018", "K019"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", `core.hooksPath=${nullDevice()}`, "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");
  const checkPr = (verdict: PrReceipt["verdict"]) => async (p: { repo?: string; pr: number }) => ({ version: 1, repo: p.repo!, pr: p.pr, head: SHA, checkedAt: "", verdict, steps: [] } as PrReceipt);
  return { run: (verdict: PrReceipt["verdict"] = "pass") => daily({ github: true, maxPrs: 10, prBudgetMs: 60_000 }, env, checkPr(verdict)) };
}

test.skipIf(!HAS_NIWA)("check-runs over 100 with a failure on page 2 must be failing, not merge", async () => {
  const green100 = Array.from({ length: 100 }, () => ({ status: "completed", conclusion: "success" }));
  const s = setup({
    checkRunsPage1: { total_count: 101, check_runs: green100 },
    checkRunsPage2: { total_count: 101, check_runs: [{ status: "completed", conclusion: "failure" }] },
  });
  const d = await s.run("pass");
  expect(d.pullRequests[0]).toMatchObject({ github: "red", advice: "failing" });
}, 60_000);

test.skipIf(!HAS_NIWA)("failing legacy commit status must override green check-runs", async () => {
  const s = setup({ status: { state: "failure", total_count: 1, statuses: [{ state: "failure", context: "vercel" }] } });
  const d = await s.run("pass");
  expect(d.pullRequests[0]).toMatchObject({ github: "red", advice: "failing" });
}, 60_000);

test.skipIf(!HAS_NIWA)("skipped-only check-runs with no local check must not be called ready to merge", async () => {
  const s = setup({ checkRunsPage1: { total_count: 2, check_runs: [{ status: "completed", conclusion: "skipped" }, { status: "completed", conclusion: "neutral" }] } });
  const d = await s.run("no-check");
  expect(d.pullRequests[0]).toMatchObject({ github: "none", advice: "check by hand" });
}, 60_000);

test.skipIf(!HAS_NIWA)("a pass here with no check at all on GitHub is said, and never ready to merge", async () => {
  const s = setup({ checkRunsPage1: { total_count: 0, check_runs: [] } });
  const d = await s.run("pass");
  expect(d.pullRequests[0]).toMatchObject({ local: "pass", github: "none", advice: "check by hand" });
  expect(d.summary).not.toMatch(/ready to merge|prêtes à fusionner/);
  expect(d.summary).toMatch(/no check on GitHub|sans aucun contrôle sur GitHub/);
}, 60_000);

test.skipIf(!HAS_NIWA)("a closed PR or a PR with a non-Dependabot commit must never be called ready to merge", async () => {
  const closed = setup({ pull: { state: "closed", draft: false, user: { login: "dependabot[bot]", type: "Bot" }, head: { sha: SHA }, commits: 1 } });
  expect((await closed.run("pass")).pullRequests).toEqual([]);

  const draft = setup({ pull: { state: "open", draft: true, user: { login: "dependabot[bot]", type: "Bot" }, head: { sha: SHA }, commits: 1 } });
  expect((await draft.run("pass")).pullRequests).toEqual([]);

  const spoofedAuthor = setup({ pull: { state: "open", draft: false, user: { login: "evil", type: "User" }, head: { sha: SHA }, commits: 1 } });
  expect((await spoofedAuthor.run("pass")).pullRequests).toEqual([]);

  const injectedCommit = setup({
    commits: [
      { author: { login: "dependabot[bot]" }, committer: { login: "web-flow" } },
      { author: { login: "mallory" }, committer: { login: "mallory" } },
    ],
  });
  const d = await injectedCommit.run("pass");
  expect(d.pullRequests).toMatchObject([{ advice: "check by hand", local: "no-check" }]);
  expect(d.missing).toEqual([]); expect(d.summary).not.toContain("prêtes");
}, 60_000);

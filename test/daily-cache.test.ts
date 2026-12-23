import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { daily } from "../src/daily";
import { nullDevice, type Env } from "../src/process";
import type { PrReceipt } from "../src/pr";
import { HAS_NIWA, TEST_OWNER, writeFakeTool, writeTeireConfig } from "./config-fixture";

const SHA = "a".repeat(40);
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test.skipIf(!HAS_NIWA)("stale or invalid prs.json cache entries are retested instead of trusted", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-atk10-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state"), dailyDir = join(state, "teire/daily");
  for (const d of [repo, bin, dailyDir, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  writeFileSync(join(root, "prs.json"), JSON.stringify([{ number: 1, title: "Bump", url: `https://github.com/${TEST_OWNER}/demo/pull/1`, repository: { name: "demo" } }]));
  writeFakeTool(bin, "gh", `
import { readFileSync } from "node:fs";
const joined = process.argv.slice(2).join(" ");
if (joined.startsWith("search")) process.stdout.write(readFileSync(${JSON.stringify(join(root, "prs.json"))}, "utf8"));
else if (joined.includes("check-runs")) process.stdout.write('{"total_count":1,"check_runs":[{"status":"completed","conclusion":"success"}]}');
else if (/\\/commits\\/.*\\/status/.test(joined)) process.stdout.write('{"state":"pending","total_count":0,"statuses":[]}');
else if (/\\/pulls\\/.*\\/commits/.test(joined)) process.stdout.write('[{"author":{"login":"dependabot[bot]"},"committer":{"login":"web-flow"}}]');
else if (joined.includes("pulls")) process.stdout.write(${JSON.stringify(JSON.stringify({ state: "open", draft: false, user: { login: "dependabot[bot]", type: "Bot" }, head: { sha: SHA }, commits: 1 }))});
else process.exit(1);
`);
  const ido = writeFakeTool(bin, "ido", "process.exit(0);\n");
  const env: Env = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root, { ido }) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013", "K014", "K015", "K016", "K017", "K018", "K019"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", `core.hooksPath=${nullDevice()}`, "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");

  let calls = 0;
  const checkPr = async (p: { repo?: string; pr: number }) => { calls++; return { version: 1, repo: p.repo!, pr: p.pr, head: SHA, checkedAt: "", verdict: "pass" as const, steps: [] } as PrReceipt; };

  // 1. Legacy entry without version/timestamp must be retested.
  writeFileSync(join(dailyDir, "prs.json"), JSON.stringify({ "demo#1": { head: SHA, verdict: "pass" } }));
  await daily({ github: true, maxPrs: 10, prBudgetMs: 60_000 }, env, checkPr);
  expect(calls).toBe(1);
  const saved = JSON.parse(readFileSync(join(dailyDir, "prs.json"), "utf8"));
  expect(typeof saved["demo#1"].at).toBe("string");
  expect(saved["demo#1"].version).toBe(1);

  // 2. Entry older than 7 days must be retested.
  writeFileSync(join(dailyDir, "prs.json"), JSON.stringify({ "demo#1": { head: SHA, verdict: "pass", version: 1, at: "2020-01-01T00:00:00.000Z" } }));
  await daily({ github: true, maxPrs: 10, prBudgetMs: 60_000 }, env, checkPr);
  expect(calls).toBe(2);

  // 3. Corrupted verdict must be retested.
  writeFileSync(join(dailyDir, "prs.json"), JSON.stringify({ "demo#1": { head: SHA, verdict: "bogus", version: 1, at: new Date().toISOString() } }));
  await daily({ github: true, maxPrs: 10, prBudgetMs: 60_000 }, env, checkPr);
  expect(calls).toBe(3);

  // 4. Fresh valid entry is reused.
  await daily({ github: true, maxPrs: 10, prBudgetMs: 60_000 }, env, checkPr);
  expect(calls).toBe(3);
}, 60_000);

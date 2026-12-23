import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { daily, summarize, type Daily } from "../src/daily";
import { nullDevice, type Env } from "../src/process";
import type { PrReceipt } from "../src/pr";
import { HAS_NIWA, TEST_OWNER, writeFakeTool, writeTeireConfig } from "./config-fixture";

const SHA = "a".repeat(40);
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test("summarize strips ANSI and bidi controls, bounds long targets and PR lists, and handles unknown severities", () => {
  const longTarget = `github.com/${TEST_OWNER}/` + "a".repeat(500);
  const prs = Array.from({ length: 30 }, (_, i) => ({
    repo: "demo", number: i + 1, title: "Bump", url: `https://github.com/${TEST_OWNER}/demo/pull/${i + 1}`,
    head: SHA, local: "pass" as const, github: "green" as const, advice: "merge" as const,
  }));
  const d: Omit<Daily, "summary"> = {
    date: "", missing: [], baseline: false, open: { critical: 1 }, new: 1, resolved: 0, lots: [],
    pullRequests: prs, waiting: 0, report: null,
    urgent: [
      { target: longTarget, kata: "K013", rule: "R", severity: "critical", message: "\x1b[31mFAKE\x1b[0m\u202eevil", key: "k1" },
      { target: "x", kata: "K013", rule: "R", severity: "unknown-sev", message: "ok", key: "k2" },
    ],
  };
  const s = summarize(d, "fr");
  expect(s).not.toContain("\x1b");
  expect(s).not.toContain("\u202e");
  expect(s).not.toContain("a".repeat(400));
  expect(s).toContain("et 20 autres");
  expect(summarize(d, "en")).toContain("and 20 more");
});

test.skipIf(!HAS_NIWA)("dependabot stops calling gh api once prBudgetMs is exceeded", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-atk09-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state");
  for (const d of [repo, bin, state, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const prs = Array.from({ length: 5 }, (_, i) => ({ number: i + 1, title: `Bump ${i}`, url: `https://github.com/${TEST_OWNER}/demo/pull/${i + 1}`, repository: { name: "demo" } }));
  writeFileSync(join(root, "prs.json"), JSON.stringify(prs));
  writeFakeTool(bin, "gh", `
import { appendFileSync, readFileSync } from "node:fs";
const args = process.argv.slice(2);
const joined = args.join(" ");
appendFileSync(${JSON.stringify(join(root, "gh.log"))}, joined + "\\n");
if (joined.startsWith("search")) process.stdout.write(readFileSync(${JSON.stringify(join(root, "prs.json"))}, "utf8"));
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
  const checkPr = async (p: { repo?: string; pr: number }) => ({ version: 1, repo: p.repo!, pr: p.pr, head: SHA, checkedAt: "", verdict: "pass" as const, steps: [] } as PrReceipt);
  const d = await daily({ github: true, maxPrs: 10, prBudgetMs: -1 }, env, checkPr);
  const calls = readFileSync(join(root, "gh.log"), "utf8").trim().split(/\r?\n/);
  // Only the two searches: no per-PR api calls after the budget is exhausted.
  expect(calls.map(c => c.split(" ").slice(0, 2).join(" "))).toEqual(["search prs", "search prs"]);
  expect(d.waiting).toBe(5);
}, 60_000);

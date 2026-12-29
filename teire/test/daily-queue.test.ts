import { afterEach, expect, setSystemTime, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { daily, summarize } from "../src/daily";
import type { Env } from "../src/process";
import type { PrReceipt } from "../src/pr";
import { TEST_OWNER, writeFakeTool, writeTeireConfig } from "./config-fixture";

const DAY = 86_400_000, START = Date.parse("2026-01-01T12:00:00.000Z");
const folders: string[] = [];
afterEach(() => { setSystemTime(); for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

/** Fake niwa, ido and gh. The higher the number, the older the pull request. */
function setup(count: number) {
  const root = mkdtempSync(join(tmpdir(), "teire-queue-")); folders.push(root);
  const bin = join(root, "bin"), state = join(root, "state");
  for (const d of [bin, state]) mkdirSync(d, { recursive: true });
  const url = (n: number) => `https://github.com/${TEST_OWNER}/demo/pull/${n}`;
  // Newest first, like `gh search prs`.
  writeFileSync(join(root, "prs.json"), JSON.stringify(Array.from({ length: count }, (_, i) => ({
    number: i + 1, title: "Bump", url: url(i + 1), repository: { name: "demo" }, createdAt: new Date(START - (i + 1) * DAY).toISOString(),
  }))));
  const heads = new Map<number, string>();
  const head = (n: number) => heads.get(n) ?? "a".repeat(40);
  const move = (n: number, letter: string) => { heads.set(n, letter.repeat(40)); writeFileSync(join(root, "heads.json"), JSON.stringify(Object.fromEntries(heads))); };
  writeFileSync(join(root, "heads.json"), "{}");
  writeFakeTool(bin, "gh", `
import { readFileSync } from "node:fs";
const root = ${JSON.stringify(root)}, joined = process.argv.slice(2).join(" ");
const number = /pulls\\/(\\d+)/.exec(joined)?.[1];
if (joined.startsWith("search")) process.stdout.write(joined.includes("app/dependabot") ? readFileSync(root + "/prs.json", "utf8") : "[]");
else if (joined.includes("check-runs")) console.log('{"total_count":1,"check_runs":[{"status":"completed","conclusion":"success"}]}');
else if (/commits\\/.*\\/status/.test(joined)) console.log('{"state":"pending","total_count":0}');
else if (/pulls\\/\\d+\\/commits/.test(joined)) console.log('[{"author":{"login":"dependabot[bot]"},"committer":{"login":"web-flow"}}]');
else console.log(JSON.stringify({ state: "open", draft: false, user: { login: "dependabot[bot]", type: "Bot" }, head: { sha: JSON.parse(readFileSync(root + "/heads.json", "utf8"))[number!] ?? "a".repeat(40) }, commits: 1 }));
`);
  const niwa = writeFakeTool(bin, "niwa", `
const joined = process.argv.slice(2).join(" ");
const id = "2026-01-01T00-00-00-000Z";
if (joined.startsWith("check")) { console.log("[]"); console.error("niwa: run saved: /tmp/" + id + ".json"); }
else if (joined.includes("json")) console.log(JSON.stringify({ from: {}, to: { id }, incomplete: false, new: [], resolved: [], persisting: [], notRechecked: [], errors: [] }));
else if (joined.includes("html")) console.log("<!DOCTYPE html><html></html>");
`);
  const env: Env = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: root, TMPDIR: root, XDG_STATE_HOME: state, TEIRE_CONFIG: writeTeireConfig(root, { niwa, lang: "fr" }) };
  const tested: number[] = [];
  const run = async (day: number, maxPrs: number, behave: (n: number) => Partial<PrReceipt> = () => ({})) => {
    setSystemTime(new Date(START + day * DAY));
    const from = tested.length;
    const d = await daily({ github: true, maxPrs, prBudgetMs: 60_000 }, env, async p => {
      tested.push(p.pr);
      return { version: 1, repo: p.repo!, pr: p.pr, head: head(p.pr), checkedAt: "", verdict: "pass", steps: [], ...behave(p.pr) } as PrReceipt;
    });
    return { d, tested: tested.slice(from) };
  };
  const cache = () => JSON.parse(readFileSync(join(state, "teire/daily/prs.json"), "utf8"));
  return { run, move, cache, url, tested };
}

// Every fake tool is a process, slow to start on Windows: as few pull requests and runs as prove the point.
test("a queue larger than budget x TTL: every PR is tested, oldest first, then the least recently tested", async () => {
  // One run every 3 days, one test each: 3 verdicts at most hold within the 7 days, for 4 pull requests.
  const s = setup(4), order: number[] = [], testedOn = new Map<number, number>();
  for (let day = 0; day < 24; day += 3) {
    const { d, tested } = await s.run(day, 1);
    order.push(...tested);
    for (const n of tested) testedOn.set(n, day);
    // Exactly the verdicts younger than the TTL: none expired is ever shown.
    expect(d.pullRequests.map(p => p.number).sort()).toEqual([...testedOn].filter(([, on]) => day - on < 7).map(([n]) => n).sort());
    expect(d.pullRequests.length + d.waiting).toBe(4);
  }
  // On day 9 the verdict of 4 has expired and 1 was never tried: 1 goes first.
  expect(order).toEqual([4, 3, 2, 1, 4, 3, 2, 1]);
  expect(Object.keys(s.cache())).toHaveLength(4);
}, 60_000);

test("a blocked check, a moving head or a failing check never holds the queue, and is tried again", async () => {
  const s = setup(4);
  const behave = (n: number): Partial<PrReceipt> => {
    if (n === 2) throw new Error("boom");
    return n === 4 ? { verdict: "blocked" } : n === 3 ? { head: "f".repeat(40) } : {};
  };
  for (let day = 0; day < 24; day += 3) await s.run(day, 1, behave);
  expect(s.tested).toEqual([4, 3, 2, 1, 4, 3, 2, 1]);
}, 60_000);

test("cached verdicts cost no budget; a moved head waits for its turn", async () => {
  const s = setup(3);
  await s.run(0, 1); await s.run(1, 1);
  s.move(3, "b");
  const { d, tested } = await s.run(2, 1);
  expect(tested).toEqual([1]);
  expect(d.pullRequests.map(p => p.number).sort()).toEqual([1, 2]);
  expect(d.waitingList).toEqual([{ repo: "demo", number: 3, url: s.url(3), days: 5 }]);
  expect((await s.run(3, 0)).d.pullRequests.map(p => p.number).sort()).toEqual([1, 2]);
  expect((await s.run(4, 1)).tested).toEqual([3]);
}, 60_000);

test("the waiting PRs are named with their age, oldest first, capped, in both languages", async () => {
  const { d } = await setup(13).run(0, 1);
  expect(d.waiting).toBe(12);
  const link = (n: number) => `[demo#${n}](https://github.com/${TEST_OWNER}/demo/pull/${n})`;
  const list = (unit: string) => [12, 11, 10, 9, 8, 7, 6, 5, 4, 3].map(n => `${link(n)} (${n} ${unit})`).join(", ");
  expect(d.summary).toContain(`12 PR restent à tester aux prochains passages : ${list("jours")} et 2 autres`);
  expect(summarize(d, "en")).toContain(`12 PRs remain to test in upcoming runs: ${list("days")} and 2 more`);
  const one = { ...d, waiting: 1, waitingList: [{ repo: "demo", number: 1, url: "u", days: 1 }] };
  expect(summarize(one, "en")).toContain("1 PR remains to test in upcoming runs: [demo#1](u) (1 day)");
  expect(summarize(one, "fr")).toContain("1 PR reste à tester aux prochains passages : [demo#1](u) (1 jour)");
}, 60_000);

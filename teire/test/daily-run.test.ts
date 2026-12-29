import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { daily } from "../src/daily";
import { nullDevice, resolveSpawn, type Env } from "../src/process";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, writeFakeTool, writeTeireConfig } from "./config-fixture";

const NIWA = TEST_NIWA;
const niwaForward = () => {
  const p = resolveSpawn([NIWA], process.cwd(), process.env);
  return "refused" in p ? { argv: [NIWA], cwd: process.cwd() } : { argv: p.argv, cwd: p.cwd };
};
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const root = mkdtempSync(join(tmpdir(), "teire-atk01-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state");
  for (const d of [repo, bin, state, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root, { lang: "fr" }) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013", "K014", "K015", "K016", "K017", "K018", "K019"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", `core.hooksPath=${nullDevice()}`, "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");
  return { root, bin, state, env, run: () => daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env) };
}

test.skipIf(!HAS_NIWA)("niwa check failing to save (exit 3 with JSON stdout) must not serve yesterday's report", async () => {
  const s = setup();
  await s.run();
  // Simulate disk full during saveRun: niwa prints valid JSON on stdout, "run not saved" on stderr, exits 3.
  const fwd = niwaForward();
  const wrapper = writeFakeTool(s.bin, "niwa-unsaved", `
import { spawnSync } from "node:child_process";
const args = process.argv.slice(2);
if (args[0] === "check") {
  console.log("[]");
  console.error("niwa: run not saved in /state: ENOSPC");
  process.exit(3);
}
const [cmd, ...rest] = ${JSON.stringify(fwd.argv)};
const r = spawnSync(cmd, [...rest, ...args], { cwd: ${JSON.stringify(fwd.cwd)}, env: { ...process.env, NIWA_CWD: process.cwd() }, stdio: "inherit" });
process.exit(r.status ?? 1);
`);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  await expect(s.run()).rejects.toThrow(/save|saved|ENOSPC/i);
}, 60_000);

test.skipIf(!HAS_NIWA)("niwa report returning a different run id than saved must be rejected", async () => {
  const s = setup();
  const report = { from: { id: "2026-12-22T00-00-00-000Z", date: "2026-12-22T00:00:00.000Z" }, to: { id: "2026-12-22T01-00-00-000Z", date: "2026-12-22T01:00:00.000Z" }, incomplete: false, new: [], resolved: [], persisting: [], notRechecked: [], errors: [] };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  const wrapper = writeFakeTool(s.bin, "niwa-mismatch", `
import { readFileSync } from "node:fs";
const joined = process.argv.slice(2).join(" ");
if (joined.startsWith("check")) { console.log("[]"); console.error("niwa: run saved: /tmp/2026-12-23T01-00-00-000Z.json"); }
else if (joined.includes("json")) process.stdout.write(readFileSync(${JSON.stringify(join(s.root, "report.json"))}, "utf8"));
else if (joined.includes("html")) console.log("<!DOCTYPE html><html></html>");
else if (joined.includes("list")) console.log("");
`);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  await expect(s.run()).rejects.toThrow(/different run|run id|saved/i);
}, 60_000);

test.skipIf(!HAS_NIWA)("notRechecked findings and truncated html report must mark the daily run incomplete", async () => {
  const s = setup();
  const savedId = "2026-12-23T01-00-00-000Z";
  const report = { from: { id: "2026-12-22T00-00-00-000Z", date: "2026-12-22T00:00:00.000Z" }, to: { id: savedId, date: "2026-12-23T01:00:00.000Z" }, incomplete: false, new: [], resolved: [], persisting: [], notRechecked: [{ key: `github.com/${TEST_OWNER}/demo|K001|R|p|1`, kata: "K001", identity: `github.com/${TEST_OWNER}/demo`, rule: "R", message: "m" }], errors: [] };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  const wrapper = writeFakeTool(s.bin, "niwa-partial", `
import { readFileSync } from "node:fs";
const joined = process.argv.slice(2).join(" ");
if (joined.startsWith("check")) { console.log("[]"); console.error("niwa: run saved: /tmp/${savedId}.json"); }
else if (joined.includes("json")) process.stdout.write(readFileSync(${JSON.stringify(join(s.root, "report.json"))}, "utf8"));
else if (joined.includes("html")) { console.log("broken"); process.exit(1); }
else if (joined.includes("list")) process.exit(1);
`);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  const d = await s.run();
  expect(d.summary).toStartWith("**RELEVÉ INCOMPLET");
  expect(d.missing.join(" ")).toMatch(/revérifi|notRechecked|constat/i);
  expect(d.missing.join(" ")).toMatch(/html|rapport/i);
  expect(d.missing.join(" ")).toMatch(/list|corrigeable/i);
  expect(d.report).toBeNull();
}, 60_000);

test.skipIf(!HAS_NIWA)("lots only include repositories owned by the configured owner", async () => {
  const s = setup();
  const savedId = "2026-12-23T01-00-00-000Z";
  const report = {
    from: null, to: { id: savedId, date: "2026-12-23T01:00:00.000Z" }, incomplete: false,
    new: [
      { key: "github.com/other/demo|K001|BUN-AGE|bunfig.toml|1", kata: "K001", identity: "github.com/other/demo", rule: "BUN-AGE", message: "m" },
      { key: `github.com/${TEST_OWNER}/demo|K001|BUN-AGE|bunfig.toml|1`, kata: "K001", identity: `github.com/${TEST_OWNER}/demo`, rule: "BUN-AGE", message: "m" },
    ],
    resolved: [], persisting: [], notRechecked: [], errors: [],
  };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  const wrapper = writeFakeTool(s.bin, "niwa-owners", `
import { readFileSync } from "node:fs";
const joined = process.argv.slice(2).join(" ");
if (joined.startsWith("check")) { console.log(${JSON.stringify(JSON.stringify([{ kata: "K001", status: "findings", identity: `github.com/${TEST_OWNER}/demo`, target: "/code/demo" }]))}); console.error("niwa: run saved: /tmp/${savedId}.json"); }
else if (joined.startsWith("apply")) console.log(joined === "apply K001 --repo /code/demo" ? "K001 demo: 1 finding, 1 niwa can fix, 0 by hand" : "");
else if (joined.includes("json")) process.stdout.write(readFileSync(${JSON.stringify(join(s.root, "report.json"))}, "utf8"));
else if (joined.includes("html")) console.log("<!DOCTYPE html><html></html>");
else if (joined.includes("list")) console.log("K001  [repo]  Title  (niwa apply: mechanical fixes)");
`);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  const d = await s.run();
  expect(d.lots).toHaveLength(1);
  expect(readFileSync(d.lots[0]!.keys, "utf8").trim()).toBe(`github.com/${TEST_OWNER}/demo|K001|BUN-AGE|bunfig.toml|1`);
}, 60_000);

test.skipIf(!HAS_NIWA)("only the findings niwa really fixes are announced as fixable, a repository with none is not", async () => {
  const s = setup();
  const file = join(s.root, "code/demo/.github/workflows/ci.yml");
  mkdirSync(join(file, ".."), { recursive: true });
  // CI-PIN: a commit to look up, by hand. The missing release age of Bun: niwa writes it.
  writeFileSync(file, "on: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n");
  const d = await s.run();
  const lot = d.lots.find(l => l.kata === "K001")!;
  const keys = readFileSync(lot.keys, "utf8").trim().split("\n");
  expect(keys.some(k => k.includes("CI-PIN"))).toBe(true);
  expect(lot.findings).toBeGreaterThan(0);
  expect(lot.findings).toBeLessThan(keys.length);
  expect(d.summary).toContain(`demo (${lot.findings} constat`);
  expect(d.missing.join(" ")).not.toContain("aperçu");

  // The same repository once niwa has nothing left to write.
  const args = resolveSpawn([NIWA, "apply", "K001", "--repo", join(s.root, "code/demo"), "--write"], s.root, s.env);
  if ("refused" in args) throw new Error("niwa launcher refused");
  expect(spawnSync(args.argv[0]!, args.argv.slice(1), { cwd: args.cwd, env: s.env as NodeJS.ProcessEnv }).status).toBe(0);
  const after = await s.run();
  expect(after.lots).toEqual([]);
  expect(after.open).not.toEqual({});
  expect(after.summary).not.toContain("Corrigeable");
}, 120_000);

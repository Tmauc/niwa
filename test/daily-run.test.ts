import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { daily } from "../src/daily";
import type { Env } from "../src/process";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, writeTeireConfig } from "./config-fixture";

const NIWA = TEST_NIWA;
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup() {
  const root = mkdtempSync(join(tmpdir(), "teire-atk01-")); folders.push(root);
  const repo = join(root, "code/demo"), bin = join(root, "bin"), state = join(root, "state");
  for (const d of [repo, bin, state, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: `${bin}:${process.env.PATH}`, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root, { lang: "fr" }) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");
  return { root, bin, state, env, run: () => daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env) };
}

test.skipIf(!HAS_NIWA)("niwa check failing to save (exit 3 with JSON stdout) must not serve yesterday's report", async () => {
  const s = setup();
  await s.run();
  // Simulate disk full during saveRun: niwa prints valid JSON on stdout, "run not saved" on stderr, exits 3.
  const wrapper = join(s.bin, "niwa-unsaved");
  writeFileSync(wrapper, `#!/bin/sh\nif [ "$1" = check ]; then\n  echo '[]'\n  echo 'niwa: run not saved in /state: ENOSPC' >&2\n  exit 3\nfi\nexec ${NIWA} "$@"\n`);
  chmodSync(wrapper, 0o755);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  expect(s.run()).rejects.toThrow(/save|saved|ENOSPC/i);
}, 60_000);

test.skipIf(!HAS_NIWA)("niwa report returning a different run id than saved must be rejected", async () => {
  const s = setup();
  const wrapper = join(s.bin, "niwa-mismatch");
  const report = { from: { id: "2026-12-22T00-00-00-000Z", date: "2026-12-22T00:00:00.000Z" }, to: { id: "2026-12-22T01-00-00-000Z", date: "2026-12-22T01:00:00.000Z" }, incomplete: false, new: [], resolved: [], persisting: [], notRechecked: [], errors: [] };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  writeFileSync(wrapper, `#!/bin/sh\ncase "$*" in\n  check*) echo '[]'; echo 'niwa: run saved: /tmp/2026-12-23T01-00-00-000Z.json' >&2;;\n  *json*) cat ${s.root}/report.json;;\n  *html*) echo '<!DOCTYPE html><html></html>';;\n  list*) echo '';;\nesac\n`);
  chmodSync(wrapper, 0o755);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  expect(s.run()).rejects.toThrow(/different run|run id|saved/i);
}, 60_000);

test.skipIf(!HAS_NIWA)("notRechecked findings and truncated html report must mark the daily run incomplete", async () => {
  const s = setup();
  const savedId = "2026-12-23T01-00-00-000Z";
  const report = { from: { id: "2026-12-22T00-00-00-000Z", date: "2026-12-22T00:00:00.000Z" }, to: { id: savedId, date: "2026-12-23T01:00:00.000Z" }, incomplete: false, new: [], resolved: [], persisting: [], notRechecked: [{ key: `github.com/${TEST_OWNER}/demo|K001|R|p|1`, kata: "K001", identity: `github.com/${TEST_OWNER}/demo`, rule: "R", message: "m" }], errors: [] };
  writeFileSync(join(s.root, "report.json"), JSON.stringify(report));
  const wrapper = join(s.bin, "niwa-partial");
  writeFileSync(wrapper, `#!/bin/sh\ncase "$*" in\n  check*) echo '[]'; echo 'niwa: run saved: /tmp/${savedId}.json' >&2;;\n  *json*) cat ${s.root}/report.json;;\n  *html*) echo 'broken'; exit 1;;\n  list*) exit 1;;\nesac\n`);
  chmodSync(wrapper, 0o755);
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
  const wrapper = join(s.bin, "niwa-owners");
  writeFileSync(wrapper, `#!/bin/sh\ncase "$*" in\n  check*) echo '[]'; echo 'niwa: run saved: /tmp/${savedId}.json' >&2;;\n  *json*) cat ${s.root}/report.json;;\n  *html*) echo '<!DOCTYPE html><html></html>';;\n  list*) echo 'K001  [repo]  Title  (niwa apply: mechanical fixes)';;\nesac\n`);
  chmodSync(wrapper, 0o755);
  s.env.TEIRE_CONFIG = writeTeireConfig(s.root, { niwa: wrapper, lang: "fr" });
  const d = await s.run();
  expect(d.lots).toHaveLength(1);
  expect(readFileSync(d.lots[0]!.keys, "utf8").trim()).toBe(`github.com/${TEST_OWNER}/demo|K001|BUN-AGE|bunfig.toml|1`);
}, 60_000);

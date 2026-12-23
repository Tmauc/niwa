import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { daily } from "../src/daily";
import { nullDevice, type Env } from "../src/process";
import { HAS_NIWA, TEST_OWNER, writeTeireConfig } from "./config-fixture";

const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });
const ageFile = (file: string, hoursAgo: number) => {
  const past = new Date(Date.now() - hoursAgo * 3600_000);
  utimesSync(file, past, past);
};

test.skipIf(!HAS_NIWA)("an expired lock owned by a live process is not stolen, and lock records owner token", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-atk08-")); folders.push(root);
  const repo = join(root, "code/demo"), state = join(root, "state"), lockDir = join(state, "teire/daily");
  for (const d of [repo, lockDir, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: process.env.PATH, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013", "K014", "K015", "K016", "K017", "K018", "K019"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", `core.hooksPath=${nullDevice()}`, "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");

  // Lock older than 3h, but owned by a LIVE process (our own PID).
  const lockFile = join(lockDir, "lock");
  writeFileSync(lockFile, `${process.pid}\nlive-token\n`);
  ageFile(lockFile, 4);
  await expect(daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env)).rejects.toThrow("in progress");
  expect(existsSync(lockFile)).toBe(true);
  expect(readFileSync(lockFile, "utf8")).toContain("live-token");

  // Lock older than 3h, owned by a dead PID: recovered cleanly.
  writeFileSync(lockFile, "99999999\ndead-token\n");
  ageFile(lockFile, 4);
  const d = await daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env);
  expect(d.missing).toEqual([]);
  expect(existsSync(lockFile)).toBe(false);
}, 60_000);

test.skipIf(!HAS_NIWA)("two concurrent daily runs against a stale lock never run simultaneously", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-atk08b-")); folders.push(root);
  const repo = join(root, "code/demo"), state = join(root, "state"), lockDir = join(state, "teire/daily");
  for (const d of [repo, lockDir, join(root, "home"), join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: process.env.PATH, HOME: join(root, "home"), TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: state, NIWA_CONFIG: join(root, "niwa.json"), TEIRE_CONFIG: writeTeireConfig(root) };
  const off = Object.fromEntries(["K002", "K003", "K004", "K005", "K006", "K007", "K008", "K011", "K012", "K013", "K014", "K015", "K016", "K017", "K018", "K019"].map(k => [k, { enabled: false }]));
  writeFileSync(join(root, "niwa.json"), JSON.stringify({ roots: [join(root, "code")], kata: off }));
  const git = (...a: string[]) => { const r = spawnSync("git", ["-c", `core.hooksPath=${nullDevice()}`, "-c", "commit.gpgsign=false", "-c", "user.name=T", "-c", "user.email=t@localhost", ...a], { cwd: repo, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); };
  git("init", "-q"); git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo"}'); writeFileSync(join(repo, "bun.lock"), "{}");
  git("add", "-A"); git("commit", "-qm", "x");

  const lockFile = join(lockDir, "lock");
  writeFileSync(lockFile, "99999999\nold\n");
  ageFile(lockFile, 4);
  const results = await Promise.allSettled([
    daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env),
    daily({ github: false, maxPrs: 0, prBudgetMs: 60_000 }, env),
  ]);
  const ok = results.filter(r => r.status === "fulfilled").length;
  const rejected = results.filter(r => r.status === "rejected").length;
  expect(ok).toBe(1);
  expect(rejected).toBe(1);
}, 60_000);

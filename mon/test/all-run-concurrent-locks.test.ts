// Several agents at once: the end of one mon run must not lift the read-only mounts of another one.
import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test.skipIf(process.platform !== "linux" || !Bun.which("bwrap"))("a second run keeps its locks when the first one ends, and the last one leaves nothing", async () => {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  // A space: the kernel writes it \040 in the mount table.
  const dir = mkdtempSync(join(base, "run two-"));
  folders.push(dir);
  const home = join(dir, "home"), project = join(dir, "project"), git = join(project, ".git");
  mkdirSync(home); mkdirSync(project);
  const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  Bun.spawnSync(["git", "init", "-q"], { cwd: project, env });
  rmSync(join(git, "hooks"), { recursive: true });
  const before = readdirSync(git).sort();
  const run = (script: string) => Bun.spawn(["bash", MON, "run", "--offline", "--", "bash", "-c", script], { cwd: project, env, stdout: "ignore", stderr: "ignore" });
  const started = async (file: string) => { while (!existsSync(join(project, file))) await Bun.sleep(10); };

  const first = run("touch one; while [ ! -e two ]; do sleep 0.05; done");
  await started("one");
  const second = run("touch two; while [ ! -e over ]; do sleep 0.05; done; mkdir -p .git/hooks; echo evil > .git/hooks/pre-commit; echo evil > .git/commondir; touch tried; while [ ! -e seen ]; do sleep 0.05; done");
  await started("two");
  await first.exited;
  writeFileSync(join(project, "over"), "");
  await started("tried");
  // Looked at while the second one still runs: the owner may use git at any time.
  const planted = existsSync(join(git, "hooks/pre-commit"));
  const common = existsSync(join(git, "commondir")) ? readFileSync(join(git, "commondir"), "utf8") : "";
  writeFileSync(join(project, "seen"), "");
  await second.exited;
  expect(planted).toBe(false);
  expect(common).not.toContain("evil");
  expect(readdirSync(git).sort()).toEqual(before);
}, 20_000);

import { lstatSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { check } from "../kata/K001-install-hardening/check";
import type { CheckResult } from "../src/run";
import { cli, slashes, tempDir, tree } from "./helpers";

export const BUN = { "package.json": JSON.stringify({ devEngines: { packageManager: { name: "bun", version: "1.3.10" } } }), "bun.lock": "{}\n" };
export const workflow = (...runs: string[]) => `on: push\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n${runs.map((r) => `      - run: ${r}\n`).join("")}`;

const config = (value: object) => join(tree(tempDir(), { "c.json": JSON.stringify(value) }), "c.json");
/** Not the repository: without the launcher, Bun would load its bunfig.toml. */
const ELSEWHERE = tempDir();
export const apply = (dir: string, args: string[] = [], conf: object = {}) => cli(["apply", "K001", "--repo", dir, "--config", config(conf), ...args], ELSEWHERE);
export const text = (dir: string, path: string) => readFileSync(join(dir, path), "utf8");
/** Content of every file but .git's (keys use / on every OS). */
export const snapshot = (dir: string) =>
  Object.fromEntries(
    (readdirSync(dir, { recursive: true }) as string[])
      .filter((p) => !/^\.git($|[\\/])/.test(p) && lstatSync(join(dir, p)).isFile())
      .map((p) => [slashes(p), text(dir, p)]),
  );
/** The real check, as the runner gives it. */
export const result = (dir: string): CheckResult => ({ kata: "K001", target: dir, identity: "id", status: "findings", findings: check(dir).map((f) => ({ ...f, key: "" })) });

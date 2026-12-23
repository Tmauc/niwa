import { expect, test } from "bun:test";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { EMPTY_CONFIG } from "../src/config";
import { type Fork, Originals, checkout, loadForks, ofOwner, parseForks, startOf } from "../src/forks";
import { loadRun, saveRun } from "../src/history";
import type { CheckResult, Finding } from "../src/run";
import { WINDOWS, cli, git, repo, tempDir, tree } from "./helpers";

const ORIGIN = "https://github.com/acme/tool.git";
const IDENTITY = "github.com/acme/tool";
const PARENT = "github.com/up/tool";
const service = (name: string, image: string, more = "") => `  ${name}:\n    image: ${image}\n${more}`;
const compose = (...services: string[]) => `services:\n${services.join("")}`;
const commit = (dir: string, files: Record<string, string>, message = "change") => {
  tree(dir, files);
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", message);
  return git(dir, "rev-parse", "HEAD");
};

/** The files of the original project, committed; the owner's changes come after. */
function fork(files: Record<string, string>) {
  const dir = repo(files, ORIGIN);
  return { dir, start: git(dir, "rev-parse", "HEAD") };
}
const facts = (forks: unknown) => tree(tempDir(), { "ido/facts.json": JSON.stringify({ schema: 1, forks }) });
/** What `niwa check K001` says of the images of a fork, and how many findings it leaves to the original project. */
function pins(dir: string, ...bases: string[]) {
  const { out } = cli(["check", "K001", "--repo", dir, "--json"], undefined, { XDG_STATE_HOME: facts([{ identity: IDENTITY, parent: PARENT, bases }]) });
  const [result] = JSON.parse(out) as CheckResult[];
  return { mine: result!.findings.filter((f) => f.rule === "DOCKER-PIN").map((f) => `${f.path}:${f.line}`).sort(), theirs: result!.original?.count ?? 0, result: result! };
}

test("only what the owner added: an untouched file, and what moved in a changed one, are the original's", () => {
  const { dir, start } = fork({ "a/compose.yaml": compose(service("web", "nginx:latest")), "b/compose.yaml": compose(service("web", "nginx:latest")) });
  commit(dir, { "b/compose.yaml": compose(service("db", "redis:latest"), service("web", "nginx:latest")), "c/compose.yaml": compose(service("web", "nginx:latest")) });
  const all = cli(["check", "K001", "--repo", dir, "--json"]).out;
  expect((JSON.parse(all) as CheckResult[])[0]!.findings.filter((f) => f.rule === "DOCKER-PIN")).toHaveLength(4);
  expect(pins(dir, start).mine).toEqual(["b/compose.yaml:3", "c/compose.yaml:3"]);
  expect(pins(dir, start).theirs).toBeGreaterThanOrEqual(2);
});

test("a finding whose cause is elsewhere than on its line is the owner's", () => {
  // Built here, nothing to pin; without pull_policy the unchanged image line is downloaded.
  const { dir, start } = fork({ "compose.yaml": compose(service("web", "tool:latest", "    build: .\n    pull_policy: build\n")) });
  expect(pins(dir, start).mine).toEqual([]);
  commit(dir, { "compose.yaml": compose(service("web", "tool:latest", "    build: .\n")) });
  expect(pins(dir, start).mine).toEqual(["compose.yaml:3"]);
});

test.each(["not staged", "staged", "untracked"])("a change not committed yet counts (%s)", (how) => {
  const { dir, start } = fork({ "compose.yaml": compose(service("web", "nginx:latest")) });
  tree(dir, how === "untracked" ? { "new/compose.yaml": compose(service("web", "redis:latest")) } : { "compose.yaml": compose(service("web", "redis:latest")) });
  if (how === "staged") git(dir, "add", "-A");
  expect(pins(dir, start).mine).toEqual([how === "untracked" ? "new/compose.yaml:3" : "compose.yaml:3"]);
});

test("the nearest start counts: after a merge of the original, its new files are not the owner's", () => {
  const { dir, start } = fork({ "a.txt": "a" });
  git(dir, "checkout", "-q", "-b", "upstream");
  const tip = commit(dir, { "compose.yaml": compose(service("web", "nginx:latest")) }, "original, later");
  git(dir, "checkout", "-q", "main");
  commit(dir, { "mine.txt": "mine" });
  git(dir, "merge", "-q", "--no-edit", "upstream");
  expect(pins(dir, start).mine).toEqual(["compose.yaml:3"]);
  expect(pins(dir, start, tip).mine).toEqual([]);
  // Another start is another perimeter: nothing is said to be fixed.
  expect(pins(dir, start).result.perimeter).not.toBe(pins(dir, start, tip).result.perimeter);
  expect(startOf(dir, ["f".repeat(40)])).toBeUndefined();
});

test("a clone without the files of the original reports everything", () => {
  const { dir, start } = fork({ "compose.yaml": compose(service("web", "nginx:latest")) });
  commit(dir, { "compose.yaml": compose(service("web", "nginx:latest"), service("db", "redis:latest")) });
  const blob = git(dir, "rev-parse", `${start}:compose.yaml`);
  rmSync(join(dir, ".git", "objects", blob.slice(0, 2), blob.slice(2)), { force: true });
  expect(pins(dir, start).mine).toEqual(["compose.yaml:3", "compose.yaml:5"]);
});

test("nothing of the repository runs, and a replaced commit hides nothing", () => {
  const { dir, start } = fork({ "compose.yaml": compose(service("web", "nginx:latest")), ".gitattributes": "* filter=evil diff=evil\n" });
  const mine = commit(dir, { "compose.yaml": compose(service("web", "redis:latest")) });
  const trap = join(tempDir(), "ran");
  if (!WINDOWS) {
    tree(dir, { ".git/trap.sh": `#!/bin/sh\ntouch '${trap}'\ncat\n` });
    for (const key of ["filter.evil.smudge", "filter.evil.clean", "diff.evil.textconv", "diff.external"]) git(dir, "config", key, join(dir, ".git/trap.sh"));
  }
  git(dir, "replace", start, mine);
  expect(pins(dir, start).mine).toEqual(["compose.yaml:3"]);
  expect(existsSync(trap)).toBe(false);
});

test("the original is written apart, with the config of nobody, and removed", async () => {
  const { dir, start } = fork({ "é à/[1]*.txt": "theirs\r\n", "x.txt": "x" });
  commit(dir, { "x.txt": "mine" });
  const out = checkout(dir, start);
  expect(readFileSync(join(out, "é à/[1]*.txt"), "utf8")).toBe("theirs\r\n");
  expect(readFileSync(join(out, "x.txt"), "utf8")).toBe("x");
  rmSync(out, { recursive: true });
  const originals = new Originals(new Map([[IDENTITY, { parent: PARENT, bases: [start] }]]));
  const seen: string[] = [];
  const check = async (folder: string) => (seen.push(folder), result([]));
  for (const kata of ["K001", "K003", "K001"]) await originals.compare({ ...result([finding()]), target: dir, kata }, check);
  expect(new Set(seen).size).toBe(1); // written once for every kata
  originals.remove();
  expect(existsSync(seen[0]!)).toBe(false);
});

const finding = (more: Partial<Finding & { key: string }> = {}) => ({ rule: "R", message: "m", path: "a", key: "k", ...more });
const result = (findings: CheckResult["findings"], more: Partial<CheckResult> = {}): CheckResult => ({ kata: "K001", target: "/x", identity: IDENTITY, scope: "repo", perimeter: "0123456789abcdef", status: findings.length ? "findings" : "ok", findings, ...more });
const START = "a".repeat(40);

test("one more of the same, another secret on the same rule, another message: the owner's", () => {
  const left = (mine: CheckResult["findings"], theirs: CheckResult["findings"]) => ofOwner(result(mine), result(theirs), PARENT, START).findings;
  expect(left([finding({ id: "nginx", line: 9 })], [finding({ id: "nginx", line: 3 })])).toEqual([]);
  const twice = [finding({ id: "nginx" }), finding({ id: "nginx, #2" })];
  expect(left(twice, [finding({ id: "nginx" })])).toHaveLength(1);
  expect(left(twice, twice)).toEqual([]);
  // The new secret comes first, and pushes the known one to #2.
  const [fresh, known] = [finding({ id: "key", fingerprint: "new", message: "line 1" }), finding({ id: "key, #2", fingerprint: "old", message: "line 8" })];
  expect(left([fresh, known], [finding({ id: "key", fingerprint: "old", message: "line 7" })])).toEqual([fresh]);
  expect(left([finding({ path: undefined, message: "4 matches" })], [finding({ path: undefined, message: "3 matches" })])).toHaveLength(1);
  expect(left([finding({ severity: "high" })], [finding({ severity: "low" })])).toHaveLength(1);
});

test("left out findings are counted, in the history too", () => {
  const out = ofOwner(result([finding(), finding({ path: "b", key: "l" })]), result([finding()]), PARENT, START);
  expect(out).toMatchObject({ status: "findings", findings: [{ path: "b" }], original: { parent: PARENT, count: 1 } });
  expect(out.perimeter).not.toBe(result([]).perimeter);
  expect(ofOwner(result([finding()]), result([finding()]), PARENT, START).status).toBe("ok");
  expect(ofOwner(result([finding()], { status: "error", error: "x" }), result([finding()]), PARENT, START).status).toBe("error");
  const dir = join(tempDir(), "runs");
  expect(loadRun(dir, saveRun(dir, [out], undefined).id).results).toEqual([out]);
});

test("everything is reported when it is not a fork, about this clone or this machine, or when the original cannot be checked", async () => {
  const { dir, start } = fork({ "a.txt": "a" });
  const originals = new Originals(new Map([[IDENTITY, { parent: PARENT, bases: [start] }]]));
  const mine = (more: Partial<CheckResult> = {}) => result([finding()], { target: dir, ...more });
  const clean = async () => result([finding()]);
  for (const r of [mine({ identity: "github.com/acme/other" }), mine({ identity: null }), mine({ scope: "machine" }), mine({ kata: "K004" }), mine({ kata: "K012" }), mine({ kata: "K014" })]) expect(await originals.compare(r, clean)).toEqual(r);
  for (const status of ["error", "skipped"] as const) expect(await originals.compare(mine(), async () => result([], { status }))).toEqual(mine());
  expect((await originals.compare(mine(), clean)).findings).toEqual([]);
  originals.remove();
});

test("hostile or missing facts name no fork", () => {
  expect(parseForks({ forks: [{ identity: IDENTITY, parent: "p", bases: ["--output=/tmp/x", "HEAD", 3] }, { identity: 1, parent: "p", bases: [START] }, null] }).size).toBe(0);
  for (const raw of [null, [], {}, { forks: {} }]) expect(parseForks(raw).size).toBe(0);
  expect([...parseForks({ forks: [{ identity: "GitHub.com/Acme/Tool", parent: "p", bases: [START] }] }).keys()]).toEqual([IDENTITY]);
  expect(loadForks(EMPTY_CONFIG, { XDG_STATE_HOME: tempDir() }).size).toBe(0);
  const set = facts([{ identity: IDENTITY, parent: "p", bases: [START] } satisfies Fork & { identity: string }]);
  expect(loadForks(EMPTY_CONFIG, { XDG_STATE_HOME: set }).size).toBe(1);
  expect(loadForks({ ...EMPTY_CONFIG, kata: { K013: { enabled: true, params: { factsFile: join(set, "ido", "facts.json") } } } }, { XDG_STATE_HOME: tempDir() }).size).toBe(1);
});

test("the terminal says how many findings are left to the original project", () => {
  const { dir, start } = fork({ "compose.yaml": compose(service("web", "nginx:latest")) });
  const { out } = cli(["check", "K001", "--repo", dir], undefined, { XDG_STATE_HOME: facts([{ identity: IDENTITY, parent: PARENT, bases: [start] }]) });
  expect(out).toMatch(new RegExp(`\\d more findings? already in ${PARENT}, the original project`));
});

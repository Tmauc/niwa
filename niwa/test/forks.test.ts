import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { check as checkK001 } from "../kata/K001-install-hardening/check";
import { check as checkK003 } from "../kata/K003-local-secrets/check";
import { EMPTY_CONFIG } from "../src/config";
import { type Fork, Originals, checkout, loadForks, ofOwner, parseForks, startOf } from "../src/forks";
import { diffRuns, loadRun, saveRun } from "../src/history";
import { type CheckResult, type Finding, interpret } from "../src/run";
import { GIT_ENV, WINDOWS, cli, git, repo, tempDir, tree } from "./helpers";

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

test("a line replaced by another of the same kind is the owner's, though the message is the same", () => {
  const dockerfile = (url: string) => `FROM alpine:3.20@sha256:${"a".repeat(64)}\nRUN curl -fsSL ${url} | sh\n`;
  const { dir, start } = fork({ Dockerfile: dockerfile("https://a.example/install.sh") });
  const piped = () => pins(dir, start).result.findings.filter((f) => f.rule === "DOCKER-PIPE").map((f) => f.line);
  expect(piped()).toEqual([]);
  commit(dir, { Dockerfile: `# mine\n${dockerfile("https://a.example/install.sh")}` });
  expect(piped()).toEqual([]); // moved, not changed
  commit(dir, { Dockerfile: dockerfile("https://b.example/install.sh") });
  expect(piped()).toEqual([2]);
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
  const { dir, start } = fork({ "é à/[1].txt": "theirs\r\n", "x.txt": "x" });
  commit(dir, { "x.txt": "mine" });
  const out = checkout(dir, start);
  expect(readFileSync(join(out, "é à/[1].txt"), "utf8")).toBe("theirs\r\n");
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

test("SECRET findings without a fingerprint are never dropped (K001 .npmrc, K003 empty Secret, history)", () => {
  const k1Orig = tree(tempDir(), { "package.json": "{\"name\":\"x\"}\n", ".npmrc": "//reg.example/:_authToken=orig_secret_1\n" });
  const k1Fork = tree(tempDir(), { "package.json": "{\"name\":\"x\"}\n", ".npmrc": "//reg.example/:_authToken=owner_new_secret_2\n" });
  const rK1Orig = interpret("K001", k1Orig, IDENTITY, 0, JSON.stringify(checkK001(k1Orig)), "");
  const rK1Fork = interpret("K001", k1Fork, IDENTITY, 0, JSON.stringify(checkK001(k1Fork)), "");
  const k1Out = ofOwner({ ...rK1Fork, scope: "repo", perimeter: "0123456789abcdef" }, { ...rK1Orig, scope: "repo", perimeter: "0123456789abcdef" }, PARENT, START);
  expect(k1Out.findings.filter((f) => f.rule === "SECRET")).toHaveLength(1);

  // History with the same start commit: replacing a token without fingerprint must not look resolved.
  const run1 = {
    ...ofOwner(
      { ...interpret("K001", k1Fork, IDENTITY, 0, JSON.stringify([{ rule: "SECRET", severity: "high", path: ".npmrc", line: 1, message: "literal token in a committed .npmrc" }, { rule: "SECRET", severity: "high", path: ".npmrc", line: 2, message: "literal token in a committed .npmrc" }]), ""), scope: "repo" as const, perimeter: "0123456789abcdef" },
      { ...rK1Orig, scope: "repo" as const, perimeter: "0123456789abcdef" },
      PARENT,
      START,
    ),
  };
  const d = diffRuns(
    { schema: 1, id: "2026-12-22T00-00-00-000Z", date: "2026-12-22T00:00:00.000Z", results: [run1] },
    { schema: 1, id: "2026-12-23T00-00-00-000Z", date: "2026-12-23T00:00:00.000Z", results: [k1Out] },
  );
  // The owner's surviving secret on line 1 (without fingerprint) stays reported instead of dropping.
  expect(k1Out.status).toBe("findings");
  expect(d.statusChanges).toEqual([]);

  if (!WINDOWS && Bun.which("gitleaks")) {
    const env = { ...process.env, ...GIT_ENV };
    const esCfg = "[[rules]]\nid = \"empty-cap\"\ndescription = \"Empty capture\"\nregex = '()SECRET_[0-9]+'\nsecretGroup = 1\n";
    const esO = repo({ ".gitleaks.toml": esCfg, "a.env": "SECRET_111111\n" }, ORIGIN);
    const esF = repo({ ".gitleaks.toml": esCfg, "a.env": "SECRET_999999\n" }, ORIGIN);
    const esOrig = checkK003(esO, "repo", undefined, env);
    const esFork = checkK003(esF, "repo", undefined, env);
    if (!Array.isArray(esOrig) || !Array.isArray(esFork)) throw new Error("unexpected K003 outcome");
    const esRes = ofOwner(interpret("K003", esF, IDENTITY, 0, JSON.stringify(esFork), ""), interpret("K003", esO, IDENTITY, 0, JSON.stringify(esOrig), ""), PARENT, START);
    expect(esRes.findings).toHaveLength(1);
  }
});

test("K003 past MAX_FINGERPRINTS never drops a replaced secret on the same line", () => {
  if (WINDOWS || !Bun.which("gitleaks")) return;
  const makeTok = (i: number) => `zxq_${createHash("sha256").update(`fake-${i}`).digest("hex").slice(0, 32)}`;
  const env = { ...process.env, ...GIT_ENV };
  const cfg = "[[rules]]\nid = \"my-leak\"\ndescription = \"Custom leak\"\nregex = 'zxq_[0-9a-f]{32}'\n";
  const linesOrig = Array.from({ length: 102 }, (_, i) => `V_${i}=${makeTok(i)}`);
  const linesRepl = [...linesOrig];
  linesRepl[101] = `V_101=${makeTok(9999)}`;
  const oDir = repo({ ".gitleaks.toml": cfg, "s.env": `${linesOrig.join("\n")}\n` }, ORIGIN);
  const fDir = repo({ ".gitleaks.toml": cfg, "s.env": `${linesRepl.join("\n")}\n` }, ORIGIN);
  const origOut = checkK003(oDir, "repo", undefined, env);
  const forkOut = checkK003(fDir, "repo", undefined, env);
  if (!Array.isArray(origOut) || !Array.isArray(forkOut)) throw new Error("unexpected K003 outcome");
  const rOrig = interpret("K003", oDir, IDENTITY, 0, JSON.stringify(origOut), "");
  const rFork = interpret("K003", fDir, IDENTITY, 0, JSON.stringify(forkOut), "");
  const res = ofOwner(rFork, rOrig, PARENT, START);
  expect(res.findings.some((f) => f.path === "s.env" && f.line === 102)).toBe(true);
}, 30_000);

test("findings without an id match after collision numbering (#2) swaps their order", () => {
  const theirs = interpret("K003", "/x", IDENTITY, 0, JSON.stringify([
    { rule: "SECRET", severity: "high", path: "a", message: "m", fingerprint: "fp1" },
    { rule: "SECRET", severity: "high", path: "a", message: "m", fingerprint: "fp2" },
  ]), "");
  const mine = interpret("K003", "/x", IDENTITY, 0, JSON.stringify([
    { rule: "SECRET", severity: "high", path: "a", message: "m", fingerprint: "fp2" },
    { rule: "SECRET", severity: "high", path: "a", message: "m", fingerprint: "fp1" },
  ]), "");
  expect(ofOwner(mine, theirs, PARENT, START).findings).toEqual([]);
});

test("startOf picks the nearest merge base across a criss-cross merge", () => {
  const dir = tempDir();
  const gitAt = (ts: number, ...args: string[]) => {
    const proc = Bun.spawnSync(["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-C", dir, ...args], {
      env: { ...process.env, ...GIT_ENV, GIT_AUTHOR_DATE: `@${ts} +0000`, GIT_COMMITTER_DATE: `@${ts} +0000` },
    });
    if (proc.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${proc.stderr.toString()}`);
    return proc.stdout.toString().trim();
  };
  gitAt(1000, "init", "-q", "-b", "main");
  tree(dir, { base: "b\n" });
  gitAt(1000, "add", "-A");
  gitAt(1000, "commit", "-q", "-m", "base");
  gitAt(1100, "checkout", "-q", "-b", "up");
  tree(dir, { u1: "1\n" });
  gitAt(2000, "add", "-A");
  gitAt(2000, "commit", "-q", "-m", "u1");
  const farther = gitAt(2000, "rev-parse", "HEAD");
  gitAt(1200, "checkout", "-q", "main");
  for (let i = 1; i <= 5; i++) {
    tree(dir, { [`m${i}`]: `${i}\n` });
    gitAt(1200 + i, "add", "-A");
    gitAt(1200 + i, "commit", "-q", "-m", `m${i}`);
  }
  const nearer = gitAt(1205, "rev-parse", "HEAD");
  gitAt(2100, "merge", "-q", "--no-edit", farther);
  gitAt(2101, "checkout", "-q", "up");
  gitAt(2101, "merge", "-q", "--no-edit", nearer);
  const upTip = gitAt(2101, "rev-parse", "HEAD");
  gitAt(2102, "checkout", "-q", "main");
  expect(gitAt(2102, "merge-base", "--all", "HEAD", upTip).split("\n").sort()).toEqual([farther, nearer].sort());
  expect(startOf(dir, [upTip])).toBe(nearer);
});

test("a clone in a folder with an unusual name is read too", () => {
  if (WINDOWS) return;
  const base = tempDir();
  for (const name of ["ctrl\x01dir", "repo-é-à-🚀", "tab\t\"q\"\\b"]) {
    const dir = repo({ "a.txt": `${name}\n` }, ORIGIN, join(base, name));
    const head = git(dir, "rev-parse", "HEAD");
    const out = checkout(dir, head);
    try {
      expect(readFileSync(join(out, "a.txt"), "utf8")).toBe(`${name}\n`);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }
});

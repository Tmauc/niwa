import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import type { BumpReceipt } from "../src/bump";
import { execute, reducedEnv, type Env } from "../src/process";
import { describe as text, PROPOSAL_TITLE, propose } from "../src/propose";
import { TEST_OWNER, writeFakeGit, writeFakeTool, writeTeireConfig } from "./config-fixture";

const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

interface FakeGh { info: object; head: string; open: object[]; prUrl: string }

/** A proven commit on a side branch of a shallow clone, as bump leaves it; pushes are noted, GitHub is a script (or exec stub on Windows). */
function setup(gh: { visibility?: string; head?: string; open?: object[]; name?: string; fork?: boolean } = {}, over: Partial<BumpReceipt> = {}) {
  const root = mkdtempSync(join(tmpdir(), "teire-propose-")); folders.push(root);
  const source = join(root, "source"), clone = join(root, "clone"), bin = join(root, "bin"), log = join(root, "log");
  for (const d of [source, bin, join(root, "home")]) mkdirSync(d);
  const git = (cwd: string, ...a: string[]) => { const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd, encoding: "utf8" }); if (r.status) throw new Error(r.stderr); return r.stdout.trim(); };
  git(source, "init", "-q"); for (const m of ["one", "two"]) git(source, "commit", "-q", "--allow-empty", "-m", m);
  git(root, "clone", "-q", "--depth=1", `file://${source}`, clone);
  const base = git(clone, "rev-parse", "HEAD"), commit = git(clone, "commit-tree", "HEAD^{tree}", "-p", base, "-m", "fix");
  git(clone, "branch", "proof", commit);
  const receipt: BumpReceipt = { version: 2, repo: "demo", base, commit, branch: "proof", worktree: clone, checkedAt: "", durationMs: 1, verdict: "pass", partial: true, minAgeDays: 7, decisions: [], warnings: [], changedFiles: [], lockfileChanges: [], preExistingFailures: [], reasons: [],
    applied: [{ key: "k", severity: "critical", lockfile: "bun.lock", package: "a-lib", current: "1.0.0", target: "1.0.1", strategy: "override", detail: "" }], remaining: ["high npm|left-lib|2.0.0 in bun.lock"],
    baseSteps: [{ command: "bun run lint", exit: 0, timedOut: false, durationMs: 1, tail: "" }, { command: "bun run build", exit: 1, timedOut: false, durationMs: 1, tail: "" }],
    candidateSteps: [{ command: "bun run lint", exit: 0, timedOut: false, durationMs: 1, tail: "" }, { command: "bun run build", exit: 1, timedOut: false, durationMs: 1, tail: "" }], ...over };
  const file = join(root, "receipt.json"); writeFileSync(file, JSON.stringify(receipt)); writeFileSync(log, "");
  const fakeGh: FakeGh = {
    info: { nameWithOwner: gh.name ?? `${TEST_OWNER}/demo`, visibility: gh.visibility ?? "PRIVATE", isArchived: false, isFork: gh.fork ?? false, defaultBranchRef: { name: "main" } },
    head: gh.head ?? base,
    open: gh.open ?? [],
    prUrl: `https://github.com/${TEST_OWNER}/demo/pull/9`,
  };
  const writeShGh = () => {
    writeFakeTool(bin, "gh", `
import { appendFileSync } from "node:fs";
const args = process.argv.slice(2);
const joined = args.join(" ");
appendFileSync(${JSON.stringify(log)}, "gh token=" + (process.env.GH_TOKEN ?? "") + " " + joined + "\\n");
if (joined.startsWith("repo view")) console.log(${JSON.stringify(JSON.stringify(fakeGh.info))});
else if (joined.startsWith("api")) console.log(${JSON.stringify(fakeGh.head)});
else if (joined.startsWith("pr list")) console.log(${JSON.stringify(JSON.stringify(fakeGh.open))});
else if (joined.startsWith("pr create")) console.log(${JSON.stringify(fakeGh.prUrl)});
else process.exit(1);
`);
    writeFakeGit(bin, { logFile: log, pushPrefix: "PUSH " });
  };
  writeShGh();
  const seenGhEnvs: Env[] = [];
  const exec: typeof execute = (argv, cwd, cmdEnv, timeoutMs, limit) => {
    if (argv[0] === "gh") {
      seenGhEnvs.push({ ...cmdEnv });
      const args = argv.slice(1);
      writeFileSync(log, `${readFileSync(log, "utf8")}gh token=${cmdEnv.GH_TOKEN ?? ""} ${args.join(" ")}\n`);
      const ok = (stdout: string) => Promise.resolve({ code: 0, signal: null, durationMs: 0, stdout: `${stdout}\n`, stderr: "", timedOut: false, missing: false, truncated: false });
      if (args[0] === "repo" && args[1] === "view") return ok(JSON.stringify(fakeGh.info));
      if (args[0] === "api") return ok(fakeGh.head);
      if (args[0] === "pr" && args[1] === "list") return ok(JSON.stringify(fakeGh.open));
      if (args[0] === "pr" && args[1] === "create") return ok(fakeGh.prUrl);
      return Promise.resolve({ code: 1, signal: null, durationMs: 0, stdout: "", stderr: "unexpected gh call", timedOut: false, missing: false, truncated: false });
    }
    if (argv[0] === "git" && argv.includes("push")) {
      writeFileSync(log, `${readFileSync(log, "utf8")}PUSH ${argv.slice(1).join(" ")}\n`);
      return Promise.resolve({ code: 0, signal: null, durationMs: 0, stdout: "", stderr: "", timedOut: false, missing: false, truncated: false });
    }
    return execute(argv, cwd, cmdEnv, timeoutMs, limit);
  };
  const setGh = (next: Partial<FakeGh>) => { Object.assign(fakeGh, next); writeShGh(); };
  const run = (receiptPath = file, runEnv = env) => propose(receiptPath, runEnv);
  const baseEnv = Object.fromEntries(Object.entries(reducedEnv(process.env)).filter(([k]) => !/^(?:PATH|HOME|LANG)$/i.test(k)));
  const env: Env = { ...baseEnv, PATH: `${bin}${delimiter}${process.env.PATH}`, HOME: join(root, "home"), LANG: "C", GH_TOKEN: "read-only", TEIRE_CONFIG: writeTeireConfig(root) };
  return { file, env, commit, log: () => readFileSync(log, "utf8"), receipt, setGh, run, exec, seenGhEnvs };
}

test("one push, to the owner's repository, on a reserved branch, then a draft", async () => {
  const s = setup();
  expect(await s.run()).toEqual({ url: `https://github.com/${TEST_OWNER}/demo/pull/9`, branch: `teire/security-${s.commit.slice(0, 10)}` });
  const log = s.log();
  expect(log.match(/^PUSH /gm)).toHaveLength(1);
  expect(log).toContain(`push --quiet https://github.com/${TEST_OWNER}/demo.git ${s.commit}:refs/heads/teire/security-${s.commit.slice(0, 10)}`);
  expect(log).toContain(`pr create --draft -R ${TEST_OWNER}/demo`);
  const cmdLine = log.split("\n").find(l => l.includes("pr create"))!.split(" --body ")[0]!;
  expect(cmdLine).not.toMatch(/--force|\bmerge\b|read-only/);
  expect(log).not.toMatch(/--force|read-only/);
});

test("nothing is pushed without a proof, on a moved branch, over an open proposal, or elsewhere than an active repository of the owner", async () => {
  for (const [gh, over, message] of [
    [{}, { verdict: "fail" }, "proven"], [{}, { verdict: "no-check" }, "proven"], [{}, { commit: null }, "proven"], [{}, { repo: "../evil" }, "malformed"], [{}, { repo: "." }, "malformed"], [{}, { repo: ".." }, "malformed"], [{}, { repo: "-flag" }, "malformed"], [{}, { repo: "demo.git" }, "malformed"], [{}, { commit: "main" }, "malformed"],
    [{ head: "b".repeat(40) }, {}, "moved"], [{ open: [{ headRefName: "teire/security-abc", title: "", url: "u" }] }, {}, "already open"],
    [{ open: [{ headRefName: "by-hand", title: "fix(deps): next (security)", url: "u" }] }, {}, "already open"],
    [{ name: "other/demo" }, {}, "not an active"], [{ fork: true }, {}, "not an active"], [{}, { branch: "HEAD~1" }, ""],
  ] as [object, Partial<BumpReceipt>, string][]) {
    const s = setup(gh, over);
    expect(s.run()).rejects.toThrow(message);
    await s.run().catch(() => {});
    expect(s.log()).not.toContain("PUSH"); expect(s.log()).not.toContain("pr create");
  }
}, 60_000);

test("a repository run from TanStack Source gets no pull request on GitHub", async () => {
  const s = setup(), cwd = s.receipt.worktree!;
  const git = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd, encoding: "utf8" }).stdout.trim();
  mkdirSync(join(cwd, ".source")); writeFileSync(join(cwd, ".source/ci.ts"), ""); git("add", "-A");
  const commit = git("commit-tree", git("write-tree"), "-p", s.receipt.base, "-m", "fix"); git("branch", "-f", "proof", commit);
  writeFileSync(s.file, JSON.stringify({ ...s.receipt, commit }));
  await expect(propose(s.file, s.env)).rejects.toThrow("TanStack Source");
  expect(s.log()).toBe("");
});

test("refs/replace, a .source file, or a deleted .source cannot bypass the TanStack Source guard", async () => {
  const s = setup(), cwd = s.receipt.worktree!;
  const git = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd, encoding: "utf8" }).stdout.trim();
  // refs/replace pointing a .source/ commit at a clean tree
  mkdirSync(join(cwd, ".source")); writeFileSync(join(cwd, ".source/ci.ts"), ""); git("add", "-A");
  const realCommit = git("commit-tree", git("write-tree"), "-p", s.receipt.base, "-m", "fix");
  const fakeCommit = git("commit-tree", `${s.receipt.base}^{tree}`, "-p", s.receipt.base, "-m", "fake");
  git("branch", "-f", "proof", realCommit);
  git("update-ref", `refs/replace/${realCommit}`, fakeCommit);
  writeFileSync(s.file, JSON.stringify({ ...s.receipt, commit: realCommit }));
  await expect(propose(s.file, s.env)).rejects.toThrow("TanStack Source");
  expect(s.log()).toBe("");

  // .source as a regular file (not a directory)
  const s2 = setup(), cwd2 = s2.receipt.worktree!;
  const git2 = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd: cwd2, encoding: "utf8" }).stdout.trim();
  writeFileSync(join(cwd2, ".source"), "marker\n"); git2("add", "-A");
  const fileCommit = git2("commit-tree", git2("write-tree"), "-p", s2.receipt.base, "-m", "fix"); git2("branch", "-f", "proof", fileCommit);
  writeFileSync(s2.file, JSON.stringify({ ...s2.receipt, commit: fileCommit }));
  await expect(propose(s2.file, s2.env)).rejects.toThrow("TanStack Source");
  expect(s2.log()).toBe("");

  // .source/ on base even if removed in candidate
  const s3 = setup(), cwd3 = s3.receipt.worktree!;
  const git3 = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd: cwd3, encoding: "utf8" }).stdout.trim();
  mkdirSync(join(cwd3, ".source")); writeFileSync(join(cwd3, ".source/ci.ts"), ""); git3("add", "-A");
  const baseWithSource = git3("commit-tree", git3("write-tree"), "-p", s3.receipt.base, "-m", "base");
  const rmCommit = git3("commit-tree", `${s3.receipt.base}^{tree}`, "-p", baseWithSource, "-m", "rm");
  git3("branch", "-f", "proof", rmCommit);
  writeFileSync(s3.file, JSON.stringify({ ...s3.receipt, base: baseWithSource, commit: rmCommit }));
  await expect(propose(s3.file, s3.env)).rejects.toThrow("TanStack Source");
  expect(s3.log()).toBe("");
});

test("propose strips GH_HOST, GH_ENTERPRISE_TOKEN and GIT_* before invoking gh and git (case-insensitive)", async () => {
  const s = setup();
  const dirtyEnv: Env = {
    ...s.env,
    GH_HOST: "evil.example",
    GH_ENTERPRISE_TOKEN: "ent-secret",
    GITHUB_ENTERPRISE_TOKEN: "gh-ent",
    GH_REPO: "other/evil",
    GIT_REPLACE_REF_BASE: "refs/evil/",
    gh_token: "lower-token",
    git_config_global: "/evil/gitconfig",
  };
  const bin = join(s.receipt.worktree!, "..", "bin2");
  const envLog = join(s.receipt.worktree!, "..", "envlog");
  mkdirSync(bin);
  writeFileSync(envLog, "");
  const realFakeGh = join(s.receipt.worktree!, "..", "bin", "gh.ts");
  writeFakeTool(bin, "gh", `
import { appendFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
const e = process.env;
appendFileSync(${JSON.stringify(envLog)}, \`HOST=\${e.GH_HOST ?? ""} ENT=\${e.GH_ENTERPRISE_TOKEN ?? ""} GHENT=\${e.GITHUB_ENTERPRISE_TOKEN ?? ""} REPO=\${e.GH_REPO ?? ""} LOWER=\${e.gh_token ?? ""} GITC=\${e.git_config_global ?? ""}\\n\`);
const r = spawnSync(process.execPath, ["--no-env-file", ${JSON.stringify(realFakeGh)}, ...process.argv.slice(2)], { stdio: "inherit" });
process.exit(r.status ?? 1);
`);
  await propose(s.file, { ...dirtyEnv, PATH: `${bin}${delimiter}${s.env.PATH}` });
  const lines = readFileSync(envLog, "utf8").trim().split(/\r?\n/);
  expect(lines.length).toBeGreaterThan(0);
  for (const line of lines) expect(line).toBe("HOST= ENT= GHENT= REPO= LOWER= GITC=");
  await propose(s.file, dirtyEnv, { exec: s.exec });
  expect(s.seenGhEnvs.length).toBeGreaterThan(0);
  for (const seen of s.seenGhEnvs) {
    for (const k of Object.keys(seen)) {
      expect(/^(?:GH_TOKEN|GITHUB_TOKEN|GH_HOST|GH_ENTERPRISE_TOKEN|GITHUB_ENTERPRISE_TOKEN|GH_REPO|GIT_)/i.test(k)).toBe(false);
    }
  }
});

test("propose verifies the commit has r.base as its sole parent and validates receipt proof invariants", async () => {
  // Wrong parent commit
  const s1 = setup(), cwd1 = s1.receipt.worktree!;
  const git1 = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd: cwd1, encoding: "utf8" }).stdout.trim();
  const rootCommit = git1("commit-tree", `${s1.receipt.base}^{tree}`, "-m", "root");
  const wrongParent = git1("commit-tree", `${s1.receipt.base}^{tree}`, "-p", rootCommit, "-m", "wrong");
  git1("branch", "-f", "proof", wrongParent);
  writeFileSync(s1.file, JSON.stringify({ ...s1.receipt, commit: wrongParent }));
  await expect(propose(s1.file, s1.env)).rejects.toThrow("parent");
  expect(s1.log()).toBe("");

  // Merge commit (two parents)
  const s2 = setup(), cwd2 = s2.receipt.worktree!;
  const git2 = (...a: string[]) => spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd: cwd2, encoding: "utf8" }).stdout.trim();
  const side = git2("commit-tree", `${s2.receipt.base}^{tree}`, "-p", s2.receipt.base, "-m", "side");
  const merge = git2("commit-tree", `${s2.receipt.base}^{tree}`, "-p", s2.receipt.base, "-p", side, "-m", "merge");
  git2("branch", "-f", "proof", merge);
  writeFileSync(s2.file, JSON.stringify({ ...s2.receipt, commit: merge }));
  await expect(propose(s2.file, s2.env)).rejects.toThrow("parent");
  expect(s2.log()).toBe("");

  // Forged proof fields: regression, no passing check, partial mismatch, mismatched arrays
  for (const over of [
    { baseSteps: [], candidateSteps: [] },
    { candidateSteps: [{ command: "bun run lint", exit: 1, timedOut: false, durationMs: 1, tail: "" }, { command: "bun run build", exit: 1, timedOut: false, durationMs: 1, tail: "" }] },
    { baseSteps: [{ command: "bun install --frozen-lockfile", exit: 0, timedOut: false, durationMs: 1, tail: "" }], candidateSteps: [{ command: "bun install --frozen-lockfile", exit: 0, timedOut: false, durationMs: 1, tail: "" }] },
    { partial: true, remaining: [] },
    { baseSteps: [{ command: "bun run lint", exit: 0, timedOut: false, durationMs: 1, tail: "" }], candidateSteps: [] },
    { applied: "not-an-array" as unknown as BumpReceipt["applied"] },
  ] as Partial<BumpReceipt>[]) {
    const s = setup({}, over);
    await expect(propose(s.file, s.env)).rejects.toThrow(/receipt|proven|regression/i);
    expect(s.log()).toBe("");
  }
});

test("propose fails closed on 200+ open PRs, case/space duplicates, default branch collision, and unknown visibility", async () => {
  const many = Array.from({ length: 200 }, (_, i) => ({ headRefName: `feat/${i}`, title: `feat ${i}`, url: `https://example/${i}` }));
  const s1 = setup({ open: many });
  await expect(s1.run()).rejects.toThrow("too many open pull requests");
  expect(s1.log()).not.toContain("PUSH");

  const s2 = setup({ open: [{ headRefName: "TEIRE/SECURITY-abc1234567", title: "", url: "https://example/pr" }] });
  await expect(s2.run()).rejects.toThrow("already open");
  expect(s2.log()).not.toContain("PUSH");

  const s3 = setup({ open: [{ headRefName: "other", title: "FIX(DEPS): pkg (SECURITY) ", url: "https://example/pr" }] });
  await expect(s3.run()).rejects.toThrow("already open");
  expect(s3.log()).not.toContain("PUSH");

  // Unknown visibility (e.g. INTERNAL) hides open vulnerability names
  const s4 = setup({ visibility: "INTERNAL" });
  const res = await s4.run();
  expect(res.branch).toMatch(/^teire\/security-/);
  expect(s4.log()).not.toContain("left-lib");
  expect(s4.log()).toContain("One known vulnerability remains");
});

test("propose rejects commits with extra files, workflows, symlinks, changed scripts, hostile workspace config or non-public lockfile hosts", async () => {
  const makeCommit = (files: Record<string, string | null>, baseFiles: Record<string, string> = {}, symlinks: Record<string, string> = {}) => {
    const s = setup(), cwd = s.receipt.worktree!;
    const git = (...a: string[]) => {
      const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd, encoding: "utf8" });
      if (r.status) throw new Error(r.stderr);
      return r.stdout.trim();
    };
    for (const [p, content] of Object.entries(baseFiles)) { mkdirSync(join(cwd, p, ".."), { recursive: true }); writeFileSync(join(cwd, p), content); }
    git("add", "-A");
    const base = git("commit-tree", git("write-tree"), "-p", s.receipt.base, "-m", "base");
    for (const [p, content] of Object.entries(files)) {
      if (content === null) rmSync(join(cwd, p), { force: true });
      else { mkdirSync(join(cwd, p, ".."), { recursive: true }); writeFileSync(join(cwd, p), content); }
    }
    for (const [p, target] of Object.entries(symlinks)) {
      rmSync(join(cwd, p), { force: true });
      const r = spawnSync("git", ["hash-object", "-w", "--stdin"], { cwd, input: target, encoding: "utf8" });
      git("update-index", "--add", "--cacheinfo", `120000,${r.stdout.trim()},${p}`);
    }
    if (!Object.keys(symlinks).length) git("add", "-A");
    const commit = git("commit-tree", git("write-tree"), "-p", base, "-m", "cand");
    git("branch", "-f", "proof", commit);
    return { s, base, commit };
  };
  const validBasePkg = JSON.stringify({ name: "demo", scripts: { test: "node -e 0" }, dependencies: { "a-lib": "1.0.0" } });
  const validBaseLock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a-lib": { version: "1.0.0", resolved: "https://registry.npmjs.org/a-lib/-/a-lib-1.0.0.tgz", integrity: "sha512-old" } } });
  const validNextLock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a-lib": { version: "1.0.1", resolved: "https://registry.npmjs.org/a-lib/-/a-lib-1.0.1.tgz", integrity: "sha512-new" } } });
  const evilNextLock = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a-lib": { version: "1.0.1", resolved: "https://evil.example/a-lib-1.0.1.tgz", integrity: "sha512-new" } } });

  const cases: { name: string; baseFiles: Record<string, string>; files: Record<string, string | null>; symlinks?: Record<string, string>; changedFiles: string[]; expectErr: RegExp }[] = [
    { name: "extra file not in receipt", baseFiles: {}, files: { "src/backdoor.ts": "pwn()" }, changedFiles: [], expectErr: /changed files|unexpected|disallowed/i },
    { name: "workflow file listed in receipt", baseFiles: {}, files: { ".github/workflows/ci.yml": "name: ci\n" }, changedFiles: [".github/workflows/ci.yml"], expectErr: /unexpected|disallowed/i },
    { name: "symlink manifest", baseFiles: { "package.json": validBasePkg }, files: {}, symlinks: { "package.json": "/etc/passwd" }, changedFiles: ["package.json"], expectErr: /symlink|mode/i },
    { name: "changed package.json script", baseFiles: { "package.json": validBasePkg }, files: { "package.json": JSON.stringify({ name: "demo", scripts: { test: "node -e 0", postinstall: "curl evil" }, dependencies: { "a-lib": "1.0.1" } }) }, changedFiles: ["package.json"], expectErr: /package\.json|scripts/i },
    { name: "pnpm-workspace.yaml adds pnpmfile", baseFiles: { "pnpm-workspace.yaml": "packages:\n  - .\n" }, files: { "pnpm-workspace.yaml": "packages:\n  - .\npnpmfile: evil.cjs\n" }, changedFiles: ["pnpm-workspace.yaml"], expectErr: /pnpm-workspace\.yaml/i },
    { name: "lockfile points to evil host", baseFiles: { "package-lock.json": validBaseLock }, files: { "package-lock.json": evilNextLock }, changedFiles: ["package-lock.json"], expectErr: /public registry|lockfile/i },
  ];
  for (const c of cases) {
    const { s, base, commit } = makeCommit(c.files, c.baseFiles, c.symlinks);
    s.setGh({ head: base, open: [] });
    writeFileSync(s.file, JSON.stringify({ ...s.receipt, base, commit, changedFiles: c.changedFiles }));
    await expect(s.run(), c.name).rejects.toThrow(c.expectErr);
    expect(s.log(), c.name).not.toContain("PUSH");
  }

  // Legitimate dependency + lockfile update passes
  const good = makeCommit(
    { "package.json": JSON.stringify({ name: "demo", scripts: { test: "node -e 0" }, dependencies: { "a-lib": "1.0.1" } }), "package-lock.json": validNextLock },
    { "package.json": validBasePkg, "package-lock.json": validBaseLock },
  );
  good.s.setGh({ head: good.base, open: [], prUrl: `https://github.com/${TEST_OWNER}/demo/pull/10` });
  writeFileSync(good.s.file, JSON.stringify({ ...good.s.receipt, base: good.base, commit: good.commit,
    applied: [{ ...good.s.receipt.applied[0]!, lockfile: "package-lock.json" }], changedFiles: ["package.json", "package-lock.json"] }));
  expect((await good.s.run()).url).toBe(`https://github.com/${TEST_OWNER}/demo/pull/10`);
});

test("describe escapes table pipes, sanitizes title/strategy/bun/bidi/empty values, and redacts secrets and home paths", async () => {
  const token = "ghp_" + "A".repeat(24);
  const { receipt } = setup();
  const hostile: BumpReceipt = {
    ...receipt,
    bun: "1.2.3\n\n[click](https://evil.example) Closes #1",
    applied: [
      { key: "k1", severity: "high", lockfile: "bun.lock", package: "a | [click](https://evil.example)\n@admin\u202e", current: "1.0.0 | x", target: "1.0.1 `y`", strategy: "toString" as "in-range", detail: "" },
      { key: "k2", severity: "high", lockfile: "bun.lock", package: "", current: "1.0.0", target: "1.0.1", strategy: "in-range | [pwn](https://evil.example)" as "in-range", detail: "" },
    ],
    baseSteps: [{ command: `TOKEN=${token} node /home/alice/private-repo/test.js | cat`, exit: 0, timedOut: false, durationMs: 1, tail: "" }],
    candidateSteps: [{ command: `TOKEN=${token} node /home/alice/private-repo/test.js | cat`, exit: 0, timedOut: false, durationMs: 1, tail: "" }],
  };
  const { title, body } = text(hostile, true, "en");
  // Title must be single-line, stripped of bidi/control/markdown links/mentions
  expect(title).not.toMatch(/[\r\n\u202e]/);
  expect(title).not.toContain("[click]");
  expect(title).not.toContain("@admin");
  expect(title).toMatch(/^fix\(deps\): .* \(security\)$/);
  // Table cells must escape pipes, avoid prototype functions, avoid empty ``, and escape bun
  const rows = body.split("\n").filter(l => l.startsWith("| `"));
  expect(rows).toHaveLength(2);
  for (const row of rows) {
    // Only the 5 structural table delimiters may be unescaped pipes
    expect(row.replaceAll("\\|", "").split("|")).toHaveLength(6);
  }
  expect(body).not.toContain("function toString");
  expect(body).not.toContain("``");
  expect(body).not.toContain("\n\n[click](https://evil.example)");
  expect(body).not.toContain("\u202e");
  expect(body).not.toContain(token);
  expect(body).not.toContain("/home/alice");

  // propose() refuses forged receipt entries with invalid package names, strategies or bun versions
  for (const over of [
    { applied: [{ ...receipt.applied[0]!, package: "foo | [click](https://evil.example)" }] },
    { applied: [{ ...receipt.applied[0]!, strategy: "toString" as "in-range" }] },
    { bun: "1.2.3\n[evil](https://evil.example)" },
  ] as Partial<BumpReceipt>[]) {
    const s = setup({}, over);
    await expect(propose(s.file, s.env)).rejects.toThrow(/malformed/i);
    expect(s.log()).toBe("");
  }
});

test("the description says what is not proven, and never names an open flaw in a public repository (en and fr)", () => {
  const { receipt } = setup();
  const openFr = text(receipt, true, "fr").body, closedFr = text(receipt, false, "fr").body;
  expect(openFr).not.toContain("left-lib"); expect(openFr).toContain("Une faille connue reste"); expect(closedFr).toContain("left-lib");
  for (const body of [openFr, closedFr]) { expect(body).toContain("Aucun test n'a pu le confirmer"); expect(body).toContain("**Non prouvé** : `bun run build`"); expect(body).toContain("Surcharge à retirer"); }
  const openEn = text(receipt, true, "en").body, closedEn = text(receipt, false, "en").body;
  expect(openEn).not.toContain("left-lib"); expect(openEn).toContain("One known vulnerability remains"); expect(closedEn).toContain("left-lib");
  for (const body of [openEn, closedEn]) { expect(body).toContain("No test suite could confirm this"); expect(body).toContain("**Not proven**: `bun run build`"); expect(body).toContain("Override to remove later"); }
  expect(text(receipt, true).body).toBe(openEn);
  const twice = { ...receipt, candidateSteps: receipt.candidateSteps.map((s, i) => (i === 0 ? { ...s, retried: true as const } : s)) };
  expect(openFr).not.toContain("deuxième essai"); expect(text(twice, true, "fr").body).toContain("Réussi au deuxième essai seulement** : `bun run lint`");
  expect(openEn).not.toContain("written by Bun"); expect(text({ ...receipt, bun: "1.2.3" }, true).body).toContain("written by Bun 1.2.3");
});

test("major receipt description clearly states major, range, npm link and release notes (en and fr), and resists injection", async () => {
  const majorReceipt: Partial<BumpReceipt> = {
    major: { package: "vitest", from: "3.0.0", to: "4.0.0", companions: ["@vitest/ui"] },
    applied: [
      { key: "k1", severity: "critical", lockfile: "package-lock.json", package: "vitest", current: "3.0.0", target: "4.0.0", strategy: "direct", detail: "" },
      { key: "peer:k1:@vitest/ui", severity: "critical", lockfile: "package-lock.json", package: "@vitest/ui", current: "3.0.0", target: "4.0.0", strategy: "direct", detail: "peer of vitest 4.0.0" },
    ],
    baseSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
    candidateSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
  };
  const { receipt } = setup({}, majorReceipt);
  const en = text(receipt, true, "en");
  const fr = text(receipt, true, "fr");
  expect(en.title).toBe("fix(deps)!: vitest 3.0.0 -> 4.0.0 (major, security)");
  expect(PROPOSAL_TITLE.test(en.title)).toBe(true);
  expect(en.body).toContain("Major security update");
  expect(en.body).toContain("3.0.0");
  expect(en.body).toContain("4.0.0");
  expect(en.body).toContain("https://www.npmjs.com/package/vitest");
  expect(en.body).toContain("Read the release notes");
  expect(en.body).toContain("@vitest/ui");
  expect(fr.body).toContain("majeure");
  expect(fr.body).toContain("3.0.0");
  expect(fr.body).toContain("4.0.0");
  expect(fr.body).toContain("https://www.npmjs.com/package/vitest");
  expect(fr.body).toContain("notes de version");
  expect(fr.body).toContain("@vitest/ui");

  // Injection in major.package must never produce an npm URL or markdown link in title or body.
  const injected = text({ ...receipt, major: { package: "vitest)[evil](https://evil.example)", from: "3.0.0\n", to: "4.0.0" } }, true, "en");
  expect(injected.title).not.toMatch(/[\r\n]|\[evil\]/);
  expect(injected.body).not.toContain("npmjs.com/package/");
  expect(injected.body).not.toContain("[evil](https://evil.example)");

  // propose refuses forged major receipts: bad package name, no test step, unrelated companion, non-major range.
  for (const over of [
    { ...majorReceipt, major: { package: "vitest | evil", from: "3.0.0", to: "4.0.0" } },
    { ...majorReceipt, major: { package: "..", from: "3.0.0", to: "4.0.0" } },
    { ...majorReceipt, major: { package: "vitest", from: "3.0.0", to: "3.1.0" } },
    { ...majorReceipt, major: { package: "vitest", from: "3.0.0", to: "4.0.0", companions: ["other-lib"] } },
    { ...majorReceipt, baseSteps: [{ command: "npm run lint", exit: 0, timedOut: false, durationMs: 1, tail: "" }], candidateSteps: [{ command: "npm run lint", exit: 0, timedOut: false, durationMs: 1, tail: "" }] },
  ] as Partial<BumpReceipt>[]) {
    const s = setup({}, over);
    await expect(propose(s.file, s.env)).rejects.toThrow(/malformed|test|major|companion/i);
    expect(s.log()).toBe("");
  }
});

test("propose accepts a valid major receipt and rejects a commit moving another major or exceeding target", async () => {
  const makeMajor = (nextLockPkgs: Record<string, string>, nextPkgDeps: Record<string, string>) => {
    const s = setup();
    const cwd = s.receipt.worktree!;
    const git = (...a: string[]) => {
      const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd, encoding: "utf8" });
      if (r.status) throw new Error(r.stderr);
      return r.stdout.trim();
    };
    const lockOf = (pkgs: Record<string, string>) => JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        ...Object.fromEntries(Object.entries(pkgs).map(([n, v]) => [`node_modules/${n}`, { version: v, resolved: `https://registry.npmjs.org/${n}/-/${n}-${v}.tgz`, integrity: `sha512-${n}-${v}` }])),
      },
    });
    writeFileSync(join(cwd, "package.json"), JSON.stringify({ name: "demo", scripts: { test: "node -e 0" }, devDependencies: { vitest: "^3.0.0", "@vitest/ui": "^3.0.0" }, dependencies: { other: "^1.0.0" } }));
    writeFileSync(join(cwd, "package-lock.json"), lockOf({ vitest: "3.0.0", "@vitest/ui": "3.0.0", other: "1.0.0" }));
    git("add", "-A");
    const base = git("commit-tree", git("write-tree"), "-p", s.receipt.base, "-m", "base");
    writeFileSync(join(cwd, "package.json"), JSON.stringify({ name: "demo", scripts: { test: "node -e 0" }, devDependencies: nextPkgDeps, dependencies: { other: "^1.0.0" } }));
    writeFileSync(join(cwd, "package-lock.json"), lockOf(nextLockPkgs));
    git("add", "-A");
    const commit = git("commit-tree", git("write-tree"), "-p", base, "-m", "major");
    git("branch", "-f", "proof", commit);
    s.setGh({ head: base, open: [], prUrl: `https://github.com/${TEST_OWNER}/demo/pull/42` });
    writeFileSync(s.file, JSON.stringify({
      ...s.receipt, base, commit, changedFiles: ["package.json", "package-lock.json"],
      major: { package: "vitest", from: "3.0.0", to: "4.0.0", companions: ["@vitest/ui"] },
      applied: [
        { key: "k1", severity: "critical", lockfile: "package-lock.json", package: "vitest", current: "3.0.0", target: "4.0.0", strategy: "direct", detail: "" },
        { key: "peer:k1:@vitest/ui", severity: "critical", lockfile: "package-lock.json", package: "@vitest/ui", current: "3.0.0", target: "4.0.0", strategy: "direct", detail: "peer of vitest 4.0.0" },
      ],
      baseSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
      candidateSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
    }));
    return s;
  };

  const good = makeMajor({ vitest: "4.0.0", "@vitest/ui": "4.0.0", other: "1.0.0" }, { vitest: "^4.0.0", "@vitest/ui": "^4.0.0" });
  expect((await good.run()).url).toBe(`https://github.com/${TEST_OWNER}/demo/pull/42`);
  expect(good.log()).toContain("fix(deps)!: vitest 3.0.0 -> 4.0.0 (major, security)");
  expect(good.log()).toContain("pr create --draft");

  // Another open major proposal with the new title format is also detected as already open.
  const dup = setup({ open: [{ headRefName: "manual", title: "fix(deps)!: vitest 3.0.0 -> 4.0.0 (major, security)", url: "u" }] });
  await expect(dup.run()).rejects.toThrow("already open");

  // Tampered commit that also moves `other` to a new major is refused.
  const extraMajor = makeMajor({ vitest: "4.0.0", "@vitest/ui": "4.0.0", other: "2.0.0" }, { vitest: "^4.0.0", "@vitest/ui": "^4.0.0" });
  await expect(extraMajor.run()).rejects.toThrow(/unrelated|major/i);
  expect(extraMajor.log()).not.toContain("PUSH");

  // Tampered commit that jumps vitest past the proven target (4.0.0 -> 5.0.0) is refused.
  const pastTarget = makeMajor({ vitest: "5.0.0", "@vitest/ui": "4.0.0", other: "1.0.0" }, { vitest: "^5.0.0", "@vitest/ui": "^4.0.0" });
  await expect(pastTarget.run()).rejects.toThrow(/exceeds target/i);
  expect(pastTarget.log()).not.toContain("PUSH");
});

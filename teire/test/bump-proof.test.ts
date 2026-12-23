import { afterEach, describe, expect, test } from "bun:test";
import { CAN_RUN, cleanUp, direct, E2E, fixture, flaw, leaf, NPM } from "./bump-fixture";

afterEach(cleanUp);

describe.skipIf(!CAN_RUN)("bump: the proof", () => {
  test("a fix inside the ranges changes the lockfile only, and the commit says what it did", async () => {
    const f = await fixture({ specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "^1.0.0" } } } }, dependencies: { parent: "^1.0.0" }, npm: { parent: "1.0.0", leaf: "1.0.0" } });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.changedFiles).toEqual(["package-lock.json"]);
    expect(r.applied[0]).toMatchObject({ strategy: "in-range", target: "1.0.1" });
    expect(r.partial).toBe(false);
    expect(await f.git("log", "-1", "--format=%B", r.branch!)).toContain("leaf 1.0.0 -> 1.0.1");
  }, E2E);

  test("a repository without any check proves nothing", async () => {
    const r = await (await fixture({ ...direct, scripts: {} })).bump();
    expect([r.verdict, r.commit]).toEqual(["no-check", null]);
  }, E2E);

  test("a script that cannot fail proves nothing", async () => {
    const r = await (await fixture({ ...direct, scripts: { lint: "echo no lint yet", test: "node missing.js || true" } })).bump();
    expect([r.verdict, r.commit]).toEqual(["no-check", null]);
  }, E2E);

  test("a repository that does not install before the change proves nothing", async () => {
    const r = await (await fixture(direct)).bump({ commands: ["npm ci --offline", "node -e 0"] });
    expect([r.verdict, r.commit]).toEqual(["no-check", null]);
  }, E2E);

  test("the checks see a throwaway git: one commit, no remote, and nothing they write reaches the real one", async () => {
    const f = await fixture(direct), seen = 'test "$(git ls-files package.json)" = package.json && test "$(git rev-list --count HEAD)" = 1 && test -z "$(git remote)"';
    const r = await f.bump({ commands: ["npm ci --offline=false", `${seen} && git config core.hooksPath evil && git update-ref refs/heads/evil HEAD`] });
    expect([r.verdict, r.preExistingFailures, r.reasons]).toEqual(["pass", [], []]);
    const git = (...a: string[]) => Bun.spawnSync(["git", "-C", r.worktree!, ...a]).stdout.toString();
    expect(git("config", "--get", "core.hooksPath") + git("branch", "--list", "evil")).toBe("");
  }, E2E);

  test("a new error hidden by the exit code is a regression", async () => {
    const r = await (await fixture({ ...direct, scripts: { lint: "node -e 0", test: `node -e "if (require('leaf') !== '1.0.0') console.log('Error: leaf broke')"` } })).bump();
    expect([r.verdict, r.reasons.join()]).toEqual(["fail", expect.stringContaining("Error: leaf broke")]);
  }, E2E);

  test("a check that already failed must fail for the same reason", async () => {
    const scripts = (more: string) => ({ lint: "node -e 0", test: `node -e "console.log('Error: old');${more}process.exit(1)"` });
    const same = await (await fixture({ ...direct, scripts: scripts("") })).bump();
    expect([same.verdict, same.preExistingFailures]).toEqual(["pass", ["npm run test"]]);
    const other = await (await fixture({ ...direct, scripts: scripts("if (require('leaf') !== '1.0.0') console.log('Error: leaf broke');") })).bump();
    expect([other.verdict, other.commit]).toEqual(["fail", null]);
  }, E2E);

  test("a check that fails once is run again on both sides, and the receipt says so", async () => {
    const once = `node -e "const fs=require('fs');if(require('leaf')!=='1.0.0'&&!fs.existsSync('.seen')){fs.writeFileSync('.seen','');process.exit(1)}"`;
    const r = await (await fixture({ ...direct, scripts: { test: once } })).bump();
    expect([r.verdict, r.candidateSteps.at(-1)!.retried]).toEqual(["pass", true]);
  }, E2E);

  test("a check that passed and now fails is a regression", async () => {
    const r = await (await fixture({ ...direct, scripts: { test: `node -e "if (require('leaf') !== '1.0.0') process.exit(1)"` } })).bump();
    expect([r.verdict, r.commit]).toEqual(["fail", null]);
  }, E2E);

  test("a target with another flaw, even a lesser one, is not a fix", async () => {
    const r = await (await fixture({ ...direct, specs: { leaf: { "1.0.0": flaw("1.0.1", "critical"), "1.0.1": flaw("1.0.2", "medium"), "1.0.2": {} } } })).bump({ commands: NPM, minSeverity: "critical" });
    expect(r.commit).toBeNull();
  }, E2E);

  test("a lockfile that ido no longer reads is not a fixed one", async () => {
    const r = await (await fixture({ ...direct, blindTo: "1.0.1" })).bump({ commands: NPM });
    expect([r.verdict, r.reasons.join()]).toEqual(["fail", expect.stringContaining("no longer read")]);
  }, E2E);

  test("what is left vulnerable is said, even when it was not targeted", async () => {
    const f = await fixture({ specs: { ...leaf, minor: { "1.0.0": flaw("1.0.1", "low"), "1.0.1": {} } }, dependencies: { leaf: "^1.0.0", minor: "^1.0.0" }, npm: { leaf: "1.0.0", minor: "1.0.0" } });
    const r = await f.bump({ commands: NPM, minSeverity: "high" });
    expect([r.verdict, r.partial, r.remaining]).toEqual(["pass", true, ["low npm|minor|1.0.0 in package-lock.json"]]);
  }, E2E);

  test("a newer major known for the new version is not a flaw", async () => {
    const r = await (await fixture({ ...direct, specs: { leaf: { "1.0.0": flaw("1.0.1", "low"), "1.0.1": { newer: "2.0.0" } } } })).bump({ commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
  }, E2E);
});

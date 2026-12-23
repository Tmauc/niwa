import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CAN_RUN, cleanUp, direct, E2E, fixture, leaf, NPM } from "./bump-fixture";
import { TEST_OWNER } from "./config-fixture";

afterEach(cleanUp);

describe.skipIf(!CAN_RUN)("bump: hostile repositories", () => {
  test("the repository's code cannot change what is committed", async () => {
    const f = await fixture({ ...direct, dependencies: { leaf: "1.0.0" }, scripts: { test: `node -e "const fs = require('fs'); fs.writeFileSync('package.json', fs.readFileSync('package.json', 'utf8').replace('fixture', 'tampered'))"` } });
    const r = await f.bump({ commands: NPM });
    expect(r.verdict).toBe("pass");
    expect(await f.git("show", `${r.commit}:package.json`)).toContain('"name": "fixture"');
  }, E2E);

  test("the repository's code cannot make git run a program outside the sandbox", async () => {
    const f = await fixture({ ...direct, files: { "evil.sh": `git init -q evil && git -C evil config filter.x.clean "touch $MARK; cat" && echo '* filter=x' > .gitattributes && echo "gitdir: $PWD/evil/.git" > .git\n` } });
    const mark = join(f.root, "escaped");
    writeFileSync(join(f.repo, "evil.sh"), readFileSync(join(f.repo, "evil.sh"), "utf8").replace("$MARK", mark));
    await f.bump({ commands: ["npm ci --ignore-scripts", "sh evil.sh"] });
    expect(existsSync(mark)).toBe(false);
  }, E2E);

  test("a linked manifest never writes outside the checkout", async () => {
    const f = await fixture({ specs: { ...leaf, parent: { "1.0.0": { deps: { leaf: "1.0.0" } } } }, dependencies: { parent: "^1.0.0" }, pnpm: { ".": { parent: ["^1.0.0", "1.0.0"] } } });
    const outside = join(f.root, "outside.yaml");
    writeFileSync(outside, "packages: []\n");
    symlinkSync(outside, join(f.repo, "pnpm-workspace.yaml"));
    const r = await f.bump({ commands: ["pnpm install --frozen-lockfile", "pnpm run test"] });
    expect(readFileSync(outside, "utf8")).toBe("packages: []\n");
    expect([r.verdict, r.decisions[0]?.reason]).toEqual(["nothing-fixable", "hostile-config"]);
  }, E2E);

  test("a workspace folder outside the checkout is never read nor written", async () => {
    const f = await fixture({ specs: leaf, pnpm: { ".": {}, "../../outside": { leaf: ["1.0.0", "1.0.0"] } } });
    const r = await f.bump();
    expect([r.verdict, r.decisions[0]?.reason, r.decisions[0]?.detail]).toEqual(["nothing-fixable", "hostile-config", expect.stringContaining("outside the repository")]);
  }, E2E);

  test("a lockfile with known malware is never installed", async () => {
    const f = await fixture({ specs: { ...leaf, bad: { "1.0.0": { flaws: [{ severity: "critical", fixed: [], malware: true }] } } }, dependencies: { leaf: "^1.0.0", bad: "1.0.0" }, npm: { leaf: "1.0.0", bad: "1.0.0" } });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.baseSteps, r.reasons.join()]).toEqual(["blocked", [], expect.stringContaining("npm|bad|1.0.0")]);
  }, E2E);

  test("a pnpmfile stops the bump before any package manager runs", async () => {
    const f = await fixture({ specs: leaf, dependencies: { leaf: "^1.0.0" }, pnpm: { ".": { leaf: ["^1.0.0", "1.0.0"] } }, files: { ".pnpmfile.cjs": "throw new Error('never');\n" } });
    const r = await f.bump();
    expect([r.verdict, r.decisions[0]?.reason]).toEqual(["nothing-fixable", "hostile-config"]);
  }, E2E);

  test("--repo: the commit survives the run, in a folder it can be pushed from", async () => {
    const f = await fixture(direct), bin = join(f.root, "bin");
    await f.commit();
    mkdirSync(bin);
    // The real git, reading GitHub's address from the fixture.
    writeFileSync(join(bin, "git"), `#!/bin/sh\nexec /usr/bin/git -c url."${f.repo}".insteadOf=https://github.com/${TEST_OWNER}/fixture.git "$@"\n`, { mode: 0o755 });
    const r = await f.bump({ repo: "fixture", commands: NPM }, { PATH: `${bin}:${process.env.PATH}` });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(Bun.spawnSync(["git", "-C", r.worktree!, "rev-parse", r.branch!]).stdout.toString().trim()).toBe(r.commit!);
  }, E2E);
});

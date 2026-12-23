import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { delimiter, join } from "node:path";
import { compareLockfiles, parseLockfile } from "../src/lockfile";
import { describe as describePr, propose } from "../src/propose";
import { REGISTRY_HOSTS } from "../src/proxy";
import { CAN_RUN, cleanUp, E2E, fixture, flaw, FRESH, NPM } from "./bump-fixture";
import { TEST_OWNER, writeFakeGit, writeFakeTool } from "./config-fixture";

afterEach(cleanUp);

const PNPM = ["pnpm install --frozen-lockfile", "pnpm run test"];

describe.skipIf(!CAN_RUN)("bump: parent upgrades for transitive majors", () => {
  test("npm: raises both in-range parents to fix a transitive major, lockfile only and no override", async () => {
    const f = await fixture({
      specs: {
        "gp-a": { "1.0.0": { deps: { "parent-a": "^2.0.0" } } },
        "gp-b": { "1.0.0": { deps: { "parent-b": "^9.0.0" } } },
        "parent-a": { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        "parent-b": { "9.1.0": { deps: { leaf: "^7.0.0" } }, "9.2.2": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.0.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { "gp-a": "^1.0.0", "gp-b": "^1.0.0" },
      npm: { "gp-a": "1.0.0", "gp-b": "1.0.0", "parent-a": "2.0.3", "parent-b": "9.1.0", leaf: "7.3.0" },
      scripts: { test: `node -e "if (require('leaf') !== '8.1.1' && require('leaf') !== '7.3.0') process.exit(1)"` },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.changedFiles).toEqual(["package-lock.json"]);
    expect(r.remaining).toEqual([]);
    expect(r.partial).toBe(false);
    expect(r.applied.map(a => `${a.package} ${a.current}->${a.target} (${a.strategy})`).sort()).toEqual([
      "parent-a 2.0.3->2.1.0 (in-range)",
      "parent-b 9.1.0->9.2.2 (in-range)",
    ]);
    for (const a of r.applied) {
      expect(a.detail).toContain("leaf 7.3.0");
      expect(a.parentFix).toEqual({ package: "leaf", current: "7.3.0" });
    }
    const lock = await f.git("show", `${r.commit}:package-lock.json`);
    expect(lock).not.toContain('"version": "7.3.0"');
    expect(lock).toContain('"version": "8.1.1"');
    expect(lock).toContain('"version": "2.1.0"');
    expect(lock).toContain('"version": "9.2.2"');
    expect(await f.git("show", `${r.commit}:package.json`)).not.toContain("overrides");

    // Check lockfile comparison with the same targets propose() passes (allowing the fake test registry host).
    const beforeGraph = parseLockfile("npm", await f.git("show", `${r.base}:package-lock.json`), [...REGISTRY_HOSTS, "fake-registry.test"]);
    const afterGraph = parseLockfile("npm", lock, [...REGISTRY_HOSTS, "fake-registry.test"]);
    expect(compareLockfiles(beforeGraph, afterGraph, r.applied.map(a => a.package)).problems).toEqual([]);
    const desc = describePr(r, true, "en");
    expect(desc.title).toBe("fix(deps): parent-a, parent-b (security)");
    expect(desc.body).toContain("lockfile only");
  }, E2E);

  test("propose accepts a valid parent-upgrade receipt and still rejects an unrelated major", async () => {
    const f = await fixture({
      specs: { leaf: { "1.0.0": {} } },
      dependencies: { "gp-a": "^1.0.0", "gp-b": "^1.0.0" },
    });
    await f.commit();
    const git = (...a: string[]) => {
      const r = spawnSync("git", ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...a], { cwd: f.repo, encoding: "utf8" });
      if (r.status) throw new Error(r.stderr);
      return r.stdout.trim();
    };
    const lockOf = (pkgs: Record<string, { version: string; deps?: Record<string, string> }>) => JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        ...Object.fromEntries(Object.entries(pkgs).map(([path, p]) => {
          const n = path.split("node_modules/").at(-1)!;
          return [`node_modules/${path}`, {
            version: p.version,
            resolved: `https://registry.npmjs.org/${n}/-/${n}-${p.version}.tgz`,
            integrity: `sha512-${n}-${p.version}`,
            ...(p.deps ? { dependencies: p.deps } : {}),
          }];
        })),
      },
    });
    writeFileSync(join(f.repo, "package-lock.json"), lockOf({
      "gp-a": { version: "1.0.0", deps: { "parent-a": "^2.0.0" } },
      "gp-b": { version: "1.0.0", deps: { "parent-b": "^9.0.0" } },
      "parent-a": { version: "2.0.3", deps: { leaf: "^7.0.0" } },
      "parent-b": { version: "9.1.0", deps: { leaf: "^7.0.0" } },
      leaf: { version: "7.3.0" },
      other: { version: "1.0.0" },
    }));
    mkdirSync(join(f.repo, "sub"));
    const sub = "sub/package-lock.json";
    const subLock = (version: string) => lockOf({ "parent-a": { version: "2.1.0", deps: { leaf: "^8.0.0" } }, leaf: { version } });
    writeFileSync(join(f.repo, sub), subLock("8.0.0"));
    git("add", "-A");
    const base = git("commit-tree", git("write-tree"), "-p", git("rev-parse", "HEAD"), "-m", "base");
    const makeCand = (otherVersion: string, subVersion = "8.0.0", keepOld?: "both" | "leaf") => {
      writeFileSync(join(f.repo, sub), subLock(subVersion));
      writeFileSync(join(f.repo, "package-lock.json"), lockOf({
        "gp-a": { version: "1.0.0", deps: { "parent-a": "^2.0.0" } },
        "gp-b": { version: "1.0.0", deps: { "parent-b": "^9.0.0" } },
        "parent-a": { version: "2.1.0", deps: { leaf: "^8.0.0" } },
        "parent-b": { version: "9.2.2", deps: { leaf: "^8.0.0" } },
        leaf: { version: "8.1.1" },
        ...(keepOld === "both" ? { "other/node_modules/parent-a": { version: "2.0.3", deps: { leaf: "^7.0.0" } } } : {}),
        ...(keepOld ? { "other/node_modules/leaf": { version: "7.3.0" } } : {}),
        other: { version: otherVersion },
      }));
      git("add", "-A");
      const commit = git("commit-tree", git("write-tree"), "-p", base, "-m", "cand");
      git("branch", "-f", "proof", commit);
      return commit;
    };
    const bin = join(f.root, "bin"), log = join(f.root, "gh.log");
    mkdirSync(bin); writeFileSync(log, "");
    writeFakeTool(bin, "gh", `
import { appendFileSync } from "node:fs";
const args = process.argv.slice(2).join(" ");
appendFileSync(${JSON.stringify(log)}, args + "\\n");
if (args.startsWith("repo view")) console.log(JSON.stringify({ nameWithOwner: "${TEST_OWNER}/fixture", visibility: "PRIVATE", isArchived: false, isFork: false, defaultBranchRef: { name: "main" } }));
else if (args.startsWith("api")) console.log(${JSON.stringify(base)});
else if (args.startsWith("pr list")) console.log("[]");
else if (args.startsWith("pr create")) console.log("https://github.com/${TEST_OWNER}/fixture/pull/7");
else process.exit(1);
`);
    writeFakeGit(bin, { logFile: log, pushPrefix: "PUSH " });
    const receiptBase = {
      version: 2 as const, repo: "fixture", base, branch: "proof", worktree: f.repo,
      checkedAt: "", durationMs: 1, verdict: "pass" as const, partial: false, minAgeDays: 7,
      applied: [
        { key: "k", severity: "high" as const, lockfile: "package-lock.json", package: "parent-a", current: "2.0.3", target: "2.1.0", strategy: "in-range" as const, detail: "fixes leaf 7.3.0 -> 8.1.1 (parent upgrade)" },
        { key: "k", severity: "high" as const, lockfile: "package-lock.json", package: "parent-b", current: "9.1.0", target: "9.2.2", strategy: "in-range" as const, detail: "fixes leaf 7.3.0 -> 8.1.1 (parent upgrade)" },
      ],
      decisions: [], remaining: [], warnings: [], changedFiles: ["package-lock.json"], lockfileChanges: [],
      baseSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
      candidateSteps: [{ command: "npm run test", exit: 0, timedOut: false, durationMs: 1, tail: "" }],
      preExistingFailures: [], reasons: [],
    };
    const receiptFile = join(f.root, "out/propose-receipt.json");
    const submit = () => propose(receiptFile, { ...f.env, PATH: `${bin}${delimiter}${f.env.PATH}` });
    mkdirSync(join(f.root, "out"), { recursive: true });
    writeFileSync(receiptFile, JSON.stringify({ ...receiptBase, commit: makeCand("1.0.0") }));
    const pr = await submit();
    expect(pr.url).toBe(`https://github.com/${TEST_OWNER}/fixture/pull/7`);

    const remaining = ["high npm|leaf|8.0.0 in sub/package-lock.json"];
    const partial = { ...receiptBase, remaining, commit: makeCand("1.0.0") };
    writeFileSync(receiptFile, JSON.stringify(partial));
    await expect(submit()).rejects.toThrow(/malformed receipt/);
    writeFileSync(receiptFile, JSON.stringify({ ...partial, partial: true }));
    expect((await submit()).url).toBe(pr.url);

    const actions = receiptBase.applied.map(a => ({ ...a, parentFix: { package: "leaf", current: "7.3.0" } }));
    const unproven = { ...actions[0]!, lockfile: sub };
    writeFileSync(receiptFile, JSON.stringify({ ...receiptBase, applied: [...actions, unproven], commit: makeCand("1.0.0") }));
    await expect(submit()).rejects.toThrow(/lockfile/i);
    for (const keep of ["both", "leaf"] as const) {
      writeFileSync(receiptFile, JSON.stringify({ ...receiptBase, applied: actions, commit: makeCand("1.0.0", "8.0.0", keep) }));
      await expect(submit()).rejects.toThrow(/still locked/i);
    }

    // A direct patch here must not make leaf a direct target in the other lockfile.
    const multi = {
      ...receiptBase, changedFiles: ["package-lock.json", sub],
      applied: [...receiptBase.applied, { ...receiptBase.applied[0], key: "sub", lockfile: sub,
        package: "leaf", current: "8.0.0", target: "8.1.1", detail: "lockfile only" }],
    };
    writeFileSync(receiptFile, JSON.stringify({ ...multi, commit: makeCand("1.0.0", "8.1.1") }));
    expect((await submit()).url).toBe(pr.url);
    writeFileSync(receiptFile, JSON.stringify({ ...receiptBase, changedFiles: multi.changedFiles, commit: makeCand("1.0.0", "8.1.1") }));
    await expect(submit()).rejects.toThrow(/lockfile/i);

    writeFileSync(receiptFile, JSON.stringify({ ...receiptBase, commit: makeCand("2.0.0") }));
    await expect(submit()).rejects.toThrow(/unrelated|major/i);
  }, E2E);

  test("bun lockfile: compareLockfiles allows parents moving a transitive dependency across majors", () => {
    const base = parseLockfile("bun", JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": {} },
      packages: {
        "gp-a": ["gp-a@1.0.0", "", { dependencies: { "parent-a": "^2.0.0" } }, "sha512-ga"],
        "gp-b": ["gp-b@1.0.0", "", { dependencies: { "parent-b": "^9.0.0" } }, "sha512-gb"],
        "parent-a": ["parent-a@2.0.3", "", { dependencies: { leaf: "^7.0.0" } }, "sha512-pa1"],
        "parent-b": ["parent-b@9.1.0", "", { dependencies: { leaf: "^7.0.0" } }, "sha512-pb1"],
        leaf: ["leaf@7.3.0", "", {}, "sha512-l1"],
      },
    }));
    const next = parseLockfile("bun", JSON.stringify({
      lockfileVersion: 1,
      workspaces: { "": {} },
      packages: {
        "gp-a": ["gp-a@1.0.0", "", { dependencies: { "parent-a": "^2.0.0" } }, "sha512-ga"],
        "gp-b": ["gp-b@1.0.0", "", { dependencies: { "parent-b": "^9.0.0" } }, "sha512-gb"],
        "parent-a": ["parent-a@2.1.0", "", { dependencies: { leaf: "^8.0.0" } }, "sha512-pa2"],
        "parent-b": ["parent-b@9.2.2", "", { dependencies: { leaf: "^8.0.0" } }, "sha512-pb2"],
        leaf: ["leaf@8.1.1", "", {}, "sha512-l2"],
      },
    }));
    expect(compareLockfiles(base, next, ["parent-a", "parent-b"]).problems).toEqual([]);
  });

  test("pnpm: raises both in-range parents to fix a transitive major, without pnpm-workspace.yaml", async () => {
    const f = await fixture({
      specs: {
        "gp-a": { "1.0.0": { deps: { "parent-a": "^2.0.3" } } },
        "gp-b": { "1.0.0": { deps: { "parent-b": "^9.1.0" } } },
        "parent-a": { "2.0.3": { deps: { leaf: "^7.3.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        "parent-b": { "9.1.0": { deps: { leaf: "^7.3.0" } }, "9.2.2": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { "gp-a": "^1.0.0", "gp-b": "^1.0.0" },
      pnpm: { ".": { "gp-a": ["^1.0.0", "1.0.0"], "gp-b": ["^1.0.0", "1.0.0"] } },
    });
    const r = await f.bump({ commands: PNPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.changedFiles).toEqual(["pnpm-lock.yaml"]);
    expect(r.remaining).toEqual([]);
    expect(r.applied.map(a => `${a.package} ${a.current}->${a.target} (${a.strategy})`).sort()).toEqual([
      "parent-a 2.0.3->2.1.0 (in-range)",
      "parent-b 9.1.0->9.2.2 (in-range)",
    ]);
    const lock = await f.git("show", `${r.commit}:pnpm-lock.yaml`);
    expect(lock).not.toContain("leaf@7.3.0");
    expect(lock).toContain("leaf@8.1.1");
  }, E2E);

  test("one parent blocking keeps major-needed, names the blocker and what it accepts, and mentions one level only", async () => {
    const f = await fixture({
      specs: {
        "gp-a": { "1.0.0": { deps: { "parent-a": "^2.0.0" } } },
        "gp-b": { "1.0.0": { deps: { "parent-b": "~9.1.0" } } },
        "parent-a": { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        "parent-b": { "9.1.0": { deps: { leaf: "^7.0.0" } }, "9.2.2": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { "gp-a": "^1.0.0", "gp-b": "^1.0.0" },
      npm: { "gp-a": "1.0.0", "gp-b": "1.0.0", "parent-a": "2.0.3", "parent-b": "9.1.0", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions.find(x => x.package === "leaf")!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent-b@9.1.0");
    expect(d.detail).toContain("gp-b@1.0.0");
    expect(d.detail).toContain("~9.1.0");
    expect(d.detail).toContain("one level only");
  }, E2E);

  test("a parent whose fix version is too fresh keeps major-needed", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { publishedAt: FRESH, deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent@2.0.3");
    expect(d.detail).toContain("too fresh");
    expect(d.detail).toContain("one level only");
  }, E2E);

  test("a deprecated parent candidate is skipped, keeping major-needed if none remains", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deprecated: "broken", deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent@2.0.3");
    expect(d.detail).toContain("deprecated");
  }, E2E);

  test("a parent range that refuses the newer parent keeps major-needed and names what it accepts", async () => {
    const f = await fixture({
      specs: {
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { parent: "~2.0.0" },
      npm: { parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent@2.0.3");
    expect(d.detail).toContain("~2.0.0");
    expect(d.detail).toContain("one level only");
  }, E2E);

  test("a parent directly declared with a wide range fixes the transitive major via lockfile only", async () => {
    const f = await fixture({
      specs: {
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { parent: "^2.0.0" },
      npm: { parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.changedFiles).toEqual(["package-lock.json"]);
    expect(r.applied[0]).toMatchObject({ package: "parent", current: "2.0.3", target: "2.1.0", strategy: "in-range" });
    expect(await f.git("show", `${r.commit}:package-lock.json`)).toContain('"version": "8.1.1"');
    expect(await f.git("show", `${r.commit}:package-lock.json`)).not.toContain('"version": "7.3.0"');
  }, E2E);

  test("a parent candidate that is itself vulnerable is caught and never committed", async () => {
    // Case 1: parent@2.1.0 has a new vulnerability discovered by the rescan.
    const f1 = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" }, ...flaw("2.2.0") }, "2.2.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r1 = await f1.bump({ commands: NPM });
    expect([r1.verdict, r1.commit]).toEqual(["fail", null]);
    expect(r1.reasons.join("; ")).toContain("new vulnerabilities");

    // Case 2: parent@2.0.3 is already vulnerable (fixed in 2.2.0); 2.1.0 is skipped and 2.2.0 is chosen.
    const f2 = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" }, ...flaw("2.2.0") }, "2.1.0": { deps: { leaf: "^8.0.0" } }, "2.2.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r2 = await f2.bump({ commands: NPM });
    expect([r2.verdict, r2.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r2.remaining).toEqual([]);
    expect(r2.applied.every(a => a.package === "parent" && a.target === "2.2.0")).toBe(true);
  }, E2E);

  test("when the newer parent drops the vulnerable package completely, it passes lockfile only", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": {} },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.why]).toEqual(["pass", "[[],[],[]]"]);
    expect(r.changedFiles).toEqual(["package-lock.json"]);
    expect(r.remaining).toEqual([]);
    expect(r.applied[0]).toMatchObject({ package: "parent", current: "2.0.3", target: "2.1.0", strategy: "in-range" });
    expect(r.applied[0]!.detail).toContain("drops leaf 7.3.0");
    expect(await f.git("show", `${r.commit}:package-lock.json`)).not.toContain("leaf");
  }, E2E);

  test("a directly declared vulnerable package stays major-needed", async () => {
    const f = await fixture({
      specs: {
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { parent: "^2.0.0", leaf: "^7.0.0" },
      npm: { parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    expect(r.decisions.find(d => d.package === "leaf")?.reason).toBe("major-needed");
  }, E2E);

  test("a fixed version of the vulnerable package that is too fresh keeps major-needed", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": { publishedAt: FRESH } },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("too fresh");
  }, E2E);

  test("a repo override pinning one parent keeps major-needed without upgrading the other parent alone", async () => {
    const f = await fixture({
      specs: {
        "gp-a": { "1.0.0": { deps: { "parent-a": "^2.0.3" } } },
        "gp-b": { "1.0.0": { deps: { "parent-b": "^9.1.0" } } },
        "parent-a": { "2.0.3": { deps: { leaf: "^7.3.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        "parent-b": { "9.1.0": { deps: { leaf: "^7.3.0" } }, "9.2.2": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { "gp-a": "^1.0.0", "gp-b": "^1.0.0" },
      pnpm: { ".": { "gp-a": ["^1.0.0", "1.0.0"], "gp-b": ["^1.0.0", "1.0.0"] } },
      overrides: { "gp-b>parent-b": "9.1.0" },
      files: { "pnpm-workspace.yaml": 'overrides:\n  "gp-b>parent-b": 9.1.0\n' },
    });
    const r = await f.bump({ commands: PNPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    expect(r.applied).toEqual([]);
    const d = r.decisions.find(x => x.package === "leaf")!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent-b@9.1.0");
    expect(d.detail).toContain("pinned");
    expect(d.detail).toContain("one level only");
  }, E2E);

  test("a peer constraint from another package blocks an incompatible parent upgrade", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { deps: { leaf: "^8.0.0" } } },
        friend: { "1.0.0": { peers: { parent: "~2.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0", friend: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", friend: "1.0.0", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("parent@2.0.3");
    expect(d.detail).toContain("friend@1.0.0 (peer)");
    expect(d.detail).toContain("~2.0.0");
  }, E2E);

  test("moving the vulnerable package to peerDependencies with the old range is not treated as dropped", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^2.0.0" } } },
        parent: { "2.0.3": { deps: { leaf: "^7.0.0" } }, "2.1.0": { peers: { leaf: "^7.0.0" } } },
        leaf: { "7.3.0": flaw("8.1.1"), "8.1.1": {} },
      },
      dependencies: { gp: "^1.0.0" },
      npm: { gp: "1.0.0", parent: "2.0.3", leaf: "7.3.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["nothing-fixable", null]);
    const d = r.decisions[0]!;
    expect(d.reason).toBe("major-needed");
    expect(d.detail).toContain("still accepts leaf 7.3.0");
  }, E2E);

  test("a parent cannot reuse another locked copy below the fix", async () => {
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.0.0": flaw("8.1.1"), "8.0.0": flaw("8.1.1", "low"), "8.1.1": {} },
      },
      dependencies: { parent: "^1.0.0", leaf: "8.0.0" },
      npm: { parent: "1.0.0", "parent/node_modules/leaf": "7.0.0", leaf: "8.0.0" },
    });
    const r = await f.bump({ commands: NPM, minSeverity: "high" });
    expect([r.verdict, r.commit, r.applied]).toEqual(["nothing-fixable", null, []]);
    expect(r.decisions[0]?.detail).toContain("still uses unfixed leaf 8.0.0");
  }, E2E);

  test("a shared parent uses the first release fixing both findings", async () => {
    const f = await fixture({
      specs: {
        parent: {
          "1.0.0": { deps: { alpha: "^1.0.0", beta: "^1.0.0" } },
          "1.1.0": { deps: { beta: "^1.0.0" } },
          "1.2.0": { deps: { alpha: "^1.0.0" } },
          "1.3.0": {},
        },
        alpha: { "1.0.0": flaw("2.0.0"), "2.0.0": {} },
        beta: { "1.0.0": flaw("2.0.0"), "2.0.0": {} },
      },
      dependencies: { parent: "^1.0.0" },
      npm: { parent: "1.0.0", alpha: "1.0.0", beta: "1.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.remaining, r.decisions]).toEqual(["pass", [], []]);
    expect(new Set(r.applied.map(a => a.key)).size).toBe(2);
    expect(r.applied.map(a => a.target)).toEqual(["1.3.0", "1.3.0"]);
  }, E2E);

  test("the importer peer range also constrains its development parent", async () => {
    const devDependencies = { parent: "^1.0.0" };
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      devDependencies,
      files: { "package.json": JSON.stringify({
        name: "fixture", version: "1.0.0", devDependencies, peerDependencies: { parent: "~1.0.0 || ^2.0.0" },
        scripts: { test: "node -e 0" },
      }) },
      npm: { parent: "1.0.0", leaf: "7.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied]).toEqual(["nothing-fixable", []]);
    expect(r.decisions[0]?.detail).toContain("~1.0.0 || ^2.0.0");
  }, E2E);

  test("a failed parent rescan preserves an independent patch in the same lockfile", async () => {
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": flaw("1.2.0") },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
        other: { "1.0.0": flaw("1.0.1"), "1.0.1": {} },
      },
      dependencies: { parent: "^1.0.0", other: "^1.0.0" },
      npm: { parent: "1.0.0", leaf: "7.0.0", other: "1.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.partial, r.applied.map(a => a.package)]).toEqual(["pass", true, ["other"]]);
    expect(r.decisions.map(d => [d.package, d.reason])).toEqual([["leaf", "major-needed"]]);
    expect(r.remaining).toEqual(["high npm|leaf|7.0.0 in package-lock.json"]);
    expect(await f.git("show", `${r.commit}:package-lock.json`)).not.toContain('"version": "1.1.0"');
  }, E2E);

  test("optional dependencies take precedence and peer requirements still apply", async () => {
    const f = await fixture({
      specs: {
        parent: {
          "1.0.0": { deps: { leaf: "^7.0.0" } },
          "1.1.0": { deps: { leaf: "^8.0.0" }, optional: { leaf: "^7.0.0" } },
          "1.2.0": { deps: { leaf: "^8.0.0" }, peers: { leaf: "^7.0.0" } },
          "1.3.0": {},
        },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      dependencies: { parent: "^1.0.0" },
      npm: { parent: "1.0.0", leaf: "7.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied.map(a => a.target)]).toEqual(["pass", ["1.3.0"]]);
  }, E2E);

  test("an npm alias for the leaf is not a dropped dependency", async () => {
    const f = await fixture({
      specs: {
        parent: {
          "1.0.0": { deps: { leaf: "^7.0.0" } },
          "1.1.0": { deps: { alias: "npm:leaf@^7.0.0" } },
          "1.2.0": {},
        },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      dependencies: { parent: "^1.0.0" },
      npm: { parent: "1.0.0", leaf: "7.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied.map(a => a.target), r.decisions]).toEqual(["pass", ["1.2.0"], []]);
  }, E2E);

  test("pnpm resolves a scoped alias to the locked package and version", () => {
    const graph = parseLockfile("pnpm", Bun.YAML.stringify({
      lockfileVersion: "9.0",
      packages: { "parent@1.0.0": {}, "@lib/leaf@7.0.0": {} },
      snapshots: { "parent@1.0.0": { dependencies: { alias: "@lib/leaf@7.0.0" } }, "@lib/leaf@7.0.0": {} },
    }));
    expect(graph.packages.get("parent@1.0.0")?.deps).toEqual([{ name: "@lib/leaf", version: "7.0.0" }]);
  });

  test("a rescan finding the same advisory on a new leaf is not a fix", async () => {
    const affected = (fix: string) => ({ flaws: [{ id: "GHSA-shared", severity: "high" as const, fixed: [fix] }] });
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": { deps: { leaf: "^8.0.0" } } },
        leaf: { "7.0.0": affected("8.0.0"), "8.0.0": {}, "8.1.0": affected("8.2.0") },
      },
      dependencies: { parent: "^1.0.0" },
      npm: { parent: "1.0.0", leaf: "7.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.commit]).toEqual(["fail", null]);
    expect(r.reasons.join()).toContain("still vulnerable: leaf 8.1.0");
  }, E2E);

  test("a nested parent does not satisfy the root consumer's peer range", async () => {
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.0.1": { deprecated: "old" }, "1.1.0": {}, "1.2.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
        friend: { "1.0.0": { peers: { parent: "~1.0.0 || ^1.2.0" } } },
        gp: { "1.0.0": { deps: { parent: "1.0.1" } } },
      },
      dependencies: { parent: "^1.0.0", gp: "^1.0.0", friend: "^1.0.0" },
      npm: { parent: "1.0.0", leaf: "7.0.0", gp: "1.0.0", "gp/node_modules/parent": "1.0.1", friend: "1.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.applied.map(a => a.target)]).toEqual(["pass", ["1.2.0"]]);
  }, E2E);

  test("a named catalog constrains a shared parent before resolution", async () => {
    const f = await fixture({
      specs: {
        gp: { "1.0.0": { deps: { parent: "^1.0.0" } } },
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      dependencies: { gp: "^1.0.0", parent: "catalog:stable" },
      pnpm: { ".": { gp: ["^1.0.0", "1.0.0"], parent: ["catalog:stable", "1.0.0"] } },
      files: { "pnpm-workspace.yaml": "catalogs:\n  stable:\n    parent: ~1.0.0\n" },
    });
    const r = await f.bump({ commands: PNPM });
    expect([r.verdict, r.decisions[0]?.detail]).toEqual(["nothing-fixable", expect.stringContaining("~1.0.0")]);
  }, E2E);

  test("stable 0.x parents stay on their minor even when a wider range accepts more", async () => {
    const f = await fixture({
      specs: {
        parent: { "0.4.0": { deps: { leaf: "^7.0.0" } }, "0.4.1-rc.0": {}, "0.5.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      dependencies: { parent: "^0.4.0 || 0.4.1-rc.0 || ^0.5.0" },
      npm: { parent: "0.4.0", leaf: "7.0.0" },
    });
    const r = await f.bump({ commands: NPM });
    expect([r.verdict, r.decisions.map(d => d.reason)]).toEqual(["nothing-fixable", ["major-needed"]]);
  }, E2E);

  test("a workspace-only dependency is never pinned to a registry parent", async () => {
    const f = await fixture({
      specs: {
        parent: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      dependencies: { parent: "workspace:*" },
      pnpm: { ".": { parent: ["workspace:*", "1.0.0"] } },
    });
    const r = await f.bump({ commands: PNPM });
    expect([r.verdict, r.decisions.map(d => d.reason)]).toEqual(["nothing-fixable", ["major-needed"]]);
    expect(r.decisions[0]?.detail).toContain("cannot verify");
  }, E2E);

  test("a second workspace pin blocks the whole group with one decision for the leaf", async () => {
    const f = await fixture({
      specs: {
        first: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": {} },
        second: { "1.0.0": { deps: { leaf: "^7.0.0" } }, "1.1.0": {} },
        leaf: { "7.0.0": flaw("8.0.0"), "8.0.0": {} },
      },
      pnpm: {
        ".": {},
        "packages/a": { first: ["^1.0.0", "1.0.0"], second: ["^1.0.0", "1.0.0"] },
        "packages/b": { second: ["1.0.0", "1.0.0"] },
      },
      files: {
        "pnpm-workspace.yaml": "packages:\n  - packages/*\n",
        "packages/a/package.json": JSON.stringify({ name: "a", dependencies: { first: "^1.0.0", second: "^1.0.0" } }),
        "packages/b/package.json": JSON.stringify({ name: "b", dependencies: { second: "1.0.0" } }),
      },
    });
    const r = await f.bump({ commands: PNPM });
    expect([r.verdict, r.applied, r.commit]).toEqual(["nothing-fixable", [], null]);
    expect(r.decisions.map(d => [d.package, d.reason])).toEqual([["leaf", "major-needed"]]);
    expect(r.decisions[0]?.detail).toContain("second@1.0.0");
  }, E2E);
});

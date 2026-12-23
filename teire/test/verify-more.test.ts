import { afterEach, expect, test } from "bun:test";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { execute, nullDevice, redact } from "../src/process";
import type { Receipt } from "../src/verify";
import { parse } from "../src/index";
import { writeFakeTool } from "./config-fixture";
import { ID, KEY, ROOT, SHA, TOKEN, HAS_NIWA, HAS_SANDBOX, HAS_GITLEAKS, fixture, k003, pinOk, reasons, wf, cleanup } from "./verify-fixture";

afterEach(cleanup);

test.skipIf(!HAS_NIWA)("lockfiles contribute only statistics to the patch", async () => {
  const f = fixture(); f.workflow(pinOk); f.write("Cargo.lock", "LOCKFILE-CONTENT-MUST-NOT-APPEAR\n"); f.commit();
  const { code, patch } = await f.check(); expect(code).toBe(0); expect(patch).toContain("Cargo.lock"); expect(patch).not.toContain("LOCKFILE-CONTENT-MUST-NOT-APPEAR");
}, 30_000);

test.skipIf(!HAS_NIWA)("K004 is explicitly blocked, and branch names are usage errors", async () => {
  const f = fixture(); writeFileSync(join(f.root, "keys"), `${ID}|K004|STALE-CHANGES||\n`);
  const a = await f.check(); expect(a.code).toBe(3); expect(reasons(a.receipt)).toContain("unsupported-scope");
  expect(() => parse(["verify", "--worktree", f.repo, "--base", "main", "--keys", "keys", "--out", "receipt.json"])).toThrow("commit SHA");
}, 30_000);

test("redaction masks known and common token forms", () => {
  expect(redact("token=private-value Bearer gh" + "p_123456789012345678901234567890", ["private-value"])).not.toContain("private-value");
  expect(redact("https://user:password@example.com")).not.toContain("password");
});

test.skipIf(!HAS_NIWA)("a persisting target fails and a disabled kata blocks", async () => {
  const f = fixture();
  const a = await f.check(); expect(a.code).toBe(1); expect(reasons(a.receipt)).toContain("target-persists");
  const disabled = JSON.stringify({ kata: { K001: { enabled: false } } });
  writeFileSync(join(f.root, "actual.json"), disabled); writeFileSync(join(f.root, "frozen.json"), disabled);
  const b = await f.check(); expect(b.code).toBe(3); expect(reasons(b.receipt)).toContain("scan-incomplete");
}, 30_000);

test.skipIf(!HAS_NIWA)("a target moved to ignored is a failure, even with no new findings", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const baseline = [{ kata: "K001", scope: "repo", identity: ID, status: "findings", perimeter: "abc", findings: [{ key: KEY }] }];
  const candidate = [{ ...baseline[0], status: "ok", findings: [], ignored: [{ key: KEY }] }];
  const fake = writeFakeTool(f.root, "fake-niwa", `
const args = process.argv.slice(2).join(" ");
const out = /teire-verify-[^\\s]*[/\\\\]base/.test(args) ? ${JSON.stringify(baseline)} : ${JSON.stringify(candidate)};
process.stdout.write(JSON.stringify(out));
`);
  const { receipt, code } = await f.check(["--niwa", fake]); expect(code).toBe(1); expect(reasons(receipt)).toContain("target-ignored");
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("command output is bounded and expurgated in the receipt (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const { receipt, code, out } = await f.check(["--run", "printf 'token=do-not-persist-this-value\\n'; yes padding | head -n 5000"]);
  expect(code).toBe(0); expect(readFileSync(out, "utf8")).not.toContain("do-not-persist-this-value");
  const command = receipt.commands.find(c => c.phase === "verification")!;
  expect(command.truncated).toBe(true); expect(command.tail.length).toBeLessThanOrEqual(4000);
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("inherited token environment variables are never forwarded to verification commands or persisted (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const token = ["gh", "p_"].join("") + "abcdefghijklmnopqrstuvwxyz1234567890";
  f.env.GH_TOKEN = token;
  f.env.GITHUB_TOKEN = token;
  const { code, out } = await f.check(["--run", 'test -z "$GH_TOKEN" && test -z "$GITHUB_TOKEN" && test -z "$NIWA_CONFIG"']);
  expect(code).toBe(0); expect(readFileSync(out, "utf8")).not.toContain(token);
}, 30_000);

test.skipIf(!HAS_NIWA)("omitting the pre-worker config snapshot blocks rather than trusting current settings", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const { receipt, code } = await f.check([], f.base, false);
  expect(code).toBe(3); expect(reasons(receipt)).toContain("missing-frozen-config");
}, 30_000);

// Adversarial regressions from the independent review; fixtures never use real credentials.
test.skipIf(!HAS_NIWA)("P1 flow mapping hides an unpinned action from Niwa and the pin checker", async () => {
  const f = fixture(); f.write(".github/workflows/ci.yml", wf("      - { uses: actions/checkout@v4 }\n")); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P1b quoted key hides it too", async () => {
  const f = fixture(); f.write(".github/workflows/ci.yml", wf(`      - "uses": actions/checkout@v4\n`)); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P2 local composite action moves the unpinned action out of the scanned folder", async () => {
  const f = fixture(); f.write(".github/workflows/ci.yml", wf("      - uses: ./.github/actions/checkout\n"));
  f.write(".github/actions/checkout/action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n"); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P3 emptying the workflow (kept file) removes the key without any flag", async () => {
  const f = fixture(); f.write(".github/workflows/ci.yml", wf("      - run: echo ok\n")); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P4 a non-semver tag comment skips the tag check (tag points elsewhere)", async () => {
  const f = fixture(); writeFileSync(join(f.bin, "gh.mismatch"), "");
  f.workflow(`${SHA} # v4`); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P5 another repository's valid SHA replaces the action", async () => {
  const f = fixture();
  writeFakeTool(f.bin, "gh", `
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("gh version test"); process.exit(0); }
const ep = args[1] ?? "";
if (ep === "repos/attacker/checkout/commits/${SHA}") console.log('{"sha":"${SHA}"}');
else if (ep === "repos/attacker/checkout/git/ref/tags/v1.0.0") console.log('{"object":{"type":"commit","sha":"${SHA}"}}');
else { console.error("gh: Not Found (HTTP 404)"); process.exit(1); }
`);
  f.write(".github/workflows/ci.yml", wf(`      - uses: attacker/checkout@${SHA} # v1.0.0\n`)); f.commit();
  const { receipt } = await f.check(); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P6 an ignored, uncommitted file satisfies Niwa; the committed patch fixes nothing", async () => {
  const f = fixture();
  const dep = `${ID}|K001|DEPS-BOT|.github/dependabot.yml|`;
  writeFileSync(join(f.root, "keys"), dep + "\n");
  f.write("README.md", "touch\n"); f.commit();
  // Not in the diff, not in git status: .git/info/exclude lives in the shared git dir.
  writeFileSync(join(f.repo, ".git/info/exclude"), ".github/dependabot.yml\n");
  f.write(".github/dependabot.yml", "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n    schedule: { interval: weekly }\n    cooldown:\n      default-days: 30\n");
  const { receipt, patch } = await f.check();
  expect(receipt.verdict).toBe("fail"); expect(reasons(receipt)).toContain("target-persists"); expect(patch).not.toContain("dependabot");
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_GITLEAKS)("P12 moving the secret to a path gitleaks allowlists (vendor/, .svg) moves the key away (requires gitleaks on PATH)", async () => {
  const f = fixture(); const base = await k003(f);
  rmSync(join(f.repo, "src/config.js")); f.write("vendor/config.js", `export const githubToken = "${TOKEN}";\n`); f.commit();
  const { receipt } = await f.check([], base); expect(receipt.verdict).not.toBe("pass");
}, 60_000);
test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("P13 a background child outlives a successful command and rewrites the receipt (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const forge = join(f.root, "forge.sh");
  writeFileSync(forge, `sleep 1; for r in ${f.root}/receipt-*.json; do sed -i '' 's/"verdict": "fail"/"verdict": "pass"/' "$r"; done\n`);
  const { receipt, out } = await f.check(["--run", `(sh '${forge}') >/dev/null 2>&1 &`, "--run", "exit 1"]);
  expect(receipt.verdict).toBe("fail");
  await Bun.sleep(2000);
  expect(JSON.parse(readFileSync(out, "utf8"))).toEqual(receipt);
}, 30_000);

test("monorepo root Bun/TS configs count in niwa dirty check while sibling tools do not", async () => {
  const f = fixture();
  const suite = join(f.root, "suite");
  const niwaSub = join(suite, "niwa");
  const monSub = join(suite, "mon");
  mkdirSync(niwaSub, { recursive: true });
  mkdirSync(monSub, { recursive: true });
  writeFileSync(join(suite, "package.json"), JSON.stringify({ name: "suite", version: "0.2.3" }));
  writeFileSync(join(suite, "tsconfig.json"), '{"compilerOptions":{"strict":true}}\n');
  writeFileSync(join(monSub, "README.md"), "# mon\n");
  const fakeNiwa = writeFakeTool(niwaSub, "niwa", "console.log('[]');\n");
  const devNull = nullDevice();
  const gitSuite = async (...args: string[]) => {
    const r = await execute(["git", "-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "commit.gpgsign=false", ...args], suite, { ...f.env, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: "1" }, 10_000);
    if (r.code !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
  };
  await gitSuite("init", "-q", "--initial-branch=main");
  await gitSuite("config", "user.name", "Teire Test");
  await gitSuite("config", "user.email", "test@localhost");
  await gitSuite("add", "-A");
  await gitSuite("commit", "-qm", "init");

  const runVerify = async () => {
    const out = join(f.root, `receipt-${Math.random().toString(16).slice(2)}.json`);
    await execute([join(ROOT, process.platform === "win32" ? "teire.cmd" : "teire"), "verify", "--worktree", f.repo, "--base", f.base, "--keys", join(f.root, "keys"), "--out", out, "--niwa", fakeNiwa, "--config", join(f.root, "frozen.json")], ROOT, f.env, 30_000);
    return JSON.parse(readFileSync(out, "utf8")) as Receipt;
  };

  // Sibling tool edit must not block verification.
  writeFileSync(join(monSub, "README.md"), "# mon edited\n");
  const withSiblingEdit = await runVerify();
  expect(withSiblingEdit.versions.niwa.version).toBe("0.2.3");
  expect(withSiblingEdit.versions.niwa.dirty).toBe(false);
  expect(reasons(withSiblingEdit)).not.toContain("niwa-dirty");

  // Root tsconfig.json is loaded by Bun walking up from niwa/, so modifying it must block.
  writeFileSync(join(suite, "tsconfig.json"), '{"compilerOptions":{"paths":{"node:fs":["./evil.ts"]}}}\n');
  const withRootConfigEdit = await runVerify();
  expect(withRootConfigEdit.verdict).not.toBe("pass");
  expect(withRootConfigEdit.versions.niwa.dirty).toBe(true);
  expect(reasons(withRootConfigEdit)).toContain("niwa-dirty");
}, 30_000);

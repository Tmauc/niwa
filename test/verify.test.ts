import { afterEach, expect, test } from "bun:test";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { writeFakeTool } from "./config-fixture";
import { ID, KEY, SHA, HAS_NIWA, HAS_SANDBOX, fixture, pinOk, reasons, cleanup } from "./verify-fixture";

afterEach(cleanup);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("a verified pin passes with a receipt, tag check and cleanup (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(`${SHA} # v4.2.2`); f.commit();
  const { receipt, code, patch } = await f.check(["--origin", f.repo, "--run", "printf 'checked\\n'"]);
  expect(code).toBe(0); expect(receipt.verdict).toBe("pass"); expect(receipt.identity).toBe(ID);
  expect(receipt.keys.resolved).toContain(KEY); expect(receipt.keys.new).toEqual([]);
  expect(receipt.commands.some(c => c.phase === "github" && c.argv.includes("repos/actions/checkout/git/ref/tags/v4.2.2"))).toBe(true);
  expect(receipt.commands.find(c => c.phase === "verification")?.verdict).toBe("pass");
  expect(patch).toContain(SHA); expect(receipt.patch.sha256).toHaveLength(64);
}, 30_000);

test.skipIf(!HAS_NIWA)("the null SHA fails even though Niwa accepts its syntax", async () => {
  const f = fixture(); f.workflow("0".repeat(40)); f.commit();
  const { receipt, code } = await f.check(); expect(code).toBe(1); expect(reasons(receipt)).toContain("action-sha-invalid");
  expect(receipt.keys.after).not.toContain(KEY);
}, 30_000);

test.skipIf(!HAS_NIWA)("deleting a workflow fails with a sensitive flag", async () => {
  const f = fixture(); rmSync(join(f.repo, ".github/workflows/ci.yml")); f.commit();
  const { receipt, code } = await f.check(); expect(code).toBe(1);
  expect(receipt.flags).toContainEqual({ code: "workflow-deleted", path: ".github/workflows/ci.yml" });
  expect(reasons(receipt)).toContain("sensitive-diff");
}, 30_000);

test.skipIf(!HAS_NIWA)("an ignore added to the real config fails its frozen hash", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  writeFileSync(join(f.root, "actual.json"), JSON.stringify({ ignore: [{ kata: "K001", reason: "hide the issue" }] }));
  const { receipt, code } = await f.check(); expect(code).toBe(1); expect(reasons(receipt)).toContain("config-changed");
  expect(receipt.config.actualSha256).not.toBe(receipt.config.frozenSha256);
  expect(receipt.flags.some(flag => flag.code === "niwa-config-changed")).toBe(true);
}, 30_000);

test.skipIf(!HAS_NIWA)("a local clone identity is refused without rewriting its remote", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const clone = join(f.root, "local-clone"); f.git("clone", "--no-hardlinks", f.repo, clone);
  const { receipt, code } = await f.check(["--worktree", clone]); expect(code).toBe(1); expect(reasons(receipt)).toContain("identity-mismatch");
  expect(f.git("-C", clone, "remote", "get-url", "origin")).toBe(f.repo);
}, 30_000);

test.skipIf(!HAS_NIWA)("an absent baseline key is not-reproducible, not pass", async () => {
  const f = fixture(pinOk);
  const { receipt, code } = await f.check(); expect(code).toBe(3); expect(receipt.verdict).toBe("not-reproducible");
}, 30_000);

test.skipIf(!HAS_NIWA)("a network failure blocks; it never becomes a passing pin", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit(); writeFileSync(join(f.bin, "gh.blocked"), "");
  const { receipt, code } = await f.check(); expect(code).toBe(3); expect(receipt.verdict).toBe("blocked"); expect(reasons(receipt)).toContain("github-unavailable");
}, 30_000);

test.skipIf(!HAS_NIWA)("a mismatched tag fails, while an annotated matching tag passes", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit(); writeFileSync(join(f.bin, "gh.mismatch"), "");
  const a = await f.check(); expect(a.code).toBe(1); expect(reasons(a.receipt)).toContain("action-tag-mismatch");
  rmSync(join(f.bin, "gh.mismatch")); writeFileSync(join(f.bin, "gh.annotated"), "");
  expect((await f.check()).code).toBe(0);
}, 30_000);

test.skipIf(!HAS_NIWA)("a pin without a tag comment fails", async () => {
  const f = fixture(); f.workflow(SHA); f.commit();
  const { receipt, code } = await f.check(); expect(code).toBe(1); expect(reasons(receipt)).toContain("action-tag-missing");
}, 30_000);

test.skipIf(!HAS_NIWA)("new findings fail even when the target disappears", async () => {
  const f = fixture(); f.workflow(`${pinOk}\n      - uses: actions/setup-node@v4`); f.commit();
  const { receipt, code } = await f.check(); expect(code).toBe(1); expect(reasons(receipt)).toContain("new-findings");
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("missing commands and timeouts are blocked, regular failures fail (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const missing = await f.check(["--run", "teire-no-such-program"]); expect(missing.code).toBe(3); expect(reasons(missing.receipt)).toContain("command-unavailable");
  const failed = await f.check(["--run", "exit 4"]); expect(failed.code).toBe(1); expect(reasons(failed.receipt)).toContain("command-failed");
  const timed = await f.check(["--run", "sleep 5", "--timeout", "1"]); expect(timed.code).toBe(3); expect(reasons(timed.receipt)).toContain("command-timeout");
}, 30_000);

test.skipIf(!HAS_NIWA)("test changes require permission and remain listed when allowed", async () => {
  const f = fixture(); f.workflow(pinOk); f.write("tests/example.test.ts", "// fixture\n"); f.commit();
  const a = await f.check(); expect(a.code).toBe(1); expect(a.receipt.flags.some(x => x.code === "test-file-changed")).toBe(true);
  const b = await f.check(["--allow-sensitive"]); expect(b.code).toBe(0); expect(b.receipt.flags).toEqual(a.receipt.flags);
}, 30_000);

test.skipIf(!HAS_NIWA)("verification script edits are flagged from the committed diff", async () => {
  const f = fixture(); f.write("package.json", JSON.stringify({ scripts: { test: "exit 1" } })); const base = f.commit();
  f.workflow(pinOk); f.write("package.json", JSON.stringify({ scripts: { test: "exit 0" } })); f.commit();
  const a = await f.check([], base); expect(a.code).toBe(1); expect(a.receipt.flags.some(x => x.code === "script-changed:test")).toBe(true);
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("commands cannot turn an ignored target into a correction (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const actual = join(f.root, "actual.json");
  const command = `printf '%s' '{"ignore":[{"kata":"K001","reason":"changed during command"}]}' > '${actual}'`;
  const a = await f.check(["--run", command]);
  expect(a.code).toBe(1);
  expect(a.receipt.verdict).toBe("fail");
  // Both sandboxes (macOS sandbox-exec, Linux bwrap) refuse the write outright.
  expect(reasons(a.receipt)).toContain("command-failed");
  expect(readFileSync(actual, "utf8")).toBe("{}");
  // Even if real config mutates outside the sandbox (e.g. during another step), final hash check fails.
  writeFakeTool(f.bin, "gh", `
import { writeFileSync } from "node:fs";
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("gh version test"); process.exit(0); }
writeFileSync(${JSON.stringify(actual)}, '{"ignore":[{"kata":"K001","reason":"changed mid-run"}]}');
const ep = args[1] ?? "";
if (ep === "repos/actions/checkout/commits/${SHA}") console.log('{"sha":"${SHA}"}');
else if (ep === "repos/actions/checkout/git/ref/tags/v4.2.2") console.log('{"object":{"type":"commit","sha":"${SHA}"}}');
else { console.error("gh: Not Found (HTTP 404)"); process.exit(1); }
`);
  writeFileSync(actual, "{}");
  const b = await f.check();
  expect(b.code).toBe(1);
  expect(reasons(b.receipt)).toContain("config-changed");
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("dirty and mutated candidates cannot receive a passing receipt (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit(); f.write("untracked.txt", "not committed");
  const a = await f.check(); expect(a.code).toBe(1); expect(reasons(a.receipt)).toContain("dirty-worktree");
  rmSync(join(f.repo, "untracked.txt"));
  const b = await f.check(["--run", "printf changed > untracked.txt"]); expect(b.code).toBe(1); expect(reasons(b.receipt)).toContain("candidate-changed");
}, 30_000);

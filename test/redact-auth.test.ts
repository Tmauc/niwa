import { expect, test } from "bun:test";
import { hasSecretPattern, nullDevice, redact } from "../src/process";
import { githubAuthEnv } from "../src/pr";
import { fakeGithubToken } from "./config-fixture";

test("redact and hasSecretPattern mask Authorization Basic and Token credentials", () => {
  const token = fakeGithubToken("SUPERSECRET1234567890abcdef");
  const b64 = Buffer.from(`x-access-token:${token}`).toString("base64");
  const line = `AUTHORIZATION: basic ${b64}`;
  expect(hasSecretPattern(line)).toBe(true);
  const cleaned = redact(`git fetch failed: ${line}`, [token]);
  expect(cleaned).not.toContain(b64);
  expect(cleaned).not.toContain(token);
  expect(cleaned).toContain("[REDACTED]");

  const tokenHdr = `Authorization: token ${token}`;
  expect(redact(tokenHdr)).not.toContain(token);
});

test("githubAuthEnv strips tracing and global git config while keeping GH_TOKEN auth isolated", () => {
  const token = fakeGithubToken("SUPERSECRET1234567890abcdef");
  const env = githubAuthEnv({
    PATH: "/usr/bin:/bin",
    HOME: "/srv/example-user",
    GH_TOKEN: token,
    GIT_TRACE: "1",
    GIT_TRACE_CURL: "1",
    GIT_CONFIG_GLOBAL: "/tmp/evil.gitconfig",
  });
  expect(env.GIT_TRACE).toBeUndefined();
  expect(env.GIT_TRACE_CURL).toBeUndefined();
  expect(env.GIT_CONFIG_GLOBAL).toBe(nullDevice());
  expect(env.GIT_CONFIG_NOSYSTEM).toBe("1");
  expect(env.GH_TOKEN).toBeUndefined();
  expect(env.GIT_CONFIG_KEY_0).toBe("http.https://github.com/.extraheader");
});

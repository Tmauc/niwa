// Attack 07: ~/.config/git/credentials leaks through TOOLS, and cleanEnv misses common secret env vars.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { cleanEnv } from "../src/run/sandbox";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test("cleanEnv drops MYSQL_PWD, GIT_CONFIG_VALUE_0, SENTRY_DSN, cookies, and URLs with embedded credentials", () => {
  const input = {
    PATH: "/usr/bin",
    PWD: "/work",
    PLAIN: "kept",
    DATABASE_URL: "postgres://user:CANARY@db.local/app",
    REDIS_URL: "redis://:CANARY@redis.local:6379",
    HTTPS_PROXY: "http://alice:CANARY@proxy.local:3128",
    PUBLIC_URL: "https://example.com/docs",
    MYSQL_PWD: "CANARY",
    PGPASSFILE: "/home/u/.pgpass",
    NETRC: "/home/u/.netrc",
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.extraHeader",
    GIT_CONFIG_VALUE_0: "Authorization: Bearer CANARY",
    GIT_SSH_COMMAND: "ssh -i /secret",
    SENTRY_DSN: "https://key@sentry.io/1",
    SESSION_COOKIE: "CANARY",
    SLACK_WEBHOOK: "https://hooks.slack.com/CANARY",
    BASIC_AUTH: "CANARY",
  };
  const out = cleanEnv(input, []);
  expect(out).toEqual({ PATH: "/usr/bin", PWD: "/work", PLAIN: "kept", PUBLIC_URL: "https://example.com/docs" });
});

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("07: ~/.config/git/credentials", () => {
  test("~/.config/git/credentials is empty inside the sandbox while ~/.config/git/ignore remains readable", () => {
    const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
    mkdirSync(base, { recursive: true });
    const root = mkdtempSync(join(base, "atk07-"));
    folders.push(root);
    const home = join(root, "home"), project = join(root, "project");
    const put = (path: string, text: string) => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
    put(join(home, ".config/git/credentials"), "https://user:FAKE-CANARY@example.com\n");
    put(join(home, ".config/git/ignore"), "*.log\n");
    mkdirSync(project);
    const env = { PATH: process.env.PATH!, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
    spawnSync("git", ["init", "-q"], { cwd: project, env });
    const r = spawnSync("bash", [MON, "run", "--offline", "--", "bash", "-c", "cat ~/.config/git/credentials; cat ~/.config/git/ignore"], { cwd: project, env, encoding: "utf8" });
    expect(r.stdout).not.toContain("FAKE-CANARY");
    expect(r.stdout).toBe("*.log\n");
  });
});

import { describe, expect, test } from "bun:test";
import { chmodSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, check } from "../kata/K002-credentials-hygiene/check";
import { PRIVATE_KEY, WINDOWS, git, gitEnv, repo, tempDir, tree } from "./helpers";

const KEY = PRIVATE_KEY;
const rules = (findings: ReturnType<typeof check>) => (Array.isArray(findings) ? findings.map((f) => `${f.rule} ${f.path ?? f.id}`) : findings);
const inRepo = (dir: string, params = DEFAULTS) => check(dir, "repo", params, gitEnv);

// Windows has no POSIX modes: the kata skips this scope there.
describe.skipIf(WINDOWS)("K002 machine scope", () => {
  const home = (modes: Record<string, number>) => {
    const dir = tree(tempDir(), { ".ssh/id_ed25519": KEY, ".ssh/id_ed25519.pub": "ssh-ed25519 AAAA", ".ssh/config": "Host x\n", ".netrc": "machine x", ".aws/credentials": "[default]" });
    for (const [path, mode] of Object.entries(modes)) chmodSync(join(dir, path), mode);
    return dir;
  };

  test("SSH-PERMS and CRED-PERMS: readable by others", () => {
    const findings = check(home({ ".ssh": 0o755, ".ssh/id_ed25519": 0o644, ".ssh/id_ed25519.pub": 0o644, ".netrc": 0o644, ".aws/credentials": 0o600 }), "machine");
    expect(rules(findings)).toEqual(["SSH-PERMS .ssh", "SSH-PERMS .ssh/id_ed25519", "CRED-PERMS .netrc"]);
    expect(JSON.stringify(findings)).toContain("chmod 600 ~/.ssh/id_ed25519");
    expect(JSON.stringify(findings)).not.toContain("AAAA");
  });

  test("owner-only permissions: nothing", () => {
    expect(check(home({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o600, ".aws/credentials": 0o400 }), "machine")).toEqual([]);
    expect(check(tempDir(), "machine")).toEqual([]);
  });
});

describe("K002 repo scope", () => {
  test("GIT-URL-TOKEN: credentials in a remote URL, never shown", () => {
    const dir = repo({}, "https://me:s3cr3tpass@github.com/acme/app.git");
    git(dir, "remote", "add", "fork", "https://ghp_abcdefghijkl@github.com/me/app.git");
    git(dir, "remote", "add", "plain", "https://me@github.com/me/app.git");
    git(dir, "remote", "add", "ssh", "git@github.com:me/app.git");
    const findings = inRepo(dir);
    expect(rules(findings)).toEqual(["GIT-URL-TOKEN .git/config", "GIT-URL-TOKEN .git/config"]);
    const text = JSON.stringify(findings);
    expect(text).toContain("git remote set-url origin https://github.com/acme/app.git");
    expect(text).not.toContain("s3cr3t");
    expect(text).not.toContain("abcdefghijkl");
  });

  test("NPMRC-TOKEN: a token in clear, not a ${VAR} reference", () => {
    const leak = inRepo(repo({ ".npmrc": "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=npm_abcdefghijkl\n" }));
    expect(leak).toMatchObject([{ rule: "NPMRC-TOKEN", path: ".npmrc", line: 2 }]);
    expect(JSON.stringify(leak)).not.toContain("abcdefghijkl");
    expect(inRepo(repo({ ".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n" }))).toEqual([]);
  });

  test("ENV-TRACKED: .env files tracked by git, templates and untracked ones aside", () => {
    const dir = repo({ ".env": "A=1", "apps/web/.env.local": "B=2", ".env.example": "A=", "apps/web/.env.local.sample": "B=" });
    tree(dir, { ".env.production": "untracked" });
    expect(rules(inRepo(dir))).toEqual(["ENV-TRACKED .env", "ENV-TRACKED apps/web/.env.local"]);
    expect(JSON.stringify(inRepo(dir))).toContain("git rm --cached '.env'");
  });

  test("IDENTITY: the most specific rule for the repository's path decides", () => {
    const top = tempDir();
    const dir = repo({ "a.txt": "a" }, undefined, join(top, "work", "app"));
    const params = (identities: { path: string; email: string }[]) => ({ ...DEFAULTS, identities });
    git(dir, "config", "user.email", "me@home.example");
    expect(inRepo(dir, params([]))).toEqual([]);
    expect(rules(inRepo(dir, params([{ path: top, email: "me@home.example" }, { path: join(top, "work"), email: "me@work.example" }])))).toEqual([`IDENTITY ${join(top, "work")}`]);
    expect(inRepo(dir, params([{ path: join(top, "work"), email: "ME@home.example" }]))).toEqual([]);
    expect(inRepo(dir, params([{ path: join(top, "other"), email: "x@y.example" }]))).toEqual([]);
    expect(() => inRepo(dir, params([{ path: "relative", email: "x@y" }]))).toThrow("identities[0].path");
    expect(() => inRepo(dir, { ...DEFAULTS, identities: ["x" as never] })).toThrow("identities[0]");
  });

  test("a clean repository has nothing", () => {
    expect(inRepo(repo({ "README.md": "# app", ".gitignore": ".env\n" }, "git@github.com:acme/app.git"))).toEqual([]);
  });
});

describe("K002 edge cases", () => {
  test("GIT-URL-TOKEN in every form of .git/config, never shown", () => {
    const dir = repo({}, "https://user:abc/def@github.com/o/r.git");
    git(dir, "remote", "add", "pat", "https://0123456789abcdef0123456789abcdef01234567@git.example.com/o/r.git");
    git(dir, "remote", "add", "ssh", "ssh://user:secretpass@git.example.com/o/r.git");
    git(dir, "remote", "add", "at", "https://user:p@ss@host.example/r.git");
    git(dir, "config", "http.extraHeader", "AUTHORIZATION: basic dXNlcjpzZWNyZXQ=");
    git(dir, "config", "url.https://user:hunter22@github.com/.insteadOf", "https://github.com/");
    const findings = inRepo(dir);
    expect(rules(findings)).toEqual(Array(6).fill("GIT-URL-TOKEN .git/config"));
    const text = JSON.stringify(findings);
    for (const secret of ["abc/def", "0123456789abcdef", "secretpass", "p@ss", "dXNlcjpzZWNyZXQ", "hunter22"]) expect(text).not.toContain(secret);
    expect(text).toContain("git remote set-url at https://host.example/r.git");
  });

  test("NPMRC-TOKEN for a registry URL with a password", () => {
    const findings = inRepo(repo({ ".npmrc": "registry=https://user:s3cr3t@npm.corp.example/\n" }));
    expect(findings).toMatchObject([{ rule: "NPMRC-TOKEN", path: ".npmrc", line: 1 }]);
    expect(JSON.stringify(findings)).not.toContain("s3cr3t");
  });

  test("ENV-TRACKED for .envrc, .env-prod and .ENV", () => {
    expect(rules(inRepo(repo({ ".envrc": "export A=1", ".env-prod": "B=2", "x/.ENV": "C=3", ".environment.md": "doc" })))).toEqual(["ENV-TRACKED .env-prod", "ENV-TRACKED .envrc", "ENV-TRACKED x/.ENV"]);
  });

  test("a git failure is an error, never a silent pass", () => {
    expect(() => inRepo(tempDir())).toThrow("git");
  });
});

import { describe, expect, test } from "bun:test";
import { chmodSync, readFileSync } from "node:fs";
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

  test.skipIf(!Bun.which("ssh-keygen"))("SSH-ROOT-KEY: a key without passphrase that opens another machine as root", () => {
    const made = tempDir();
    const key = (name: string, passphrase: string, type = "ed25519") => {
      const { exitCode } = Bun.spawnSync(["ssh-keygen", "-q", "-t", type, "-N", passphrase, "-f", join(made, name), ...(type === "rsa" ? ["-m", "PEM"] : [])]);
      expect(exitCode).toBe(0);
      return readFileSync(join(made, name), "utf8");
    };
    const open = key("open", "");
    const closed = key("closed", "secret phrase");
    const str = (s: string | Uint8Array) => {
      const b = Buffer.from(s);
      const len = Buffer.alloc(4);
      len.writeUInt32BE(b.length);
      return Buffer.concat([len, b]);
    };
    const opensshKey = (cipher: string, keyType: string, pubPayload: Buffer) => {
      const nkeys = Buffer.alloc(4);
      nkeys.writeUInt32BE(1);
      const pub = Buffer.concat([str(keyType), pubPayload]);
      const blob = Buffer.concat([Buffer.from("openssh-key-v1\0"), str(cipher), str("none"), str(""), nkeys, str(pub), str(Buffer.alloc(64, 2))]);
      // The lines around it are those of a real key made here: no key, even a false one, in this file.
      return open.replace(/(KEY-----\n)[\s\S]*?(-----END)/, `$1${blob.toString("base64").match(/.{1,70}/g)!.join("\n")}\n$2`);
    };
    const rsaPem = key("id_rsa", "", "rsa");
    const files: Record<string, string> = {
      ".ssh/open": open,
      ".ssh/closed": closed,
      ".ssh/old": key("old", "secret phrase", "rsa"),
      ".ssh/id_rsa": rsaPem,
      ".ssh/rsa_blank": `\n\n${rsaPem}`,
      ".ssh/rsa_crlf": rsaPem.replace(/\n/g, "\r\n"),
      ".ssh/sk": opensshKey("none", "sk-ssh-ed25519@openssh.com", Buffer.concat([str(Buffer.alloc(32, 1)), str("ssh:")])),
      ".ssh/ed_sk_bytes": opensshKey("none", "ssh-ed25519", str(Buffer.concat([Buffer.from("sk-"), Buffer.alloc(29, 1)]))),
      ".ssh/weird_cipher": opensshKey("noneX", "ssh-ed25519", str(Buffer.alloc(32, 1))),
      ".ssh/trunc": closed.replace(/-----END[\s\S]*/, ""),
    };
    const hosts = (config: string, extra: Record<string, string> = {}) => {
      const all = { ...files, ...extra };
      const dir = tree(tempDir(), { ...all, ".ssh/config": config });
      for (const path of [".ssh", ...Object.keys(all)]) chmodSync(join(dir, path), 0o700);
      const findings = check(dir, "machine") as { rule: string; id?: string; message: string }[];
      expect(JSON.stringify(findings)).not.toContain("PRIVATE KEY");
      return findings.filter((f) => f.rule === "SSH-ROOT-KEY").map((f) => `${f.rule} ${f.id} ${/\(([^)]*)\)/.exec(f.message)![1]}`);
    };
    expect(hosts("Host lab\n  User root\n  IdentityFile ~/.ssh/open\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("host=lab\n\tuser = root\n\tidentityfile \"~/.ssh/open\"\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host lab nas\n  User root\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/id_rsa", "SSH-ROOT-KEY nas ~/.ssh/id_rsa"]); // no key named: the default ones
    expect(hosts("Host lab\n  User root\nHost *\n  IdentityFile ~/.ssh/open\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host lab\n  IdentityFile ~/.ssh/open\nHost *\n  User root\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    // ssh_config precedence: negations, wildcards, duplicate Host, multi-pattern override
    expect(hosts("Host * !lab\n  User nobody\nHost lab\n  User root\n  IdentityFile ~/.ssh/open\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host prod-1\n  IdentityFile ~/.ssh/open\nHost prod-*\n  User root\n")).toEqual(["SSH-ROOT-KEY prod-1 ~/.ssh/open"]);
    expect(hosts("Host lab\n  IdentityFile ~/.ssh/open\nHost lab\n  User root\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host lab\n  User nobody\nHost lab nas\n  User root\n  IdentityFile ~/.ssh/open\n")).toEqual(["SSH-ROOT-KEY nas ~/.ssh/open"]);
    // Quoted multi-patterns, inline comments, CRLF
    expect(hosts('Host "lab" "nas"\n  User root\n  IdentityFile ~/.ssh/open\n')).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open", "SSH-ROOT-KEY nas ~/.ssh/open"]);
    expect(hosts("Host lab # comment\n  User root # admin\n  IdentityFile ~/.ssh/open # key\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host=lab #cmt\nUser=root #cmt\nIdentityFile=~/.ssh/open #cmt\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host lab\r\n  User root\r\n  IdentityFile ~/.ssh/open\r\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    expect(hosts("Host lab\n  User root\n  IdentityFile %d/.ssh/open\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/open"]);
    // Key formats: RSA PEM with leading blank lines or CRLF, regular ed25519 with "sk-" in pubkey bytes
    expect(hosts("Host lab\n  User root\n  IdentityFile ~/.ssh/rsa_blank\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/rsa_blank"]);
    expect(hosts("Host lab\n  User root\n  IdentityFile ~/.ssh/rsa_crlf\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/rsa_crlf"]);
    expect(hosts("Host lab\n  User root\n  IdentityFile ~/.ssh/ed_sk_bytes\n")).toEqual(["SSH-ROOT-KEY lab ~/.ssh/ed_sk_bytes"]);
    for (const fine of [
      "Host lab\n  User root\n  IdentityFile ~/.ssh/closed\n  IdentityFile ~/.ssh/old\n", // passphrase, both formats
      "Host lab\n  User me\n  IdentityFile ~/.ssh/open\nHost *\n  User root\n", // the first User wins
      "Host lab\n  IdentityFile ~/.ssh/open\nHost * !lab\n  User root\n", // negated pattern excludes lab
      "Host * !*.local\n  User root\nHost box.local\n  IdentityFile ~/.ssh/open\n",
      "Host lab !lab\n  User root\n  IdentityFile ~/.ssh/open\n",
      "Host prod-*\n  User nobody\nHost prod-1\n  User root\n  IdentityFile ~/.ssh/open\n",
      "Host lab-?\n  User nobody\nHost lab-1\n  User root\n  IdentityFile ~/.ssh/open\n",
      "Host lab\n  User nobody\nHost lab\n  User root\n  IdentityFile ~/.ssh/open\n",
      "Host lab\n  User root\n  IdentityFile ~/.ssh/sk\n",
      "Host lab\n  User root\n  IdentityFile ~/.ssh/weird_cipher\n",
      "Host lab\n  User root\n  IdentityFile ~/.ssh/trunc\n",
      "Host lab\n  User root\n  IdentityFile none\n",
      "Host lab\n  User root\n  IdentityFile ~/.ssh/absent\n",
      "Host lab\n  # User root\n  IdentityFile ~/.ssh/open\nMatch host x\n  User root\n",
      "",
    ])
      expect(hosts(fine)).toEqual([]);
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

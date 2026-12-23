import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { chmodSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { DEFAULTS, check } from "../kata/K003-local-secrets/check";
import { classifyTestGroup, hasPlausiblePrivateKeyBody, inSpans, isTestPath, looksLikeProviderSecret, rustCfgTestSpans } from "../kata/K003-local-secrets/classify";
import { applyIgnores } from "../src/config";
import { diffRuns, type Run } from "../src/history";
import { interpret, perimeter } from "../src/run";
import { loadCatalog } from "../src/catalog";
import { WINDOWS, cli, git, repo, tempDir, tree } from "./helpers";

/**
 * Made at run time, so that no secret, even false, is in the repository, but the same at each run: gitleaks leaves out what
 * holds one of its stop words, 17 of 3,000 random keys, and a test failed for nothing now and then.
 */
let drawn = 0;
const randomBytes = (size: number): Buffer =>
  Buffer.concat(Array.from({ length: Math.ceil(size / 64) }, () => createHash("sha512").update(`niwa k003 ${drawn++}`).digest())).subarray(0, size);

/** A folder of fake commands, as the only PATH. */
const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));
/** The fake commands are shell scripts, which Windows does not start. */
const withFakes = test.skipIf(WINDOWS);
/** Fake commands first, then git (the repo scope lists the files git sees). */
const withGit = (dir: string) => [dir, dirname(Bun.which("git")!)].join(delimiter);
const GITLEAKS = `printf '[{"RuleID":"generic-api-key","Description":"Generic API Key","File":"config/app.js","StartLine":3,"Fingerprint":"config/app.js:generic-api-key:3","Secret":"REDACTED"}]'`;

describe("K003 repo scope (gitleaks)", () => {
  test("gitleaks absent: skip, never an error", () => {
    expect(check(tempDir(), "repo", DEFAULTS, { PATH: bin({}) })).toMatchObject({ skip: expect.stringContaining("gitleaks missing") });
  });

  withFakes("each leak gitleaks reports is a SECRET finding", () => {
    const findings = check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: GITLEAKS })) });
    expect(findings).toMatchObject([{ rule: "SECRET", severity: "high", path: "config/app.js", line: 3, id: "generic-api-key" }]);
    expect(JSON.stringify(findings)).toContain(".gitleaksignore");
    expect(check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: 'echo "[]"' })) })).toEqual([]);
  });

  // A token built at run time, so that no secret-looking string sits in this file.
  const token = () => `ghp_${randomBytes(27).toString("base64").replace(/[^0-9a-zA-Z]/g, "").padEnd(36, "q").slice(0, 36)}`;
  test.skipIf(!Bun.which("gitleaks"))("real gitleaks reads what git sees: a secret in an ignored folder is not read, one in an untracked file that is not ignored is", () => {
    const dir = repo({ ".gitignore": "node_modules/\nbuild/\n", "src/app.ts": "export const x = 1;\n" });
    tree(dir, {
      "node_modules/pkg/index.js": `const key = "${token()}";\n`,
      "build/out.js": `const key = "${token()}";\n`,
      "notes/todo.ts": `const key = "${token()}";\n`,
    });
    const found = check(dir, "repo", DEFAULTS, { PATH: process.env.PATH }) as { path: string; message: string }[];
    expect(found.map((f) => f.path)).toEqual([join("notes", "todo.ts")]);
    // The fingerprint is relative to the repository: put in .gitleaksignore, it hides the finding.
    const fingerprint = /"(.+)"/.exec(found[0]!.message)![1]!;
    expect(fingerprint).toStartWith("notes/todo.ts:");
    tree(dir, { ".gitleaksignore": `${fingerprint}\n` });
    expect(check(dir, "repo", DEFAULTS, { PATH: process.env.PATH })).toEqual([]);
  });

  test.skipIf(!Bun.which("gitleaks"))("an ignored false positive does not hide a new secret of the same rule in the same file", () => {
    const line = (secret: string) => `const key = "${secret}";\n`;
    const [old, fresh] = [token(), token()];
    const dir = repo({ "deploy.ts": line(old) }, "https://github.com/acme/app.git");
    const state = tempDir();
    const run = (ignore: object[]) => {
      const config = join(tree(tempDir(), { "c.json": JSON.stringify({ stateDir: state, ignore }) }), "c.json");
      const { out } = cli(["check", "K003", "--repo", dir, "--config", config, "--json", "--save"], dir);
      expect(out).not.toContain(old);
      expect(out).not.toContain(fresh);
      return JSON.parse(out).find((r: { scope?: string }) => r.scope === "repo") as { findings: { key: string; line: number; fingerprint: string }[]; ignored?: unknown[] };
    };
    const [found] = run([]).findings;
    // The key is the one of before fingerprints: history and diffs go on.
    expect(found?.key).toBe("github.com/acme/app|K003|SECRET|deploy.ts|github-pat");
    expect(found?.fingerprint).toMatch(/^[0-9a-f]{6}$/);
    const ignore = [{ kata: "K003", path: "deploy.ts", fingerprint: found!.fingerprint, reason: "test token" }];
    expect(run(ignore)).toMatchObject({ findings: [], ignored: [{ line: 1 }] });
    // Added above (it takes the first id), added below, or put in its place: reported each time.
    for (const [text, at, ignored] of [[line(fresh) + line(old), 1, 1], [line(old) + line(fresh), 2, 1], [line(fresh), 1, undefined]] as const) {
      tree(dir, { "deploy.ts": text });
      const now = run(ignore);
      expect(now.findings.map((f) => f.line)).toEqual([at]);
      expect(now.ignored?.length).toBe(ignored);
      expect(cli(["report"], dir, { XDG_STATE_HOME: dirname(state) }).out).not.toContain(fresh);
    }
    // By id alone, the ignore does not claim to know which secret it is about.
    expect(run([{ kata: "K003", path: "deploy.ts", id: "github-pat", reason: "r" }]).findings).toHaveLength(1);
  }, 30_000);

  withFakes("gitleaks reports only through its captured stdout and invalid reports fail closed", () => {
    const capture = (body: string) => check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: `
      while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done
      [ "$out" = "-" ] || exit 2
      ${body}` })) });
    expect(capture("echo '[]'")).toEqual([]);
    expect(() => capture("echo '[null]'")).toThrow("unexpected report");
    expect(() => capture("echo BAD-DATA >&2; echo BAD-DATA")).toThrow("unreadable JSON report");
    expect(() => capture("true")).toThrow("empty report");
  });

  withFakes("a secret repeated in report metadata never reaches output or saved history", () => {
    const secret = randomBytes(18).toString("hex");
    const leak = { RuleID: "example", File: `notes/${secret}`, Description: secret, Fingerprint: `notes/${secret}:example:1`, Secret: secret };
    const dir = repo({ "app.ts": "example" });
    const stateDir = tempDir();
    const config = join(tree(tempDir(), { "c.json": JSON.stringify({ stateDir }) }), "c.json");
    for (const [body, code] of [[`echo '[${JSON.stringify(leak)}]'`, 1], [`echo ${secret}; echo ${secret} >&2; exit 2`, 3]] as const) {
      const path = bin({ gitleaks: body });
      const run = cli(["check", "K003", "--repo", dir, "--config", config, "--json", "--save"], dir, { PATH: withGit(path) });
      expect(run.code).toBe(code);
      expect(run.out + run.err).not.toContain(secret);
      for (const file of readdirSync(join(stateDir, "runs"))) expect(readFileSync(join(stateDir, "runs", file), "utf8")).not.toContain(secret);
    }
  });

  withFakes("id-only ignores cannot hide the 101st distinct secret", () => {
    const leaks = Array.from({ length: 101 }, (_, i) => ({ RuleID: "example", File: `file-${i}`, Secret: `synthetic-${i}` }));
    const script = bin({ gitleaks: `echo '${JSON.stringify(leaks)}'` });
    const output = check(repo(), "repo", DEFAULTS, { PATH: withGit(script) });
    if (!Array.isArray(output)) throw new Error("expected findings");
    expect(output).toHaveLength(101);
    expect(output.filter((f) => f.fingerprint)).toHaveLength(100);
    expect(JSON.stringify(output)).not.toContain("synthetic-");
    const result = interpret("K003", "repo", "id", 0, JSON.stringify(output), "");
    const ignore = { kata: "K003", reason: "example" };
    expect(applyIgnores(result, [{ ...ignore, id: "example" }]).findings).toHaveLength(101);
    expect(applyIgnores(result, [{ ...ignore, path: "file-100" }]).findings).toHaveLength(100);
  }, 30_000);

  withFakes("gitleaks failing is an error", () => {
    expect(() => check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: "exit 2" })) })).toThrow("gitleaks failed");
  });
});

describe("K003 machine scope (production contexts)", () => {
  const machine = (env: Record<string, string>, files: Record<string, string> = {}, params = DEFAULTS) => check(tree(tempDir(), files), "machine", params, env);
  const ids = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule} ${f.id}`) : out);

  withFakes("KUBE-PROD: the current kubectl context, as a whole word", () => {
    expect(ids(machine({ PATH: bin({ kubectl: "echo eu-prod-1" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo preprod" }) }))).toEqual([]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo error: current-context is not set >&2; exit 1" }) }))).toEqual([]);
    // A broken kubeconfig: unknown, never fine.
    expect(ids(machine({ PATH: bin({ kubectl: "echo error: yaml: line 3 >&2; exit 1" }) }))).toEqual(["UNREAD kubectl"]);
  });

  test("GCLOUD-PROD: the active configuration or its project", () => {
    const gcloud = { ".config/gcloud/active_config": "default\n", ".config/gcloud/configurations/config_default": "[core]\naccount = me@x.example\nproject = acme-production\n" };
    expect(ids(machine({ PATH: bin({}) }, gcloud))).toEqual(["GCLOUD-PROD gcloud"]);
    expect(ids(machine({ PATH: bin({}) }, { ...gcloud, ".config/gcloud/configurations/config_default": "[core]\nproject = acme-dev\n" }))).toEqual([]);
  });

  test("AWS-PROD: the profile of the environment, else a default profile aimed at production", () => {
    expect(ids(machine({ PATH: bin({}), AWS_PROFILE: "prod" }))).toEqual(["AWS-PROD aws"]);
    expect(ids(machine({ PATH: bin({}), AWS_PROFILE: "dev" }))).toEqual([]);
    expect(ids(machine({ PATH: bin({}) }, { ".aws/config": "[default]\nsso_account_name = acme-prod\n[profile dev]\nregion = x\n" }))).toEqual(["AWS-PROD aws"]);
  });

  withFakes("custom patterns; nothing configured is a skip; empty patterns are an error", () => {
    expect(ids(machine({ PATH: bin({ kubectl: "echo shop-live" }) }, {}, { productionPatterns: ["live"] }))).toEqual(["KUBE-PROD kubectl"]);
    expect(machine({ PATH: bin({}) })).toMatchObject({ skip: expect.any(String) });
    expect(() => machine({ PATH: bin({}) }, {}, { productionPatterns: [] })).toThrow("productionPatterns");
  });

  test("the gcloud folder follows CLOUDSDK_CONFIG", () => {
    const dir = tree(tempDir(), { "active_config": "prod\n" });
    expect(ids(machine({ PATH: bin({}), CLOUDSDK_CONFIG: join(dir) }))).toEqual(["GCLOUD-PROD gcloud"]);
  });
});

describe("K003 edge cases", () => {
  const machine = (env: Record<string, string>, files: Record<string, string> = {}) => check(tree(tempDir(), files), "machine", DEFAULTS, { PATH: bin({}), ...env });
  const ids = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule} ${f.id}`) : out);
  const reportWith = (body: string) => bin({ gitleaks: body });

  test("AWS_PROFILE names a profile whose section points to production", () => {
    const aws = { ".aws/config": "[default]\nrole_arn = arn:aws:iam::123:role/prod-admin\n[profile work]\nsso_account_name = acme-production\n[profile dev]\nregion = eu-west-1\n" };
    expect(ids(machine({ AWS_PROFILE: "default" }, aws))).toEqual(["AWS-PROD aws"]);
    expect(ids(machine({ AWS_PROFILE: "work" }, aws))).toEqual(["AWS-PROD aws"]);
    expect(ids(machine({ AWS_PROFILE: "dev" }, aws))).toEqual([]);
  });

  withFakes("CLOUDSDK_CORE_PROJECT without gcloud folder; prod01 and eu-prod1", () => {
    expect(ids(machine({ CLOUDSDK_CORE_PROJECT: "acme-prod" }))).toEqual(["GCLOUD-PROD gcloud"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo eu-prod1" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo prod01" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo products" }) }))).toEqual([]);
  });

  withFakes("a null Go slice is no leak and a broken report is an error", () => {
    expect(check(repo(), "repo", DEFAULTS, { PATH: withGit(reportWith("echo null")) })).toEqual([]);
    expect(() => check(repo(), "repo", DEFAULTS, { PATH: withGit(reportWith('echo "{"')) })).toThrow("unreadable JSON report");
  });
});

describe("K003: a hostile index or working tree", () => {
  // A fake gitleaks reporting every file of the tree it is run on: what visibleTree linked.
  const LISTING = `printf '['; sep=''; for f in $(/usr/bin/find . -type f | /usr/bin/sort); do printf '%s{"RuleID":"seen","File":"%s","StartLine":1}' "$sep" "$f"; sep=','; done; printf ']'`;
  const seen = (dir: string, path = withGit(bin({ gitleaks: LISTING }))) => (check(dir, "repo", DEFAULTS, { PATH: path }) as { path: string }[]).map((f) => f.path);

  withFakes("a .git/index path with .. neither reads outside the repository nor writes outside the temporary folder", () => {
    const d = tempDir();
    const r2 = repo({ "aaaaa/victim.txt": "inside\n", "ok.txt": "ok\n" }, undefined, join(d, "a", "b", "r2"));
    // Same length (16 bytes), then the trailing SHA-1 recomputed: git ls-files accepts the index.
    const index = join(r2, ".git", "index");
    const bytes = readFileSync(index);
    const at = bytes.indexOf("aaaaa/victim.txt");
    bytes.write("../../victim.txt", at);
    createHash("sha1").update(bytes.subarray(0, bytes.length - 20)).digest().copy(bytes, bytes.length - 20);
    writeFileSync(index, bytes);
    expect(git(r2, "ls-files")).toContain("../../victim.txt");
    tree(d, { "a/victim.txt": "ATTACKER-OVERWRITE\n", "tmp/victim.txt": "ORIGINAL-CONTENT\n" });
    const proc = Bun.spawnSync([process.execPath, join(import.meta.dir, "..", "kata", "K003-local-secrets", "check.ts"), r2], {
      env: { PATH: withGit(bin({ gitleaks: LISTING })), TMPDIR: join(d, "tmp"), NIWA_SCOPE: "repo" },
    });
    expect(proc.exitCode).toBe(0);
    expect(JSON.parse(proc.stdout.toString()).map((f: { path: string }) => f.path)).toEqual(["aaaaa/victim.txt", "ok.txt"]); // the file left on disk is now untracked
    expect(readFileSync(join(d, "tmp", "victim.txt"), "utf8")).toBe("ORIGINAL-CONTENT\n");
    expect(readFileSync(join(d, "a", "victim.txt"), "utf8")).toBe("ATTACKER-OVERWRITE\n");
  });

  withFakes("a tracked folder replaced by a link to the outside is not read, at any depth", () => {
    const outside = tree(tempDir(), { "secret.ts": "outside\n", "b/c.ts": "outside\n" });
    const r1 = repo({ "sub/secret.ts": "inside\n", "a/b/c.ts": "inside\n", "kept.ts": "x\n" });
    for (const dir of ["sub", "a"]) rmSync(join(r1, dir), { recursive: true });
    symlinkSync(outside, join(r1, "sub"));
    symlinkSync(outside, join(r1, "a"));
    expect(seen(r1)).toEqual(["kept.ts"]);
  });

  withFakes("two index entries differing in case (Foo.ts 0444, foo.ts) are no crash; a FIFO is not read", () => {
    const rb = repo({ "Foo.ts": "x\n" });
    chmodSync(join(rb, "Foo.ts"), 0o444);
    git(rb, "update-index", "--add", "--cacheinfo", `100644,${git(rb, "hash-object", "Foo.ts")},foo.ts`);
    mkdirSync(join(rb, "pipes"));
    Bun.spawnSync(["mkfifo", join(rb, "pipes", "fifo")]);
    expect(seen(rb)).toContain("Foo.ts");
    expect(seen(rb)).not.toContain(join("pipes", "fifo"));
  });
});

describe("K003 classification (test code, rule and content shape)", () => {
  // Fabricated values built at run time so niwa's own repo stays clean under gitleaks and K003.
  const makeGeneric = () => `fake_${randomBytes(14).toString("hex")}`;
  const makeGhPat = () => ["gh", "p_"].join("") + randomBytes(27).toString("base64").replace(/[^0-9a-zA-Z]/g, "").padEnd(36, "q").slice(0, 36);
  const makeStripeLive = () => ["sk", "live", randomBytes(16).toString("hex")].join("_");
  const makeAwsKey = () => ["AK", "IA"].join("") + randomBytes(12).toString("hex").toUpperCase().slice(0, 16);
  const makePemHeader = (kind = "") => `-----BEGIN ${kind}PRIVATE KEY-----`;
  const makePemEnd = (kind = "") => `-----END ${kind}PRIVATE KEY-----`;
  const makePlausiblePem = () => {
    const body = randomBytes(96).toString("base64").match(/.{1,64}/g)!.join("\n");
    return `${makePemHeader()}\n${body}\n${makePemEnd()}`;
  };

  test("isTestPath covers common JS/TS, Python, Rust, Go, Java, PHP, and Ruby conventions without matching ambiguous paths", () => {
    for (const p of [
      "tests/auth.rs",
      "backend-rs/tests/integration/db.rs",
      "src/__tests__/app.tsx",
      "src/test/java/App.java",
      "spec/models/user_spec.rb",
      "pkg/testdata/sample.json",
      "src/__mocks__/api.ts",
      "src/__fixtures__/data.ts",
      "frontend/src/snippets.test.ts",
      "frontend/src/Section.test.tsx",
      "frontend/src/app.spec.mjs",
      "frontend/src/app.test.cjs",
      "services/auth/test_accounts.py",
      "services/auth/accounts_test.py",
      "services/auth/conftest.py",
      "internal/auth/service_test.go",
      "src/main/AuthTest.java",
      "src/main/AuthTests.java",
      "src/main/TestAuth.java",
      "src/AuthTest.php",
      "src/TestAuth.php",
      "lib/user_spec.rb",
      "lib/user_test.rb",
      "lib/test_user.rb",
    ]) {
      expect(isTestPath(p), p).toBe(true);
    }
    for (const p of [
      "src/app.ts",
      "backend-rs/contract/scenarios/sync_wise.ts",
      "backend-rs/src/setup_auth/enable_banking.rs",
      "src/fixtures/seed.ts",
      "src/attest.ts",
      "src/contest.py",
      "src/Latest.java",
      "src/Contest.java",
      "src/Contest.php",
      "src/testing/helper.ts",
      "src/test.ts",
      "docs/guide.md",
      "examples/demo.ts",
    ]) {
      expect(isTestPath(p), p).toBe(false);
    }
  });

  test("hasPlausiblePrivateKeyBody separates header/stub false positives from plausible keys", () => {
    expect(hasPlausiblePrivateKeyBody(`${makePemHeader("RSA ")}\nabc\n${makePemEnd("RSA ")}`)).toBe(false);
    expect(hasPlausiblePrivateKeyBody(`${makePemHeader("RSA ")}\") {\n  return Err(\"x\");\n}\nif (!s.contains(\"${makePemHeader()}`)).toBe(false);
    expect(hasPlausiblePrivateKeyBody(`${makePemHeader()}\n${"x".repeat(64)}\n${makePemEnd()}`)).toBe(false);
    expect(hasPlausiblePrivateKeyBody(makePlausiblePem())).toBe(true);
    expect(hasPlausiblePrivateKeyBody(makePlausiblePem().replaceAll("\n", "\\n"))).toBe(true);
    // Truncated real key (no END line) before another BEGIN header still counts as plausible.
    const truncated = `${makePemHeader()}\n${randomBytes(48).toString("base64")}\nconst x = 1;\n${makePemHeader()}`;
    expect(hasPlausiblePrivateKeyBody(truncated)).toBe(true);
    // Unrecognized format without BEGIN header fails closed.
    expect(hasPlausiblePrivateKeyBody("opaque-key-material")).toBe(true);
  });

  test("classifyTestGroup keeps provider rules, provider shapes, plausible keys, missing secrets, and non-test code high", () => {
    expect(classifyTestGroup("generic-api-key", makeGeneric(), true)).toBe("generic-api-key");
    expect(classifyTestGroup("generic-api-key", makeGeneric(), false)).toBeUndefined();
    expect(classifyTestGroup("generic-api-key", undefined, true)).toBeUndefined();
    expect(classifyTestGroup("generic-api-key", makeGhPat(), true)).toBeUndefined();
    expect(classifyTestGroup("generic-api-key", makeStripeLive(), true)).toBeUndefined();
    expect(classifyTestGroup("generic-api-key", makeAwsKey(), true)).toBeUndefined();
    expect(looksLikeProviderSecret(makeGeneric())).toBe(false);
    expect(looksLikeProviderSecret(makeGhPat())).toBe(true);
    expect(looksLikeProviderSecret(makePlausiblePem())).toBe(true);
    expect(classifyTestGroup("private-key", `${makePemHeader()}\nabc\n${makePemEnd()}`, true)).toBe("private-key-stub");
    expect(classifyTestGroup("private-key", `${makePemHeader()}\nabc\n${makePemEnd()}`, false)).toBeUndefined();
    expect(classifyTestGroup("private-key", makePlausiblePem(), true)).toBeUndefined();
    expect(classifyTestGroup("private-key", undefined, true)).toBeUndefined();
    for (const rule of ["github-pat", "aws-access-token", "stripe-access-token", "jwt", "pkcs12-file", "curl-auth-user", "custom-rule"]) {
      expect(classifyTestGroup(rule, makeGeneric(), true), rule).toBeUndefined();
    }
  });

  test("rustCfgTestSpans finds inline #[cfg(test)] modules and rejects decoys, non-modules, and out-of-scope lines", () => {
    const src = [
      "fn prod() {",
      '  let s = "#[cfg(test)]";',
      '  let r = r#"#[cfg(test)] mod decoy {}"#;',
      "  // #[cfg(test)] mod commented {}",
      "  /* outer /* inner } */ #[cfg(test)] mod block_commented {} */",
      "}",
      "#[cfg(test)]",
      "const NOT_A_MOD: &str = \"x\";",
      "#[cfg(test)]",
      "pub fn helper() { let _ = 1; }",
      "#[cfg(test)]",
      "mod external;",
      "#[cfg(test)]",
      "#[allow(dead_code)]",
      "/// unit tests",
      "pub(crate) mod tests {",
      '  let close = "}";',
      "  let k = 1;",
      "}",
      "const AFTER_TESTS: &str = \"prod\";",
      "#[cfg(not(test))]",
      "mod not_tests {",
      "  let p = 1;",
      "}",
    ].join("\n");
    const spans = rustCfgTestSpans(src);
    expect(spans).toEqual([{ startLine: 13, endLine: 19 }]);
    expect(inSpans(spans, 18, 18)).toBe(true);
    expect(inSpans(spans, 2, 2)).toBe(false);
    expect(inSpans(spans, 8, 8)).toBe(false);
    expect(inSpans(spans, 10, 10)).toBe(false);
    expect(inSpans(spans, 20, 20)).toBe(false);
    // A match spanning past the closing brace is NOT test code (fail-closed).
    expect(inSpans(spans, 18, 20)).toBe(false);
    // Unclosed module fails closed.
    expect(rustCfgTestSpans("#[cfg(test)]\nmod broken {\n  let x = 1;\n")).toEqual([]);
  });

  withFakes("groups test-code generic matches once per group with no secret leaked, and supports group ignores", () => {
    const [s1, s2, s3] = [makeGeneric(), makeGeneric(), makeGeneric()];
    const realKey = makePlausiblePem();
    const gh = makeGhPat();
    const leaks = [
      { RuleID: "generic-api-key", Description: "Generic API Key", File: `tests/${s1}.test.ts`, StartLine: 2, EndLine: 2, Secret: s1 },
      { RuleID: "generic-api-key", Description: "Generic API Key", File: "src/app.test.tsx", StartLine: 4, EndLine: 4, Secret: s2 },
      { RuleID: "generic-api-key", Description: "Generic API Key", File: "src/prod.ts", StartLine: 7, EndLine: 7, Secret: s3 },
      { RuleID: "private-key", Description: "Private Key", File: "tests/stub.rs", StartLine: 1, EndLine: 3, Secret: `${makePemHeader()}\nabc\n${makePemEnd()}` },
      { RuleID: "private-key", Description: "Private Key", File: "tests/real_key.pem", StartLine: 1, EndLine: 5, Secret: realKey },
      { RuleID: "github-pat", Description: "GitHub PAT", File: "tests/gh.test.ts", StartLine: 1, EndLine: 1, Secret: gh },
    ];
    const dir = repo({ "tests/stub.rs": "x", "src/prod.ts": "x" });
    const out = check(dir, "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: `printf '%s' ${JSON.stringify(JSON.stringify(leaks))}` })) });
    if (!Array.isArray(out)) throw new Error("expected findings");
    const serialized = JSON.stringify(out);
    for (const secret of [s1, s2, s3, gh, realKey.split("\n")[1]!]) {
      expect(serialized).not.toContain(secret);
    }
    const highs = out.filter((f) => f.severity === "high");
    const lows = out.filter((f) => f.severity === "low");
    expect(highs.map((f) => [f.rule, f.path, f.id])).toEqual([
      ["SECRET", "src/prod.ts", "generic-api-key"],
      ["SECRET", "tests/real_key.pem", "private-key"],
      ["SECRET", "tests/gh.test.ts", "github-pat"],
    ]);
    expect(lows.map((f) => [f.rule, f.id])).toEqual([
      ["SECRET-TEST", "generic-api-key"],
      ["SECRET-TEST", "private-key-stub"],
    ]);
    expect(lows[0]!.message).toContain("2 matches in 2 files");
    expect(lows[0]!.message).toContain("gitleaks dir <file> --redact");
    expect(lows[0]!.message).toContain('id "generic-api-key"');
    expect(lows[1]!.message).toContain("1 match in 1 file");
    expect(lows[1]!.message).toContain("tests/stub.rs");

    // Old SECRET ignores do not hide SECRET-TEST; stable rule+id ignore hides only the named group.
    const result = interpret("K003", dir, "github.com/acme/app", 0, JSON.stringify(out), "");
    expect(applyIgnores(result, [{ kata: "K003", rule: "SECRET", path: "tests", reason: "old" }]).findings.filter((f) => f.rule === "SECRET-TEST")).toHaveLength(2);
    const afterGroupIgnore = applyIgnores(result, [{ kata: "K003", rule: "SECRET-TEST", id: "generic-api-key", reason: "known fake test keys" }]);
    expect(afterGroupIgnore.findings.filter((f) => f.rule === "SECRET-TEST").map((f) => f.id)).toEqual(["private-key-stub"]);
    expect(afterGroupIgnore.findings.filter((f) => f.rule === "SECRET")).toHaveLength(3);
  });

  // Real gitleaks test: verifies end-to-end Rust #[cfg(test)] detection, provider-key staying high, and zero leaks.
  test.skipIf(!Bun.which("gitleaks"))("real gitleaks: generic match in Rust #[cfg(test)] is grouped low, match after } and provider key in test stay high", () => {
    const fakeVal = () => `k${randomBytes(24).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 28)}Z9`;
    const [inTest, afterTest, gh] = [fakeVal(), fakeVal(), makeGhPat()];
    const dir = repo({
      "src/lib.rs": [
        "pub fn ok() -> i32 { 1 }",
        "#[cfg(test)]",
        "mod tests {",
        `    let api_key = "${inTest}";`,
        "    #[test] fn t() { assert!(!api_key.is_empty()); }",
        "}",
        "pub fn prod() -> &'static str {",
        `    let api_key = "${afterTest}";`,
        "    api_key",
        "}",
      ].join("\n"),
      "tests/leak.test.ts": `export const token = "${gh}";\n`,
    });
    const out = check(dir, "repo", DEFAULTS, { PATH: process.env.PATH });
    if (!Array.isArray(out)) throw new Error("expected findings");
    const serialized = JSON.stringify(out);
    for (const secret of [inTest, afterTest, gh]) expect(serialized).not.toContain(secret);
    expect(out.filter((f) => f.rule === "SECRET" && f.severity === "high").map((f) => [f.path, f.id]).sort()).toEqual([
      ["src/lib.rs", "generic-api-key"],
      ["tests/leak.test.ts", "github-pat"],
    ]);
    expect(out.filter((f) => f.rule === "SECRET-TEST" && f.severity === "low").map((f) => f.id)).toEqual(["generic-api-key"]);
  });

  test("niwa diff between a pre-grouping run and a post-grouping run never marks a vanished SECRET as resolved", () => {
    const k003 = loadCatalog().find((k) => k.id === "K003")!;
    const oldPerimeter = "0000000000000000";
    const newPerimeter = perimeter(k003, k003.params, "repo");
    expect(newPerimeter).not.toBe(oldPerimeter);
    const before: Run = {
      schema: 1,
      id: "2026-12-22T09-00-00-000Z",
      date: "2026-12-22T09:00:00.000Z",
      results: [{
        kata: "K003",
        target: "/r",
        identity: "github.com/acme/app",
        scope: "repo",
        perimeter: oldPerimeter,
        status: "findings",
        findings: [
          { rule: "SECRET", severity: "high", path: "tests/a.test.ts", id: "generic-api-key", message: "m", key: "github.com/acme/app|K003|SECRET|tests/a.test.ts|generic-api-key" },
          { rule: "SECRET", severity: "high", path: "src/real.ts", id: "github-pat", message: "m", key: "github.com/acme/app|K003|SECRET|src/real.ts|github-pat" },
        ],
      }],
    };
    const after: Run = {
      schema: 1,
      id: "2026-12-23T09-00-00-000Z",
      date: "2026-12-23T09:00:00.000Z",
      results: [{
        kata: "K003",
        target: "/r",
        identity: "github.com/acme/app",
        scope: "repo",
        perimeter: newPerimeter,
        status: "findings",
        findings: [
          { rule: "SECRET", severity: "high", path: "src/real.ts", id: "github-pat", message: "m", key: "github.com/acme/app|K003|SECRET|src/real.ts|github-pat" },
          { rule: "SECRET-TEST", severity: "low", id: "generic-api-key", message: "m", key: "github.com/acme/app|K003|SECRET-TEST||generic-api-key" },
        ],
      }],
    };
    const d = diffRuns(before, after);
    expect(d.resolved).toEqual([]);
    expect(d.notRechecked.map((f) => f.key)).toEqual(["github.com/acme/app|K003|SECRET|tests/a.test.ts|generic-api-key"]);
    expect(d.persisting.map((f) => f.key)).toEqual(["github.com/acme/app|K003|SECRET|src/real.ts|github-pat"]);
    expect(d.configChanges).toEqual([{ kata: "K003" }]);
    // Two post-grouping runs share the same perimeter, so a real fix is resolved normally.
    const fixed: Run = {
      ...after,
      id: "2026-12-24T09-00-00-000Z",
      date: "2026-12-24T09:00:00.000Z",
      results: [{ ...after.results[0]!, findings: [after.results[0]!.findings[1]!] }],
    };
    expect(diffRuns(after, fixed).resolved.map((f) => f.key)).toEqual(["github.com/acme/app|K003|SECRET|src/real.ts|github-pat"]);
  });
});


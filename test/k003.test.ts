import { describe, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { DEFAULTS, check } from "../kata/K003-local-secrets/check";
import { git, repo, tempDir, tree } from "./helpers";

/** A folder of fake commands, as the only PATH. */
const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));
/** Fake commands first, then git (the repo scope lists the files git sees). */
const withGit = (dir: string) => [dir, dirname(Bun.which("git")!)].join(delimiter);
const GITLEAKS = `while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done
printf '[{"RuleID":"generic-api-key","Description":"Generic API Key","File":"config/app.js","StartLine":3,"Fingerprint":"config/app.js:generic-api-key:3","Secret":"REDACTED"}]' > "$out"`;

describe("K003 repo scope (gitleaks)", () => {
  test("gitleaks absent: skip, never an error", () => {
    expect(check(tempDir(), "repo", DEFAULTS, { PATH: bin({}) })).toMatchObject({ skip: expect.stringContaining("gitleaks missing") });
  });

  test("each leak gitleaks reports is a SECRET finding", () => {
    const findings = check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: GITLEAKS })) });
    expect(findings).toMatchObject([{ rule: "SECRET", severity: "high", path: "config/app.js", line: 3, id: "generic-api-key" }]);
    expect(JSON.stringify(findings)).toContain(".gitleaksignore");
    expect(check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: 'while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done\necho "[]" > "$out"' })) })).toEqual([]);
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

  test("gitleaks failing is an error", () => {
    expect(() => check(repo(), "repo", DEFAULTS, { PATH: withGit(bin({ gitleaks: "exit 2" })) })).toThrow("gitleaks failed");
  });
});

describe("K003 machine scope (production contexts)", () => {
  const machine = (env: Record<string, string>, files: Record<string, string> = {}, params = DEFAULTS) => check(tree(tempDir(), files), "machine", params, env);
  const ids = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule} ${f.id}`) : out);

  test("KUBE-PROD: the current kubectl context, as a whole word", () => {
    expect(ids(machine({ PATH: bin({ kubectl: "echo eu-prod-1" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo preprod" }) }))).toEqual([]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo error: current-context is not set >&2; exit 1" }) }))).toEqual([]);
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

  test("custom patterns; nothing configured is a skip; empty patterns are an error", () => {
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
  const reportWith = (body: string) => bin({ gitleaks: `while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done\n${body}` });

  test("AWS_PROFILE names a profile whose section points to production", () => {
    const aws = { ".aws/config": "[default]\nrole_arn = arn:aws:iam::123:role/prod-admin\n[profile work]\nsso_account_name = acme-production\n[profile dev]\nregion = eu-west-1\n" };
    expect(ids(machine({ AWS_PROFILE: "default" }, aws))).toEqual(["AWS-PROD aws"]);
    expect(ids(machine({ AWS_PROFILE: "work" }, aws))).toEqual(["AWS-PROD aws"]);
    expect(ids(machine({ AWS_PROFILE: "dev" }, aws))).toEqual([]);
  });

  test("CLOUDSDK_CORE_PROJECT without gcloud folder; prod01 and eu-prod1", () => {
    expect(ids(machine({ CLOUDSDK_CORE_PROJECT: "acme-prod" }))).toEqual(["GCLOUD-PROD gcloud"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo eu-prod1" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo prod01" }) }))).toEqual(["KUBE-PROD kubectl"]);
    expect(ids(machine({ PATH: bin({ kubectl: "echo products" }) }))).toEqual([]);
  });

  test("a gitleaks report of null, empty or missing is no leak; a broken one is an error", () => {
    for (const body of ['echo null > "$out"', ': > "$out"', "true"]) expect(check(repo(), "repo", DEFAULTS, { PATH: withGit(reportWith(body)) })).toEqual([]);
    expect(() => check(repo(), "repo", DEFAULTS, { PATH: withGit(reportWith('echo "{" > "$out"')) })).toThrow("unreadable JSON report");
  });
});

describe("K003: a hostile index or working tree", () => {
  // A fake gitleaks reporting every file of the tree it is run on: what visibleTree linked.
  const LISTING = `while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done
printf '[' > "$out"; sep=''; for f in $(/usr/bin/find . -type f | /usr/bin/sort); do printf '%s{"RuleID":"seen","File":"%s","StartLine":1}' "$sep" "$f" >> "$out"; sep=','; done; printf ']' >> "$out"`;
  const seen = (dir: string, path = withGit(bin({ gitleaks: LISTING }))) => (check(dir, "repo", DEFAULTS, { PATH: path }) as { path: string }[]).map((f) => f.path);

  test("a .git/index path with .. neither reads outside the repository nor writes outside the temporary folder", () => {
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

  test("a tracked folder replaced by a link to the outside is not read, at any depth", () => {
    const outside = tree(tempDir(), { "secret.ts": "outside\n", "b/c.ts": "outside\n" });
    const r1 = repo({ "sub/secret.ts": "inside\n", "a/b/c.ts": "inside\n", "kept.ts": "x\n" });
    for (const dir of ["sub", "a"]) rmSync(join(r1, dir), { recursive: true });
    symlinkSync(outside, join(r1, "sub"));
    symlinkSync(outside, join(r1, "a"));
    expect(seen(r1)).toEqual(["kept.ts"]);
  });

  test("two index entries differing in case (Foo.ts 0444, foo.ts) are no crash; a FIFO is not read", () => {
    const rb = repo({ "Foo.ts": "x\n" });
    chmodSync(join(rb, "Foo.ts"), 0o444);
    git(rb, "update-index", "--add", "--cacheinfo", `100644,${git(rb, "hash-object", "Foo.ts")},foo.ts`);
    mkdirSync(join(rb, "pipes"));
    Bun.spawnSync(["mkfifo", join(rb, "pipes", "fifo")]);
    expect(seen(rb)).toContain("Foo.ts");
    expect(seen(rb)).not.toContain(join("pipes", "fifo"));
  });
});


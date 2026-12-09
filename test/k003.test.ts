import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { DEFAULTS, check } from "../kata/K003-local-secrets/check";
import { tempDir, tree } from "./helpers";

/** A folder of fake commands, as the only PATH. */
const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));
const GITLEAKS = `while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done
printf '[{"RuleID":"generic-api-key","Description":"Generic API Key","File":"config/app.js","StartLine":3,"Fingerprint":"config/app.js:generic-api-key:3","Secret":"REDACTED"}]' > "$out"`;

describe("K003 repo scope (gitleaks)", () => {
  test("gitleaks absent: skip, never an error", () => {
    expect(check(tempDir(), "repo", DEFAULTS, { PATH: bin({}) })).toMatchObject({ skip: expect.stringContaining("gitleaks missing") });
  });

  test("each leak gitleaks reports is a SECRET finding", () => {
    const findings = check(tempDir(), "repo", DEFAULTS, { PATH: bin({ gitleaks: GITLEAKS }) });
    expect(findings).toMatchObject([{ rule: "SECRET", severity: "high", path: "config/app.js", line: 3, id: "generic-api-key" }]);
    expect(JSON.stringify(findings)).toContain(".gitleaksignore");
    expect(check(tempDir(), "repo", DEFAULTS, { PATH: bin({ gitleaks: 'while [ $# -gt 0 ]; do [ "$1" = "--report-path" ] && out=$2; shift; done\necho "[]" > "$out"' }) })).toEqual([]);
  });

  test("gitleaks failing is an error", () => {
    expect(() => check(tempDir(), "repo", DEFAULTS, { PATH: bin({ gitleaks: "exit 2" }) })).toThrow("gitleaks failed");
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
    for (const body of ['echo null > "$out"', ': > "$out"', "true"]) expect(check(tempDir(), "repo", DEFAULTS, { PATH: reportWith(body) })).toEqual([]);
    expect(() => check(tempDir(), "repo", DEFAULTS, { PATH: reportWith('echo "{" > "$out"') })).toThrow("unreadable JSON report");
  });
});

import { describe, expect, test } from "bun:test";
import { utimesSync, writeFileSync } from "node:fs";
import { canonicalVersion } from "../src/gate/pep440";
import { DEFAULT_POLICY, activeException, loadPolicy, parsePolicy, policyReader, privateRule } from "../src/policy";
import { tempDir } from "./helpers";

const exception = { ecosystem: "npm", name: "left", version: "1.0.0", reason: "why", until: "2026-12-31" };

describe("policy file", () => {
  test("no file: the defaults; unreadable or invalid JSON: an error", async () => {
    const dir = tempDir();
    expect(loadPolicy(`${dir}/none.json`)).toEqual(DEFAULT_POLICY);
    expect(() => loadPolicy(dir)).toThrow();
    await Bun.write(`${dir}/bad.json`, "{");
    expect(() => loadPolicy(`${dir}/bad.json`)).toThrow("bad.json");
  });

  test("an edit is seen even with the same size and the same date", () => {
    const file = `${tempDir()}/policy.json`, date = new Date("2026-01-01"), read = policyReader(file);
    const write = (days: number) => { writeFileSync(file, JSON.stringify({ minReleaseAgeDays: days })); utimesSync(file, date, date); };
    write(8);
    const first = read();
    expect(first.policy.minReleaseAgeDays).toBe(8);
    expect(read()).toBe(first);
    write(9);
    expect(read().policy.minReleaseAgeDays).toBe(9);
  });

  test("anything unknown, vague or unsafe is refused", () => {
    const refused: [unknown, string][] = [
      [[], "object expected"],
      [{ minReleaseAge: 7 }, "unknown key"],
      [{ minReleaseAgeDays: 0 }, "integer from 1"],
      [{ minReleaseAgeDays: "7" }, "integer"],
      [{ blockNewInstallScripts: "false" }, "true or false expected"],
      [{ port: 80 }, "integer from 1024"],
      [{ exceptions: {} }, "list expected"],
      [{ exceptions: [{ ...exception, reason: undefined }] }, "reason"],
      [{ exceptions: [{ ...exception, reason: "  " }] }, "reason"],
      [{ exceptions: [{ ...exception, until: undefined }] }, "until"],
      [{ exceptions: [{ ...exception, until: "2026-02-30" }] }, "until"],
      [{ exceptions: [{ ...exception, version: "^1.0.0" }] }, "exact"],
      [{ exceptions: [{ ...exception, name: "@acme/*" }] }, "exact"],
      [{ exceptions: [{ ...exception, ecosystem: "pypi" }] }, "unknown ecosystem"],
      [{ exceptions: [{ ...exception, scope: "x" }] }, "unknown key"],
      [{ exceptions: [{ ...exception, installScript: "true" }] }, "true or false expected"],
      [{ private: [{ ecosystem: "npm", name: "*" }] }, "exact name"],
      [{ private: [{ ecosystem: "npm", name: "@*" }] }, "every scope"],
      [{ private: [{ ecosystem: "npm", name: "@a/*", upstream: "http://npm.example" }] }, "https"],
      [{ private: [{ ecosystem: "npm", name: "@a/*", upstream: "https://u:p@npm.example" }] }, "no credentials"],
      [{ private: [{ ecosystem: "npm", name: "@a/*", authorizationFile: "/x" }] }, "only with an upstream"],
      [{ private: [{ ecosystem: "crates.io", name: "a", upstream: "https://x.example" }] }, "not supported"],
    ];
    for (const [raw, message] of refused) expect(() => parsePolicy(raw)).toThrow(message);
  });

  test("an exception applies until its last day, to its exact version", () => {
    const policy = parsePolicy({ exceptions: [exception, { ...exception, ecosystem: "PyPI", name: "My_Pkg", version: "1.0" }] });
    expect(activeException(policy, "npm", "left", "1.0.0", "2026-12-31")).toBeDefined();
    expect(activeException(policy, "npm", "left", "1.0.0", "2027-01-01")).toBeUndefined();
    expect(activeException(policy, "npm", "left", "1.0.1", "2026-12-31")).toBeUndefined();
    expect(activeException(policy, "PyPI", "left", "1.0.0", "2026-12-31")).toBeUndefined();
    expect(activeException(policy, "PyPI", "my-pkg", "1.0.0", "2026-12-31")).toBeDefined();
    expect(policy.blockNewInstallScripts).toBe(true);
    expect(policy.exceptions[0]!.installScript).toBe(false);
    expect(parsePolicy({ blockNewInstallScripts: false, exceptions: [{ ...exception, installScript: true }] })).toMatchObject({
      blockNewInstallScripts: false,
      exceptions: [{ installScript: true }],
    });
  });

  test("private names: scopes, prefixes and every spelling of the name", () => {
    const policy = parsePolicy({ private: [{ ecosystem: "npm", name: "@acme/*" }, { ecosystem: "PyPI", name: "acme-*" }, { ecosystem: "crates.io", name: "my_crate" }] });
    expect(privateRule(policy, "npm", "@Acme/x")).toBeDefined();
    expect(privateRule(policy, "npm", "@acme-other/x")).toBeUndefined();
    expect(privateRule(policy, "PyPI", "ACME__tools")).toBeDefined();
    expect(privateRule(policy, "PyPI", "acmetools")).toBeUndefined();
    expect(privateRule(policy, "crates.io", "My-Crate")).toBeDefined();
  });
});

test("PEP 440: the spellings of one version are equal, others are not", () => {
  for (const group of [["1.0", "1", "v1.0.0", "01.0"], ["1.0rc1", "1.0-RC.1", "1.0.0c1", "1.0_preview_1"], ["1.0.post1", "1.0-1", "1.0.rev1"], ["1.0+cu118", "1.0+CU118"], ["1!2.0.dev3", "1!2-dev3"]])
    expect(new Set(group.map(canonicalVersion)).size).toBe(1);
  expect(new Set(["1.0", "1.0.1", "1.0a1", "1.0b1", "1.0rc1", "1.0.post1", "1.0.dev1", "1!1.0", "1.0+x"].map(canonicalVersion)).size).toBe(9);
  for (const bad of ["", "latest", "1.0-foo", "1..0", "1.0\n2"]) expect(canonicalVersion(bad)).toBeNull();
});

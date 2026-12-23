import { expect, test } from "bun:test";
import type { Kata } from "../src/catalog";
import { overview } from "../src/overview";
import type { CheckResult, Finding } from "../src/run";

const kata = (id: string) => ({ id, title: `Subject of ${id} (Linux, macOS): this, that` }) as Kata;
const f = (rule: string, severity: Finding["severity"], message: string, path = "app.ts") => ({ rule, severity, message, path, key: message });
const result = (over: Partial<CheckResult>): CheckResult => ({ kata: "K1", target: "/r/a", identity: null, label: "acme/a", scope: "repo", status: "ok", findings: [], ...over });

test("a critical finding is never behind a lesser one of the same rule and file", () => {
  const out = overview([{ kata: kata("K1"), results: [result({ status: "findings", findings: [f("R", "high", "first"), f("R", "critical", "worse"), f("S", undefined, "no severity")] })] }]);
  expect(out).toContain("[critical] K1 R  acme/a app.ts\n      worse\n      and 1 more of this rule there (high 1): niwa check K1");
  expect(out).toContain("[unrated] K1 S");
  expect(out).toContain("3 findings: critical 1, high 1, unrated 1.");
});

test("what was not checked is always said: error, target skipped beside others, each reason, part unread", () => {
  const out = overview([
    { kata: kata("K1"), results: [result({}), result({ target: "/r/b", status: "skipped", reason: "one" }), result({ target: "/r/c", status: "skipped", reason: "two" })] },
    { kata: kata("K2"), results: [result({ status: "findings", findings: [f("UNREAD", "low", "x")] })] },
    { kata: kata("K3"), results: [result({ status: "error", error: "boom", label: undefined })] },
  ]);
  expect(out).toContain("Could not be checked (an error, not a pass):\n  K3 Subject of K3, /r/a: boom\n");
  expect(out).toContain("Nothing to report:\n  K1 Subject of K1\n");
  expect(out).toContain("Skipped:\n  K1 Subject of K1 (1 of 3 targets): one\n  K1 Subject of K1 (1 of 3 targets): two\n");
  expect(out).toContain("K2 Subject of K2  low 1  (a part could not be read)");
  expect(out).toContain("1 check did not finish.");
  expect(out).not.toContain("Every check ran");
  expect(overview([{ kata: kata("K1"), results: [result({ status: "skipped", reason: "one" })] }])).toContain("No check failed, some were skipped. No finding.");
  expect(overview([{ kata: kata("K1"), results: [result({})] }])).toEndWith("Every check ran to its end. No finding.");
});

test("a long list is cut after the most serious, and says how many are left; forks and expired ignores keep their names", () => {
  const many = Array.from({ length: 30 }, (_, i) => f("R", i === 29 ? "critical" : "high", `m${i}`, `f${i}`));
  const out = overview([{ kata: kata("K1"), results: [result({
    status: "findings", findings: many, original: { parent: "up/a", count: 4 },
    expiredIgnores: [{ kata: "K1", rule: "R", reason: "old \u001b[31mred", until: "2020-01-01" }],
  })] }]);
  expect(out.split("\n")[1]).toContain("[critical]");
  expect(out).toContain("… and 5 more (high 5): niwa check --verbose");
  expect(out).toContain("  K1 acme/a: 4 from up/a");
  expect(out).toContain("  K1 acme/a R, on 2020-01-01");
  expect(out).not.toContain("\u001b");
});

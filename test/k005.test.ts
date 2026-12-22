import { describe, expect, test } from "bun:test";
import { DEFAULTS, check, openListeners } from "../kata/K005-os-baseline/check";
import { tempDir, tree } from "./helpers";

const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));
const SAFE_MAC = {
  fdesetup: "echo 'FileVault is On.'",
  csrutil: "echo 'System Integrity Protection status: enabled.'",
  spctl: "echo 'assessments enabled'",
  socketfilterfw: "echo 'Firewall is enabled. (State = 1)'",
};
const LSOF = "printf 'p1\\ncControlCenter\\nf9\\nn*:7000\\np2\\ncnode\\nf20\\nn*:3000\\nf21\\nn127.0.0.1:5173\\np3\\ncMy\\\\x20App\\nf4\\nn[::]:8080\\n'";
const rules = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`) : out);

describe("K005 os-baseline", () => {
  test("lsof output: listeners on every interface, loopback ones aside", () => {
    expect(openListeners("p1\ncnode\nf20\nn*:3000\nf21\nn127.0.0.1:5173\np3\ncMy\\x20App\nn[::]:8080\nn0.0.0.0:8080\nn[::1]:9")).toEqual([
      ["node", "3000"],
      ["My App", "8080"],
    ]);
  });

  test("macOS protections on, only allowed listeners: nothing", () => {
    expect(check(DEFAULTS, { PATH: bin({ ...SAFE_MAC, lsof: "printf 'p1\\ncControlCenter\\nn*:7000\\n'" }) }, "darwin")).toEqual([]);
  });

  test("macOS protections off, open ports", () => {
    const off = bin({
      fdesetup: "echo 'FileVault is Off.'",
      csrutil: "echo 'System Integrity Protection status: disabled.'",
      spctl: "echo 'assessments disabled'",
      socketfilterfw: "echo 'Firewall is disabled. (State = 0)'",
      lsof: LSOF,
    });
    expect(rules(check(DEFAULTS, { PATH: off }, "darwin"))).toEqual(["FILEVAULT", "SIP", "GATEKEEPER", "FIREWALL", "OPEN-PORT node:3000", "OPEN-PORT My App:8080"]);
    expect(rules(check({ allowedListeners: ["node", "My App:8080"] }, { PATH: bin({ ...SAFE_MAC, lsof: LSOF }) }, "darwin"))).toEqual(["OPEN-PORT ControlCenter:7000"]);
  });

  test("a missing macOS command is a finding (unknown state), not a pass", () => {
    const out = check(DEFAULTS, { PATH: bin({ lsof: "true" }) }, "darwin");
    // socketfilterfw is also looked up in its own folder, outside the PATH: on a Mac, the real one answers.
    for (const rule of ["FILEVAULT", "SIP", "GATEKEEPER"]) expect(rules(out)).toContain(rule);
    expect(JSON.stringify(out)).toContain("not found");
  });

  test("elsewhere: macOS checks left out, ports checked with lsof, skip without it", () => {
    expect(rules(check(DEFAULTS, { PATH: bin({ lsof: LSOF }) }, "freebsd"))).toEqual(["OPEN-PORT node:3000", "OPEN-PORT My App:8080"]);
    expect(check(DEFAULTS, { PATH: bin({}) }, "freebsd")).toMatchObject({ skip: expect.stringContaining("neither macOS nor lsof") });
  });
});

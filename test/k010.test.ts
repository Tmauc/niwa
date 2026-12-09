import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { configDir, dirtyList, eslintBin, note, stop, truncate } from "../plugin/hooks/lint";
import { PLUGIN_DIR, canaryK010 } from "../src/plugin";
import { tempDir, tree } from "./helpers";

// Fake ESLint: logs its cwd and arguments, fails when an argument contains "bad".
const FAKE_ESLINT = '#!/bin/sh\necho "cwd=$(pwd -P) args=$*" >> "$(dirname "$0")/calls.log"\nfor a; do case "$a" in *bad*) echo "$a: no-explicit-any"; exit 1;; esac; done\n';
let sessions = 0;
const session = () => `test-${process.pid}-${++sessions}`;
const edit = (session_id: string, file_path: string) => note({ session_id, tool_input: { file_path } });

describe("K010 lint at Stop", () => {
  test("PostToolUse only notes JS/TS files, per session", () => {
    const id = session();
    edit(id, "/x/a.ts");
    edit(id, "/x/notes.md");
    edit(id, "/x/b.mts");
    expect(readFileSync(dirtyList(id), "utf8")).toBe("/x/a.ts\n/x/b.mts\n");
    expect(stop({ session_id: id }).code).toBe(0); // files no longer exist: nothing to lint
    expect(existsSync(dirtyList(id))).toBe(false);
  });

  test("runs ESLint once per config folder, there, with --quiet, and hands errors back (exit 2)", () => {
    const root = tree(tempDir(), {
      "node_modules/.bin/eslint": FAKE_ESLINT, // hoisted binary, configs in the packages
      "a/eslint.config.mjs": "",
      "a/src/good.ts": "",
      "a/src/bad.ts": "",
      "b/.eslintrc.js": "",
      "b/x.tsx": "",
    });
    const id = session();
    for (const f of ["a/src/good.ts", "a/src/bad.ts", "b/x.tsx", "a/src/good.ts"]) edit(id, join(root, f));
    const result = stop({ session_id: id });
    expect(result.code).toBe(2);
    expect(result.message).toContain("no-explicit-any");
    expect(result.message).not.toMatch(/fix|without eslint-disable/i);
    const calls = readFileSync(join(root, "node_modules/.bin/calls.log"), "utf8").trim().split("\n").sort();
    expect(calls).toHaveLength(2);
    expect(calls[0]).toMatch(/cwd=.*\/a args=--quiet .*good\.ts .*bad\.ts$/);
    expect(calls[1]).toMatch(/cwd=.*\/b args=--quiet .*x\.tsx$/);
  });

  test("stop_hook_active: no lint, no loop, the list waits for the next turn", () => {
    const root = tree(tempDir(), { "node_modules/.bin/eslint": FAKE_ESLINT, "eslint.config.js": "", "bad.ts": "" });
    const id = session();
    edit(id, join(root, "bad.ts"));
    expect(stop({ session_id: id, stop_hook_active: true }).code).toBe(0);
    expect(existsSync(dirtyList(id))).toBe(true);
    expect(stop({ session_id: id, stop_hook_active: false }).code).toBe(2);
  });

  test("without ESLint, without config, or when ESLint itself fails: silent", () => {
    const noBin = tree(tempDir(), { "eslint.config.js": "", "bad.ts": "" });
    const noConfig = tree(tempDir(), { "node_modules/.bin/eslint": FAKE_ESLINT, "bad.ts": "" });
    const broken = tree(tempDir(), { "node_modules/.bin/eslint": "#!/bin/sh\necho config error\nexit 2\n", "eslint.config.js": "", "bad.ts": "" });
    for (const root of [noBin, noConfig, broken]) {
      const id = session();
      edit(id, join(root, "bad.ts"));
      expect(stop({ session_id: id }).code).toBe(0);
    }
    expect(configDir(join(noConfig, "bad.ts"))).toBeUndefined();
    expect(eslintBin(noBin)).toBeUndefined();
  });

  test("ESLint output is cut at 60 lines and 8000 bytes", () => {
    const many = Array.from({ length: 80 }, (_, i) => `error ${i}`).join("\n");
    const cut = truncate(many).split("\n");
    expect(cut).toHaveLength(61);
    expect(cut.at(-1)).toBe("… 20 more lines");
    const huge = truncate("é".repeat(10_000)); // one minified line, 2 bytes per char
    expect(Buffer.byteLength(huge)).toBeLessThanOrEqual(8_000 + 3);
    expect(truncate("short")).toBe("short");
  });

  test("ESLint failing (exit 1) without output still blocks, with a fallback message", () => {
    const root = tree(tempDir(), { "node_modules/.bin/eslint": "#!/bin/sh\nexit 1\n", "eslint.config.js": "", "a.ts": "" });
    const id = session();
    edit(id, join(root, "a.ts"));
    const result = stop({ session_id: id });
    expect(result.code).toBe(2);
    expect(result.message).toContain("without printing anything");
  });

  test("the hooks.json commands work end to end (canary)", () => {
    expect(canaryK010(PLUGIN_DIR)).toBeUndefined();
  });
});

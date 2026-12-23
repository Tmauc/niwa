import { expect, test } from "bun:test";
import { settings, withBlock } from "../src/install";

test("withBlock reuses existing [global] section regardless of case, spaces or trailing comment", () => {
  const [, , , pip] = settings("linux", 4874, { HOME: "/h" });
  for (const existing of ["[GLOBAL]\ntimeout = 3\n", "[global] # comment\ntimeout = 3\n", "[ global ]\ntimeout = 3\n"]) {
    const out = withBlock(existing, pip!)!;
    const sections = out.match(/^\s*\[\s*global\s*\]/gim) ?? [];
    expect(sections).toHaveLength(1);
  }
});

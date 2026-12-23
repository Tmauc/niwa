// T=$(mktemp -d) makes $T a folder that can be deleted, as long as nothing else sets T.
import { expect, test } from "bun:test";
import { ruleFor } from "./guard-cases";

test("a variable set again by a loop, += or a builtin is unknown again", async () => {
  for (const c of ['for T in / /home; do rm -rf "$T"; done', "T+=/../../home; rm -rf $T", "select T in /; do rm -rf $T; done", "getopts a: T; rm -rf $T", "export T+=/../..; rm -rf $T", "readarray T; rm -rf $T"]) {
    expect([c, await ruleFor(`T=$(mktemp -d); ${c}`)]).toEqual([c, "destructive"]);
  }
});

test("the folder itself, and loops on something else, stay ordinary work", async () => {
  for (const c of ['for f in a b; do touch "$T/$f"; done; rm -rf "$T"', "cd $T && make; rm -rf ${T}"]) expect([c, await ruleFor(`T=$(mktemp -d); ${c}`)]).toEqual([c, "allow"]);
});

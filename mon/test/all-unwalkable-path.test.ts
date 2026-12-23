// A path the system cannot walk is not a reason to refuse the call; what its name says is still judged.
import { expect, test } from "bun:test";
import { ruleFor } from "./guard-cases";

test("below a file, in a closed folder, or too long: judged by name", async () => {
  const long = "a".repeat(300);
  for (const c of ["echo . > .git/commondir", "cat .git/HEAD", "cat /root/x/notes.txt", `sed -i -e 's/${long}/b/' notes.txt`]) expect([c.slice(0, 40), await ruleFor(c)]).toEqual([c.slice(0, 40), "allow"]);
  expect(await ruleFor("echo x > .git/hooks/pre-commit")).toBe("self-tamper");
  expect(await ruleFor("cat .git/.env")).toBe("secrets");
});

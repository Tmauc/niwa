// General causes of the refusals seen when replaying a day of real calls (test/replay.ts).
import { expect, test } from "bun:test";
import { ruleFor } from "./guard-cases";

test("a home made for a test under /tmp is not the user's", async () => {
  for (const c of ["T=$(mktemp -d); mkdir -p $T/mon; echo '{}' > $T/mon/policy.json", "echo '{}' > /tmp/h/.claude/settings.json", "T=$(mktemp -d); echo x > $T/.bashrc"]) expect([c, await ruleFor(c)]).toEqual([c, "allow"]);
  for (const c of ["cd ~ && echo x >> .bashrc", 'H=~; echo x > "$H/.bashrc"', "H=~; echo x > /tmp/$H/.bashrc"]) expect([c, await ruleFor(c)]).toEqual([c, "self-tamper"]);
  expect(await ruleFor("echo '{}' > /tmp/../home/u/.claude/settings.json")).toBe("self-tamper");
  expect(await ruleFor("echo '{}' > ~/.config/mon/policy.json")).toBe("self-tamper");
});

test("a script that names a credential file in code it writes does not open it", async () => {
  const script = (body: string) => `python3 - <<'E'\n${body}\nE`;
  expect(await ruleFor(script(`s=open("test/a.ts").read()\ns+='expect(mode(join(home, ".aws/credentials"))).toBe(1)'\ns+='["open", { path: "~/.ssh/id_ed25519" }]'\nopen("test/a.ts","w").write(s)`))).toBe("allow");
  for (const body of ['print(open("/home/u/.ssh/id_ed25519").read())', 'import os\nprint(open(os.path.join(os.environ["HOME"], ".npmrc")).read())', 'import os\np = os.path.expanduser("~/.aws/credentials")\nprint(open(p).read())', "p='/home/u/.npmrc'\nprint(open(p).read())", 'from pathlib import Path\np = Path.home() / ".npmrc"\nprint(p.open().read())']) {
    expect([body, await ruleFor(script(body))]).toEqual([body, "secrets"]);
  }
});

test("asking what mon uninstall would do undoes nothing", async () => {
  expect(await ruleFor("mon uninstall --dry-run")).toBe("allow");
  expect(await ruleFor("mon uninstall")).toBe("self-tamper");
});

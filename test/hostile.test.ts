import { afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { cli, npmLock, packument, parse, repo, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());
const start = () => {
  const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["1.0.0"])));
  stop = w.stop;
  return w;
};

const BAD_NAMES = ["../../etc/passwd", "a/../../b", "..", ".", "a?x=1", "a#b", "a%2f..%2fb", "a b", "//evil.example/x", "http://evil.example/x", "@evil/../x", "a\\b", "a@b", "a|b", "a\nX-Header: 1", "a\u001b[31m", "\u202eevil", "", "x".repeat(300)];

test("a name that would change an address is refused and never sent, the rest is looked up", async () => {
  const w = start();
  const packages = Object.fromEntries(BAD_NAMES.map((name, i) => [`node_modules/n${i}`, { name, version: "1.0.0" }]));
  const r = await cli(["collect", "--path", repo({ "package-lock.json": npmLock({ good: "1.0.0" }, packages) })], w.outside);
  expect(r.code).toBe(3);
  expect(Object.keys(r.facts!.packages)).toEqual(["npm|good|1.0.0"]);
  expect(w.requests.map((q) => q.split(" ").slice(0, 2).join(" ")).sort()).toEqual(["GET /good", "POST /v1/querybatch"]);
  expect(r.facts!.repos[0]!.complete).toBe(false);
  // What reaches the facts and the terminal is inert.
  expect(JSON.stringify(r.facts) + r.out.replaceAll("\n", "")).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e]|\\u00|\\n/);
});

test("the same names in the other ecosystems", async () => {
  const toml = (n: string) => JSON.stringify(n);
  for (const name of BAD_NAMES.filter((n) => n !== "")) {
    const r = await parse("Cargo.lock", `version = 4\n[[package]]\nname = ${toml(name)}\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`).catch((e: Error) => ({ packages: [], problems: [e.message] }));
    expect(r.packages).toEqual([]);
    expect(r.problems).toHaveLength(1); // or the whole file: Bun's TOML refuses some escapes
    const c = await parse("composer.lock", JSON.stringify({ packages: [{ name, version: "1.0.0", "notification-url": "https://packagist.org/downloads/" }] }));
    expect(c.packages).toEqual([]);
  }
  for (const name of ["example.org/../x", "example.org//x", "example.org/x?y", "example.org/.."]) expect((await parse("go.mod", `module m\ngo 1.22\nrequire ${name} v1.0.0\n`)).packages).toEqual([]);
});

test("a hostile version is refused", async () => {
  const bad = ["1.0.0/../2", "1.0.0?x", "1.0.0#x", "../1", "1.0.0 || 2", "x".repeat(200)];
  const r = await parse("poetry.lock", `${bad.map((v) => `[[package]]\nname = "a"\nversion = ${JSON.stringify(v)}\n`).join("")}[metadata]\nlock-version = "2.1"\n`);
  expect(r.packages).toEqual([]);
  expect(r.problems).toHaveLength(bad.length);
});

test("prototype keys change nothing", async () => {
  const lock = '{"lockfileVersion":3,"__proto__":{"polluted":1},"packages":{"":{"dependencies":{"__proto__":"1","constructor":"1","toString":"1"}},"__proto__":{"version":"1.0.0"},"node_modules/__proto__":{"version":"1.0.0"},"node_modules/constructor":{"version":"1.0.0"}}}';
  const r = await parse("package-lock.json", lock);
  expect(r.packages).toEqual(["__proto__@1.0.0", "constructor@1.0.0"]);
  expect(r.direct).toEqual(["__proto__@1.0.0", "constructor@1.0.0"]);
  await parse("bun.lock", '{"lockfileVersion":1,"workspaces":{"__proto__":{"dependencies":{"__proto__":"1"}}},"packages":{"__proto__":["__proto__@1.0.0","",{},""]}}');
  await parse("pnpm-lock.yaml", "lockfileVersion: '9.0'\n__proto__:\n  polluted: 1\npackages:\n  __proto__@1.0.0:\n    resolution: {__proto__: {polluted: 1}}\nsnapshots:\n  __proto__@1.0.0: {}\n");
  expect(({} as Record<string, unknown>).polluted).toBeUndefined();

  const w = start();
  const facts = (await cli(["collect", "--path", repo({ "package-lock.json": lock })], w.outside)).facts!;
  expect(Object.keys(facts.packages)).toEqual(["npm|__proto__|1.0.0", "npm|constructor|1.0.0"]);
});

describe("size", () => {
  test("a huge file is an error, not read", async () => {
    const w = start();
    const dir = repo({ "a.txt": "" });
    mkdirSync(join(dir, "big"));
    writeFileSync(join(dir, "big/yarn.lock"), "");
    truncateSync(join(dir, "big/yarn.lock"), 65 * 1024 * 1024);
    const r = await cli(["collect", "--path", dir], w.outside);
    expect(r.code).toBe(3);
    expect(r.facts!.errors[0]!.message).toContain("larger than");
  });

  test("too many packages, or too deep a nesting, is an error and not a crash", async () => {
    const many = Object.fromEntries(Array.from({ length: 50_001 }, (_, i) => [`node_modules/p${i}`, { version: "1.0.0" }]));
    expect(parse("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: many }))).rejects.toThrow("more than 50000");
    const deep = "[".repeat(300_000);
    expect(parse("package-lock.json", deep)).rejects.toThrow();
    expect(parse("bun.lock", deep)).rejects.toThrow();
    expect(parse("pnpm-lock.yaml", deep)).rejects.toThrow();
    expect(parse("Cargo.lock", `a = ${deep}`)).rejects.toThrow();
  });

  test("texts made to slow an expression down are read quickly", async () => {
    const started = performance.now();
    const n = 300_000;
    const slow: [string, string, Record<string, string>?][] = [
      ["yarn.lock", `# yarn lockfile v1\n${"a, ".repeat(n)}`],
      ["yarn.lock", `# yarn lockfile v1\n${'"a'.repeat(n)}`],
      ["pnpm-lock.yaml", `lockfileVersion: '6.0'\npackages:\n  "${"/a".repeat(n)}": {}\n  "${"@a".repeat(n)}": {}\n`],
      ["pnpm-lock.yaml", `lockfileVersion: '6.0'\n${"? ".repeat(n)}\n`],
      ["requirements.txt", `${"a[".repeat(n)}\n${" ".repeat(n)}x #${"-".repeat(n)}\n`],
      ["Gemfile.lock", `GEM\n    ${"a (1".repeat(n)}\n`],
      ["go.mod", `module m\ngo 1.22\nreplace ${"a ".repeat(n)}\n`],
      ["packages.lock.json", '{"dependencies":{}}', { "nuget.config": "<add ".repeat(n) }],
      ["package-lock.json", '{"lockfileVersion":3,"packages":{}}', { ".npmrc": `${"@a:".repeat(n)}\n${" ".repeat(n)}` }],
      ["yarn.lock", "# yarn lockfile v1\n", { "package.json": JSON.stringify({ workspaces: ["**/".repeat(30) + "x*y"] }), [`${"a/".repeat(60)}package.json`]: "{}" }],
    ];
    for (const [path, text, others] of slow) await parse(path, text, others).catch(() => {});
    expect(performance.now() - started).toBeLessThan(3000);
  });
});

import { describe, expect, test } from "bun:test";
import { isForeign, lockfilesOf } from "../src/lockfiles";
import { goPrivate } from "../src/lockfiles/others";
import { parse } from "./helpers";

describe("Python", () => {
  test("uv.lock: members left out, their declared packages direct, private index", async () => {
    const p = (name: string, version: string, source: string, more = "") => `[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { ${source} }\n${more}\n`;
    const pypi = 'registry = "https://pypi.org/simple"';
    const text = `version = 1\nrequires-python = ">=3.12"\n\n${p("app", "0.1.0", 'editable = "."', 'dependencies = [\n    { name = "flask" },\n    { name = "numpy", version = "2.0.0", source = { registry = "https://pypi.org/simple" } },\n]\n\n[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n')}${p("flask", "3.0.0", pypi)}${p("numpy", "1.26.0", pypi)}${p("numpy", "2.0.0", pypi)}${p("pytest", "8.0.0", pypi)}${p("secret-lib", "1.0.0", 'registry = "https://pypi.acme.example/simple"')}${p("forked", "1.0.0", 'git = "https://github.com/a/forked?rev=1#0123"')}`;
    const r = await parse("uv.lock", text);
    expect(r.packages).toEqual(["flask@3.0.0", "numpy@1.26.0", "numpy@2.0.0", "pytest@8.0.0", "secret-lib@1.0.0"]);
    expect(r.direct).toEqual(["flask@3.0.0", "numpy@2.0.0", "pytest@8.0.0"]);
    expect(r.private).toEqual(["secret-lib@1.0.0"]);
    expect(parse("uv.lock", "version = 2\n")).rejects.toThrow("not supported");
  });

  test("poetry.lock: git and path left out, private source, direct from pyproject.toml", async () => {
    const text = `[[package]]\nname = "Flask"\nversion = "3.0.0"\n\n[package.dependencies]\nclick = ">=8"\n\n[[package]]\nname = "click"\nversion = "8.1.0"\n\n[[package]]\nname = "secret"\nversion = "1.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://pypi.acme.example/simple"\nreference = "acme"\n\n[[package]]\nname = "forked"\nversion = "1.0"\n\n[package.source]\ntype = "git"\nurl = "https://github.com/a/forked.git"\n\n[metadata]\nlock-version = "2.1"\n`;
    const r = await parse("poetry.lock", text, { "pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.12"\nflask = "^3"\n' });
    expect(r).toMatchObject({ packages: ["click@8.1.0", "flask@3.0.0", "secret@1.0"], direct: ["flask@3.0.0"], private: ["secret@1.0"], problems: [] });
    expect((await parse("poetry.lock", text)).direct).toBeUndefined();
  });

  test("requirements: pins kept, options and addresses left out, a loose requirement is a problem", async () => {
    const r = await parse("requirements-dev.txt", "# comment\n-r base.txt\nFlask_Login[x]==0.6.3 ; python_version > '3' \\\n    --hash=sha256:abc\nurllib3===2.0.6  # why\n./local\nfoo @ https://example.org/foo.whl\n-e git+https://github.com/a/b#egg=b\nrequests>=2\ndjango==4.*\n");
    expect(r.packages).toEqual(["flask-login@0.6.3", "urllib3@2.0.6"]);
    expect(r.direct).toBeUndefined();
    expect(r.problems).toHaveLength(2);
    expect((await parse("requirements.txt", "--extra-index-url https://pypi.acme.example/simple\na==1\n")).private).toEqual(["a@1"]);
  });
});

test("Cargo.lock: members left out, their dependencies direct, other registries private", async () => {
  const io = 'source = "registry+https://github.com/rust-lang/crates.io-index"';
  const text = `version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["rand 0.8.0", "serde"]\n\n[[package]]\nname = "rand"\nversion = "0.7.0"\n${io}\n\n[[package]]\nname = "rand"\nversion = "0.8.0"\n${io}\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n${io}\n\n[[package]]\nname = "inner"\nversion = "1.0.0"\nsource = "registry+https://cargo.acme.example/index"\n\n[[package]]\nname = "forked"\nversion = "1.0.0"\nsource = "git+https://github.com/a/forked#0123"\n`;
  expect(await parse("Cargo.lock", text)).toMatchObject({ ecosystem: "crates.io", packages: ["inner@1.0.0", "rand@0.7.0", "rand@0.8.0", "serde@1.0.0"], direct: ["rand@0.8.0", "serde@1.0.0"], private: ["inner@1.0.0"] });
});

test("go.mod: indirect, replaced and local modules; go.sum completes an old one", async () => {
  const text = `module example.org/app\n\ngo 1.22\n\nrequire github.com/a/one v1.0.0\nrequire (\n\tgithub.com/a/two v2.0.0+incompatible // indirect\n\tgithub.com/a/old v1.0.0\n\tgithub.com/a/local v1.0.0\n)\nreplace github.com/a/old => github.com/b/new v1.1.0\nreplace github.com/a/local v1.0.0 => ../local\n`;
  const r = await parse("go.mod", text, { "go.sum": "github.com/a/three v1.0.0 h1:x=\n" });
  expect(r).toMatchObject({ ecosystem: "Go", packages: ["github.com/a/one@v1.0.0", "github.com/a/two@v2.0.0+incompatible", "github.com/b/new@v1.1.0"], direct: ["github.com/a/one@v1.0.0", "github.com/b/new@v1.1.0"], problems: [] });
  const old = await parse("go.mod", text.replace("go 1.22", "go 1.16"), { "go.sum": "github.com/a/three v1.0.0 h1:x=\ngithub.com/a/four v1.0.0/go.mod h1:x=\n" });
  expect(old.packages).toContain("github.com/a/three@v1.0.0");
  expect(old.packages.join()).not.toContain("four");
  expect(goPrivate("github.com/acme/x/sub", { GOPRIVATE: "github.com/acme/*,*.corp.example" })).toBe(true);
  expect(goPrivate("git.corp.example/x", { GOPRIVATE: "github.com/acme/*,*.corp.example" })).toBe(true);
  expect(goPrivate("github.com/other/x", { GOPRIVATE: "github.com/acme/*" })).toBe(false);
});

test("Gemfile.lock: git and path sections left out, platforms merged, private source", async () => {
  const text = "GIT\n  remote: https://github.com/a/forked.git\n  revision: 0123\n  specs:\n    forked (1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n      racc (~> 1.4)\n    nokogiri (1.16.0)\n    racc (1.7.3)\n\nGEM\n  remote: https://gems.acme.example/\n  specs:\n    inner (0.1.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  forked!\n  nokogiri (~> 1.16)\n";
  expect(await parse("Gemfile.lock", text)).toMatchObject({ packages: ["inner@0.1.0", "nokogiri@1.16.0", "racc@1.7.3"], direct: ["nokogiri@1.16.0"], private: ["inner@0.1.0"] });
});

test("composer.lock: branches left out, other repositories private", async () => {
  const p = (name: string, version: string, url = "https://packagist.org/downloads/") => ({ name, version, "notification-url": url });
  const text = JSON.stringify({ packages: [p("monolog/monolog", "v3.0.0"), p("a/branch", "dev-main"), p("acme/inner", "1.0.0", "https://composer.acme.example/downloads/")], "packages-dev": [p("phpunit/phpunit", "11.0.0")] });
  expect(await parse("composer.lock", text, { "composer.json": '{"require":{"php":">=8","monolog/monolog":"^3"}}' })).toMatchObject({ packages: ["acme/inner@1.0.0", "monolog/monolog@v3.0.0", "phpunit/phpunit@11.0.0"], direct: ["monolog/monolog@v3.0.0"], private: ["acme/inner@1.0.0"] });
});

test("packages.lock.json: projects left out, a private source in nuget.config", async () => {
  const text = JSON.stringify({ version: 1, dependencies: { "net8.0": { "Newtonsoft.Json": { type: "Direct", resolved: "13.0.3" }, "System.X": { type: "Transitive", resolved: "4.0.0" }, mine: { type: "Project" } } } });
  expect(await parse("packages.lock.json", text)).toMatchObject({ packages: ["Newtonsoft.Json@13.0.3", "System.X@4.0.0"], direct: ["Newtonsoft.Json@13.0.3"], private: [] });
  expect((await parse("packages.lock.json", text, { "nuget.config": '<add key="acme" value="https://nuget.acme.example/v3/index.json" />' })).private).toHaveLength(2);
});

test("pubspec.lock: SDK, git and path packages left out", async () => {
  const text = 'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.2.0"\n  meta:\n    dependency: transitive\n    description:\n      name: meta\n      url: "https://pub.dev"\n    source: hosted\n    version: "1.11.0"\n  flutter:\n    dependency: "direct main"\n    description: flutter\n    source: sdk\n    version: "0.0.0"\n';
  expect(await parse("pubspec.lock", text)).toMatchObject({ packages: ["http@1.2.0", "meta@1.11.0"], direct: ["http@1.2.0"], private: [] });
});

test("which files are lockfiles", () => {
  const yes = ["a/pnpm-lock.yaml", "Pipfile.lock", "bun.lockb", "mix.lock", "gradle.lockfile", "Package.resolved", "pylock.toml", "requirements-dev.txt", "go.sum"];
  const no = ["src/lock.ts", "clock.json", "src/file.lock.ts", "node_modules/a/yarn.lock", "sub/go.sum", "blocks.yaml", "README.md", ".github/workflows/journal-file-lock.yml", "goldens/resume-locked.json"];
  expect(lockfilesOf([...yes, ...no, "sub/go.mod"])).toEqual([...yes, "sub/go.mod"].sort());
});

test("a format without any source is unchecked, an unread format of a covered ecosystem is not", () => {
  for (const f of ["ios/Podfile.lock", "flake.lock", ".terraform.lock.hcl", "gradle.lockfile", "Package.resolved"]) expect(isForeign(f)).toBe(true);
  for (const f of ["bun.lockb", "Pipfile.lock", "pylock.toml", "pnpm-lock.yaml", "src/file.lock.ts"]) expect(isForeign(f)).toBe(false);
});

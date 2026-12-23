import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Facts } from "../src/types";
import { loadUserRegistries } from "../src/user-registries";
import { cli, npmLock, packument, repo, tempDir, tree, world } from "./helpers";

const runWithHome = async (args: string[], outside: Parameters<typeof cli>[1], fakeHome: string, extra: Record<string, string> = {}) => {
  const outFile = join(tempDir(), "facts.json");
  const r = await cli([...args, "--out", outFile], outside, { HOME: fakeHome, XDG_CONFIG_HOME: join(fakeHome, ".config"), ...extra });
  const facts = JSON.parse(readFileSync(outFile, "utf8")) as Facts;
  return { ...r, facts };
};

let stop: (() => unknown) | undefined;
afterEach(() => {
  stop?.();
  stop = undefined;
});
const start = () => {
  const w = world((_, path) => (path.startsWith("/v1/") ? undefined : packument(["1.0.0", "4.17.21"])));
  stop = w.stop;
  return w;
};

describe("user registry config privacy (fabricated HOME only)", () => {
  test("~/.npmrc private scope keeps that scope private while allowing public packages, and never leaks tokens", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), {
      ".npmrc": [
        "//npm.acme.example/:_authToken=SUPER_SECRET_NPM_TOKEN_1234567890",
        "username=secretuser",
        "_password=secretpass",
        "@acme:registry=https://npm.acme.example/npm/",
      ].join("\n"),
    });
    const dir = repo({
      "pnpm-lock.yaml": `lockfileVersion: '9.0'
packages:
  '@acme/private-lib@1.0.0':
    resolution: {integrity: sha512-a}
  'lodash@4.17.21':
    resolution: {integrity: sha512-b}
snapshots:
  '@acme/private-lib@1.0.0': {}
  'lodash@4.17.21': {}
`,
    });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["npm|@acme/private-lib|1.0.0"]?.private).toBe(true);
    expect(r.facts!.packages["npm|lodash|4.17.21"]?.private).toBeUndefined();
    const sent = decodeURIComponent(w.requests.join("\n"));
    expect(sent).toContain("lodash");
    expect(sent).not.toContain("@acme");
    expect(sent).not.toContain("private-lib");
    expect(sent).not.toContain("SUPER_SECRET");
    const serialized = JSON.stringify(r.facts) + r.out + r.err;
    expect(serialized).not.toContain("SUPER_SECRET");
    expect(serialized).not.toContain("secretpass");
    expect(serialized).not.toContain("secretuser");
  });

  test("~/.npmrc private default registry blocks npm packages unless lockfile proves a public origin", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), {
      ".npmrc": [
        "registry=https://npm.internal.example/",
        "//npm.internal.example/:_authToken=DO_NOT_LEAK",
      ].join("\n"),
    });
    const dir = repo({
      "pnpm-lock.yaml": `lockfileVersion: '9.0'
packages:
  'unproven-pkg@1.0.0':
    resolution: {integrity: sha512-a}
snapshots:
  'unproven-pkg@1.0.0': {}
`,
      "package-lock.json": npmLock({ lodash: "4.17.21" }),
    });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["npm|unproven-pkg|1.0.0"]?.private).toBe(true);
    expect(r.facts!.packages["npm|lodash|4.17.21"]?.private).toBeUndefined();
    const sent = decodeURIComponent(w.requests.join("\n"));
    expect(sent).not.toContain("unproven-pkg");
    expect(sent).toContain("lodash");
    expect(JSON.stringify(r.facts)).not.toContain("DO_NOT_LEAK");
  });

  test("pip.conf non-public index blocks requirements and poetry without public source.url, allows uv with public registry", async () => {
    const w = world((_, path) => {
      if (path.startsWith("/v1/")) return undefined;
      if (path === "/pypi/public-uv/json") return Response.json({ info: { name: "public-uv" }, releases: { "1.0.0": [{ upload_time_iso_8601: "2020-01-01T00:00:00Z", yanked: false }] } });
      return undefined;
    });
    stop = w.stop;
    const fakeHome = tree(tempDir(), {
      ".config/pip/pip.conf": [
        "[global]",
        "index-url = https://user:SECRET_PIP_PASS@pypi.internal.example/simple",
        "extra-index-url = https://pypi.org/simple",
      ].join("\n"),
    });
    const dir = repo({
      "req/requirements.txt": "internal-req==1.0.0\n",
      "poetry/poetry.lock": `[[package]]\nname = "implicit-poetry"\nversion = "1.0.0"\n\n[metadata]\nlock-version = "2.1"\n`,
      "uv/uv.lock": `version = 1\n\n[[package]]\nname = "public-uv"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n`,
    });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["PyPI|internal-req|1.0.0"]?.private).toBe(true);
    expect(r.facts!.packages["PyPI|implicit-poetry|1.0.0"]?.private).toBe(true);
    expect(r.facts!.packages["PyPI|public-uv|1.0.0"]?.private).toBeUndefined();
    const sent = w.requests.join("\n");
    expect(sent).not.toContain("internal-req");
    expect(sent).not.toContain("implicit-poetry");
    expect(sent).toContain("public-uv");
    expect(JSON.stringify(r.facts) + r.out + r.err).not.toContain("SECRET_PIP_PASS");
  });

  test("uv.toml non-public default-index or [[index]] blocks PyPI without proven public origin", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), {
      ".config/uv/uv.toml": [
        'token = "SECRET_UV_TOKEN"',
        '[[index]]',
        'name = "corp"',
        'url = "https://uv.internal.example/simple"',
        'default = true',
      ].join("\n"),
    });
    const dir = repo({ "requirements.txt": "secret-py==1.0.0\n" });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome);
    expect(r.code).toBe(0);
    expect(r.facts!.packages["PyPI|secret-py|1.0.0"]?.private).toBe(true);
    expect(w.requests.join("\n")).not.toContain("secret-py");
    expect(JSON.stringify(r.facts) + r.out + r.err).not.toContain("SECRET_UV_TOKEN");
  });

  test("~/.cargo/config.toml replace-with marks all crates private and never leaks token lines", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), {
      ".cargo/config.toml": [
        '[registries.corp]',
        'index = "sparse+https://crates.internal.example/index/"',
        'token = "cargo_SECRET_TOKEN_XYZ"',
        '[source.crates-io]',
        'replace-with = "corp"',
      ].join("\n"),
    });
    const dir = repo({
      "Cargo.lock": `version = 4\n\n[[package]]\nname = "secret-crate"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`,
    });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome, { CARGO_HOME: join(fakeHome, ".cargo") });
    expect(r.code).toBe(0);
    expect(r.facts!.packages["crates.io|secret-crate|1.0.0"]?.private).toBe(true);
    expect(w.requests.join("\n")).not.toContain("secret-crate");
    expect(JSON.stringify(r.facts) + r.out + r.err).not.toContain("cargo_SECRET_TOKEN_XYZ");
  });

  test("~/.npmrc private scope also blocks package-lock.json entry even if resolved claims public", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), { ".npmrc": "@acme:registry=https://npm.acme.example/\n" });
    const dir = repo({ "package-lock.json": npmLock({ "@acme/internal": "1.0.0", lodash: "4.17.21" }) });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome);
    expect(r.code).toBe(0);
    expect(r.facts.packages["npm|@acme/internal|1.0.0"]?.private).toBe(true);
    expect(r.facts.packages["npm|lodash|4.17.21"]?.private).toBeUndefined();
    expect(decodeURIComponent(w.requests.join("\n"))).not.toContain("@acme");
  });

  test("malformed ~/.npmrc or ~/.cargo/config.toml with tokens never leaks token in errors", async () => {
    const w = start();
    const fakeHome = tree(tempDir(), {
      ".cargo/config.toml": 'not valid toml = = "SUPER_SECRET_CARGO"\n[source.crates-io]\nreplace-with = "mirror"\n',
      ".config/uv/uv.toml": 'broken [ syntax "SUPER_SECRET_UV"\nindex-url = "https://uv.acme.example/simple"\n',
    });
    const dir = repo({
      "Cargo.lock": `version = 4\n\n[[package]]\nname = "my-crate"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`,
      "requirements.txt": "my-py==1.0.0\n",
    });
    const r = await runWithHome(["collect", "--path", dir], w.outside, fakeHome, { CARGO_HOME: join(fakeHome, ".cargo") });
    expect(r.code).toBe(0);
    expect(r.facts!.packages["crates.io|my-crate|1.0.0"]?.private).toBe(true);
    expect(r.facts!.packages["PyPI|my-py|1.0.0"]?.private).toBe(true);
    const all = JSON.stringify(r.facts) + r.out + r.err;
    expect(all).not.toContain("SUPER_SECRET_CARGO");
    expect(all).not.toContain("SUPER_SECRET_UV");
  });
});

test("the local gate of mon makes nothing private; any other host in its block, or around it, still does", () => {
  const block = (line: string) => `# mon:begin (mon uninstall removes this block)\n${line}\n# mon:end\n`, gate = "http://127.0.0.1:4874";
  const load = (npmrc: string) => loadUserRegistries({ HOME: tree(tempDir(), {
    ".npmrc": npmrc, ".config/uv/uv.toml": block(`[[index]]\nurl = "${gate}/pypi/simple/"\ndefault = true`), ".config/pip/pip.conf": block(`[global]\nindex-url = ${gate}/pypi/simple/`),
    ".cargo/config.toml": block(`[source.crates-io]\nreplace-with = "mon"\n[source.mon]\nregistry = "sparse+${gate}/crates/"`),
  }) });
  const ours = load(`prefix=/x\n${block(`registry=${gate}/npm/\nomit-lockfile-registry-resolved=true`)}@acme:registry=https://npm.acme.example/\n`);
  expect([ours.npm.defaultPrivate, ours.pypi.defaultPrivate, ours.cargo.cratesIoReplaced, [...ours.npm.scopes]]).toEqual([false, false, false, ["@acme"]]);
  for (const npmrc of [block("registry=https://npm.acme.example/"), `registry=https://npm.acme.example/\n${block(`registry=${gate}/npm/`)}`, `registry=${gate}/npm/`]) expect(load(npmrc).npm.defaultPrivate).toBe(true);
});

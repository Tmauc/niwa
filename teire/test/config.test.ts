import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { commitIdentity, configPath, loadConfig, loadOptionalConfig, parseConfig, resolveTool, validateOwner } from "../src/config";
import { ownerRepo, renderApprovalCommand } from "../src/ship";

const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });
const tempDir = () => { const d = mkdtempSync(join(tmpdir(), "teire-cfg-")); dirs.push(d); return d; };

describe("config validation", () => {
  test("accepts minimal config with owner and defaults lang to en", () => {
    expect(parseConfig({ owner: "octocat" })).toEqual({ owner: "octocat", lang: "en" });
  });

  test("commitAuthor signs the commits, and nothing in it can become another git option", () => {
    const signed = parseConfig({ owner: "octocat", commitAuthor: "Mona Lisa <1+octocat@users.noreply.github.com>" });
    expect(commitIdentity(signed, "bump")).toEqual(["-c", "user.name=Mona Lisa", "-c", "user.email=1+octocat@users.noreply.github.com"]);
    expect(commitIdentity(parseConfig({ owner: "octocat" }), "bump")).toEqual(["-c", "user.name=teire bump", "-c", "user.email=teire@localhost"]);
    for (const bad of ["Mona", "Mona <a>", "<a@b.c>", " Mona <a@b.c>", "Mo\nna <a@b.c>", "Mona <a@b.c> x", "Mona <a b@c.d>", 3, ""]) {
      expect(() => parseConfig({ owner: "octocat", commitAuthor: bad })).toThrow("commitAuthor");
    }
  });

  test("accepts all documented keys", () => {
    const dir = tempDir();
    const cfg = parseConfig({
      owner: "my-org-1",
      niwa: join(dir, "niwa"),
      ido: "~/bin/ido",
      approvalCommand: ["tracker", "show", "{item}", "--json"],
      lang: "fr",
    }, { HOME: dir });
    expect(cfg).toEqual({
      owner: "my-org-1",
      niwa: join(dir, "niwa"),
      ido: join(dir, "bin/ido"),
      approvalCommand: ["tracker", "show", "{item}", "--json"],
      lang: "fr",
    });
  });

  test("rejects unknown keys, missing owner, and invalid types", () => {
    expect(() => parseConfig(null)).toThrow("JSON object expected");
    expect(() => parseConfig([])).toThrow("JSON object expected");
    expect(() => parseConfig({})).toThrow("required key missing");
    expect(() => parseConfig({ owner: "octocat", extra: true })).toThrow("unknown key");
    expect(() => parseConfig({ owner: "octocat", lang: "de" })).toThrow('"en" or "fr"');
    expect(() => parseConfig({ owner: "octocat", niwa: "relative/niwa" })).toThrow("absolute path");
    expect(() => parseConfig({ owner: "octocat", ido: "/tmp/a/../ido" })).toThrow("segment . or .. refused");
    expect(() => parseConfig({ owner: "octocat", niwa: "/tmp/niwa\0x" })).toThrow("null byte refused");
    expect(() => parseConfig({ owner: "octocat", approvalCommand: [] })).toThrow("non-empty array");
    expect(() => parseConfig({ owner: "octocat", approvalCommand: ["ok", "  "] })).toThrow("non-blank argument");
    expect(() => parseConfig({ owner: "octocat", approvalCommand: "tracker show" })).toThrow("non-empty array");
  });

  test("rejects empty, padded, URL, hyphen-edge, overlong, and look-alike owner values", () => {
    for (const bad of [
      "",
      "   ",
      " octocat",
      "octocat ",
      "https://github.com/octocat",
      "git@github.com:octocat/demo.git",
      "octocat/demo",
      "octocat:demo",
      ["octocat", "github.com"].join("@"),
      "-octocat",
      "octocat-",
      "octo--cat",
      "a".repeat(40),
      "оctocat", // Cyrillic o
      "octocаt", // Cyrillic a
    ]) {
      expect(() => validateOwner(bad)).toThrow();
      expect(() => parseConfig({ owner: bad })).toThrow();
    }
    expect(validateOwner("a")).toBe("a");
    expect(validateOwner("a".repeat(39))).toBe("a".repeat(39));
    expect(validateOwner("Octo-Cat-99")).toBe("Octo-Cat-99");
  });

  test("resolves config path from TEIRE_CONFIG or XDG_CONFIG_HOME", () => {
    const dir = tempDir();
    expect(configPath({ TEIRE_CONFIG: "custom.json", TEIRE_CWD: dir })).toEqual({ path: join(dir, "custom.json"), explicit: true });
    expect(() => configPath({ TEIRE_CONFIG: "  " })).toThrow("empty path");
    expect(configPath({ XDG_CONFIG_HOME: dir })).toEqual({ path: join(dir, "teire", "config.json"), explicit: false });
    expect(configPath({ HOME: dir })).toEqual({ path: join(dir, ".config", "teire", "config.json"), explicit: false });
  });

  test("loadConfig refuses missing or corrupt files; loadOptionalConfig only allows absent default", () => {
    const dir = tempDir();
    const missing = join(dir, "missing.json");
    expect(() => loadConfig({ XDG_CONFIG_HOME: dir })).toThrow("config not found");
    expect(loadOptionalConfig({ XDG_CONFIG_HOME: dir })).toEqual({ config: null, file: null });
    expect(() => loadOptionalConfig({ TEIRE_CONFIG: missing })).toThrow("config not found");
    const bad = join(dir, "bad.json");
    writeFileSync(bad, "{nope");
    expect(() => loadConfig({ TEIRE_CONFIG: bad })).toThrow("unreadable JSON");
    expect(() => loadOptionalConfig({ TEIRE_CONFIG: bad })).toThrow("unreadable JSON");
  });

  test("resolveTool prefers configured path and falls back to PATH", () => {
    const dir = tempDir(), bin = join(dir, "bin");
    mkdirSync(bin);
    const fake = join(bin, process.platform === "win32" ? "niwa.cmd" : "niwa");
    writeFileSync(fake, process.platform === "win32" ? "@echo off\r\n" : "#!/bin/sh\nexit 0\n");
    if (process.platform !== "win32") chmodSync(fake, 0o755);
    expect(resolveTool("niwa", "/explicit/niwa", { PATH: bin })).toBe("/explicit/niwa");
    expect(resolveTool("niwa", undefined, { PATH: bin })).toBe(fake);
    expect(resolveTool("ido", undefined, { PATH: bin })).toMatch(/[\\/]ido[\\/]ido(?:\.cmd)?$/); // the one next to teire
  });
});

describe("ownerRepo boundary", () => {
  test("matches configured owner case-insensitively across valid GitHub remote shapes", () => {
    expect(ownerRepo("git@github.com:Octocat/demo.git", "octocat")).toBe("demo");
    expect(ownerRepo("https://github.com/OCTOCAT/my.repo-1", "Octocat")).toBe("my.repo-1");
    expect(ownerRepo("ssh://git@github.com/octocat/demo.git", "OCTOCAT")).toBe("demo");
  });

  test("refuses wrong owners, look-alikes, invalid owner values, URLs and local paths", () => {
    for (const [remote, owner] of [
      ["git@github.com:other/demo.git", "octocat"],
      ["git@github.com:octocat-evil/demo.git", "octocat"],
      ["git@github.com:my-octocat/demo.git", "octocat"],
      ["git@github.com:octocat2/demo.git", "octocat"],
      ["https://github.com/оctocat/demo", "octocat"], // Cyrillic o
      ["https://github.com/octocаt/demo", "octocat"], // Cyrillic a
      ["https://evil.github.com/octocat/demo", "octocat"],
      ["https://octocat@github.com/other/demo", "octocat"],
      ["git@github.com:octocat/x.git.evil.com:y", "octocat"],
      ["/tmp/repos/x", "octocat"],
      ["https://github.com/octocat/.", "octocat"],
      ["https://github.com/octocat/..", "octocat"],
      ["https://github.com/octocat/.git", "octocat"],
      ["https://github.com/octocat/-evil", "octocat"],
      ["https://github.com/octocat/demo.git.git", "octocat"],
      ["https://github.com/octocat/demo", ""],
      ["https://github.com/octocat/demo", "https://github.com/octocat"],
      ["https://github.com/octocat/demo", "octocat/demo"],
    ] as const) {
      expect(ownerRepo(remote, owner)).toBeNull();
    }
    expect(ownerRepo("https://github.com/octocat/.github.git", "octocat")).toBe(".github");
  });
});

describe("renderApprovalCommand", () => {
  test("substitutes {item} or appends the numeric id", () => {
    expect(renderApprovalCommand(["tracker", "show", "{item}", "--json"], 42)).toEqual(["tracker", "show", "42", "--json"]);
    expect(renderApprovalCommand(["tracker", "show-item"], 7)).toEqual(["tracker", "show-item", "7"]);
    expect(() => renderApprovalCommand(["tracker"], 0)).toThrow("positive integer");
  });
});

test.skipIf(process.platform === "win32")("PATH skips directories and non-executable files before a valid launcher", () => {
  const first = tempDir(), second = tempDir(), bin = tempDir();
  mkdirSync(join(first, "niwa"));
  writeFileSync(join(second, "niwa"), "", { mode: 0o600 });
  const tool = join(bin, "niwa");
  writeFileSync(tool, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  expect(resolveTool("niwa", undefined, { PATH: [first, second, bin].join(":") })).toBe(tool);
});

test("accepts UTF-8 config files with a Windows byte order mark", () => {
  const file = join(tempDir(), "config été.json");
  writeFileSync(file, '\uFEFF{"owner":"octocat","lang":"fr"}');
  expect(loadConfig({ TEIRE_CONFIG: file }).config.lang).toBe("fr");
});

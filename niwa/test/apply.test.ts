// niwa apply K001, through the CLI on real git repositories: check, apply --write, check again.
import { describe, expect, test } from "bun:test";
import { existsSync, lstatSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { plan } from "../kata/K001-install-hardening/apply";
import { DEFAULTS, POLICY, SEVERITY, check } from "../kata/K001-install-hardening/check";
import { BY_HAND, FIXERS, NEXT } from "../kata/K001-install-hardening/fixes";
import { programs } from "../src/edit";
import { clean } from "../src/redact";
import { BUN, apply, result, snapshot, text, workflow } from "./apply-helpers";
import { cli, git, repo, slashes, tempDir, tree } from "./helpers";

const PNPM = { "package.json": JSON.stringify({ devEngines: { packageManager: { name: "pnpm", version: "10.28.0" } } }), "pnpm-lock.yaml": "lockfileVersion: '9.0'\n", ".nvmrc": "24.1.0\n" };
const HARD_BUNFIG = "[install]\nignoreScripts = true\nminimumReleaseAge = 604800\n";
const WORKSPACE = `minimumReleaseAge: 10080\n${Object.entries(POLICY).map(([k, v]) => `${k}: ${v}\n`).join("")}`;
const entry = (name: string, rest = "    cooldown:\n      default-days: 7\n") => `  - package-ecosystem: ${name}\n    directory: /\n${rest}`;
const dependabot = (...entries: string[]) => `version: 2\nupdates:\n${entries.join("")}`;

const found = (dir: string) => check(dir).map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`);
/** Shows without writing, writes, then does nothing the second time. Returns the output of the write. */
function fixes(files: Record<string, string>, rule: string, expected: Record<string, string>, conf: object = {}): string {
  const dir = repo(files);
  const before = snapshot(dir);
  expect(found(dir).join("\n")).toContain(rule);
  const shown = apply(dir, [], conf);
  expect(shown.code).toBe(0);
  expect(shown.out).toContain("Run again with --write");
  expect(snapshot(dir)).toEqual(before);
  const written = apply(dir, ["--write"], conf);
  expect(written).toMatchObject({ code: 0, err: "" });
  expect(snapshot(dir)).toEqual({ ...before, ...expected });
  // Nothing committed, nothing staged; a second run has nothing to do, even on files not committed yet.
  expect(git(dir, "rev-list", "--count", "HEAD")).toBe("1");
  expect(git(dir, "diff", "--cached", "--name-only")).toBe("");
  expect(apply(dir, ["--write"], conf)).toMatchObject({ code: 0, out: expect.stringContaining("Nothing to write") });
  expect(snapshot(dir)).toEqual({ ...before, ...expected });
  return written.out;
}

test("every rule is either fixed or explained", () => {
  expect([...Object.keys(FIXERS), ...Object.keys(BY_HAND)].sort()).toEqual(Object.keys(SEVERITY).sort());
  for (const text of [...Object.values(BY_HAND), ...Object.values(NEXT)]) {
    expect(clean(text, 300)).toBe(text);
  }
});

describe("each fixable rule: check, apply --write, check", () => {
  test("JS-AGE: value replaced, comments, order and unknown keys kept", () => {
    const ws = `# our policy\npackages:\n  - "apps/*"   # all apps\n\nminimumReleaseAge: 1440  # one day\n${WORKSPACE.replace(/^.*\n/, "")}`;
    const out = fixes({ ...PNPM, "pnpm-workspace.yaml": ws }, "JS-AGE", { "pnpm-workspace.yaml": ws.replace("1440", "10080") });
    expect(out).toContain("-minimumReleaseAge: 1440  # one day\n+minimumReleaseAge: 10080  # one day");
  });

  test("JS-AGE: file created with the policies, but those ignored", () => {
    const conf = { ignore: [{ kata: "K001", rule: "JS-POLICY", id: "trustPolicy", reason: "private registry" }] };
    fixes(PNPM, "JS-AGE", { "pnpm-workspace.yaml": WORKSPACE.replace("trustPolicy: no-downgrade\n", "") }, conf);
  });

  test("JS-POLICY: missing keys added, a wrong value replaced, CRLF and a missing last line end kept", () => {
    const ws = "minimumReleaseAge: 10080 # ok\r\ntrustPolicy: 'off' # why\r\nminimumReleaseAgeStrict: true # set\r\npackages:\r\n  - apps/*";
    fixes({ ...PNPM, "pnpm-workspace.yaml": ws }, "JS-POLICY trustPolicy", {
      "pnpm-workspace.yaml": `${ws.replace("'off'", "no-downgrade")}\r\nblockExoticSubdeps: true\r\nstrictDepBuilds: true\r\n`,
    });
  });

  test("BUN-AGE and BUN-BUILDS: created, inserted under the header, replaced", () => {
    fixes(BUN, "BUN-AGE", { "bunfig.toml": HARD_BUNFIG });
    const toml = '# bun\r\n[install] # here\r\n# kept\r\nregistry = "https://registry.npmjs.org"\r\n\r\n[test]\r\ncoverage = true\r\n';
    fixes({ ...BUN, "bunfig.toml": toml }, "BUN-BUILDS", { "bunfig.toml": toml.replace("# here\r\n", "# here\r\nignoreScripts = true\r\nminimumReleaseAge = 604800\r\n") });
    fixes({ ...BUN, "bunfig.toml": "[install]\nignoreScripts = false # hm\nminimumReleaseAge = 60\n" }, "BUN-AGE", { "bunfig.toml": "[install]\nignoreScripts = true # hm\nminimumReleaseAge = 1209600\n" }, { kata: { K001: { minReleaseAgeDays: 14 } } });
  });

  test("PY-AGE: under [tool.uv], or a new table", () => {
    const py = '[project]\nname = "x" # app\n\n[tool.uv.sources]\nlib = { path = "../lib" }\n';
    const out = fixes({ "pyproject.toml": py, "uv.lock": "" }, "PY-AGE", { "pyproject.toml": `${py}\n[tool.uv]\nexclude-newer = "7 days"\n` });
    expect(out).toContain("run uv lock");
    const table = '[tool.uv]\nrequired-version = ">=0.9.17"\n\n[tool.ruff]\nline-length = 100\n';
    fixes({ "pyproject.toml": table, "uv.lock": "" }, "PY-AGE", { "pyproject.toml": table.replace("[tool.uv]\n", '[tool.uv]\nexclude-newer = "7 days"\n') });
  });

  test("CI-FROZEN: pnpm, bun and uv, inline, quoted, chained and in a block", () => {
    const ci = `${workflow("pnpm install # deps", '"pnpm i --prefer-offline && pnpm test"', "bun install", "uv sync --all-extras")}      - name: all\n        run: |\n          set -e\n          pnpm install\n          pnpm build\n`;
    const bot = dependabot(entry("npm"), entry("github-actions"));
    const files = { ...PNPM, "pnpm-workspace.yaml": WORKSPACE, "bun.lock": "{}", "uv.lock": "", ".github/workflows/ci.yml": ci, ".github/dependabot.yml": bot };
    fixes(files, "CI-FROZEN", {
      ".github/workflows/ci.yml": ci
        .replace("pnpm install # deps", "pnpm install --frozen-lockfile # deps")
        .replace("pnpm i --prefer", "pnpm i --frozen-lockfile --prefer")
        .replace("bun install", "bun install --frozen-lockfile")
        .replace("uv sync", "uv sync --locked")
        .replace("          pnpm install\n", "          pnpm install --frozen-lockfile\n"),
    });
  });

  test("DEPS-BOT: created for every ecosystem, or added after the last entry", () => {
    const files = {
      "app/Dockerfile": "FROM node:24.1.0\n",
      "Dockerfile": "FROM node:24.1.0\n",
      "infra/compose.yaml": "services:\n  db:\n    image: postgres:16.2\n",
      "dev/docker-compose.yml": "services:\n  app:\n    build: .\n    image: app:latest\n",
      "compose.prod.yml": "services:\n  cache:\n    image: redis:7.2.4\n",
      ".github/workflows/ci.yml": workflow("make"),
    };
    fixes(files, "DEPS-BOT", {
      ".github/dependabot.yml":
        "version: 2\nupdates:\n  - package-ecosystem: docker\n    directories:\n      - /\n      - /app\n    schedule:\n      interval: weekly\n    cooldown:\n      default-days: 7\n" +
        "  - package-ecosystem: docker-compose\n    directories:\n      - /\n      - /dev\n      - /infra\n    schedule:\n      interval: weekly\n    cooldown:\n      default-days: 7\n" +
        "  - package-ecosystem: github-actions\n    directory: /\n    schedule:\n      interval: weekly\n    cooldown:\n      default-days: 7\n",
    });
    const bot = `${dependabot(entry("npm"))}    # groups: later\n\n# registries we use\nregistries: {}\n`;
    fixes({ ".github/workflows/ci.yml": workflow("make"), ".github/dependabot.yml": bot }, "DEPS-BOT github-actions", {
      ".github/dependabot.yml": bot.replace("later\n", "later\n  - package-ecosystem: github-actions\n    directory: /\n    schedule:\n      interval: weekly\n    cooldown:\n      default-days: 7\n"),
    });
  });

  test("DEPS-COOLDOWN: missing, too short, without default-days; .yaml; several entries of one ecosystem", () => {
    const bot = dependabot(entry("npm", ""), entry("npm"), entry("npm", "    cooldown: # wait\n        semver-major-days: 30\n"), entry("github-actions", "    cooldown:\n      default-days: 3 # days\n"));
    fixes({ ".github/workflows/ci.yml": workflow("make"), ".github/dependabot.yaml": bot }, "DEPS-COOLDOWN npm#2", {
      ".github/dependabot.yaml": dependabot(
        "  - package-ecosystem: npm\n    cooldown:\n      default-days: 7\n    directory: /\n", entry("npm"),
        entry("npm", "    cooldown: # wait\n        default-days: 7\n        semver-major-days: 30\n"), entry("github-actions", "    cooldown:\n      default-days: 7 # days\n")),
    });
  });
});

describe("left by hand, with the reason", () => {
  /** The plan of the real check: no edit, and the reason. */
  const left = (files: Record<string, string>, why: string) => {
    const dir = repo(files);
    const { edits, byHand } = plan(dir, DEFAULTS, result(dir), []);
    expect(byHand.map((b) => b.why).join("\n")).toContain(why);
    expect(edits).toEqual([]);
  };

  test("PY-AGE follows uv.toml precedence and the actual tool.uv table", () => {
    const files = { "uv.lock": "", "pyproject.toml": '[tool.other]\nexclude-newer = "30 days"\n' };
    const dir = tree(tempDir(), files);
    const edit = plan(dir, DEFAULTS, result(dir), []).edits[0];
    expect(edit?.after).toBe(files["pyproject.toml"] + '\n[tool.uv]\nexclude-newer = "7 days"\n');
    const shadowed = tree(tempDir(), { ...files, "pyproject.toml": edit!.after, "uv.toml": "" });
    expect(check(shadowed).find((f) => f.rule === "PY-AGE")?.path).toBe("uv.toml");
    expect(plan(shadowed, DEFAULTS, result(shadowed), []).edits).toEqual([]);
    tree(shadowed, { "uv.toml": 'exclude-newer = "7 days"\nrequired-version = ">=0.9.17"\n' });
    expect(check(shadowed)).toEqual([]);
  });

  test("JS-AGE never weakens a merged policy or edits a duplicate mapping", () => {
    const path = "pnpm-workspace.yaml";
    for (const ws of [
      "defaults: &settings\n  minimumReleaseAge: 20000\n<<: *settings\n",
      "minimumReleaseAge: 42\nminimumReleaseAge: 10080\n",
      "minimumReleaseAge: 42\n---\nminimumReleaseAge: 10080\n",
    ]) {
      const dir = tree(tempDir(), { ...PNPM, [path]: ws });
      expect(plan(dir, DEFAULTS, result(dir), []).edits).toEqual([]);
    }
  });

  test("DEPS-COOLDOWN respects directories and ignores commented days", () => {
    const path = ".github/dependabot.yml";
    const bot = dependabot(entry("github-actions"), entry("npm", "    # default-days: 30\n").replace("directory: /", "directories:\n      - /one\n      - /two"));
    const dir = tree(tempDir(), { ".github/workflows/ci.yml": workflow("make"), [path]: bot });
    const planned = plan(dir, DEFAULTS, result(dir), []);
    expect(planned.edits.map((e) => e.after)).toEqual([bot.replace("npm\n", "npm\n    cooldown:\n      default-days: 7\n")]);
  });

  test("JS-AGE never shortens a delay written with numeric separators", () => {
    const path = "pnpm-workspace.yaml";
    for (const value of ["20_000", "0x4e20", "0o47040", "0b100111000100000", "+20000"]) {
      const dir = tree(tempDir(), { ...PNPM, [path]: WORKSPACE.replace("10080", value) });
      expect(plan(dir, DEFAULTS, result(dir), []).edits).toEqual([]);
      expect(found(dir)).not.toContain("JS-AGE");
    }
  });

  test("a choice or a migration", () => {
    left({ "package.json": "{}", "package-lock.json": "{}" }, "moving a repository to pnpm is a choice");
    left({ ...PNPM, "package.json": '{"packageManager":"pnpm@9.1.0"}' }, "pin pnpm 10.16 or newer first");
    left({ ...BUN, "bunfig.toml": HARD_BUNFIG.replace("true", "false"), "package.json": BUN["package.json"].replace("{", '{"scripts":{"postinstall":"node x"},') }, 'also skip the "postinstall" script');
    left({ ".github/workflows/ci.yml": workflow("make"), "renovate.json": "{}" }, "Renovate already does it");
    left({ "pyproject.toml": "[tool.poetry]\nname = 'x'\n" }, "moving a project to uv is a choice");
  });

  test("a file written in a form niwa does not edit", () => {
    left({ ...PNPM, "pnpm-workspace.yaml": `"minimumReleaseAge": 10080\n${WORKSPACE.replace(/^.*\n/, "")}` }, "a form niwa does not edit");
    left({ ...PNPM, "pnpm-workspace.yaml": `{ minimumReleaseAge: 10080 }\n` }, "not in a form niwa can parse");
    left({ ...BUN, "bunfig.toml": "install = { ignoreScripts = true }\n" }, "a form niwa does not edit");
    left({ ...BUN, "bunfig.toml": "[install]\nminimumReleaseAge =\n" }, "not in a form niwa can parse");
    const bot = (updates: string) => ({ ".github/workflows/ci.yml": workflow("make"), ".github/dependabot.yml": `version: 2\nupdates:${updates}\n` });
    left(bot(" [{ package-ecosystem: npm, directory: / }]"), "a form niwa does not edit");
    left(bot("\n  - directory: /\n    package-ecosystem: npm"), "a form niwa does not edit");
  });

  test("CI-FROZEN leaves comments, shell strings and folded arguments intact", () => {
    const path = ".github/workflows/ci.yml";
    const ci = workflow(
      "echo 'hi && pnpm install'",
      "|\n          echo 'start\n          pnpm install\n          end'",
      "|\n          # try this && pnpm install",
      "|\n          pnpm install # && pnpm install",
      ">\n          echo\n          pnpm install",
      "|\n          pnpm install --offline",
    );
    const dir = tree(tempDir(), { "pnpm-lock.yaml": "", [path]: ci });
    const { edits } = plan(dir, DEFAULTS, result(dir), []);
    expect(edits.find((e) => e.path === path)?.after).toBe(ci.replace("install --offline", "install --frozen-lockfile --offline"));
  });

  test("CI-FROZEN when the line is not a plain install of the root folder", () => {
    const base = { ...PNPM, "pnpm-workspace.yaml": WORKSPACE, ".github/dependabot.yml": dependabot(entry("npm"), entry("github-actions")) };
    for (const [run, why] of [
      ["pnpm install -g vercel", "not a plain install"],
      ["pnpm install --lockfile-only", "not a plain install"],
      ["echo pnpm install", "not a plain install"],
      ["cd app && pnpm install", "would change something else"],
      ["|\n          cat > x <<EOF\n          pnpm install\n          EOF", "would change something else"],
      ["|\n          echo \\\n          pnpm install", "not a plain install"],
      ["make\n        name: pnpm install", "not a plain install"],
      ["make # then\n      # pnpm install", "not a plain install"],
      ["pnpm install\n        working-directory: app", "working-directory"],
      ["bun install", "no bun.lock at the root"],
    ] as const) left({ ...base, ".github/workflows/ci.yml": workflow(run) }, why);
  });

  test("YAML aliases expanding without end are not followed", () => {
    const bomb = `a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n${Array.from({ length: 12 }, (_, i) => `a${i + 1}: &a${i + 1} [${Array(10).fill(`*a${i}`).join(", ")}]\n`).join("")}`;
    left({ ...PNPM, "pnpm-workspace.yaml": bomb }, "not in a form niwa can parse");
  });

  test("an ignored finding is never fixed, nor given another number", () => {
    const base = { ...PNPM, "pnpm-workspace.yaml": WORKSPACE, ".github/dependabot.yml": dependabot(entry("npm"), entry("github-actions")), ".github/workflows/ci.yml": workflow("pnpm install", "pnpm install") };
    const ignore = (more: object) => ({ ignore: [{ kata: "K001", reason: "on purpose", ...more }] });
    const dir = repo(base);
    for (const [conf, why] of [[{ rule: "CI-FROZEN" }, "Ignored by the config, left as is"], [{ id: "pnpm install#2" }, "an ignore names a later occurrence"]] as const) {
      expect(apply(dir, ["--write"], ignore(conf))).toMatchObject({ code: 0, out: expect.stringContaining(why) });
      expect(text(dir, ".github/workflows/ci.yml")).toBe(base[".github/workflows/ci.yml"]);
    }
    for (let i = 0; i < 2; i++) expect(apply(dir, ["--write"], ignore({ id: "pnpm install" })).code).toBe(0);
    expect(text(dir, ".github/workflows/ci.yml")).toBe(workflow("pnpm install", "pnpm install --frozen-lockfile"));
    // An expired ignore is not honoured.
    expect(apply(repo(base), [], ignore({ rule: "CI-FROZEN", until: "2020-01-01" })).out).toContain("Run again with --write");
  });
});

describe("refused, nothing written", () => {
  const files = { ...BUN, "bunfig.toml": "[install]\nignoreScripts = true\n" };
  const refused = (dir: string, why: string) => {
    const before = snapshot(dir);
    expect(apply(dir)).toMatchObject({ code: 1, out: expect.stringContaining(why) });
    expect(apply(dir, ["--write"])).toMatchObject({ code: 1, out: expect.stringContaining(why) });
    expect(snapshot(dir)).toEqual(before);
  };

  test("a target changed, staged, not tracked, or deleted without commit; another dirty file is no obstacle", () => {
    const changed = repo(files);
    writeFileSync(join(changed, "bunfig.toml"), "[install]\nignoreScripts = true\n# mine\n");
    refused(changed, "bunfig.toml: uncommitted changes");
    git(changed, "add", "bunfig.toml");
    refused(changed, "bunfig.toml: uncommitted changes");
    // Hidden from git status, seen all the same.
    const hidden = repo(files);
    git(hidden, "update-index", "--assume-unchanged", "bunfig.toml");
    writeFileSync(join(hidden, "bunfig.toml"), "[install]\nignoreScripts = true\n# mine\n");
    refused(hidden, "bunfig.toml: uncommitted changes");
    const untracked = repo(BUN);
    writeFileSync(join(untracked, "bunfig.toml"), "[install]\n");
    refused(untracked, "bunfig.toml: not tracked by git");
    // No commit at all: refused for the same reason, never a crash.
    const unborn = tree(tempDir(), { ...BUN, "bunfig.toml": "[install]\n" });
    git(unborn, "init", "-q");
    refused(unborn, "bunfig.toml: not tracked by git");
    const deleted = repo(files);
    rmSync(join(deleted, "bunfig.toml"));
    refused(deleted, "bunfig.toml: deleted, not committed");
    const other = repo({ ...files, "src.ts": "a\n" });
    writeFileSync(join(other, "src.ts"), "b\n");
    expect(apply(other, ["--write"]).code).toBe(0);
  });

  test("a linked file, or a linked folder leading outside, is not written, there or here", () => {
    const outside = tree(tempDir(), { "bunfig.toml": "[install]\n", "github/workflows/ci.yml": workflow("make") });
    const dir = repo(BUN);
    symlinkSync(join(outside, "bunfig.toml"), join(dir, "bunfig.toml"));
    symlinkSync(join(outside, "github"), join(dir, ".github"));
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "links");
    const { out } = apply(dir, ["--write"]);
    expect(out).toContain("file not edited: symbolic link");
    expect(out).toContain("file not edited: reached through a symbolic link");
    expect(out).toContain("Nothing to write");
    expect(snapshot(outside)).toEqual({ "bunfig.toml": "[install]\n", "github/workflows/ci.yml": workflow("make") });
    expect(lstatSync(join(dir, "bunfig.toml")).isSymbolicLink()).toBe(true);
  });

  test("a repository whose git config runs programs: refused, and none of them runs", () => {
    const marks = tempDir();
    const trap = join(tree(tempDir(), { "trap.sh": `#!/bin/sh\ntouch '${slashes(join(marks, "ran"))}'\ncat\n` }), "trap.sh");
    const dir = repo({ ...files, ".gitattributes": "* filter=pwn diff=pwn\n" });
    for (const [k, v] of [["filter.pwn.clean", trap], ["diff.pwn.textconv", trap], ["core.pager", trap]] as const) git(dir, "config", k, v);
    writeFileSync(join(dir, ".git", "more"), `[core]\n\tfsmonitor = ${slashes(trap)}\n`);
    git(dir, "config", "include.path", "more");
    refused(dir, "filter.pwn.clean, which can run a program");
    expect(programs(dir, process.env).sort()).toEqual(["core.fsmonitor", "core.pager", "diff.pwn.textconv", "filter.pwn.clean"]);
    expect(readdirSync(marks)).toEqual([]);
  });

  test("hooks (husky) are no obstacle and never run", () => {
    const marks = tempDir();
    const dir = repo(files);
    const hooks = tree(tempDir(), Object.fromEntries(["pre-commit", "post-index-change", "post-checkout"].map((n) => [n, `#!/bin/sh\ntouch '${slashes(join(marks, n))}'\n`])));
    git(dir, "config", "core.hooksPath", hooks);
    expect(apply(dir, ["--write"]).code).toBe(0);
    expect(readdirSync(marks)).toEqual([]);
  });
});

describe("CLI", () => {
  test("--dry-run is the default", () => {
    const dir = repo(BUN);
    expect(apply(dir, ["--dry-run"])).toEqual(apply(dir));
    expect(snapshot(dir)).toEqual(BUN);
  });

  test("usage: both flags, a disabled kata, a kata without apply; list tells which is which", () => {
    const dir = repo(BUN);
    expect(apply(dir, ["--write", "--dry-run"]).code).toBe(2);
    expect(apply(dir, [], { kata: { K001: { enabled: false } } })).toMatchObject({ code: 2, err: expect.stringContaining("disabled in the config") });
    expect(cli(["apply", "K004", "--repo", dir])).toMatchObject({ code: 2, err: expect.stringContaining("see its KATA.md") });
    const { out } = cli(["list"]);
    expect(out).toMatch(/^K001 .*\(niwa apply: mechanical fixes, the rest by hand\)$/m);
    expect(out).toMatch(/^K004 .*\(fixes by hand: see its KATA\.md\)$/m);
  });

  test("a check that fails is exit 3, nothing written", () => {
    const dir = repo({ ...BUN, "package.json": "{ nope" });
    expect(apply(dir, ["--write"]).code).toBe(3);
    expect(existsSync(join(dir, "bunfig.toml"))).toBe(false);
  });
});

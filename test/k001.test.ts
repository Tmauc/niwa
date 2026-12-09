import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { DEFAULTS, check } from "../kata/K001-install-hardening/check";
import { tempDir, tree } from "./helpers";

const rules = (root: string) => new Set(check(root).map((f) => f.rule));
const PINNED_CI = `steps:\n  - uses: actions/checkout@${"a".repeat(40)} # v6\n`;

describe("K001 pnpm profile (bare and hardened repos)", () => {
  test("a bare repo breaks every rule", () => {
    const root = tree(tempDir(), {
      "package.json": JSON.stringify({ packageManager: "pnpm@10.15.0" }),
      "package-lock.json": "{}",
      Dockerfile: "FROM node:latest\nFROM python:3.12.16-slim AS py\nFROM py\nRUN curl -fsSL x | sh\nRUN pip install requests\n",
      ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v6\n  - run: pnpm install\n",
    });
    for (const rule of ["JS-PNPM", "JS-LOCK", "JS-NPM", "JS-NODE", "JS-AGE", "DOCKER-PIN", "DOCKER-PIPE", "DOCKER-PIP", "CI-PIN", "CI-FROZEN", "DEPS-BOT"]) {
      expect(rules(root)).toContain(rule);
    }
    // python:3.12.16 and the stage alias are fine
    expect(check(root).filter((f) => f.rule === "DOCKER-PIN")).toEqual([
      { rule: "DOCKER-PIN", severity: "low", path: "Dockerfile", line: 1, message: "image not pinned to an exact version: node:latest", id: "node:latest" },
    ]);
  });

  test("a hardened repo has no finding", () => {
    const root = tree(tempDir(), {
      "package.json": JSON.stringify({ devEngines: { packageManager: { name: "pnpm", version: "12.22.0", onFail: "download" } } }),
      ".nvmrc": "26.13.1\n",
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\n",
      "pnpm-workspace.yaml":
        "minimumReleaseAge: 10080  # 7 days\nminimumReleaseAgeStrict: true\nblockExoticSubdeps: true\ntrustPolicy: no-downgrade\nstrictDepBuilds: true\nallowBuilds:\n  sharp: true\n",
      ".github/workflows/ci.yml": `${PINNED_CI}  - run: pnpm install --frozen-lockfile\n`,
      ".github/dependabot.yml":
        "version: 2\nupdates:\n  - package-ecosystem: npm\n    cooldown:\n      default-days: 7\n  - package-ecosystem: github-actions\n    cooldown:\n      default-days: 7\n",
    });
    expect(check(root)).toEqual([]);
  });

  test("an invalid package.json makes the check crash (a niwa error, not a pass)", () => {
    const root = tree(tempDir(), { "package.json": "{ nope" });
    expect(() => check(root)).toThrow();
  });
});

describe("K001 Bun profile", () => {
  test("a bare Bun repo gets the Bun rules, not the pnpm ones", () => {
    const root = tree(tempDir(), {
      "package.json": JSON.stringify({ engines: { bun: ">=1.0.0" } }),
      "bun.lockb": "",
      "yarn.lock": "",
      ".github/workflows/ci.yml": "steps:\n  - run: bun install\n",
      ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: npm\n    cooldown:\n      default-days: 7\n",
    });
    const found = rules(root);
    for (const rule of ["BUN-LOCK", "BUN-PIN", "BUN-NPM", "BUN-AGE", "BUN-BUILDS", "CI-FROZEN", "DEPS-BOT"]) expect(found).toContain(rule);
    for (const rule of ["JS-LOCK", "JS-PIN", "JS-NPM", "JS-NODE", "JS-AGE", "JS-PNPM"]) expect(found).not.toContain(rule);
    expect(check(root).filter((f) => f.rule === "BUN-LOCK")).toHaveLength(2); // yarn.lock + binary lockfile
    expect(check(root).find((f) => f.rule === "DEPS-BOT")?.message).toContain("bun");
  });

  test("bunfig.toml: release age in seconds, invalid TOML reported", () => {
    const base = { "package.json": JSON.stringify({ devEngines: { packageManager: { name: "bun", version: "1.3.10" } }, trustedDependencies: ["sharp"] }), "bun.lock": "{}" };
    const ageOf = (bunfig: string) => check(tree(tempDir(), { ...base, "bunfig.toml": bunfig })).map((f) => f.message);
    expect(ageOf("[install]\nminimumReleaseAge = 604800\n")).toEqual([]);
    expect(ageOf("[install]\nminimumReleaseAge = 10080\n")[0]).toContain("in seconds");
    expect(ageOf('[install]\nminimumReleaseAge = "7d"\n')[0]).toContain("in seconds");
    expect(ageOf("[install]\nminimumReleaseAge =\n")[0]).toContain("not valid TOML");
  });

  test("a hardened Bun repo has no finding", () => {
    const root = tree(tempDir(), {
      "package.json": JSON.stringify({
        packageManager: "bun@1.3.10",
        devEngines: { packageManager: { name: "bun", version: "1.3.10", onFail: "error" } },
      }),
      "bun.lock": "{}",
      "bunfig.toml": "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n",
      ".github/workflows/ci.yml": `${PINNED_CI}  - run: bun install --frozen-lockfile\n  - run: bun ci\n`,
      ".github/dependabot.yml":
        "version: 2\nupdates:\n  - package-ecosystem: bun\n    cooldown:\n      default-days: 7\n  - package-ecosystem: github-actions\n    cooldown:\n      default-days: 7\n",
    });
    expect(check(root)).toEqual([]);
  });

  test("BUN-BUILDS: an empty trustedDependencies does not block Bun's default allowlist (Bun 1.3.10)", () => {
    const builds = (pkg: object, bunfig = "[install]\nminimumReleaseAge = 604800\n") =>
      check(tree(tempDir(), { "package.json": JSON.stringify(pkg), "bun.lock": "{}", "bunfig.toml": bunfig })).filter((f) => f.rule === "BUN-BUILDS");
    expect(builds({})).toHaveLength(1);
    expect(builds({ trustedDependencies: [] })).toHaveLength(1);
    expect(builds({ trustedDependencies: [] })[0]?.path).toBe("bunfig.toml");
    expect(builds({ trustedDependencies: ["sharp"] })).toEqual([]);
    expect(builds({}, "[install]\nignoreScripts = true\n")).toEqual([]);
    expect(builds({}, "[install]\nignoreScripts = false\n")).toHaveLength(1);
  });

  test("findings sharing rule and path get distinct, stable ids", () => {
    const root = tree(tempDir(), {
      "package.json": "{}",
      "pnpm-workspace.yaml": "minimumReleaseAge: 10080\n",
      ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v4\n  - uses: actions/setup-node@v4\n  - uses: actions/checkout@v4\n  - run: npm install\n  - run: npm i\n",
    });
    const found = check(root);
    const ids = (rule: string) => found.filter((f) => f.rule === rule).map((f) => f.id);
    expect(ids("CI-PIN")).toEqual(["actions/checkout@v4", "actions/setup-node@v4", "actions/checkout@v4#2"]); // file order
    expect(ids("CI-NPM")).toEqual([undefined, "#2"]);
    expect(ids("JS-POLICY")).toEqual(["minimumReleaseAgeStrict", "blockExoticSubdeps", "trustPolicy", "strictDepBuilds"].sort());
    const keys = found.map((f) => [f.rule, f.path, f.id].join("|"));
    expect(new Set(keys).size).toBe(keys.length);
  });

  test("pnpm-lock.yaml next to bun.lock keeps the pnpm profile", () => {
    const root = tree(tempDir(), { "package.json": "{}", "bun.lock": "{}", "pnpm-lock.yaml": "" });
    expect(rules(root)).toContain("JS-PIN");
    expect(rules(root)).not.toContain("BUN-PIN");
  });
});

describe("K001 dogfooding", () => {
  test("niwa passes its own K001", () => {
    expect(check(join(import.meta.dir, ".."))).toEqual([]);
  });
});

describe("K001 params", () => {
  test("minReleaseAgeDays sets the threshold, checks the rule families", () => {
    const root = tree(tempDir(), {
      "package.json": JSON.stringify({ devEngines: { packageManager: { name: "bun", version: "1.3.10" } }, trustedDependencies: ["esbuild"] }),
      "bun.lock": "{}",
      "bunfig.toml": "[install]\nminimumReleaseAge = 604800\n",
      "pyproject.toml": "[project]\nname = 'x'\n",
      Dockerfile: "FROM node:latest\n",
    });
    const rules = (params: Partial<typeof DEFAULTS>) => [...new Set(check(root, { ...DEFAULTS, ...params }).map((f) => f.rule))].sort();
    expect(rules({})).toEqual(["DOCKER-PIN", "PY-AGE", "PY-LOCK", "PY-UV"]);
    expect(rules({ minReleaseAgeDays: 14 })).toContain("BUN-AGE");
    expect(check(root, { ...DEFAULTS, minReleaseAgeDays: 14 }).find((f) => f.rule === "BUN-AGE")?.message).toContain("1209600 (14 days");
    expect(rules({ checks: ["js", "docker"] })).toEqual(["DOCKER-PIN"]);
    expect(rules({ checks: [] })).toEqual([]);
  });
});

describe("K001 edge cases", () => {
  test("a requirement URL with credentials is masked in message and id", () => {
    const root = tree(tempDir(), { "requirements.txt": "git+https://oauth2:glpat-SUPERSECRET999@gitlab.example/org/pkg.git\n" });
    const found = check(root).filter((f) => f.rule === "PY-PIN");
    expect(found).toHaveLength(1);
    expect(JSON.stringify(found)).not.toContain("SUPERSECRET999");
    expect(found[0]?.id).toBe("git+https://***@gitlab.example/org/pkg.git");
  });

  test("an api-key query parameter and a URL password holding an @ are masked", () => {
    const root = tree(tempDir(), {
      "requirements.txt": "https://example.com/pkg.whl?api-key=SEC_QUERY_KEY\ngit+https://oauth2:p@SEC_AT_PASS@gitlab.example/org/pkg2.git\n",
    });
    const found = check(root).filter((f) => f.rule === "PY-PIN");
    expect(found).toHaveLength(2);
    expect(JSON.stringify(found)).not.toContain("SEC_");
    expect(found.map((f) => f.id)).toEqual(["https://example.com/pkg.whl?api-key=***", "git+https://***@gitlab.example/org/pkg2.git"]);
  });

  test("an unknown rule family is an error", () => {
    expect(() => check(tempDir(), { ...DEFAULTS, checks: ["pyton"] })).toThrow("unknown family pyton");
  });

  test("Dependabot: *.Dockerfile needs the docker ecosystem, not when docker checks are off", () => {
    const root = tree(tempDir(), {
      "app.Dockerfile": "FROM node:24.1.0\n",
      ".github/workflows/ci.yml": PINNED_CI,
      ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    cooldown:\n      default-days: 7\n",
    });
    expect(check(root).map((f) => `${f.rule} ${f.id}`)).toEqual(["DEPS-BOT docker"]);
    expect(check(root, { ...DEFAULTS, checks: ["ci", "dependabot"] })).toEqual([]);
  });
});

import { describe, expect, test } from "bun:test";
import { symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, check, isComposeFile, isPinnedImage, resolveImageRef } from "../kata/K001-install-hardening/check";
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
        "minimumReleaseAge: 10080  # 7 days\nminimumReleaseAgeStrict: true\nminimumReleaseAgeIgnoreMissingTime: false\nblockExoticSubdeps: true\ntrustPolicy: no-downgrade\nstrictDepBuilds: true\nallowBuilds:\n  sharp: true\n",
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

  test("a lockfile that holds the address of a local proxy is reported, a public or private one is not", () => {
    const found = (file: string, text: string) =>
      check(tree(tempDir(), { "package.json": "{}", "pyproject.toml": "", [file]: text })).filter((f) => f.id?.endsWith("local-registry")).map((f) => [f.rule, f.path, f.severity]);
    const bun = (url: string) => `{ "packages": { "a": ["a@1.0.0", "${url}", {}, "sha512-x=="] } }`;
    expect(found("bun.lock", bun("http://127.0.0.1:4874/npm/a/-/a-1.0.0.tgz"))).toEqual([["BUN-LOCK", "bun.lock", "medium"]]);
    expect(found("sub/uv.lock", 'source = { registry = "http://localhost:4874/pypi/simple" }')).toEqual([["PY-LOCK", "sub/uv.lock", "medium"]]);
    expect(found("yarn.lock", "  resolved http://[::1]:4873/a/-/a-1.0.0.tgz")).toEqual([["JS-LOCK", "yarn.lock", "medium"]]);
    for (const url of ["", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "https://npm.example.com/a.tgz", "https://localhost.example.com/a.tgz", "https://127.0.0.1.example.com/a.tgz"]) expect(found("bun.lock", bun(url))).toEqual([]);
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
    expect(ids("JS-POLICY")).toEqual(["minimumReleaseAgeStrict", "minimumReleaseAgeIgnoreMissingTime", "blockExoticSubdeps", "trustPolicy", "strictDepBuilds"].sort());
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
    expect(check(join(import.meta.dir, "..", ".."))).toEqual([]);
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

describe("K001 Docker Compose", () => {
  test("recognises compose file names and variants, skips non-compose and workflow files", () => {
    for (const ok of ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "docker-compose.prod.yml", "compose.override.yaml", "infra/docker-compose.staging.yaml"]) {
      expect(isComposeFile(ok)).toBe(true);
    }
    for (const no of ["Dockerfile", "decompose.yml", "my-compose.yml", "compose.yaml.bak", ".github/workflows/compose.yml", ".github/dependabot.yml"]) {
      expect(isComposeFile(no)).toBe(false);
    }
  });

  test("resolves variable defaults and leaves bare/required vars unjudged", () => {
    expect(resolveImageRef("${IMG:-nginx:1.25.3}")).toBe("nginx:1.25.3");
    expect(resolveImageRef("${IMG-nginx:latest}")).toBe("nginx:latest");
    expect(resolveImageRef("ghcr.io/org/app:${TAG:-1.2.3}")).toBe("ghcr.io/org/app:1.2.3");
    expect(resolveImageRef("${A:-${B:-redis:7.2.4}}")).toBe("redis:7.2.4");
    expect(resolveImageRef("${IMG}")).toBeUndefined();
    expect(resolveImageRef("$IMG")).toBeUndefined();
    expect(resolveImageRef("${IMG:?missing}")).toBeUndefined();
    expect(resolveImageRef("${IMG:+alt}")).toBeUndefined();
    expect(resolveImageRef("${IMG:-}")).toBeUndefined();
    expect(resolveImageRef("ghcr.io/org/app:${TAG}")).toBeUndefined();
    expect(resolveImageRef("   ")).toBeUndefined();
    expect(isPinnedImage("localhost:5000/app:1.2.3")).toBe(true);
    expect(isPinnedImage("localhost:5000/app")).toBe(false);
    expect(isPinnedImage("nginx@sha256:" + "a".repeat(64))).toBe(true);
  });

  test("reports unpinned images across Compose variants with shared severity and rules", () => {
    const root = tree(tempDir(), {
      "compose.yaml": [
        "services:",
        "  web:",
        "    image: nginx:latest",
        "  db:",
        "    image: postgres:16",
        "  cache:",
        "    image: redis:7.2.4-alpine",
        "  digested:",
        `    image: ghcr.io/acme/worker@sha256:${"b".repeat(64)}`,
        "  built:",
        "    build: .",
        "    image: acme/app:latest",
        "  built-obj:",
        "    build:",
        "      context: ./api",
        "    image: acme/api:latest",
        "  built-false:",
        "    build: false",
        "    image: busybox",
        "  var-pinned:",
        "    image: ${WEB_IMG:-nginx:1.25.3}",
        "  var-latest:",
        "    image: ${BAD_IMG:-caddy:latest}",
        "  var-only:",
        "    image: ${DYNAMIC_IMG}",
        "  bare-var:",
        "    image: $OTHER_IMG",
        "  reg-port-pinned:",
        "    image: localhost:5000/svc:2.3.4",
        "  reg-port-unpinned:",
        "    image: localhost:5000/svc",
        "",
      ].join("\n"),
      "docker-compose.prod.yml": "services:\n  proxy:\n    image: traefik # comment\n    # image: ignored:latest\n",
      "compose.override.yaml": 'services: { sidecar: { image: "envoyproxy/envoy:latest" }, dev: { image: "dev:latest", build: ./dev } }\n',
    });
    const found = check(root).filter((f) => f.rule === "DOCKER-PIN");
    expect(found.map((f) => `${f.path}:${f.line} ${f.severity} ${f.id}`)).toEqual([
      "compose.override.yaml:1 low dev:latest",
      "compose.override.yaml:1 low envoyproxy/envoy:latest",
      "compose.yaml:3 low nginx:latest",
      "compose.yaml:5 low postgres:16",
      "compose.yaml:12 low acme/app:latest",
      "compose.yaml:16 low acme/api:latest",
      "compose.yaml:19 low busybox",
      "compose.yaml:23 low caddy:latest",
      "compose.yaml:31 low localhost:5000/svc",
      "docker-compose.prod.yml:3 low traefik",
    ]);
  });

  test("handles anchors, merges, multi-document YAML, comments and Dockerfile var defaults", () => {
    const root = tree(tempDir(), {
      Dockerfile: "FROM ${BASE}\nFROM ${PINNED:-node:20.11.0}\nFROM ${BAD:-node:latest}\n",
      "docker-compose.yml": [
        "x-base: &base",
        "  image: alpine:latest",
        "x-built: &built",
        "  build: .",
        "services:",
        "  a:",
        "    <<: *base",
        "  b:",
        "    <<: *built",
        "    image: local/dev:latest",
        "---",
        "services:",
        "  c:",
        "    image: 'mongo:latest'",
        "  d:",
        "    image: 'mongo:7.0.12'",
        "",
      ].join("\n"),
    });
    const found = check(root).filter((f) => f.rule === "DOCKER-PIN");
    expect(found.map((f) => `${f.path} ${f.id}`)).toEqual([
      "docker-compose.yml alpine:latest",
      "docker-compose.yml local/dev:latest",
      "docker-compose.yml mongo:latest",
      "Dockerfile node:latest",
    ]);
  });

  test("Dependabot: docker-compose required only when a Compose file pulls an image", () => {
    const base = {
      ".github/workflows/ci.yml": PINNED_CI,
      ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    cooldown:\n      default-days: 7\n",
    };
    const buildOnly = tree(tempDir(), { ...base, "compose.yml": "services:\n  app:\n    build: .\n    pull_policy: build\n    image: app:latest\n" });
    expect(check(buildOnly)).toEqual([]);

    const pullsPinned = tree(tempDir(), { ...base, "compose.yml": "services:\n  db:\n    image: postgres:16.2\n" });
    expect(check(pullsPinned).map((f) => `${f.rule} ${f.id}`)).toEqual(["DEPS-BOT docker-compose"]);
    expect(check(pullsPinned, { ...DEFAULTS, checks: ["ci", "dependabot"] })).toEqual([]);

    const both = tree(tempDir(), {
      ...base,
      Dockerfile: "FROM node:24.1.0\n",
      "infra/compose.yml": "services:\n  db:\n    image: postgres:16.2\n",
    });
    expect(check(both).map((f) => `${f.rule} ${f.id}`)).toEqual(["DEPS-BOT docker", "DEPS-BOT docker-compose"]);
  });

  test("hostile Compose inputs do not crash or leak control characters", () => {
    const root = tree(tempDir(), {
      "compose.yaml": 'services:\n  bad:\n    image: "evil\\u001b[31m\\u202e:latest"\n',
      "docker-compose.deep.yml": "{a:".repeat(5000) + "1" + "}".repeat(5000),
      "docker-compose.cycle.yml": "a: &a\n  b: *a\n",
      "docker-compose.bad.yml": "services:\n  web: [unclosed\n",
    });
    const big = join(root, "docker-compose.huge.yml");
    writeFileSync(big, "");
    truncateSync(big, 2 * 1024 * 1024);
    const outside = join(tempDir(), "secret.yml");
    writeFileSync(outside, "services:\n  leaked:\n    image: leaked:latest\n");
    symlinkSync(outside, join(root, "docker-compose.link.yml"));

    const found = check(root);
    const all = JSON.stringify(found);
    expect(all).not.toContain("leaked:latest");
    expect(all).not.toContain("\\u001b");
    expect(all).not.toContain("\\u202e");
    expect(found.filter((f) => f.rule === "DOCKER-PIN")).toHaveLength(1);
    expect(found[0]?.path).toBe("compose.yaml");
  });
});

test("K001 reports Compose files it could not inspect alongside valid findings", () => {
  const root = tree(tempDir(), {
    "compose.yml": "services: [unclosed",
    "compose.prod.yml": "services: { db: { image: redis } }",
    "compose.large.yml": " ".repeat(1024 * 1024 + 1),
    "compose.invalid.yml": "services: { app: { image: [web] } }",
  });
  const found = check(root);
  expect(found.filter(f => f.rule === "DOCKER-UNREAD").map(f => f.path).sort()).toEqual(["compose.invalid.yml", "compose.large.yml", "compose.yml"]);
  expect(found.find(f => f.rule === "DOCKER-PIN")?.id).toBe("redis");
});

test("K001 checks build images that may be pulled, with merged and overridden pull policies", () => {
  const root = tree(tempDir(), {
    "compose.yml": [
      "x-base: &base {build: ., image: local:latest, pull_policy: build}",
      "x-proxy: &proxy {image: proxy:latest}",
      "services:",
      "  local: {<<: *base}",
      "  remote: {<<: *base, pull_policy: always}",
      "  merged: {<<: [*proxy, *base], pull_policy: missing}",
      "  offline: {image: offline:latest, pull_policy: never}",
      "---",
      "services: {app: {build: ., image: app:latest}}",
    ].join("\n"),
  });
  expect(check(root).map(f => f.id)).toEqual(["local:latest", "proxy:latest", "app:latest"]);
});

test("K001 reports unresolved Compose references without opening arbitrary files", () => {
  const root = tree(tempDir(), {
    "compose.yml": "include: [base.yml]\nservices: { db: { image: redis } }",
    "compose.dev.yml": "services: { app: { extends: {file: base.yml, service: app} } }",
    "base.yml": "services: { app: { image: private:latest } }",
  });
  const result = check(root);
  expect(result.filter(f => f.rule === "DOCKER-UNREAD").map(f => f.message).join()).toMatch(/extends.*include/);
  expect(result.filter(f => f.rule === "DOCKER-PIN").map(f => f.id)).toEqual(["redis"]);
});

test("K001 requires a complete sha256 digest even after an exact tag", () => {
  const prefix = "registry.local:5000/org/image:1.2.3@sha256:";
  for (const digest of ["", "abc", "g".repeat(64), "a".repeat(65)]) expect(isPinnedImage(prefix + digest)).toBe(false);
  expect(isPinnedImage(prefix + "0a".repeat(32))).toBe(true);
});

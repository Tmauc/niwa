// K001 install-hardening check: release-age delay, frozen installs, blocked install scripts, pinned
// versions (package manager, Node, images, CI actions). JS repos get the pnpm rules, or the Bun ones
// when they have bun.lock and no pnpm-lock.yaml. Params (kata.json): minReleaseAgeDays, and the
// rule families to run (checks). Prints a JSON array of findings and exits 0; a crash is a niwa error.
import { existsSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";
import { kataParams } from "../../src/catalog";
import { list, read } from "../../src/kit";
import { clean } from "../../src/redact";
import type { Finding, Severity } from "../../src/run";

export interface Params {
  minReleaseAgeDays: number;
  /** Rule families to run: js, python, docker, ci, dependabot. */
  checks: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const FAMILIES = ["js", "python", "docker", "ci", "dependabot"];

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__", ".turbo", "coverage"]);
const SEMVER = /^\d+\.\d+\.\d+$/;
const SHA = /^[0-9a-f]{40}$/;

type Json = Record<string, unknown>;

/**
 * Severity of each rule (KATA.md). high: a secret in clear, a script piped to a shell, every install
 * script allowed. medium: what lets a fresh or unexpected package in (no release-age delay, no
 * frozen install, no lockfile, an action or requirement not pinned). low: hygiene (versions of the
 * tools pinned, npm refused, Dependabot).
 */
export const SEVERITY: Record<string, Severity> = {
  SECRET: "high",
  "DOCKER-PIPE": "high",
  "JS-BUILDS": "high",
  "BUN-AGE": "medium",
  "BUN-BUILDS": "medium",
  "BUN-LOCK": "medium",
  "JS-AGE": "medium",
  "JS-LOCK": "medium",
  "JS-PNPM": "medium",
  "PY-AGE": "medium",
  "PY-LOCK": "medium",
  "PY-PIN": "medium",
  "DOCKER-PIP": "medium",
  "CI-PIN": "medium",
  "CI-FROZEN": "medium",
  "BUN-PIN": "low",
  "BUN-NPM": "low",
  "JS-PIN": "low",
  "JS-NPM": "low",
  "JS-NODE": "low",
  "JS-POLICY": "low",
  "JS-BUILDS-FORM": "low",
  "PY-UV": "low",
  "DOCKER-PIN": "low",
  "DOCKER-NPM": "low",
  "CI-NPM": "low",
  "CI-NODE": "low",
  "DEPS-BOT": "low",
  "DEPS-COOLDOWN": "low",
};

/** Files under dir; an unreadable folder is passed over, links and special files are listed but read() skips them. */
function walk(dir: string, out: string[] = []): string[] {
  for (const entry of list(dir) ?? []) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(full, out);
    } else out.push(full);
  }
  return out;
}

/** Top-level `key: value` pairs of a simple YAML file (no nesting parsed). */
export function topKeys(yaml: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of yaml.split("\n")) {
    const m = /^([A-Za-z][\w-]*):\s*(.*?)\s*(#.*)?$/.exec(line);
    if (m) out[m[1]!] = m[2]!.replace(/^['"]+|['"]+$/g, "");
  }
  return out;
}

const lines = (text: string | undefined) => (text ?? "").split("\n").map((line, i) => [i + 1, line] as const);
const asObject = (value: unknown): Json => (typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Json) : {});

function parseToml(text: string): Json | undefined {
  try {
    return asObject(Bun.TOML.parse(text));
  } catch {
    return undefined;
  }
}

const isDockerfile = (r: string) => {
  const base = basename(r);
  return base === "Dockerfile" || base.startsWith("Dockerfile.") || base.endsWith(".Dockerfile");
};

export function check(root: string, params: Params = DEFAULTS): Finding[] {
  const unknown = params.checks.filter((c) => !FAMILIES.includes(c));
  if (unknown.length > 0) throw new Error(`checks: unknown family ${unknown.join(", ")} (expected: ${FAMILIES.join(", ")})`);
  const findings: Finding[] = [];
  const days = params.minReleaseAgeDays;
  const minAgeMinutes = days * 24 * 60; // pnpm minimumReleaseAge is in minutes
  const minAgeSeconds = days * 24 * 60 * 60; // Bun minimumReleaseAge is in seconds
  const on = (family: string) => params.checks.includes(family);
  // Paths with / on every OS. id tells apart findings sharing rule and path (see the end of this
  // function); message and id may quote a file line, so they are cleaned (secrets masked) here too.
  const relPath = (path: string) => relative(root, path).split(sep).join("/");
  const add = (rule: string, path: string, line: number, message: string, id?: string) =>
    findings.push({ rule, severity: SEVERITY[rule]!, path: relPath(path) || ".", ...(line ? { line } : {}), message: clean(message), ...(id ? { id: clean(id, 200) } : {}) });

  const rel = new Map(walk(root).map((f) => [relPath(f), f]));
  const pkgPath = join(root, "package.json");
  const hasJs = on("js") && existsSync(pkgPath);
  const bun = (rel.has("bun.lock") || rel.has("bun.lockb")) && !rel.has("pnpm-lock.yaml");

  // --- JavaScript, common part -------------------------------------------
  const pkg = hasJs ? asObject(JSON.parse(read(pkgPath) || "{}")) : {};
  const dev = asObject(asObject(pkg.devEngines).packageManager);
  const hasDev = Object.keys(dev).length > 0;
  const pm = typeof pkg.packageManager === "string" ? pkg.packageManager : "";
  if (hasJs) {
    const npmrc = join(root, ".npmrc");
    for (const [i, line] of lines(read(npmrc))) {
      if (/_authToken=(?!\$\{)/.test(line)) add("SECRET", npmrc, i, "literal token in a committed .npmrc");
    }
  }

  // --- JavaScript with Bun -----------------------------------------------
  if (hasJs && bun) {
    for (const lock of ["package-lock.json", "yarn.lock", "npm-shrinkwrap.json"]) {
      if (rel.has(lock)) add("BUN-LOCK", rel.get(lock)!, 0, "foreign lockfile: the repo must use Bun only");
    }
    if (!rel.has("bun.lock")) add("BUN-LOCK", rel.get("bun.lockb")!, 0, "binary bun.lockb: commit the text bun.lock (bun install --save-text-lockfile)");
    const bunVersionFile = (read(join(root, ".bun-version")) ?? "").trim();
    if (hasDev) {
      if (dev.name !== "bun" || !SEMVER.test(String(dev.version ?? ""))) add("BUN-PIN", pkgPath, 0, "devEngines.packageManager must be bun with an exact version");
    } else if (!/^bun@\d+\.\d+\.\d+/.test(pm) && !SEMVER.test(bunVersionFile)) {
      add("BUN-PIN", pkgPath, 0, "Bun version not pinned (devEngines.packageManager, packageManager or .bun-version)");
    }
    if (!hasDev) add("BUN-NPM", pkgPath, 0, "devEngines.packageManager missing: npm is not refused");
    const bunfigPath = join(root, "bunfig.toml");
    const bunfig = read(bunfigPath);
    if (bunfig === undefined) add("BUN-AGE", pkgPath, 0, "no bunfig.toml: [install] minimumReleaseAge missing");
    else {
      const config = parseToml(bunfig);
      const age = asObject(config?.install).minimumReleaseAge;
      if (!config) add("BUN-AGE", bunfigPath, 0, "bunfig.toml is not valid TOML (Bun refuses it too)");
      else if (typeof age !== "number" || age < minAgeSeconds) {
        add("BUN-AGE", bunfigPath, 0, `[install] minimumReleaseAge must be >= ${minAgeSeconds} (${days} days, in seconds)`);
      }
    }
    // Bun 1.3.10: an empty trustedDependencies is not written to bun.lock and the default allowlist
    // (bun pm default-trusted) still runs; only ignoreScripts, or a non-empty list that replaces it, blocks.
    const ignoreScripts = asObject(parseToml(bunfig ?? "")?.install).ignoreScripts === true;
    const trusted = Array.isArray(pkg.trustedDependencies) && pkg.trustedDependencies.length > 0;
    if (!ignoreScripts && !trusted) {
      add("BUN-BUILDS", bunfigPath, 0, "install scripts not blocked: bunfig.toml [install] ignoreScripts = true (or a non-empty trustedDependencies allowlist)");
    }
  }

  // --- JavaScript with pnpm ----------------------------------------------
  if (hasJs && !bun) {
    for (const lock of ["package-lock.json", "yarn.lock", "npm-shrinkwrap.json"]) {
      if (rel.has(lock)) add("JS-PNPM", rel.get(lock)!, 0, "foreign lockfile: the repo must use pnpm only");
    }
    if (!rel.has("pnpm-lock.yaml")) add("JS-LOCK", pkgPath, 0, "no pnpm-lock.yaml committed");
    if (hasDev) {
      if (dev.name !== "pnpm" || !SEMVER.test(String(dev.version ?? ""))) add("JS-PIN", pkgPath, 0, "devEngines.packageManager must be pnpm with an exact version");
    } else if (!/^pnpm@\d+\.\d+\.\d+/.test(pm)) {
      add("JS-PIN", pkgPath, 0, "pnpm version not pinned (devEngines.packageManager or packageManager)");
    }
    if (!hasDev) add("JS-NPM", pkgPath, 0, "devEngines.packageManager missing: npm is not refused");
    if (!asObject(pkg.engines).node && !rel.has(".nvmrc") && !rel.has(".node-version")) {
      add("JS-NODE", pkgPath, 0, "no Node version declared (.nvmrc, .node-version or engines.node)");
    }
    const wsPath = join(root, "pnpm-workspace.yaml");
    const wsText = read(wsPath);
    if (wsText === undefined) add("JS-AGE", pkgPath, 0, "no pnpm-workspace.yaml: release-age and build policies missing");
    else {
      const ws = topKeys(wsText);
      const age = /^\d+$/.test(ws.minimumReleaseAge ?? "") ? Number(ws.minimumReleaseAge) : 0;
      if (age < minAgeMinutes) add("JS-AGE", wsPath, 0, `minimumReleaseAge must be >= ${minAgeMinutes} (${days} days)`);
      const want: Record<string, string> = { minimumReleaseAgeStrict: "true", blockExoticSubdeps: "true", trustPolicy: "no-downgrade", strictDepBuilds: "true" };
      for (const [k, v] of Object.entries(want)) if (ws[k] !== v) add("JS-POLICY", wsPath, 0, `${k}: ${v} expected`, k);
      if (ws.dangerouslyAllowAllBuilds === "true") add("JS-BUILDS", wsPath, 0, "dangerouslyAllowAllBuilds must not be true", "dangerouslyAllowAllBuilds");
      if ("onlyBuiltDependencies" in ws) add("JS-BUILDS-FORM", wsPath, 0, "onlyBuiltDependencies is the pnpm 10 form: use allowBuilds", "onlyBuiltDependencies");
    }
  }

  // --- Python ------------------------------------------------------------
  const pyPath = join(root, "pyproject.toml");
  const pyproject = on("python") ? read(pyPath) : undefined;
  if (pyproject !== undefined) {
    if (!rel.has("uv.lock")) add("PY-LOCK", pyPath, 0, "no uv.lock committed");
    if (!/^\s*exclude-newer\s*=/m.test(pyproject)) add("PY-AGE", pyPath, 0, `[tool.uv] exclude-newer = "${days} days" missing`);
    if (!/^\s*required-version\s*=/m.test(pyproject)) add("PY-UV", pyPath, 0, "[tool.uv] required-version missing (uv < 0.9.17 ignores exclude-newer)");
  }
  for (const [r, f] of on("python") ? rel : []) {
    if (!/(^|\/)requirements[\w.-]*\.txt$/.test(r)) continue;
    for (const [i, line] of lines(read(f))) {
      const s = line.split("#")[0]!.trim();
      if (s && !s.startsWith("-") && !s.includes("==")) add("PY-PIN", f, i, `unpinned requirement: ${s}`, s);
    }
  }

  // --- Docker ------------------------------------------------------------
  for (const [r, f] of on("docker") ? rel : []) {
    if (!isDockerfile(r)) continue;
    const stages = new Set<string>();
    for (const [i, line] of lines(read(f))) {
      const m = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
      if (m) {
        const img = m[1]!;
        if (m[2]) stages.add(m[2].toLowerCase());
        if (!(stages.has(img.toLowerCase()) || img === "scratch" || img.includes("@sha256:"))) {
          const tag = img.split("/").pop()!.includes(":") ? img.slice(img.lastIndexOf(":") + 1) : "";
          if (!tag || tag === "latest" || !/\d+\.\d+/.test(tag)) add("DOCKER-PIN", f, i, `image not pinned to an exact version: ${img}`, img);
        }
      }
      if (/(curl|wget)\b[^|]*\|\s*(ba|z)?sh\b/.test(line)) add("DOCKER-PIPE", f, i, "downloaded script piped to a shell");
      if (/\bpip3? install\b/.test(line) && !/(-r |==|--require-hashes)/.test(line)) add("DOCKER-PIP", f, i, "pip install without pinned versions");
      if (on("js") && /\bnpm (install|i|ci)\b/.test(line)) add("DOCKER-NPM", f, i, `npm in an image of a ${bun ? "Bun" : "pnpm"} repo`);
    }
  }

  // --- GitHub Actions ----------------------------------------------------
  for (const [r, f] of on("ci") ? rel : []) {
    if (!r.startsWith(".github/workflows/") || !/\.ya?ml$/.test(r)) continue;
    for (const [i, line] of lines(read(f))) {
      const m = /^\s*-?\s*uses:\s*([^@\s]+)@(\S+)/.exec(line);
      if (m && !m[1]!.startsWith("./") && !SHA.test(m[2]!)) add("CI-PIN", f, i, `action not pinned to a commit SHA: ${m[1]}@${m[2]}`, `${m[1]}@${m[2]}`);
      if (on("js") && /\bnpm (install|i)\b/.test(line)) add("CI-NPM", f, i, "npm install in CI");
      if (/\bpnpm (install|i)\b/.test(line) && !line.includes("--frozen-lockfile")) add("CI-FROZEN", f, i, "pnpm install without --frozen-lockfile", "pnpm install");
      if (/\bbun (install|i)\b/.test(line) && !line.includes("--frozen-lockfile")) add("CI-FROZEN", f, i, "bun install without --frozen-lockfile (or bun ci)", "bun install");
      if (/\buv sync\b/.test(line) && !/--(locked|frozen)/.test(line)) add("CI-FROZEN", f, i, "uv sync without --locked", "uv sync");
      if (/node-version:\s*['"]?\d/.test(line)) add("CI-NODE", f, i, "hard-coded Node version: use node-version-file");
    }
  }
  const workflows = join(root, ".github", "workflows");
  if (on("dependabot") && list(workflows)) {
    const dp = join(root, ".github", "dependabot.yml");
    const dep = read(dp) ?? read(join(root, ".github", "dependabot.yaml"));
    if (dep === undefined) add("DEPS-BOT", dp, 0, "no Dependabot configuration");
    else {
      const eco = new Set([...dep.matchAll(/package-ecosystem:\s*["']?([\w-]+)/g)].map((m) => m[1]));
      const needed = new Set(["github-actions"]);
      if (hasJs) needed.add(bun ? "bun" : "npm");
      if (pyproject !== undefined) needed.add("uv");
      if (on("docker") && [...rel.keys()].some(isDockerfile)) needed.add("docker");
      for (const e of [...needed].filter((e) => !eco.has(e)).sort()) add("DEPS-BOT", dp, 0, `ecosystem not watched: ${e}`, e);
      for (const block of dep.split(/\n\s*-\s*package-ecosystem:/).slice(1)) {
        const name = /^\s*["']?([\w-]+)/.exec(block)?.[1] ?? "?";
        const m = /default-days:\s*(\d+)/.exec(block);
        if (!m || Number(m[1]) < days) add("DEPS-COOLDOWN", dp, 0, `${name}: cooldown.default-days >= ${days} missing`, name);
      }
    }
  }
  const order = (f: Finding) => [f.rule, f.path ?? "", String(f.line ?? 0).padStart(6, "0"), f.message].join("\0");
  findings.sort((a, b) => order(a).localeCompare(order(b)));
  // Same rule, path and id (the same action twice in a workflow, two npm install lines): the 2nd
  // and later get #n, in file order.
  // ponytail: an occurrence added above shifts the numbers once; a step name would be stabler.
  const seen = new Map<string, number>();
  for (const f of findings) {
    const k = [f.rule, f.path, f.id ?? ""].join("\0");
    const n = (seen.get(k) ?? 0) + 1;
    seen.set(k, n);
    if (n > 1) f.id = `${f.id ?? ""}#${n}`;
  }
  return findings;
}

if (import.meta.main) {
  try {
    console.log(JSON.stringify(check(process.argv[2] ?? process.cwd())));
  } catch (error) {
    console.error((error as Error).message);
    process.exit(1);
  }
}

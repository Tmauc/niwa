// K001 install-hardening check: release-age delay, frozen installs, blocked install scripts, pinned
// versions (package manager, Node, images, CI actions). JS repos get the pnpm rules, or the Bun ones
// when they have bun.lock and no pnpm-lock.yaml. Params (kata.json): minReleaseAgeDays, and the
// rule families to run (checks). Prints a JSON array of findings and exits 0; a crash is a niwa error.
import { closeSync, constants, existsSync, fstatSync, openSync, readSync } from "node:fs";
import { basename, join, relative, sep } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Json, asObject, list, noLink, read } from "../../src/kit";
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
  "DOCKER-UNREAD": "low",
  "DOCKER-NPM": "low",
  "CI-NPM": "low",
  "CI-NODE": "low",
  "DEPS-BOT": "low",
  "DEPS-COOLDOWN": "low",
};

/** Files under dir; an unreadable folder is passed over, links and special files are listed but read() skips them. */
export function walk(dir: string, out: string[] = []): string[] {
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
  for (const line of yaml.split(/\r?\n/)) {
    const m = /^([A-Za-z][\w-]*):\s*(.*?)\s*(#.*)?$/.exec(line);
    if (m) out[m[1]!] = m[2]!.replace(/^['"]+|['"]+$/g, "");
  }
  return out;
}

const lines = (text: string | undefined) => (text ?? "").split("\n").map((line, i) => [i + 1, line] as const);

function parseToml(text: string): Json | undefined {
  try {
    return asObject(Bun.TOML.parse(text));
  } catch {
    return undefined;
  }
}

export const isDockerfile = (r: string) => {
  const base = basename(r);
  return base === "Dockerfile" || base.startsWith("Dockerfile.") || base.endsWith(".Dockerfile");
};

export const isComposeFile = (r: string) =>
  !r.startsWith(".github/workflows/") && /^(?:docker-)?compose(?:\.[\w-]+)*\.ya?ml$/.test(basename(r));

const MAX_COMPOSE_BYTES = 1 * 1024 * 1024;

/** Reads a regular file without following symbolic links or blocking on FIFOs, bounded to `max` bytes. */
function readNoLink(file: string, max = MAX_COMPOSE_BYTES): string | undefined {
  let fd: number;
  try {
    noLink(file);
    fd = openSync(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max) return undefined;
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(Math.min(64 * 1024, max + 1));
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, Math.min(buf.length, max + 1 - total), null);
      if (n === 0) break;
      total += n;
      if (total > max) return undefined;
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks, total).toString("utf8");
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

/**
 * Resolves `${VAR:-default}` / `${VAR-default}` substitutions to their default value.
 * Returns undefined when an unresolved variable remains (`${VAR}`, `$VAR`, `${VAR:?...}`, `${VAR:+...}`)
 * or when the result is empty. Bounded depth stops hostile nesting.
 */
export function resolveImageRef(raw: string): string | undefined {
  const s = raw.trim();
  if (!s) return undefined;
  const expand = (input: string, depth: number): string | undefined => {
    if (depth > 8) return undefined;
    let out = "";
    for (let i = 0; i < input.length; i++) {
      const ch = input[i]!;
      if (ch !== "$") {
        out += ch;
        continue;
      }
      const next = input[i + 1];
      if (next === "$") {
        out += "$";
        i++;
        continue;
      }
      if (next !== "{") return undefined;
      let level = 1;
      let j = i + 2;
      while (j < input.length && level > 0) {
        if (input[j] === "$" && input[j + 1] === "{") {
          level++;
          j += 2;
          continue;
        }
        if (input[j] === "}") level--;
        if (level > 0) j++;
      }
      if (level !== 0) return undefined;
      const expr = input.slice(i + 2, j);
      const sep = /^[A-Za-z_][A-Za-z0-9_]*(:-|-)/.exec(expr);
      if (!sep) return undefined;
      const fallback = expand(expr.slice(sep[0].length), depth + 1);
      if (fallback === undefined) return undefined;
      out += fallback;
      i = j;
    }
    return out;
  };
  const resolved = expand(s, 0)?.trim();
  return resolved ? resolved : undefined;
}

/** Whether a resolved image reference is pinned to a sha256 digest or an exact X.Y tag. */
export function isPinnedImage(img: string): boolean {
  if (img.includes("@")) return /^[^@\s]+@sha256:[a-f0-9]{64}$/.test(img);
  const tag = img.split("/").pop()!.includes(":") ? img.slice(img.lastIndexOf(":") + 1) : "";
  return Boolean(tag && tag !== "latest" && /\d+\.\d+/.test(tag));
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function findComposeImageLine(textLines: string[], docIndex: number, service: string, rawImage: string): number {
  let doc = 0;
  let seenContent = false;
  let start = 0;
  let end = textLines.length;
  for (let i = 0; i < textLines.length; i++) {
    const l = textLines[i]!;
    if (/^---(?:\s|$)/.test(l)) {
      if (seenContent) {
        if (doc === docIndex) {
          end = i;
          break;
        }
        doc++;
        if (doc === docIndex) start = i + 1;
      } else {
        start = i + 1;
      }
      seenContent = false;
      continue;
    }
    if (!seenContent && l.trim() && !l.trimStart().startsWith("#")) seenContent = true;
  }
  if (doc !== docIndex) return 0;
  const svcRe = new RegExp(`^(\\s*)(?:["']?)${escapeRegExp(service)}(?:["']?)\\s*:(?:\\s|$)`);
  for (let i = start; i < end; i++) {
    const l = textLines[i]!;
    if (l.trimStart().startsWith("#")) continue;
    const m = svcRe.exec(l);
    if (!m) continue;
    if (/["']?image["']?\s*:/.test(l)) return i + 1;
    const baseIndent = m[1]!.length;
    for (let j = i + 1; j < end; j++) {
      const next = textLines[j]!;
      const trimmed = next.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (/^ */.exec(next)![0].length <= baseIndent) break;
      if (/^\s*["']?image["']?\s*:/.test(next) || (rawImage && next.includes(rawImage))) return j + 1;
    }
    return i + 1;
  }
  const flowRe = new RegExp(`(?:^|[{,\\s])["']?${escapeRegExp(service)}["']?\\s*:`);
  for (let i = start; i < end; i++) {
    const l = textLines[i]!;
    if (l.trimStart().startsWith("#")) continue;
    if (flowRe.test(l) && /["']?image["']?\s*:/.test(l) && (!rawImage || l.includes(rawImage))) return i + 1;
  }
  return 0;
}

/** An image can be pulled even with build, unless the service explicitly forbids pulling. */
export function composeImages(text: string, unread?: (reason: string) => void): { service: string; image: string; line: number }[] {
  let parsed: unknown;
  try {
    parsed = Bun.YAML.parse(text);
  } catch {
    unread?.("invalid or unsupported YAML");
    return [];
  }
  const docs = Array.isArray(parsed) ? parsed : [parsed];
  const textLines = text.split(/\r?\n/);
  const out: { service: string; image: string; line: number }[] = [];
  for (let docIndex = 0; docIndex < docs.length; docIndex++) {
    const raw = docs[docIndex];
    if (raw == null) continue;
    const doc = asObject(raw);
    if (raw !== doc) unread?.("expected a Compose mapping");
    if (doc.include != null) unread?.("include not resolved");
    if (!Object.hasOwn(doc, "services")) continue;
    const services = asObject(doc.services);
    if (services !== doc.services) unread?.("invalid services mapping");
    for (const [name, rawSvc] of Object.entries(services)) {
      const svc = asObject(rawSvc);
      if (svc.extends != null) unread?.("extends not resolved");
      if (svc !== rawSvc || (svc.image != null && typeof svc.image !== "string")) unread?.("invalid service or image");
      if (svc.pull_policy === "build" || svc.pull_policy === "never") continue;
      const rawImage = Object.hasOwn(svc, "image") ? svc.image : undefined;
      if (typeof rawImage !== "string" || !rawImage.trim()) continue;
      out.push({ service: name, image: rawImage, line: findComposeImageLine(textLines, docIndex, name, rawImage.trim()) });
    }
  }
  return out;
}

/** pnpm settings expected in pnpm-workspace.yaml beside minimumReleaseAge. */
export const POLICY: Record<string, string> = { minimumReleaseAgeStrict: "true", minimumReleaseAgeIgnoreMissingTime: "false", blockExoticSubdeps: "true", trustPolicy: "no-downgrade", strictDepBuilds: "true" };

const LOCKS: Record<string, string> = {
  "bun.lock": "BUN-LOCK",
  "pnpm-lock.yaml": "JS-LOCK",
  "package-lock.json": "JS-LOCK",
  "npm-shrinkwrap.json": "JS-LOCK",
  "yarn.lock": "JS-LOCK",
  "uv.lock": "PY-LOCK",
};

/** The Bun profile: a Bun lockfile and no pnpm one. */
export const isBun = (files: { has(path: string): boolean }) => (files.has("bun.lock") || files.has("bun.lockb")) && !files.has("pnpm-lock.yaml");

/** Dependabot ecosystems a repository needs, from its files (paths) and the parts that apply. */
export function ecosystems(files: Set<string>, has: { js: boolean; python: boolean; docker: boolean; dockerCompose?: boolean }): string[] {
  const needed = ["github-actions"];
  if (has.js) needed.push(isBun(files) ? "bun" : "npm");
  if (has.python) needed.push("uv");
  if (has.docker && [...files].some(isDockerfile)) needed.push("docker");
  if (has.docker && has.dockerCompose) needed.push("docker-compose");
  return needed.sort();
}

/** Use the same entry order for the check and fixes, regardless of comments and nested keys. */
export function updatesOf(text: string, days: number) {
  try {
    const updates = asObject(Bun.YAML.parse(text)).updates;
    if (!Array.isArray(updates)) return [];
    return updates.map((item) => {
      const entry = asObject(item);
      const name = entry["package-ecosystem"];
      const delay = asObject(entry.cooldown)["default-days"];
      return { name: typeof name === "string" ? name : "?", short: typeof delay !== "number" || delay < days };
    });
  } catch {
    return [];
  }
}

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
  const bun = isBun(rel);

  // --- Lockfiles, wherever they are ---------------------------------------
  // A local proxy (mon, Verdaccio...) puts its own address in some lockfiles: it works on this machine only.
  for (const [r, file] of rel) {
    const rule = LOCKS[basename(r)];
    if (!rule || !on(rule === "PY-LOCK" ? "python" : "js")) continue;
    const local = [...(read(file) ?? "").matchAll(/\bhttps?:\/\/(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d+)?(?=[/"'\s]|$)/gm)];
    if (local.length > 0) {
      add(rule, file, 0, `${local.length} address(es) of this machine (${local[0]![0]}), often a local registry proxy: installs fail everywhere else, and ido cannot look these packages up. Put the public registry back before committing (for mon: its README, "Side effects")`, "local-registry");
    }
  }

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
    const bunConfig = bunfig === undefined ? undefined : parseToml(bunfig);
    const bunInstall = asObject(bunConfig?.install);
    if (bunfig === undefined) add("BUN-AGE", pkgPath, 0, "no bunfig.toml: [install] minimumReleaseAge missing");
    else {
      const age = bunInstall.minimumReleaseAge;
      if (!bunConfig) add("BUN-AGE", bunfigPath, 0, "bunfig.toml is not valid TOML (Bun refuses it too)");
      else if (typeof age !== "number" || age < minAgeSeconds) {
        add("BUN-AGE", bunfigPath, 0, `[install] minimumReleaseAge must be >= ${minAgeSeconds} (${days} days, in seconds)`);
      }
    }
    // Bun 1.3.10: an empty trustedDependencies is not written to bun.lock and the default allowlist
    // (bun pm default-trusted) still runs; only ignoreScripts, or a non-empty list that replaces it, blocks.
    const ignoreScripts = bunInstall.ignoreScripts === true;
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
      // pnpm accepts grouped integers and explicit bases, including quoted values.
      const rawAge = (ws.minimumReleaseAge ?? "").replaceAll("_", "");
      const age = /^(?:\+?\d+|0x[0-9a-f]+|0o[0-7]+|0b[01]+)$/i.test(rawAge) ? Number(rawAge) : 0;
      if (age < minAgeMinutes) add("JS-AGE", wsPath, 0, `minimumReleaseAge must be >= ${minAgeMinutes} (${days} days)`);
      for (const [k, v] of Object.entries(POLICY)) if (ws[k] !== v) add("JS-POLICY", wsPath, 0, `${k}: ${v} expected`, k);
      if (ws.dangerouslyAllowAllBuilds === "true") add("JS-BUILDS", wsPath, 0, "dangerouslyAllowAllBuilds must not be true", "dangerouslyAllowAllBuilds");
      if ("onlyBuiltDependencies" in ws) add("JS-BUILDS-FORM", wsPath, 0, "onlyBuiltDependencies is the pnpm 10 form: use allowBuilds", "onlyBuiltDependencies");
    }
  }

  // --- Python ------------------------------------------------------------
  const pyPath = join(root, "pyproject.toml");
  const pyproject = on("python") ? read(pyPath) : undefined;
  if (pyproject !== undefined) {
    if (!rel.has("uv.lock")) add("PY-LOCK", pyPath, 0, "no uv.lock committed");
    const standalone = rel.get("uv.toml");
    const uv = standalone ? parseToml(read(standalone) ?? "") : asObject(asObject(parseToml(pyproject)?.tool).uv);
    const prefix = standalone ? "" : "[tool.uv] ";
    if (uv?.["exclude-newer"] === undefined) add("PY-AGE", standalone ?? pyPath, 0, `${prefix}exclude-newer = "${days} days" missing`);
    if (uv?.["required-version"] === undefined) add("PY-UV", standalone ?? pyPath, 0, `${prefix}required-version missing (uv < 0.9.17 ignores exclude-newer)`);
  }
  for (const [r, f] of on("python") ? rel : []) {
    if (!/(^|\/)requirements[\w.-]*\.txt$/.test(r)) continue;
    for (const [i, line] of lines(read(f))) {
      const s = line.split("#")[0]!.trim();
      if (s && !s.startsWith("-") && !s.includes("==")) add("PY-PIN", f, i, `unpinned requirement: ${s}`, s);
    }
  }

  // --- Docker ------------------------------------------------------------
  const judgeImage = (rawImg: string, f: string, line: number) => {
    const img = resolveImageRef(rawImg);
    if (img && !isPinnedImage(img)) add("DOCKER-PIN", f, line, `image not pinned to an exact version: ${img}`, img);
  };
  let hasComposePulled = false;
  for (const [r, f] of on("docker") ? rel : []) {
    if (isComposeFile(r)) {
      const text = readNoLink(f);
      const issues = new Set<string>();
      const pulled = text === undefined ? [] : composeImages(text, reason => issues.add(reason));
      if (text === undefined) issues.add("unreadable, symbolic link or over 1 MiB");
      if (issues.size) add("DOCKER-UNREAD", f, 0, `Compose audit incomplete: ${[...issues].join(", ")}`);
      if (pulled.length > 0) hasComposePulled = true;
      for (const { image, line } of pulled) judgeImage(image, f, line);
      continue;
    }
    if (!isDockerfile(r)) continue;
    const stages = new Set<string>();
    for (const [i, line] of lines(read(f))) {
      const m = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
      if (m) {
        const rawImg = m[1]!;
        if (m[2]) stages.add(m[2].toLowerCase());
        if (!stages.has(rawImg.toLowerCase()) && rawImg !== "scratch") judgeImage(rawImg, f, i);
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
      const updates = updatesOf(dep, days);
      const eco = new Set(updates.map((u) => u.name));
      const needed = ecosystems(new Set(rel.keys()), { js: hasJs, python: pyproject !== undefined, docker: on("docker"), dockerCompose: hasComposePulled });
      for (const e of needed.filter((e) => !eco.has(e))) add("DEPS-BOT", dp, 0, `ecosystem not watched: ${e}`, e);
      for (const { name, short } of updates) {
        if (short) add("DEPS-COOLDOWN", dp, 0, `${name}: cooldown.default-days >= ${days} missing`, name);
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

// Fabricated repositories, a fake npm registry on loopback and a stub ido (contract schema 1), for the bump tests.
// niwa, the package managers, git and the sandbox are the real ones.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findOnPath } from "../src/config";
import { bump, type BumpOptions } from "../src/bump";
import { execute, findBwrap } from "../src/process";
import { TEST_NIWA, TEST_OWNER, writeTeireConfig } from "./config-fixture";

export const REAL_NIWA = TEST_NIWA;
export const CAN_RUN = Boolean(REAL_NIWA && existsSync(REAL_NIWA)) && process.platform === "linux" && findBwrap(process.env) !== null;
// The real clock: niwa refuses facts older than 24 hours, whatever the test says.
const NOW = Date.now();
const OLD = "2026-10-01T00:00:00.000Z";
export const FRESH = new Date(NOW - 2 * 86_400_000).toISOString();

const dirs: string[] = [];
const servers: { stop: (force?: boolean) => void }[] = [];
export function cleanUp() {
  for (const s of servers.splice(0)) s.stop(true);
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
}
export function tempDir(prefix = "teire-bump-test-") {
  const d = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(d);
  return d;
}

export interface Release {
  publishedAt?: string;
  deps?: Record<string, string>;
  optional?: Record<string, string>;
  peers?: Record<string, string>;
  /** Severity and fixed versions, one entry per advisory. */
  flaws?: { id?: string; severity: "critical" | "high" | "medium" | "low"; fixed: string[]; malware?: boolean }[];
  /** Newer major, as ido reports it. */
  newer?: string;
  /** Deprecation notice, as the npm registry reports it. */
  deprecated?: string;
}
export type Specs = Record<string, Record<string, Release>>;

function makeTgz(name: string, version: string) {
  const work = tempDir("teire-tgz-");
  mkdirSync(join(work, "package"));
  writeFileSync(join(work, "package/package.json"), JSON.stringify({ name, version, main: "index.js" }));
  writeFileSync(join(work, "package/index.js"), `module.exports = ${JSON.stringify(version)};\n`);
  const r = Bun.spawnSync(["tar", "-czf", join(work, "pkg.tgz"), "-C", work, "package"]);
  if (r.exitCode !== 0) throw new Error(`tar failed: ${r.stderr}`);
  const buf = readFileSync(join(work, "pkg.tgz"));
  return { buf, integrity: `sha512-${createHash("sha512").update(buf).digest("base64")}` };
}

function startRegistry(specs: Specs) {
  const tarballs = new Map<string, ReturnType<typeof makeTgz>>(Object.entries(specs).flatMap(([name, versions]) => Object.keys(versions).map(v => [`${name}@${v}`, makeTgz(name, v)] as const)));
  let url = "";
  const baseName = (name: string) => name.split("/").at(-1)!;
  const tarball = (name: string, v: string) => `${url}/${name}/-/${baseName(name)}-${v}.tgz`;
  const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch(req) {
    const path = new URL(req.url).pathname.slice(1), [rawName = "", file] = path.split("/-/");
    const name = decodeURIComponent(rawName);
    if (file) return new Response(new Uint8Array(tarballs.get(`${name}@${file.slice(baseName(name).length + 1, -4)}`)!.buf));
    const spec = specs[name];
    if (!spec) return new Response("not found", { status: 404 });
    const list = Object.entries(spec);
    return Response.json({
      name, "dist-tags": { latest: list.at(-1)![0] }, time: Object.fromEntries(list.map(([v, r]) => [v, r.publishedAt ?? OLD])),
      versions: Object.fromEntries(list.map(([v, r]) => [v, {
        name, version: v, dependencies: r.deps ?? {}, ...(r.peers ? { peerDependencies: r.peers } : {}),
        ...(r.optional ? { optionalDependencies: r.optional } : {}),
        ...(r.deprecated ? { deprecated: r.deprecated } : {}),
        dist: { tarball: tarball(name, v), integrity: tarballs.get(`${name}@${v}`)!.integrity },
      }])),
    });
  } });
  servers.push(server);
  url = `http://fake-registry.test:${server.port}`;
  return { url, port: server.port!, tarball, integrity: (id: string) => tarballs.get(id)!.integrity };
}

/** Reads package-lock.json and pnpm-lock.yaml at the root; `blindTo`: version whose presence hides the lockfile. */
function writeStubIdo(root: string, specs: Specs, blindTo?: string): string {
  const script = join(root, "ido");
  writeFileSync(script, `#!/usr/bin/env bun
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const args = process.argv.slice(2), repo = args[args.indexOf("--path") + 1], specs = ${JSON.stringify(specs)};
const first = Bun.spawnSync(["git", "-C", repo, "rev-list", "--max-parents=0", "HEAD"]).stdout.toString().trim();
const remote = Bun.spawnSync(["git", "-C", repo, "config", "remote.origin.url"]).stdout.toString().trim();
const identity = remote ? remote.replace("https://", "").replace(/\\.git$/, "").toLowerCase() : "local:" + createHash("sha256").update(first).digest("hex").slice(0, 12);
const lockfiles = [], packages = {};
const add = (path, ids, direct) => {
  const keys = [...new Set(ids)].map(id => "npm|" + id.replace(/@(?=[^@]*$)/, "|"));
  for (const key of keys) {
    const [, name, version] = key.split("|"), r = specs[name][version];
    packages[key] = { publishedAt: r.publishedAt ?? "${OLD}", deprecated: null, withdrawn: false, newer: r.newer ? [{ version: r.newer, publishedAt: "${OLD}" }] : [],
      advisories: (r.flaws ?? []).map((f, i) => ({ id: f.id ?? "GHSA-" + version + "-" + i, aliases: [], malware: Boolean(f.malware), severity: f.severity, summary: "", fixed: f.fixed })) };
  }
  if (!keys.some(k => k.endsWith("|${blindTo}"))) lockfiles.push({ path, ecosystem: "npm", packages: keys, direct: keys.filter(k => direct.includes(k.split("|")[1])), directKnown: true, unchecked: [] });
};
if (existsSync(join(repo, "package-lock.json"))) {
  const { packages: all } = JSON.parse(readFileSync(join(repo, "package-lock.json"), "utf8"));
  const root = all[""] ?? {};
  const directDeps = [...Object.keys(root.dependencies ?? {}), ...Object.keys(root.devDependencies ?? {}), ...Object.keys(root.optionalDependencies ?? {})];
  add("package-lock.json", Object.entries(all).filter(([p]) => p).map(([p, v]) => p.split("node_modules/").at(-1) + "@" + v.version), directDeps);
}
if (existsSync(join(repo, "pnpm-lock.yaml"))) add("pnpm-lock.yaml", Object.keys(Bun.YAML.parse(readFileSync(join(repo, "pnpm-lock.yaml"), "utf8")).packages), []);
writeFileSync(args[args.indexOf("--out") + 1], JSON.stringify({ schema: 1, tool: { name: "ido", version: "0" }, generatedAt: "${new Date(NOW).toISOString()}", complete: true, errors: [],
  repos: [{ identity, commit: null, complete: true, lockfiles }], packages }));
`, { mode: 0o755 });
  return script;
}

export interface Fixture {
  specs: Specs;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  scripts?: Record<string, string>;
  /** package-lock.json: folder under node_modules to version. */
  npm?: Record<string, string>;
  /** Else pnpm: importer to its dependencies, `[range, version]`. */
  pnpm?: Record<string, Record<string, [string, string]>>;
  overrides?: Record<string, string>;
  files?: Record<string, string>;
  blindTo?: string;
}

const run = async (argv: string[], cwd: string) => {
  const r = await execute(argv, cwd, { PATH: process.env.PATH, HOME: cwd, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" }, 30_000);
  if (r.code !== 0) throw new Error(`${argv.join(" ")}: ${r.stderr}`);
  return r.stdout;
};

export async function fixture(f: Fixture) {
  const registry = startRegistry(f.specs), root = tempDir(), repo = join(root, "repo"), out = join(root, "out/receipt.json");
  const splitId = (id: string): [string, string] => { const at = id.lastIndexOf("@"); return [id.slice(0, at), id.slice(at + 1)]; };
  const manifestObj: Record<string, unknown> = {
    name: "fixture", version: "1.0.0",
    ...(f.dependencies ? { dependencies: f.dependencies } : {}),
    ...(f.devDependencies ? { devDependencies: f.devDependencies } : {}),
    ...(f.optionalDependencies ? { optionalDependencies: f.optionalDependencies } : {}),
    scripts: f.scripts ?? { test: "node -e 0" },
  };
  const files: Record<string, string> = { "package.json": JSON.stringify(manifestObj, null, 2) + "\n" };
  const deps = (name: string, version: string) => f.specs[name]![version]!.deps;
  const peers = (name: string, version: string) => f.specs[name]![version]!.peers;
  if (f.npm) files["package-lock.json"] = JSON.stringify({ name: "fixture", version: "1.0.0", lockfileVersion: 3, requires: true, packages: {
    "": {
      name: "fixture", version: "1.0.0",
      ...(f.dependencies ? { dependencies: f.dependencies } : {}),
      ...(f.devDependencies ? { devDependencies: f.devDependencies } : {}),
      ...(f.optionalDependencies ? { optionalDependencies: f.optionalDependencies } : {}),
    },
    ...Object.fromEntries(Object.entries(f.npm).map(([path, version]) => {
      const name = path.split("node_modules/").at(-1)!;
      const p = peers(name, version);
      return [`node_modules/${path}`, {
        version, resolved: registry.tarball(name, version), integrity: registry.integrity(`${name}@${version}`),
        ...(deps(name, version) ? { dependencies: deps(name, version) } : {}),
        ...(p ? { peerDependencies: p } : {}),
      }];
    })),
  } }, null, 2) + "\n";
  if (f.pnpm) {
    const locked = new Set<string>(), visit = (name: string, version: string) => {
      const key = `${name}@${version}`;
      if (locked.has(key)) return;
      locked.add(key);
      for (const [n, v] of Object.entries(deps(name, version) ?? {})) visit(n, v.replace(/^[\^~]/, ""));
    };
    for (const importer of Object.values(f.pnpm)) for (const [name, [, version]] of Object.entries(importer)) visit(name, version);
    const ids = [...locked].sort();
    files["pnpm-lock.yaml"] = Bun.YAML.stringify({
      lockfileVersion: "9.0", settings: { autoInstallPeers: true, excludeLinksFromLockfile: false }, ...(f.overrides ? { overrides: f.overrides } : {}),
      importers: Object.fromEntries(Object.entries(f.pnpm).map(([path, all]) => [path, Object.keys(all).length ? { dependencies: Object.fromEntries(Object.entries(all).map(([n, [specifier, version]]) => [n, { specifier, version }])) } : {}])),
      packages: Object.fromEntries(ids.map(id => {
        const [n, v] = splitId(id), p = peers(n, v);
        return [id, { resolution: { integrity: registry.integrity(id) }, ...(p ? { peerDependencies: p } : {}) }];
      })),
      snapshots: Object.fromEntries(ids.map(id => {
        const own = deps(...splitId(id));
        return [id, own ? { dependencies: Object.fromEntries(Object.entries(own).map(([n, v]) => [n, v.replace(/^[\^~]/, "")])) } : {}];
      })),
    }, null, 2);
  }
  for (const [path, text] of Object.entries({ ...files, ...f.files })) {
    mkdirSync(join(repo, path, ".."), { recursive: true });
    writeFileSync(join(repo, path), text);
  }
  await run(["git", "init", "-q", "-b", "main"], repo);
  const commit = async () => { await run(["git", "add", "-A"], repo); await run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "-qm", "chore: initial"], repo); };
  const ido = writeStubIdo(root, f.specs, f.blindTo);
  const env = { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: tmpdir(), TEIRE_CONFIG: writeTeireConfig(root, { owner: TEST_OWNER, niwa: REAL_NIWA, ido }) };
  return {
    root, repo, commit, env, git: (...args: string[]) => run(["git", ...args], repo),
    async bump(options: Partial<BumpOptions> = {}, more: Record<string, string> = {}) {
      if (!existsSync(join(repo, ".git/refs/heads/main"))) await commit();
      const r = await bump({ ...(options.repo ? {} : { origin: repo }), out, timeoutMs: 60_000, ...options }, { ...env, ...more }, {
        npmRegistry: registry.url, now: NOW,
        proxyOptions: { targetMap: { [`fake-registry.test:${registry.port}`]: { host: "127.0.0.1", port: registry.port } }, allowPlainHttp: true },
        fetchFn: ((url: string, init?: RequestInit) => fetch(url.replace("fake-registry.test", "127.0.0.1"), init)) as typeof fetch,
      });
      return { ...r, why: JSON.stringify([r.reasons, r.decisions, r.warnings]) };
    },
  };
}

export const E2E = 60_000;
export const NPM = ["npm ci --ignore-scripts", "npm run test"];
export const flaw = (fixed: string, severity: "critical" | "high" | "medium" | "low" = "high") => ({ flaws: [{ severity, fixed: [fixed] }] });
/** leaf 1.0.0 is vulnerable, 1.0.1 fixes it. */
export const leaf: Specs = { leaf: { "1.0.0": flaw("1.0.1"), "1.0.1": {} } };
export const direct = { specs: leaf, dependencies: { leaf: "^1.0.0" }, npm: { leaf: "1.0.0" } };

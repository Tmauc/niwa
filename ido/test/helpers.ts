import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { main } from "../src/cli";
import type { Outside } from "../src/collect";
import { parseLockfile } from "../src/lockfiles";
import type { GithubGet } from "../src/sources";
import type { Facts } from "../src/types";

export const tempDir = () => mkdtempSync(join(tmpdir(), "ido-test-"));

export function tree(root: string, files: Record<string, string>): string {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, path)), { recursive: true });
    writeFileSync(join(root, path), content);
  }
  return root;
}

export function git(dir: string, ...args: string[]): string {
  const env = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "t", GIT_AUTHOR_EMAIL: "t@example.org", GIT_COMMITTER_NAME: "t", GIT_COMMITTER_EMAIL: "t@example.org" };
  const proc = Bun.spawnSync(["git", "-C", dir, ...args], { env });
  if (proc.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${proc.stderr.toString()}`);
  return proc.stdout.toString().trim();
}

/** A committed repository on main; origin null for none. */
export function repo(files: Record<string, string>, origin: string | null = "https://github.com/acme/app.git", dir = tempDir()): string {
  mkdirSync(dir, { recursive: true });
  git(dir, "init", "-q", "-b", "main");
  tree(dir, files);
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "--allow-empty", "-m", "init");
  if (origin) git(dir, "remote", "add", "origin", origin);
  return dir;
}

/** Parses a lockfile given with its neighbours; keys are name@version. */
export async function parse(path: string, text: string, others: Record<string, string> = {}) {
  const parsed = await parseLockfile(path, { text, read: async (p) => (Object.hasOwn(others, p) ? others[p] : undefined), below: Object.keys(others) });
  const keys = (list: { name: string; version: string }[] = []) => [...new Set(list.map((p) => `${p.name}@${p.version}`))].sort();
  return { packages: keys(parsed.packages), direct: parsed.direct && keys(parsed.direct), private: keys(parsed.packages.filter((p) => p.private)), problems: parsed.problems ?? [], ecosystem: parsed.ecosystem };
}

export type Handler = (request: Request, path: string, body: string) => Response | undefined | Promise<Response | undefined>;

/** A local server standing for OSV and every registry; it records all it receives. Without handler: a healthy, empty world. */
export function world(handler: Handler = () => undefined, github: GithubGet = async () => Promise.reject(new Error("no GitHub in this test"))) {
  const requests: string[] = [];
  const headers: Record<string, string>[] = [];
  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(request) {
      const path = request.url.slice(new URL(request.url).origin.length);
      const body = await request.text();
      requests.push(`${request.method} ${path} ${body}`);
      headers.push(Object.fromEntries(request.headers as unknown as Iterable<[string, string]>));
      const answer = await handler(request, path, body);
      if (answer) return answer;
      if (path === "/v1/querybatch") return Response.json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({})) });
      return new Response("not found", { status: 404 });
    },
  });
  const base = `http://127.0.0.1:${server.port}`;
  const outside: Outside = {
    endpoints: { osv: base, npm: base, pypi: base, crates: `${base}/crates`, rubygems: base, packagist: base, nuget: base, pub: base, vscodeControl: base, osvVscode: base },
    http: { retries: 2, backoffMs: 1, timeoutMs: 2000 },
    github,
  };
  return { requests, headers, outside, base, stop: () => server.stop(true) };
}

/** An npm document holding these versions, all published in 2020. */
export const packument = (versions: string[], extra: Record<string, unknown> = {}) =>
  Response.json({ versions: Object.fromEntries(versions.map((v) => [v, {}])), time: Object.fromEntries(versions.map((v) => [v, "2020-01-01T00:00:00.000Z"])), ...extra });

/** package-lock.json text for public packages. */
export const npmLock = (packages: Record<string, string>, more: Record<string, unknown> = {}) =>
  JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: packages },
      ...Object.fromEntries(Object.entries(packages).map(([n, version]) => [`node_modules/${n}`, { version, resolved: `https://registry.npmjs.org/${n}/-/${n.split("/").at(-1)}-${version}.tgz` }])),
      ...more,
    },
  });

/** Runs the command line in a home of its own; facts is the file written, if any. */
export async function cli(args: string[], outside: Outside, env: Record<string, string> = {}) {
  const home = tempDir();
  const out: string[] = [];
  const err: string[] = [];
  const all = { PATH: process.env.PATH, HOME: home, ...env };
  const code = await main(args, all, (s) => out.push(s), (s) => err.push(s), outside);
  const file = Bun.file(join(home, ".local", "state", "ido", "facts.json"));
  return { code, home, out: out.join("\n"), err: err.join("\n"), facts: (await file.exists()) ? ((await file.json()) as Facts) : undefined };
}

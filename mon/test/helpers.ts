// A fabricated registry and OSV on loopback, and a real gate in front of them: nothing here is a mock of mon.
import { gzipSync } from "node:zlib";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cratesFrom } from "../src/gate/crates";
import { openGate } from "../src/gate/gate";
import { openOsv } from "../src/gate/osv";
import { serve } from "../src/gate/server";
import { type Entry, openLog } from "../src/log";
import { type Policy, policyReader } from "../src/policy";

export const tempDir = () => mkdtempSync(join(tmpdir(), "mon-test-"));
export const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();

/** Keep Windows runtime env vars (SystemRoot, ComSpec, TEMP, …) while isolating HOME/USERPROFILE. */
export function childEnv<T extends Record<string, string | undefined>>(base: T): T & { ComSpec?: string; USERPROFILE?: string } {
  if (process.platform !== "win32") return base;
  const keep: Record<string, string | undefined> = {};
  for (const key of ["SystemRoot", "WINDIR", "ComSpec", "PATHEXT", "SYSTEMDRIVE", "TEMP", "TMP"]) {
    if (process.env[key]) keep[key] = process.env[key];
  }
  return { ...keep, USERPROFILE: base.HOME ?? base.USERPROFILE, ...base };
}

const encoder = new TextEncoder();

/** A minimal ustar archive, gzipped. */
export function tgz(files: Record<string, string>): Uint8Array<ArrayBuffer> {
  const blocks: Uint8Array[] = [];
  for (const [name, content] of Object.entries(files)) {
    const data = encoder.encode(content);
    const header = Buffer.alloc(512);
    header.write(name, 0);
    header.write("0000644\0", 100);
    header.write("0000000\0", 108);
    header.write("0000000\0", 116);
    header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
    header.write("00000000000\0", 136);
    header.write("        ", 148);
    header.write("0", 156);
    header.write("ustar\x0000", 257);
    header.write(`${header.reduce((n, b) => n + b, 0).toString(8).padStart(6, "0")}\0 `, 148);
    blocks.push(header, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return new Uint8Array(gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)])));
}

export interface FakeVersion {
  days?: number;
  time?: string | null;
  manifest?: Record<string, unknown>;
}

export const integrity = (bytes: Uint8Array) => `sha512-${new Bun.CryptoHasher("sha512").update(bytes).digest("base64")}`;

/** An npm package document whose tarballs are at `origin`, with the tarballs. */
export function npmPackage(origin: string, name: string, versions: Record<string, FakeVersion>, tags: Record<string, string>) {
  const base = name.split("/").at(-1);
  const tarballs = new Map<string, Uint8Array<ArrayBuffer>>();
  const time: Record<string, string> = { created: daysAgo(900), modified: daysAgo(0) };
  const docs = Object.entries(versions).map(([version, v]) => {
    const manifest = { name, version, ...v.manifest };
    const bytes = tgz({ "package/package.json": JSON.stringify(manifest), "package/index.js": `module.exports = ${JSON.stringify(version)};\n` });
    const path = `/${name}/-/${base}-${version}.tgz`;
    tarballs.set(path, bytes);
    if (v.time !== null) time[version] = v.time ?? daysAgo(v.days ?? 100);
    return [version, { ...manifest, dist: { tarball: `${origin}${path}`, integrity: integrity(bytes), shasum: new Bun.CryptoHasher("sha1").update(bytes).digest("hex") } }];
  });
  return { doc: { _id: name, name, "dist-tags": tags, versions: Object.fromEntries(docs), time }, tarballs };
}

type Handler = (request: Request, path: string) => Response | undefined | Promise<Response | undefined>;

/** A gate in front of a fabricated upstream; `respond` answers first, then the npm packages added. */
export function world(policy: Partial<Policy> | string = {}, { crates = false } = {}) {
  const dir = tempDir();
  const seen: { path: string; headers: Headers }[] = [];
  const packages = new Map<string, unknown>();
  const files = new Map<string, Uint8Array<ArrayBuffer>>();
  const state = { osvDown: false, vulns: {} as Record<string, unknown[]>, respond: (() => undefined) as Handler, now: Date.now, osvQueries: [] as string[] };

  const upstream = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const path = decodeURIComponent(new URL(request.url).pathname);
      seen.push({ path, headers: request.headers });
      const custom = await state.respond(request, path);
      if (custom) return custom;
      if (packages.has(path)) return Response.json(packages.get(path));
      if (files.has(path)) return new Response(files.get(path), { headers: { "content-type": "application/octet-stream" } });
      return new Response("no", { status: 404 });
    },
  });
  const osvServer = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const query = (await request.json()) as { package: { name: string } };
      state.osvQueries.push(query.package.name);
      return state.osvDown ? new Response("down", { status: 503 }) : Response.json({ vulns: state.vulns[query.package.name] ?? [] });
    },
  });
  const origin = `http://127.0.0.1:${upstream.port}`;
  const policyFile = join(dir, "policy.json");
  const setPolicy = (p: Partial<Policy> | string) => writeFileSync(policyFile, typeof p === "string" ? p : JSON.stringify(p));
  setPolicy(policy);
  const read = policyReader(policyFile);
  const logDir = join(dir, "state");
  mkdirSync(logDir);
  const log = openLog(logDir);
  const now = () => state.now();
  const osv = openOsv({ url: `http://127.0.0.1:${osvServer.port}`, dir: join(dir, "osv"), maxStaleHours: () => read().policy.osvMaxStaleHours, now });
  const base = { base: origin, fileOrigins: [] };
  const gate = openGate({ policy: read, policyFile, osv, log, now, upstreams: { npm: base, PyPI: { ...base, base: `${origin}/simple` }, "crates.io": base } });
  const reports: string[] = [];
  const server = serve({ gate, log, port: 0, report: (line) => reports.push(line), ...(crates ? { crates: cratesFrom(`${origin}/crates`) } : {}) });

  return {
    dir, state, seen, origin, setPolicy, policyFile, logDir, reports, files,
    port: server.port!,
    url: `http://127.0.0.1:${server.port}`,
    add(name: string, versions: Record<string, FakeVersion>, tags: Record<string, string>) {
      const { doc, tarballs } = npmPackage(origin, name, versions, tags);
      packages.set(`/${name}`, doc);
      for (const [path, bytes] of tarballs) files.set(path, bytes);
      return doc;
    },
    get: (path: string, init?: RequestInit) => fetch(`http://127.0.0.1:${server.port}${path}`, init),
    decisions: () => {
      try {
        return readFileSync(join(logDir, "decisions.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l) as Entry);
      } catch {
        return [];
      }
    },
    [Symbol.dispose]() {
      for (const s of [server, upstream, osvServer]) s.stop(true);
    },
  };
}

export type World = ReturnType<typeof world>;

/** Raw bytes on a socket: what fetch() would tidy up before sending. */
export async function rawRequest(port: number, text: string): Promise<string> {
  let out = "";
  const { promise, resolve } = Promise.withResolvers<void>();
  const socket = await Bun.connect({ hostname: "127.0.0.1", port, socket: { data: (_, d) => void (out += d.toString()), close: () => resolve(), error: () => resolve() } });
  socket.write(text);
  await Promise.race([promise, Bun.sleep(500)]);
  socket.end();
  return out;
}

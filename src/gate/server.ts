// HTTP front of the gate, on 127.0.0.1 only. It reads a package name in the path and nothing else:
// no URL, host or header of the client ever chooses where a request goes. One exception, npm audit: names and versions in the body.
import { gunzipSync } from "node:zlib";
import type { Decision, Entry } from "../log";
import { normalizeName } from "../policy";
import { crates, CRATE_NAME } from "./crates";
import { AUDIT, type Gate, NotFound, Refusal, UpstreamError } from "./gate";
import { MAX_FILE, bounded } from "./net";
import { FULL, NPM_NAME, npm } from "./npm";
import { PYPI_NAME, SIMPLE_HTML, pypi } from "./pypi";
import type { Registry } from "./registry";

export const HOST = "127.0.0.1";
/** Prefix of the names mon doctor asks for; they never leave the gate. */
export const PROBE = "mon-probe-";
const PROBE_NAME = /^mon-probe-[0-9a-f]{32}$/;

interface ServerOptions {
  gate: Gate;
  log: (decision: Decision) => Entry;
  port: number;
  /** One line per refusal, for the person who runs the gate. */
  report?: (line: string) => void;
  crates?: Registry;
}

/** An audit question, compressed or not: the largest projects have some thousands of packages. */
const MAX_QUESTION = 8 * 1024 * 1024;
const MAX_AUDIT_INFLIGHT = 4;
const AUDIT_READ_IDLE_MS = 15_000;
const AUDIT_READ_TOTAL_MS = 30_000;

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

/** Reads an audit request body within size, idle and total time bounds. */
export async function readAuditBody(request: Request, max = MAX_QUESTION, idle = AUDIT_READ_IDLE_MS, total = AUDIT_READ_TOTAL_MS): Promise<Buffer> {
  if (!request.body) return Buffer.alloc(0);
  const chunks: Uint8Array[] = [];
  const deadline = Date.now() + total;
  let size = 0;
  try {
    for await (const chunk of bounded(request.body, max, idle)) {
      if (Date.now() > deadline) throw new HttpError(408, "mon: audit body too slow");
      size += chunk.byteLength;
      chunks.push(chunk);
    }
  } catch (error) {
    if (error instanceof HttpError) throw error;
    if (error instanceof UpstreamError) {
      if (error.message.startsWith("answer larger than")) throw new HttpError(413, "mon: audit question too large");
      throw new HttpError(408, "mon: audit body too slow");
    }
    throw new HttpError(400, "mon: audit question not understood");
  }
  return Buffer.concat(chunks, size);
}

/** Path segments decoded once; anything still encoded, relative, empty or odd is refused. */
export function segments(url: string): string[] {
  const path = url.replace(/^[a-z]+:\/\/[^/]*/i, "").split(/[?#]/, 1)[0]!;
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    throw new HttpError(400, "mon: path not understood");
  }
  const parts = decoded.replace(/^\//, "").replace(/\/$/, "").split("/");
  if (parts.some((p) => p === "" || p === "." || p === ".." || !/^[\w@.~+!-]+$/.test(p))) throw new HttpError(400, "mon: path not understood");
  return parts;
}

/** Content type the client prefers among those available. */
function choose(accept: string | null, types: string[], fallback: string): string {
  const wanted = (accept ?? "").split(",").map((part) => {
    const [type, ...parameters] = part.trim().toLowerCase().split(/\s*;\s*/);
    return { type, q: Number(parameters.find((p) => p.startsWith("q="))?.slice(2) ?? 1) };
  });
  return wanted.sort((a, b) => b.q - a.q).map((w) => types.find((t) => t === w.type)).find(Boolean) ?? fallback;
}

const FILE_HEADERS = ["content-type", "content-length", "etag", "last-modified"];

export function serve({ gate, log, port, report = () => {}, crates: cratesRegistry = crates }: ServerOptions) {
  const probes = new Set<string>();
  let auditInflight = 0;

  function own(server: Bun.Server<undefined>): string {
    return `http://${HOST}:${server.port}`;
  }

  async function document(registry: Registry, name: string, origin: string, accept: string | null, fallback: string): Promise<Response> {
    const type = choose(accept, registry.types, fallback);
    return new Response(await gate.document(registry, name, origin, type), { headers: { "content-type": type, vary: "accept" } });
  }

  async function file(registry: Registry, name: string, asked: string, origin: string, method: "GET" | "HEAD", suffix = ""): Promise<Response> {
    const upstream = await gate.file(registry, name, asked, origin, method, suffix);
    const encoding = upstream.headers.get("content-encoding");
    if ((encoding && encoding !== "identity") || Number(upstream.headers.get("content-length") ?? 0) > MAX_FILE) {
      await upstream.body?.cancel();
      throw new UpstreamError(encoding ? `file sent with encoding ${encoding}, not as stored` : "file too large");
    }
    const headers = Object.fromEntries(FILE_HEADERS.flatMap((h) => (upstream.headers.has(h) ? [[h, upstream.headers.get(h)!]] : [])));
    return new Response(upstream.body && method === "GET" ? bounded(upstream.body, MAX_FILE) : null, { headers });
  }

  function summarizeWithheld(names: string[]): string {
    const shown = names.slice(0, 10).map((n) => n.replace(/[^\x20-\x7e]/g, "?")).join(", ");
    return names.length > 10 ? `${shown} (+${names.length - 10} more)` : shown;
  }

  async function audit(request: Request): Promise<Response> {
    if (auditInflight >= MAX_AUDIT_INFLIGHT) throw new HttpError(429, "mon: too many audit requests at once");
    auditInflight++;
    try {
      const contentType = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
      if (contentType && contentType !== "application/json") throw new HttpError(415, "mon: audit expects application/json");
      const encoding = request.headers.get("content-encoding")?.trim().toLowerCase() ?? "";
      const gzipped = encoding === "gzip" || encoding === "x-gzip";
      if (encoding !== "" && encoding !== "identity" && !gzipped) throw new HttpError(415, "mon: unsupported content-encoding");
      const body = await readAuditBody(request);
      let question: unknown;
      try {
        question = JSON.parse((gzipped ? gunzipSync(body, { maxOutputLength: MAX_QUESTION }) : body).toString("utf8"));
      } catch {
        throw new HttpError(400, "mon: audit question not understood");
      }
      const result = await gate.audit(question);
      if (!result) throw new HttpError(400, "mon: audit question not understood");
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (result.withheld.length > 0) {
        const summary = summarizeWithheld(result.withheld);
        report(`audit: private names not checked: ${summary}`);
        if (result.checked === 0) {
          throw new HttpError(403, `mon: audit not checked (all ${result.withheld.length} package(s) are private and were not sent to npm: ${summary})`);
        }
        const message = `mon: audit incomplete: ${result.withheld.length} private package(s) not checked: ${summary}`;
        return answer(403, message, { advisories: JSON.parse(result.answer) }, { "x-mon-audit-withheld": summary });
      }
      return new Response(result.answer, { headers });
    } finally {
      auditInflight--;
    }
  }

  async function route(request: Request, origin: string): Promise<Response> {
    const method = request.method as "GET" | "HEAD";
    const accept = request.headers.get("accept");
    const [area, ...rest] = segments(request.url);

    if (area === "-") {
      if (rest[0] === "mon" && rest.length === 1) return Response.json({ mon: true });
      if (rest[0] === "probe" && rest.length === 2) return Response.json({ seen: probes.delete(rest[1]!) });
    }
    const probe = rest.find((s) => PROBE_NAME.test(s));
    if (probe) {
      if (probes.size > 1000) probes.clear();
      probes.add(probe);
      throw new NotFound("probe received");
    }

    if (area === "npm") {
      if (rest.join("/") === "-/ping") return Response.json({});
      const scoped = rest[0]?.startsWith("@");
      const name = rest.slice(0, scoped ? 2 : 1).join("/");
      const [dash, asked, ...extra] = rest.slice(scoped ? 2 : 1);
      if (name === "-" || !NPM_NAME.test(name) || extra.length > 0) throw new HttpError(404, "mon: only packages and their tarballs are served here (no search, login or publish)");
      if (dash === undefined) return document(npm, name, origin, accept, FULL);
      if (dash === "-" && asked) return file(npm, name, asked, origin, method);
      if (dash === "-" || asked) throw new HttpError(404, "mon: unknown path");
      // One version or tag (corepack, npm view): read in the filtered document.
      const full = JSON.parse(await gate.document(npm, name, origin, FULL)) as { versions: Record<string, unknown>; "dist-tags": Record<string, string> };
      const tag = Object.hasOwn(full["dist-tags"], dash) ? full["dist-tags"][dash]! : dash;
      if (!Object.hasOwn(full.versions, tag)) throw new NotFound(`${name} has no version ${dash} that the policy allows`);
      return Response.json(full.versions[tag]);
    }

    if (area === "pypi" && rest.length >= 2 && PYPI_NAME.test(rest[1]!)) {
      const project = normalizeName("PyPI", rest[1]!);
      if (rest[0] === "simple" && rest.length === 2) {
        // text/html and */* get PEP 503 under its plain type.
        const response = await document(pypi, project, origin, accept, SIMPLE_HTML);
        if (response.headers.get("content-type") === SIMPLE_HTML && !accept?.includes(SIMPLE_HTML)) response.headers.set("content-type", "text/html; charset=utf-8");
        return response;
      }
      if (rest[0] === "files" && rest.length >= 3) {
        const path = rest.slice(2).join("/");
        const metadata = path.endsWith(".metadata");
        return file(pypi, project, metadata ? path.slice(0, -".metadata".length) : path, origin, method, metadata ? ".metadata" : "");
      }
    }

    if (area === "crates") {
      if (rest.join("/") === "config.json") return Response.json({ dl: `${origin}/crates/dl/{crate}/{version}/download` });
      if (rest[0] === "dl" && rest.length === 4 && rest[3] === "download" && CRATE_NAME.test(rest[1]!)) return file(cratesRegistry, rest[1]!, rest[2]!, origin, method);
      const name = rest.at(-1) ?? "";
      if (CRATE_NAME.test(name) && cratesRegistry.url("", name) === `/${rest.join("/").toLowerCase()}`) return document(cratesRegistry, name, origin, accept, "text/plain");
    }
    throw new HttpError(404, "mon: unknown path");
  }

  const answer = (status: number, message: string, extra = {}, headers = {}) => {
    // Keep the reason in JSON too: Bun.serve may replace the status text with the standard phrase.
    const statusText = message.replace(/[^\x20-\x7e]/g, "?").slice(0, 400);
    return Response.json({ error: message, ...extra }, { status, statusText, headers });
  };

  const server = Bun.serve({
    hostname: HOST,
    port,
    // Seconds: a client may wait for a large document to be fetched and judged.
    idleTimeout: 255,
    maxRequestBodySize: MAX_QUESTION,
    async fetch(request, server) {
      // DNS rebinding and browsers: a page of any site can reach 127.0.0.1, never with these headers right.
      const host = request.headers.get("host");
      if (host !== `${HOST}:${server.port}` && host !== `localhost:${server.port}`) return answer(421, "mon: unexpected Host");
      if (request.headers.has("origin") || request.headers.has("sec-fetch-site")) return answer(403, "mon: browsers are not served");
      const rawPath = request.url.replace(/^[a-z]+:\/\/[^/]*/i, "");
      const auditing = request.method === "POST" && rawPath === `/npm/${AUDIT}`;
      if (!auditing && request.method !== "GET" && request.method !== "HEAD") return answer(405, "mon: read only (login and publish need an explicit --registry)");
      try {
        if (auditing) return await audit(request);
        return await route(request, own(server));
      } catch (error) {
        if (error instanceof NotFound) return answer(404, `mon: ${error.message}`);
        if (error instanceof HttpError) return answer(error.status, error.message);
        if (error instanceof UpstreamError) {
          report(`registry error on ${new URL(request.url).pathname}: ${error.message}`);
          return answer(502, `mon: ${error.message}`);
        }
        if (error instanceof Refusal) {
          report(error.message);
          try {
            log({ action: "refuse", ecosystem: error.ecosystem, name: error.packageName, versions: error.version ? [error.version] : [], rule: error.rule, detail: error.detail });
          } catch (logError) {
            report(`decision log not written: ${(logError as Error).message}`);
          }
          return answer(403, error.message);
        }
        report(`internal error, refused: ${(error as Error).stack}`);
        return answer(500, `mon: internal error, refused: ${(error as Error).message}`);
      }
    },
  });
  return server;
}

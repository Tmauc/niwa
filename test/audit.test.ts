import { expect, test } from "bun:test";
import { deflateSync, brotliCompressSync, gzipSync } from "node:zlib";
import { readAuditBody } from "../src/gate/server";
import { rawRequest, world } from "./helpers";

const PATH = "/-/npm/v1/security/advisories/bulk";
const ask = (w: ReturnType<typeof world>, body: string | Uint8Array<ArrayBuffer>, headers: Record<string, string> = {}) => w.get(`/npm${PATH}`, { method: "POST", body, headers });

test("audit is relayed, plain or gzipped, without private names nor client headers", async () => {
  using w = world({ private: [{ ecosystem: "npm", name: "@acme/*" }] });
  const asked: { body: unknown; headers: Headers }[] = [];
  w.state.respond = async (request, path) => {
    if (path !== PATH || request.method !== "POST") return undefined;
    asked.push({ body: await request.json(), headers: request.headers });
    return Response.json({ left: [{ id: 1, severity: "high" }] });
  };
  // Larger than the old 1 KiB limit: what made `pnpm audit` fail with 413.
  const many = Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [`pkg-${i}`, ["1.0.0"]]));
  const question = JSON.stringify({ left: ["1.0.0"], "@acme/secret": ["2.0.0"], ...many });
  for (const [body, headers] of [[question, {}], [gzipSync(question), { "content-encoding": "gzip" }]] as const) {
    const r = await ask(w, body, { ...headers, authorization: "Bearer client-token", cookie: "a=b" });
    expect(r.status).toBe(403);
    expect(await r.json()).toEqual({ error: expect.stringMatching(/audit incomplete.*@acme\/secret/), advisories: { left: [{ id: 1, severity: "high" }] } });
  }
  expect(asked).toHaveLength(2);
  for (const { body, headers } of asked) {
    expect(body).toEqual({ left: ["1.0.0"], ...many });
    expect([headers.get("authorization"), headers.get("cookie")]).toEqual([null, null]);
  }
  expect(w.reports.join()).toContain("@acme/secret");
});

test("only private names are refused rather than returning a clean audit", async () => {
  using w = world({ private: [{ ecosystem: "npm", name: "@acme/*" }] });
  const r = await ask(w, '{"@acme/secret":["1.0.0"]}');
  expect(r.status).toBe(403);
  expect(await r.json()).toEqual({ error: expect.stringContaining("@acme/secret") });
  for (const body of ['{"@ACME/secret":["1.0.0"]}', '{"\\u0040acme/secret":["1.0.0"]}', '{"@acme\\u002fsecret":["1.0.0"]}']) {
    expect((await ask(w, body)).status).toBe(403);
  }
  expect(await (await ask(w, "{}")).json()).toEqual({});
  expect(w.seen).toEqual([]);
});

test("mixed audit bounds withheld report and marks header without leaking upstream tokens", async () => {
  using w = world();
  const { writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const tokenFile = join(w.dir, "token");
  writeFileSync(tokenFile, "Bearer SUPER_SECRET");
  const privHits: string[] = [];
  const priv = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      privHits.push(`${req.method} ${new URL(req.url).pathname}`);
      return Response.json({});
    },
  });
  try {
    w.setPolicy({ private: [{ ecosystem: "npm", name: "@acme/*", upstream: `http://127.0.0.1:${priv.port}`, authorizationFile: tokenFile }] });
    w.state.respond = async (req, path) => (path === PATH && req.method === "POST" ? Response.json({}) : undefined);
    const manyPriv = Object.fromEntries(Array.from({ length: 5000 }, (_, i) => [`@acme/p${i}`, ["1.0.0"]]));
    const r = await ask(w, JSON.stringify({ left: ["1.0.0"], ...manyPriv }));
    expect(r.status).toBe(403);
    expect(r.headers.get("x-mon-audit-withheld")).toContain("+4990 more");
    expect(w.reports.at(-1)?.length ?? Infinity).toBeLessThan(1024);
    expect(privHits).toEqual([]);
  } finally {
    priv.stop(true);
  }
});

test("anything else than names and versions is refused, and so are browsers", async () => {
  using w = world();
  const bomb = gzipSync(Buffer.alloc(64 * 1024 * 1024, 0x20));
  for (const [body, headers] of [["", {}], ["[]", {}], ["null", {}], ['{"../x":["1.0.0"]}', {}], ['{"left":"1.0.0"}', {}], ['{"left":["a b"]}', {}], [bomb, { "content-encoding": "gzip" }]] as const) {
    expect((await ask(w, body, headers)).status).toBe(400);
  }
  expect((await ask(w, "{}", { origin: "http://evil.example" })).status).toBe(403);
  expect((await w.get(`/npm/left`, { method: "POST", body: "x".repeat(5000) })).status).toBe(405);
  expect(await rawRequest(w.port, `POST /npm/x/..${PATH} HTTP/1.1\r\nHost: 127.0.0.1:${w.port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]`)).toContain(" 40");
  // Note: Bun.serve normalizes dot-segments before fetch(), so /npm/x/..${PATH} reaches /npm${PATH};
  // %2d, trailing slash, double slash and query strings stay verbatim and must be rejected as 405.
  for (const path of [`/npm/%2d/npm/v1/security/advisories/bulk`, `/npm${PATH}/`, `/npm/${PATH}`, `/npm${PATH}?x=1`]) {
    const answer = await rawRequest(w.port, `POST ${path} HTTP/1.1\r\nHost: 127.0.0.1:${w.port}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`);
    expect([path, /^HTTP\/1\.1 (\d+)/.exec(answer)?.[1]]).toEqual([path, "405"]);
  }
  expect(w.seen).toEqual([]);
});

test("audit validates content-type and content-encoding headers", async () => {
  using w = world();
  w.state.respond = async (_req, path) => (path === PATH ? Response.json({}) : undefined);
  for (const [body, headers] of [
    ["{}", { "content-type": "application/json; charset=utf-8" }],
    ["{}", { "content-encoding": "identity" }],
    [gzipSync("{}"), { "content-encoding": "GZIP" }],
    [gzipSync("{}"), { "content-encoding": "x-gzip" }],
  ] as const) {
    expect((await ask(w, body, headers)).status).toBe(200);
  }
  for (const [body, headers] of [
    ["{}", { "content-encoding": "bogus" }],
    [deflateSync("{}"), { "content-encoding": "deflate" }],
    [brotliCompressSync("{}"), { "content-encoding": "br" }],
    [gzipSync("{}"), { "content-encoding": "gzip, gzip" }],
    ["{}", { "content-type": "text/plain" }],
    ["{}", { "content-type": "application/x-www-form-urlencoded" }],
    ["{}", { "content-type": "multipart/form-data; boundary=x" }],
  ] as const) {
    expect((await ask(w, body, headers)).status).toBe(415);
  }
});

test("audit enforces name length, concurrency and slow-body deadlines", async () => {
  using w = world();
  let release!: () => void;
  const hold = new Promise<void>((r) => (release = r));
  let started = 0;
  w.state.respond = async (_req, path) => {
    if (path !== PATH) return undefined;
    started++;
    await hold;
    return Response.json({});
  };
  const okName = "a".repeat(214);
  const longName = "a".repeat(215);
  const first = ask(w, JSON.stringify({ [okName]: ["1.0.0"] }));
  const batch = Array.from({ length: 3 }, () => ask(w, '{"left":["1.0.0"]}'));
  while (started < 4) await Bun.sleep(5);
  expect((await ask(w, '{"left":["1.0.0"]}')).status).toBe(429);
  release();
  expect(await Promise.all([first, ...batch]).then((rs) => rs.map((r) => r.status))).toEqual([200, 200, 200, 200]);
  // Slots are released once requests finish, and overlong names are rejected.
  expect((await ask(w, JSON.stringify({ [longName]: ["1.0.0"] }))).status).toBe(400);
  expect((await ask(w, JSON.stringify({ ["a".repeat(1024 * 1024)]: ["1.0.0"] }))).status).toBe(400);
  const silent = new ReadableStream<Uint8Array>({ start: (c) => c.enqueue(new Uint8Array([0x7b])) });
  await expect(readAuditBody(new Request("http://127.0.0.1/x", { method: "POST", body: silent }), 1024, 40, 200)).rejects.toMatchObject({ status: 408 });
  const drip = new ReadableStream<Uint8Array>({ pull: async (c) => (await Bun.sleep(20), c.enqueue(new Uint8Array([0x20]))) });
  await expect(readAuditBody(new Request("http://127.0.0.1/x", { method: "POST", body: drip }), 1024, 500, 80)).rejects.toMatchObject({ status: 408 });
  const huge = new ReadableStream<Uint8Array>({ pull: (c) => c.enqueue(new Uint8Array(256)) });
  await expect(readAuditBody(new Request("http://127.0.0.1/x", { method: "POST", body: huge }), 500, 500, 500)).rejects.toMatchObject({ status: 413 });
});

test("npm out of order is an error, never a clean audit", async () => {
  using w = world();
  w.state.respond = () => new Response("down", { status: 503 });
  expect((await ask(w, '{"left":["1.0.0"]}')).status).toBe(502);
  const badAnswers = [
    () => new Response("", { status: 200 }),
    () => new Response("<html>err</html>", { status: 200, headers: { "content-type": "text/html" } }),
    () => Response.json(null),
    () => Response.json([]),
    () => Response.json({ error: "boom" }),
    () => Response.json({ left: "not-an-array" }),
    () => Response.json({ left: [1] }),
    () => Response.json({ left: [{}] }),
    () => Response.json({ unexpected: [{ id: 1, severity: "low" }] }),
    () => Response.json({ error: [] }),
  ];
  for (const make of badAnswers) {
    w.state.respond = make;
    expect((await ask(w, '{"left":["1.0.0"]}')).status).toBe(502);
  }
  w.setPolicy("{not json");
  expect((await ask(w, '{"left":["1.0.0"]}')).status).toBeGreaterThanOrEqual(500);
});

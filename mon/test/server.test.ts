import { describe, expect, test } from "bun:test";
import { statSync } from "node:fs";
import { bounded, fetchFrom, readText } from "../src/gate/net";
import { segments } from "../src/gate/server";
import { daysAgo, rawRequest, world } from "./helpers";

const OK = { "1.0.0": {} };

describe("who may ask, and what", () => {
  test("Host, Origin and browsers", async () => {
    using w = world();
    w.add("left", OK, { latest: "1.0.0" });
    const ask = (headers: string) => rawRequest(w.port, `GET /npm/left HTTP/1.1\r\n${headers}Connection: close\r\n\r\n`);
    expect(await ask(`Host: 127.0.0.1:${w.port}\r\n`)).toContain("200 OK");
    expect(await ask(`Host: localhost:${w.port}\r\n`)).toContain("200 OK");
    expect(await ask(`Host: evil.example:${w.port}\r\n`)).toContain("421 ");
    expect(await ask(`Host: 127.0.0.1\r\n`)).toContain("421 ");
    expect(await ask("")).not.toContain("200 OK");
    expect(await ask(`Host: 127.0.0.1:${w.port}\r\nOrigin: http://evil.example\r\n`)).toContain("403 ");
    expect(await ask(`Host: 127.0.0.1:${w.port}\r\nSec-Fetch-Site: cross-site\r\n`)).toContain("403 ");
  });

  test("not an open proxy: absolute-form, CONNECT and methods that write", async () => {
    using w = world();
    using victim = world();
    const absolute = await rawRequest(w.port, `GET ${victim.origin}/left HTTP/1.1\r\nHost: 127.0.0.1:${w.port}\r\nConnection: close\r\n\r\n`);
    expect(absolute).not.toContain("200 OK");
    const connect = await rawRequest(w.port, `CONNECT 127.0.0.1:${new URL(victim.origin).port} HTTP/1.1\r\nHost: 127.0.0.1:${w.port}\r\n\r\n`);
    expect(connect).not.toContain(" 200 ");
    for (const method of ["PUT", "POST", "DELETE"]) expect((await w.get("/npm/left", { method })).status).toBe(405);
    expect(victim.seen).toEqual([]);
    expect(w.seen).toEqual([]);
  });

  test("path tricks never reach the registry", async () => {
    using w = world();
    w.add("left", OK, { latest: "1.0.0" });
    w.add("right", { "1.0.0": { days: 1 } }, { latest: "1.0.0" });
    const paths = [
      "/npm/left/../right", "/npm/%2e%2e/left", "/npm/..%2fleft", "/npm/@acme%252fleft", "/npm/left%00", "/npm/left%5c..%5cright", "/npm//left",
      "/npm/http:%2f%2fevil.example%2fx", "/npm/.hidden", "/npm/left/-/../../right/-/right-1.0.0.tgz", "/npm/left/-/right-1.0.0.tgz",
      "/npm/left/-/%2e%2e%2fright-1.0.0.tgz", "/npm/%ff", "/npm/@acme", "/npm/-/v1/search?text=x", "/npm/-/all", "/pypi/simple/..%2f..%2fx/", "/crates/xx/yy/left", "/etc/passwd", "/",
    ];
    for (const path of paths) {
      const answer = await rawRequest(w.port, `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${w.port}\r\nConnection: close\r\n\r\n`);
      expect([path, /^HTTP\/1\.1 (\d+)/.exec(answer)?.[1]]).toEqual([path, expect.stringMatching(/^4\d\d$/)]);
    }
    // right is only asked by its own name: its fresh version stays refused.
    expect(w.seen.map((s) => s.path).filter((p) => p !== "/left" && p !== "/right")).toEqual([]);
  });

  test("segments decodes once and refuses the rest", () => {
    expect(segments("http://127.0.0.1:1/npm/@scope%2fname?x=/../")).toEqual(["npm", "@scope", "name"]);
    for (const path of ["/npm/@s%252fn", "/npm/a%2f..%2fb", "/npm/a//b", "/npm/a b", "/npm/é"]) expect(() => segments(path)).toThrow();
  });
});

describe("a hostile or failing registry", () => {
  test("redirects: followed on the same origin only, credentials included", async () => {
    using w = world();
    using other = world();
    const { doc } = { doc: w.add("left", OK, { latest: "1.0.0" }) };
    w.state.respond = (_, path) =>
      path === "/moved" ? Response.redirect(`${other.origin}/moved`) : path === "/loop" ? Response.redirect("/loop") : path === "/near" ? Response.redirect("/near2") : path === "/near2" ? Response.json({ ...doc, name: "near", versions: {} }) : undefined;
    expect((await w.get("/npm/moved")).status).toBe(502);
    expect((await w.get("/npm/loop")).status).toBe(502);
    expect((await w.get("/npm/near")).status).toBe(200);
    expect(other.seen).toEqual([]);
  });

  test("answers too large, too slow or cut", async () => {
    const endless = () => new ReadableStream<Uint8Array>({ pull: (c) => c.enqueue(new Uint8Array(1024)) });
    await expect(readText(new Response(endless()), 10_000)).rejects.toThrow("larger than");
    const silent = new ReadableStream<Uint8Array>({ start: (c) => c.enqueue(new Uint8Array(1)) });
    await expect(readText(new Response(silent), 10_000, 50)).rejects.toThrow("too slow");
    const drip = new ReadableStream<Uint8Array>({ pull: async (c) => (await Bun.sleep(20), c.enqueue(new Uint8Array(1))) });
    await expect(readText(new Response(drip), 10_000, 1000, 100)).rejects.toThrow("too slow");
    await expect(new Response(bounded(endless(), 5000)).arrayBuffer()).rejects.toThrow();
    using w = world();
    w.state.respond = () => new Promise(() => {});
    await expect(fetchFrom({ base: w.origin, fileOrigins: [] }, `${w.origin}/x`, { headersTimeout: 100 })).rejects.toThrow("no answer in time");
    // A small answer that inflates past the limit.
    const bomb = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response(Bun.gzipSync(new Uint8Array(5_000_000)), { headers: { "content-encoding": "gzip" } }) });
    const origin = `http://127.0.0.1:${bomb.port}`;
    await expect(readText(await fetchFrom({ base: origin, fileOrigins: [] }, origin), 1_000_000)).rejects.toThrow("larger than");
    await bomb.stop(true);
  });

  test("a connection cut before any answer is tried again", async () => {
    let calls = 0;
    const flaky = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data: (s) => void (++calls < 3 ? s.end() : s.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")) } });
    const origin = `http://127.0.0.1:${flaky.port}`;
    expect(await readText(await fetchFrom({ base: origin, fileOrigins: [] }, origin))).toBe("ok");
    calls = -10;
    await expect(fetchFrom({ base: origin, fileOrigins: [] }, origin)).rejects.toThrow("unreachable");
  });

  test("a registry error is a 502, never cached", async () => {
    using w = world();
    w.add("left", OK, { latest: "1.0.0" });
    let down = true;
    w.state.respond = () => (down ? new Response("oops", { status: 500 }) : undefined);
    expect((await w.get("/npm/left")).status).toBe(502);
    down = false;
    expect((await w.get("/npm/left")).status).toBe(200);
  });

  test("a verdict cache edited, from the future or of another package is not believed", async () => {
    using w = world();
    w.add("left", OK, { latest: "1.0.0" });
    expect((await w.get("/npm/left")).status).toBe(200);
    const files = [...new Bun.Glob("**/*.json").scanSync(`${w.dir}/osv`)];
    expect(files).toHaveLength(1);
    const path = `${w.dir}/osv/${files[0]}`;
    const good = await Bun.file(path).json();
    if (process.platform !== "win32") expect(statSync(path).mode & 0o777).toBe(0o600);
    w.state.osvDown = true;
    for (const [i, bad] of [{ ...good, at: Date.now() + 1e9 }, { ...good, name: "right" }, { ...good, malware: "none" }, { ...good, malware: [{}] }, "nope"].entries()) {
      await Bun.write(path, typeof bad === "string" ? bad : JSON.stringify(bad));
      w.setPolicy({ minReleaseAgeDays: 8 + i }); // another revision: judged again
      expect((await w.get("/npm/left")).status).toBe(403);
    }
  });

  test("concurrent requests share one load and get the same answer", async () => {
    using w = world();
    w.add("left", { ...OK, "1.1.0": { time: daysAgo(1) } }, { latest: "1.1.0" });
    const answers = await Promise.all(Array.from({ length: 50 }, (_, i) => w.get(i % 2 ? "/npm/left" : "/npm/left/-/left-1.1.0.tgz", { headers: { accept: "application/vnd.npm.install-v1+json" } }).then((r) => r.status)));
    expect(new Set(answers.filter((_, i) => i % 2))).toEqual(new Set([200]));
    expect(new Set(answers.filter((_, i) => !(i % 2)))).toEqual(new Set([403]));
    expect(w.seen).toHaveLength(1);
    expect(w.state.osvQueries).toHaveLength(1);
  });
});

import { expect, test } from "bun:test";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { openGate } from "../src/gate/gate";
import { openOsv } from "../src/gate/osv";
import { serve } from "../src/gate/server";
import { openLog } from "../src/log";
import { policyReader } from "../src/policy";
import { npmPackage, tempDir } from "./helpers";

function setupOsv(handler: () => Response) {
  const dir = tempDir();
  const osvSrv = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: handler });
  let pkg: ReturnType<typeof npmPackage>;
  const upSrv = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (req) => (new URL(req.url).pathname === "/evil" ? Response.json(pkg.doc) : new Response("no", { status: 404 })),
  });
  const origin = `http://127.0.0.1:${upSrv.port}`;
  pkg = npmPackage(origin, "evil", { "1.0.0": {} }, { latest: "1.0.0" });
  const policyFile = join(dir, "policy.json");
  writeFileSync(policyFile, "{}");
  const logDir = join(dir, "state");
  mkdirSync(logDir);
  const osvDir = join(dir, "osv");
  const osv = openOsv({ url: `http://127.0.0.1:${osvSrv.port}`, dir: osvDir, maxStaleHours: () => 24 });
  const log = openLog(logDir);
  const base = { base: origin, fileOrigins: [] };
  const gate = openGate({ policy: policyReader(policyFile), policyFile, osv, log, upstreams: { npm: base, PyPI: base, "crates.io": base } });
  const srv = serve({ gate, log, port: 0 });
  return {
    osv,
    osvDir,
    url: `http://127.0.0.1:${srv.port}`,
    [Symbol.dispose]() {
      srv.stop(true);
      osvSrv.stop(true);
      upSrv.stop(true);
    },
  };
}

test("OSV 200 OK carrying an error object fails closed and is never cached as clean", async () => {
  using s = setupOsv(() => Response.json({ error: "rate limited", code: 8 }, { status: 200 }));
  const r = await fetch(`${s.url}/npm/evil`);
  expect(r.status).toBe(403);
  expect(await r.text()).toContain("osv-unavailable");
  const cached = existsSync(s.osvDir) ? [...new Bun.Glob("**/*.json").scanSync(s.osvDir)] : [];
  expect(cached).toHaveLength(0);
});

test("OSV 200 OK with next_page_token: null ends pagination immediately instead of looping", async () => {
  let calls = 0;
  using s = setupOsv(() => {
    calls++;
    return Response.json({ vulns: [], next_page_token: null });
  });
  const result = await s.osv("npm", "clean");
  expect(result).toEqual([]);
  expect(calls).toBe(1);
});

test("OSV 200 OK empty object {} (clean package) still succeeds", async () => {
  using s = setupOsv(() => Response.json({}));
  expect((await fetch(`${s.url}/npm/evil`)).status).toBe(200);
});

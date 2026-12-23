import { describe, expect, test } from "bun:test";
import { distTags } from "../src/gate/npm";
import { daysAgo, world } from "./helpers";

interface Doc {
  "dist-tags": Record<string, string>;
  versions: Record<string, { dist: { tarball: string }; hasInstallScript?: boolean }>;
  time: Record<string, string>;
}
const doc = async (r: Response) => (await r.json()) as Doc;
const error = async (r: Response) => ((await r.json()) as { error: string }).error;

const LEFT = { "1.0.0": {}, "1.1.0": { days: 30 }, "1.2.0-beta.1": { days: 20 }, "1.2.0": { days: 2 } };
const osvRecord = (name: string, versions: string[], extra: object = { id: "MAL-2026-1" }) => ({ ...extra, affected: [{ package: { ecosystem: "npm", name }, versions }] });

describe("npm metadata", () => {
  test("a version younger than 7 days is not listed, latest falls back to the newest stable one", async () => {
    using w = world();
    w.add("left", LEFT, { latest: "1.2.0", next: "1.2.0", beta: "1.2.0-beta.1" });
    for (const accept of ["application/json", "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"]) {
      const d = await doc(await w.get("/npm/left", { headers: { accept } }));
      expect(Object.keys(d.versions)).toEqual(["1.0.0", "1.1.0", "1.2.0-beta.1"]);
      expect(d["dist-tags"]).toEqual({ latest: "1.1.0", beta: "1.2.0-beta.1" });
      expect(Object.keys(d.time)).not.toContain("1.2.0");
      expect(d.versions["1.1.0"]!.dist.tarball).toBe(`${w.url}/npm/left/-/left-1.1.0.tgz`);
    }
    expect(w.decisions()).toMatchObject([{ action: "hide", name: "left", versions: ["1.2.0"], rule: "too-fresh" }]);
  });

  test("dist-tags: never above the removed latest, never a pre-release, not deprecated if there is a choice", () => {
    const kept = (versions: Record<string, Record<string, unknown>>) => new Map(Object.entries(versions));
    expect(distTags({ latest: "2.0.0" }, kept({ "1.0.0": {}, "1.1.0": { deprecated: "bad" }, "3.0.0": {}, "2.0.0-rc.1": {} }))).toEqual({ latest: "1.0.0" });
    expect(distTags({ latest: "2.0.0" }, kept({ "2.0.0-rc.1": {}, "3.0.0": {} }))).toEqual({});
    expect(distTags({ latest: "1.10.0" }, kept({ "1.9.0": {}, "1.2.0": {} }))).toEqual({ latest: "1.9.0" });
  });

  test("install scripts stay visible in the abbreviated document", async () => {
    using w = world();
    w.add("native", { "1.0.0": { manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.0" });
    const d = await doc(await w.get("/npm/native", { headers: { accept: "application/vnd.npm.install-v1+json" } }));
    expect(d.versions["1.0.0"]!.hasInstallScript).toBe(true);
  });

  test("known malware is not listed: MAL- records, CWE-506, ranges; other advisories do not count", async () => {
    using w = world();
    w.add("evil", { "1.0.0": {}, "1.0.1": {}, "1.0.2": {}, "1.0.3": {}, "1.0.4": {} }, { latest: "1.0.4" });
    w.state.vulns.evil = [
      osvRecord("evil", ["1.0.4"]),
      osvRecord("evil", ["1.0.3"], { id: "GHSA-1", database_specific: { cwe_ids: ["CWE-506"] } }),
      { id: "GHSA-2", aliases: ["MAL-2026-2"], affected: [{ package: { ecosystem: "npm", name: "evil" }, ranges: [{ type: "SEMVER", events: [{ introduced: "1.0.1" }, { fixed: "1.0.2" }] }] }] },
      osvRecord("evil", ["1.0.0"], { id: "GHSA-3", database_specific: { cwe_ids: ["CWE-79"] } }),
      osvRecord("evil", ["1.0.0"], { id: "MAL-2026-3", withdrawn: daysAgo(1) }),
    ];
    const d = await doc(await w.get("/npm/evil"));
    expect(Object.keys(d.versions)).toEqual(["1.0.0", "1.0.2"]);
    expect(d["dist-tags"]).toEqual({ latest: "1.0.2" });
  });

  test("no version left, no date, unreadable document: a refusal that names package, rule and remedy", async () => {
    using w = world();
    w.add("new", { "1.0.0": { days: 1 } }, { latest: "1.0.0" });
    w.add("undated", { "1.0.0": { time: null } }, { latest: "1.0.0" });
    w.state.respond = (_, path) => (path === "/broken" ? new Response("<html>") : undefined);
    for (const [name, rule] of [["new", "too-fresh"], ["undated", "unknown-date"], ["broken", "unreadable"]] as const) {
      const r = await w.get(`/npm/${name}`);
      expect(r.status).toBe(403);
      const message = await error(r);
      expect(message).toContain(`npm ${name}`);
      expect(message).toContain(rule);
      expect(message).toContain(w.policyFile.length > 0 && rule !== "unreadable" ? w.policyFile : "No exception applies");
      expect(w.decisions().at(-1)).toMatchObject({ action: "refuse", name, rule });
    }
  });

  test("a document of another package, or a version claiming another name, is refused", async () => {
    using w = world();
    const other = w.add("other", { "1.0.0": {} }, { latest: "1.0.0" });
    w.state.respond = (_, path) => (path === "/mine" ? Response.json(other) : path === "/mine2" ? Response.json({ ...other, name: "mine2" }) : undefined);
    expect((await w.get("/npm/mine")).status).toBe(403);
    expect((await w.get("/npm/mine2")).status).toBe(403);
  });

  test("OSV cut off: refused without a cache, served with a recent one, refused again once it is too old", async () => {
    using w = world();
    w.add("left", LEFT, { latest: "1.2.0" });
    w.state.osvDown = true;
    const r = await w.get("/npm/left");
    expect(r.status).toBe(403);
    expect(await error(r)).toContain("osv-unavailable");
    w.state.osvDown = false;
    expect((await w.get("/npm/left")).status).toBe(200);
    w.state.osvDown = true;
    const start = Date.now();
    w.state.now = () => start + 23 * 3_600_000;
    expect((await w.get("/npm/left")).status).toBe(200);
    w.state.now = () => start + 25 * 3_600_000;
    expect((await w.get("/npm/left")).status).toBe(403);
  });
});

describe("npm tarballs", () => {
  test("bytes pass unchanged; a fresh, malicious or unlisted version is refused by its direct URL", async () => {
    using w = world();
    w.add("@acme/left", { ...LEFT, "1.1.1": {} }, { latest: "1.2.0" });
    w.state.vulns["@acme/left"] = [osvRecord("@acme/left", ["1.1.1"])];
    const ok = await w.get("/npm/@acme/left/-/left-1.1.0.tgz");
    expect(new Uint8Array(await ok.arrayBuffer())).toEqual(w.files.get("/@acme/left/-/left-1.1.0.tgz")!);
    for (const [version, rule] of [["1.2.0", "too-fresh"], ["1.1.1", "malware"], ["9.9.9", "not-listed"]]) {
      const r = await w.get(`/npm/@acme%2fleft/-/left-${version}.tgz`);
      expect(r.status).toBe(403);
      expect(await error(r)).toContain(rule!);
    }
    expect(w.seen.filter((s) => s.path.endsWith(".tgz")).map((s) => s.path)).toEqual(["/@acme/left/-/left-1.1.0.tgz"]);
  });

  test("a registry cannot make an allowed version point to another origin, nor answer for a refused one", async () => {
    using w = world();
    const d = w.add("left", LEFT, { latest: "1.1.0" });
    const dist = (d.versions as Record<string, { dist: { tarball: string } }>);
    dist["1.0.0"]!.dist.tarball = "http://169.254.169.254/left-1.0.0.tgz";
    dist["1.1.0"]!.dist.tarball = `${w.origin}/left/-/left-1.2.0.tgz`; // the name of the fresh one
    expect((await w.get("/npm/left/-/left-1.0.0.tgz")).status).toBe(502);
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(403);
  });
});

describe("exceptions", () => {
  const exception = { ecosystem: "npm" as const, name: "left", version: "1.2.0", reason: "urgent fix", until: "2999-01-01" };

  test("exact, dated, logged when used, applied without a restart", async () => {
    using w = world();
    w.add("left", { ...LEFT, "1.2.1": { days: 1 } }, { latest: "1.2.1" });
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(403);
    w.setPolicy({ exceptions: [{ ...exception, malware: false, installScript: false }] });
    expect((await doc(await w.get("/npm/left")))["dist-tags"].latest).toBe("1.2.0");
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(200);
    expect((await w.get("/npm/left/-/left-1.2.1.tgz")).status).toBe(403);
    expect(w.decisions().find((d) => d.action === "exception")).toMatchObject({ versions: ["1.2.0"], rule: "too-fresh", detail: expect.stringContaining("urgent fix") });
    w.setPolicy({ exceptions: [{ ...exception, malware: false, installScript: false, until: "2026-01-01" }] });
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(403);
  });

  test("an exception for age does not cover a malware verdict found later", async () => {
    using w = world({ exceptions: [{ ...exception, malware: false, installScript: false }] });
    w.add("left", LEFT, { latest: "1.2.0" });
    w.state.vulns.left = [osvRecord("left", ["1.2.0"])];
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(403);
    w.setPolicy({ exceptions: [{ ...exception, malware: true, installScript: false }] });
    expect((await w.get("/npm/left/-/left-1.2.0.tgz")).status).toBe(200);
  });

  test("a policy broken while running refuses everything", async () => {
    using w = world();
    w.add("left", LEFT, { latest: "1.1.0" });
    expect((await w.get("/npm/left")).status).toBe(200);
    w.setPolicy('{"minReleaseAgeDay": 0}');
    const r = await w.get("/npm/left");
    expect(r.status).toBe(403);
    expect(await error(r)).toContain("unknown key");
  });
});

describe("private names", () => {
  test("refused without an upstream, whatever the case, and told to nobody", async () => {
    using w = world({ private: [{ ecosystem: "npm", name: "@acme/*" }, { ecosystem: "PyPI", name: "acme_tools" }] });
    for (const path of ["/npm/@acme/app", "/npm/@ACME%2Fapp", "/npm/@acme/app/-/app-1.0.0.tgz", "/pypi/simple/Acme.Tools/"]) {
      const r = await w.get(path);
      expect(r.status).toBe(403);
      expect(await error(r)).toContain("private-name");
    }
    expect(w.seen).toEqual([]);
    expect(w.state.osvQueries).toEqual([]);
  });

  test("asked to their upstream only, with its credentials; client credentials never leave", async () => {
    using w = world();
    using own = world();
    own.add("@acme/app", { "1.0.0": {} }, { latest: "1.0.0" });
    w.add("left", LEFT, { latest: "1.1.0" });
    const authorizationFile = `${w.dir}/token`;
    await Bun.write(authorizationFile, "Bearer sekret\n");
    w.setPolicy({ private: [{ ecosystem: "npm", name: "@acme/*", upstream: own.origin, authorizationFile }] });
    const headers = { authorization: "Bearer client", cookie: "a=b", "npm-session": "x" };
    expect((await w.get("/npm/@acme/app/-/app-1.0.0.tgz", { headers })).status).toBe(200);
    expect((await w.get("/npm/left", { headers })).status).toBe(200);
    expect(own.seen.map((s) => s.headers.get("authorization"))).toEqual(["Bearer sekret", "Bearer sekret"]);
    expect(w.seen.map((s) => s.path)).toEqual(["/left"]);
    for (const s of [...w.seen, ...own.seen]) for (const h of ["cookie", "npm-session"]) expect(s.headers.has(h)).toBe(false);
    expect(w.seen[0]!.headers.has("authorization")).toBe(false);
    expect(w.state.osvQueries).toEqual(["left"]);
    expect(JSON.stringify([w.decisions(), w.reports])).not.toMatch(/sekret|client/);
  });

  test("private upstream only applies the age rule, not new-install-script", async () => {
    using w = world();
    using own = world();
    own.add(
      "@acme/native",
      {
        "1.0.0": { days: 400 },
        "1.0.1": { days: 300 },
        "1.0.2": { days: 200 },
        "1.0.3": { days: 20, manifest: { scripts: { postinstall: "node build.js" } } },
      },
      { latest: "1.0.3" },
    );
    w.setPolicy({ private: [{ ecosystem: "npm", name: "@acme/*", upstream: own.origin }] });
    const d = await doc(await w.get("/npm/@acme/native"));
    expect(d["dist-tags"].latest).toBe("1.0.3");
  });
});

describe("new install script signal", () => {
  const BASE = {
    "1.0.0": { days: 400 },
    "1.0.1": { days: 300 },
    "1.0.2": { days: 200 },
  };

  test("hides recent versions gaining preinstall, install, postinstall or gypfile and refuses direct tarballs", async () => {
    using w = world();
    w.add("p-pre", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { preinstall: "node x.js" } } } }, { latest: "1.0.3" });
    w.add("p-inst", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { install: "node x.js" } } } }, { latest: "1.0.3" });
    w.add("p-post", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.3" });
    w.add("p-gyp", { ...BASE, "1.0.3": { days: 20, manifest: { gypfile: true } } }, { latest: "1.0.3" });
    for (const [name, hook] of [["p-pre", "preinstall"], ["p-inst", "install"], ["p-post", "postinstall"], ["p-gyp", "gypfile"]] as const) {
      for (const accept of ["application/json", "application/vnd.npm.install-v1+json"]) {
        const d = await doc(await w.get(`/npm/${name}`, { headers: { accept } }));
        expect(Object.keys(d.versions)).toEqual(["1.0.0", "1.0.1", "1.0.2"]);
        expect(d["dist-tags"]).toEqual({ latest: "1.0.2" });
        expect(Object.keys(d.time)).not.toContain("1.0.3");
      }
      const tgz = await w.get(`/npm/${name}/-/${name}-1.0.3.tgz`);
      expect(tgz.status).toBe(403);
      const message = await error(tgz);
      expect(message).toContain("new-install-script");
      expect(message).toContain(hook);
      expect(message).toContain("1.0.2");
      expect(message).toContain('"installScript":true');
      expect((await w.get(`/npm/${name}/1.0.3`)).status).toBe(404);
    }
    expect(w.decisions().some((d) => d.action === "hide" && d.name === "p-post" && d.rule === "new-install-script")).toBe(true);
    expect(w.decisions().some((d) => d.action === "refuse" && d.name === "p-gyp" && d.rule === "new-install-script")).toBe(true);
  });

  test("the second release of a takeover is not excused by the first, an old or native package is not blamed", async () => {
    using w = world();
    const hook = { scripts: { postinstall: "node x.js" } };
    w.add("twice", { ...BASE, "1.0.3": { days: 12, manifest: hook }, "1.0.4": { days: 11, manifest: hook } }, { latest: "1.0.4" });
    w.add("settled", { ...BASE, "1.0.3": { days: 40, manifest: hook }, "1.0.4": { days: 11, manifest: hook } }, { latest: "1.0.4" });
    w.add("native", Object.fromEntries([28, 25, 20, 15, 10].map((days, i) => [`1.0.${i}`, { days, manifest: hook }])), { latest: "1.0.4" });
    expect((await doc(await w.get("/npm/twice")))["dist-tags"].latest).toBe("1.0.2");
    expect(await error(await w.get("/npm/twice/-/twice-1.0.4.tgz"))).toContain("no such script up to 1.0.2");
    expect((await doc(await w.get("/npm/settled")))["dist-tags"].latest).toBe("1.0.4");
    expect((await doc(await w.get("/npm/native")))["dist-tags"].latest).toBe("1.0.4");
  });

  test("180-day window, 3-version baseline, and prior hook history match ido/K013", async () => {
    using w = world();
    // Older than 180 days: allowed
    w.add("old-hook", { ...BASE, "1.0.3": { days: 185, manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.3" });
    // Fewer than 3 earlier versions: allowed
    w.add("young-pkg", { "1.0.0": { days: 300 }, "1.0.1": { days: 200 }, "1.0.2": { days: 20, manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.2" });
    // Earlier stable version already had a script (even though immediate prev dropped it): allowed
    w.add(
      "returning-hook",
      {
        "1.0.0": { days: 400, manifest: { scripts: { postinstall: "node old.js" } } },
        "1.0.1": { days: 300 },
        "1.0.2": { days: 200 },
        "1.0.3": { days: 20, manifest: { scripts: { postinstall: "node new.js" } } },
      },
      { latest: "1.0.3" },
    );
    // gypfile is tracked separately from explicit scripts
    w.add(
      "new-gyp-after-script",
      {
        "1.0.0": { days: 400, manifest: { scripts: { postinstall: "node old.js" } } },
        "1.0.1": { days: 300 },
        "1.0.2": { days: 200 },
        "1.0.3": { days: 20, manifest: { gypfile: true } },
      },
      { latest: "1.0.3" },
    );
    // Empty hook string is ignored
    w.add("empty-hook", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { postinstall: "   " } } } }, { latest: "1.0.3" });

    expect((await doc(await w.get("/npm/old-hook")))["dist-tags"].latest).toBe("1.0.3");
    expect((await doc(await w.get("/npm/young-pkg")))["dist-tags"].latest).toBe("1.0.2");
    expect((await doc(await w.get("/npm/returning-hook")))["dist-tags"].latest).toBe("1.0.3");
    expect((await doc(await w.get("/npm/empty-hook")))["dist-tags"].latest).toBe("1.0.3");
    const gyp = await w.get("/npm/new-gyp-after-script/-/new-gyp-after-script-1.0.3.tgz");
    expect(gyp.status).toBe(403);
    expect(await error(gyp)).toContain("gypfile");
  });

  test("backports and prereleases use semver ordering; build-metadata siblings are not predecessors", async () => {
    using w = world();
    // Backport 1.0.3 published after 2.0.0 compares against 1.0.2, not 2.0.0 (which has a script).
    w.add(
      "backport",
      {
        ...BASE,
        "2.0.0": { days: 100, manifest: { scripts: { postinstall: "node v2.js" } } },
        "1.0.3": { days: 20, manifest: { scripts: { preinstall: "node bad.js" } } },
      },
      { latest: "2.0.0" },
    );
    const backportRes = await w.get("/npm/backport/-/backport-1.0.3.tgz");
    expect(backportRes.status).toBe(403);
    const backportMsg = await error(backportRes);
    expect(backportMsg).toContain("preinstall");
    expect(backportMsg).toContain("1.0.2");

    // A prerelease carrying postinstall does not mask a stable release gaining postinstall.
    w.add(
      "pre-mask",
      {
        ...BASE,
        "2.0.0-beta.1": { days: 40, manifest: { scripts: { postinstall: "node b.js" } } },
        "2.0.0": { days: 20, manifest: { scripts: { postinstall: "node s.js" } } },
      },
      { latest: "2.0.0" },
    );
    const preDoc = await doc(await w.get("/npm/pre-mask"));
    expect(preDoc["dist-tags"].latest).toBe("1.0.2");
    expect(Object.keys(preDoc.versions)).toEqual(["1.0.0", "1.0.1", "1.0.2"]);

    // Equal-semver build-metadata siblings do not count as each other's predecessor.
    w.add(
      "build-meta",
      {
        "1.0.0+a": { days: 300 },
        "1.0.0+b": { days: 250 },
        "1.0.0+c": { days: 200 },
        "1.0.0+d": { days: 20, manifest: { scripts: { postinstall: "node x.js" } } },
      },
      { latest: "1.0.0+d" },
    );
    expect((await doc(await w.get("/npm/build-meta")))["dist-tags"].latest).toBe("1.0.0+d");
  });

  test("malformed scripts or gypfile on a recent version fail closed as unknown-scripts", async () => {
    using w = world();
    w.add("bad-scripts", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: ["node x.js"] } } }, { latest: "1.0.3" });
    w.add("bad-hook", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { postinstall: 123 } } } }, { latest: "1.0.3" });
    w.add("bad-gyp", { ...BASE, "1.0.3": { days: 20, manifest: { gypfile: "true" } } }, { latest: "1.0.3" });
    for (const name of ["bad-scripts", "bad-hook", "bad-gyp"]) {
      const d = await doc(await w.get(`/npm/${name}`));
      expect(d["dist-tags"].latest).toBe("1.0.2");
      const r = await w.get(`/npm/${name}/-/${name}-1.0.3.tgz`);
      expect(r.status).toBe(403);
      const msg = await error(r);
      expect(msg).toContain("unknown-scripts");
      expect(msg).toContain('"installScript":true');
    }
  });

  test("exceptions require installScript: true explicitly and policy can turn the rule off", async () => {
    using w = world();
    const baseExc = { ecosystem: "npm" as const, name: "hooked", version: "1.0.3", reason: "reviewed diff", until: "2999-01-01" };
    w.add("hooked", { ...BASE, "1.0.3": { days: 2, manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.3" });

    // Neither plain nor malware-only exception lifts new-install-script.
    w.setPolicy({ exceptions: [{ ...baseExc, malware: false, installScript: false }] });
    expect(await error(await w.get("/npm/hooked/-/hooked-1.0.3.tgz"))).toContain("new-install-script");
    w.setPolicy({ exceptions: [{ ...baseExc, malware: true, installScript: false }] });
    expect(await error(await w.get("/npm/hooked/-/hooked-1.0.3.tgz"))).toContain("new-install-script");

    // installScript: true lifts both new-install-script and too-fresh, and logs the exception.
    w.setPolicy({ exceptions: [{ ...baseExc, malware: false, installScript: true }] });
    expect((await w.get("/npm/hooked/-/hooked-1.0.3.tgz")).status).toBe(200);
    expect(w.decisions().find((d) => d.action === "exception" && d.name === "hooked")).toMatchObject({ rule: "new-install-script", versions: ["1.0.3"] });

    // installScript: true does not lift malware.
    w.add("hooked-mal", { ...BASE, "1.0.3": { days: 20, manifest: { scripts: { postinstall: "node x.js" } } } }, { latest: "1.0.3" });
    w.state.vulns["hooked-mal"] = [osvRecord("hooked-mal", ["1.0.3"])];
    w.setPolicy({ exceptions: [{ ...baseExc, name: "hooked-mal", malware: false, installScript: true }] });
    const malRes = await w.get("/npm/hooked-mal/-/hooked-mal-1.0.3.tgz");
    expect(malRes.status).toBe(403);
    expect(await error(malRes)).toContain("malware");

    // Expired exception no longer lifts.
    w.setPolicy({ exceptions: [{ ...baseExc, malware: false, installScript: true, until: "2026-01-01" }] });
    expect((await w.get("/npm/hooked/-/hooked-1.0.3.tgz")).status).toBe(403);

    // Turning blockNewInstallScripts off allows the install script (while keeping too-fresh).
    w.setPolicy({ blockNewInstallScripts: false });
    expect(await error(await w.get("/npm/hooked/-/hooked-1.0.3.tgz"))).toContain("too-fresh");
    const start = Date.now();
    w.state.now = () => start + 10 * 86_400_000;
    expect((await w.get("/npm/hooked/-/hooked-1.0.3.tgz")).status).toBe(200);

    // Past 180 days, the rule stops flagging even when enabled.
    w.setPolicy({ blockNewInstallScripts: true });
    w.state.now = () => start + 200 * 86_400_000;
    expect((await w.get("/npm/hooked/-/hooked-1.0.3.tgz")).status).toBe(200);
  });
});

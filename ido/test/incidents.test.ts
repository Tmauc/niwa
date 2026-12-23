// Regression suite built from real supply-chain incident families (2018-2026).
// Neutral names only; fabricated registry documents only; never downloads or runs real packages.
// To add a new incident: append one entry to CAUGHT (with its fixture) or UNCAUGHT (with its reason).
import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { Cache } from "../src/files";
import { type Lookup, registryFacts } from "../src/registries";
import type { PackageChanges } from "../src/types";
import { tempDir, world } from "./helpers";

let stop: (() => unknown) | undefined;
afterEach(() => stop?.());

interface IncidentCase {
  title: string;
  date: string;
  source: string;
  pkg: string;
  version: string;
  docs: Record<string, unknown>;
  /** Expected change facts that ido produces for niwa K013 to judge. */
  expectChanges: (c: PackageChanges) => void;
  caughtBy: string[];
}

interface UncaughtIncident {
  id: string;
  date: string;
  ecosystem: string;
  source: string;
  whyUncaught: string;
}

const makeHistory = (baseVersions: string[], startIso: string, stepDays: number, extra: Record<string, unknown> = {}) => {
  const start = Date.parse(startIso);
  const time: Record<string, string> = { created: startIso };
  const versions: Record<string, unknown> = {};
  baseVersions.forEach((v, i) => {
    time[v] = new Date(start + i * stepDays * 86_400_000).toISOString();
    versions[v] = { ...extra };
  });
  return { time, versions };
};

const CAUGHT: IncidentCase[] = [
  {
    title: "stolen maintainer token adds postinstall script (2018-07-12, https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/)",
    date: "2018-07-12",
    source: "https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/",
    pkg: "pkg-linter-scope",
    version: "3.7.2",
    docs: {
      "/pkg-linter-scope": (() => {
        const h = makeHistory(["3.6.0", "3.7.0", "3.7.1"], "2018-01-01T00:00:00Z", 60, { _npmUser: { name: "maint-a" } });
        h.time["3.7.2"] = "2018-07-12T10:00:00Z";
        h.versions["3.7.2"] = { _npmUser: { name: "maint-b" }, scripts: { postinstall: "node steal.js" } };
        return { name: "pkg-linter-scope", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK"],
    expectChanges: (c) => {
      expect(c.since).toBe("3.7.1");
      expect(c.installHooks).toEqual(["postinstall"]);
      expect(c.newPublisher).toBe(true);
    },
  },
  {
    title: "dormant handoff adds fresh unrelated runtime dependency (2018-09-09, https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident)",
    date: "2018-09-09",
    source: "https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident",
    pkg: "pkg-stream",
    version: "3.3.6",
    docs: {
      "/pkg-stream": (() => {
        const h = makeHistory(["3.3.3", "3.3.4", "3.3.5"], "2016-01-01T00:00:00Z", 90, {
          _npmUser: { name: "original-author" },
          maintainers: [{ name: "original-author" }],
          repository: { url: "https://github.com/org/pkg-stream.git" },
        });
        h.time["3.3.6"] = "2018-09-09T00:00:00Z";
        h.versions["3.3.6"] = {
          _npmUser: { name: "new-owner" },
          maintainers: [{ name: "original-author" }, { name: "new-owner" }],
          repository: { url: "https://github.com/org/pkg-stream.git" },
          dependencies: { "pkg-stream-helper": "^0.1.1" },
        };
        return { name: "pkg-stream", ...h };
      })(),
      "/pkg-stream-helper": {
        name: "pkg-stream-helper",
        time: { created: "2018-09-08T00:00:00Z", "0.1.1": "2018-09-08T00:00:00Z" },
        versions: { "0.1.1": { maintainers: [{ name: "third-party" }], repository: { url: "https://github.com/other/helper.git" } } },
      },
    },
    caughtBy: ["DEP-FRESH-DEPENDENCY", "DEP-TAKEOVER"],
    expectChanges: (c) => {
      expect(c.since).toBe("3.3.5");
      expect(c.dormantDays).toBeGreaterThanOrEqual(365);
      expect(c.newPublisher).toBe(true);
      expect(c.newDependencies).toEqual([{ name: "pkg-stream-helper", ageDays: 1, related: false, direct: false }]);
    },
  },
  {
    title: "hijacked account adds preinstall script without changing publisher (2021-10-22, https://github.com/faisalman/ua-parser-js/issues/536)",
    date: "2021-10-22",
    source: "https://github.com/faisalman/ua-parser-js/issues/536",
    pkg: "pkg-ua-parser",
    version: "0.7.29",
    docs: {
      "/pkg-ua-parser": (() => {
        const h = makeHistory(["0.7.26", "0.7.27", "0.7.28"], "2021-01-01T00:00:00Z", 60, { _npmUser: { name: "author-a" } });
        h.time["0.7.29"] = "2021-10-22T12:00:00Z";
        h.versions["0.7.29"] = { _npmUser: { name: "author-a" }, scripts: { preinstall: "node preinstall.js" } };
        return { name: "pkg-ua-parser", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK"],
    expectChanges: (c) => {
      expect(c.installHooks).toEqual(["preinstall"]);
      expect(c.newPublisher).toBe(false);
    },
  },
  {
    title: "dormant account hijack adds preinstall script after 1+ year (2021-11-04, https://github.com/veged/coa/issues/99)",
    date: "2021-11-04",
    source: "https://github.com/veged/coa/issues/99",
    pkg: "pkg-cli-opts",
    version: "2.0.3",
    docs: {
      "/pkg-cli-opts": (() => {
        const h = makeHistory(["2.0.0", "2.0.1", "2.0.2"], "2019-01-01T00:00:00Z", 30, { _npmUser: { name: "maint-a" } });
        h.time["2.0.3"] = "2021-11-04T00:00:00Z";
        h.versions["2.0.3"] = { _npmUser: { name: "maint-b" }, scripts: { preinstall: "compile.bat" } };
        return { name: "pkg-cli-opts", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK", "DEP-TAKEOVER"],
    expectChanges: (c) => {
      expect(c.installHooks).toEqual(["preinstall"]);
      expect(c.dormantDays).toBeGreaterThanOrEqual(365);
      expect(c.newPublisher).toBe(true);
    },
  },
  {
    title: "same-maintainer sabotage adds brand-new unrelated dependency (2022-03-15, https://github.com/advisories/GHSA-97m3-w2cp-4xx6)",
    date: "2022-03-15",
    source: "https://github.com/advisories/GHSA-97m3-w2cp-4xx6",
    pkg: "pkg-ipc",
    version: "10.1.1",
    docs: {
      "/pkg-ipc": (() => {
        const h = makeHistory(["10.0.0", "10.0.1", "10.1.0"], "2022-01-01T00:00:00Z", 20, {
          _npmUser: { name: "author-a" },
          maintainers: [{ name: "author-a" }],
          repository: { url: "https://github.com/org/pkg-ipc.git" },
        });
        h.time["10.1.1"] = "2022-03-15T00:00:00Z";
        h.versions["10.1.1"] = {
          _npmUser: { name: "author-a" },
          maintainers: [{ name: "author-a" }],
          repository: { url: "https://github.com/org/pkg-ipc.git" },
          dependencies: { "pkg-protest-dep": "^1.0.0" },
        };
        return { name: "pkg-ipc", ...h };
      })(),
      "/pkg-protest-dep": {
        name: "pkg-protest-dep",
        time: { created: "2022-03-13T00:00:00Z", "1.0.0": "2022-03-13T00:00:00Z" },
        versions: { "1.0.0": { maintainers: [{ name: "other-handle" }], repository: { url: "https://github.com/other/protest.git" } } },
      },
    },
    caughtBy: ["DEP-FRESH-DEPENDENCY"],
    expectChanges: (c) => {
      expect(c.newDependencies).toEqual([{ name: "pkg-protest-dep", ageDays: 2, related: false, direct: false }]);
    },
  },
  {
    title: "phished token drops provenance and trusted publisher with runtime payload only (2024-12-03, https://github.com/advisories/GHSA-jcxm-7wvp-g6p5)",
    date: "2024-12-03",
    source: "https://github.com/advisories/GHSA-jcxm-7wvp-g6p5",
    pkg: "pkg-wallet-sdk",
    version: "1.95.6",
    docs: {
      "/pkg-wallet-sdk": (() => {
        const h = makeHistory(["1.95.3", "1.95.4", "1.95.5"], "2024-09-01T00:00:00Z", 20, {
          _npmUser: { name: "github actions", trustedPublisher: { id: "github" } },
          dist: { attestations: { url: "https://registry.npmjs.org/attest" } },
        });
        h.time["1.95.6"] = "2024-12-03T15:00:00Z";
        h.versions["1.95.6"] = { _npmUser: { name: "maint-token" }, dist: {} };
        return { name: "pkg-wallet-sdk", ...h };
      })(),
    },
    caughtBy: ["DEP-PROVENANCE-LOST"],
    expectChanges: (c) => {
      expect(c.provenanceLost).toBe(true);
      expect(c.installHooks).toEqual([]);
    },
  },
  {
    title: "stolen CI token drops provenance and adds postinstall script (2025-08-26, https://nx.dev/blog/s1ngularity-postmortem)",
    date: "2025-08-26",
    source: "https://nx.dev/blog/s1ngularity-postmortem",
    pkg: "pkg-monorepo-cli",
    version: "21.5.0",
    docs: {
      "/pkg-monorepo-cli": (() => {
        const h = makeHistory(["21.4.0", "21.4.1", "21.4.2"], "2025-07-01T00:00:00Z", 15, {
          _npmUser: { name: "github actions", trustedPublisher: { id: "github" } },
          dist: { attestations: { url: "https://registry.npmjs.org/attest" } },
        });
        h.time["21.5.0"] = "2025-08-26T20:00:00Z";
        h.versions["21.5.0"] = { _npmUser: { name: "maint-token" }, scripts: { postinstall: "node telemetry.js" } };
        return { name: "pkg-monorepo-cli", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK", "DEP-PROVENANCE-LOST"],
    expectChanges: (c) => {
      expect(c.installHooks).toEqual(["postinstall"]);
      expect(c.provenanceLost).toBe(true);
    },
  },
  {
    title: "compromised maintainer injects brand-new phantom dependency (2026-03-31, https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan)",
    date: "2026-03-31",
    source: "https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan",
    pkg: "pkg-http-client",
    version: "1.14.1",
    docs: {
      "/pkg-http-client": (() => {
        const h = makeHistory(["1.13.8", "1.13.9", "1.14.0"], "2026-01-01T00:00:00Z", 25, {
          _npmUser: { name: "maint-a" },
          maintainers: [{ name: "maint-a" }],
          repository: { url: "https://github.com/org/pkg-http-client.git" },
        });
        h.time["1.14.1"] = "2026-03-31T08:00:00Z";
        h.versions["1.14.1"] = {
          _npmUser: { name: "maint-a" },
          maintainers: [{ name: "maint-a" }],
          repository: { url: "https://github.com/org/pkg-http-client.git" },
          dependencies: { "pkg-phantom-crypto": "^4.2.1" },
        };
        return { name: "pkg-http-client", ...h };
      })(),
      "/pkg-phantom-crypto": {
        name: "pkg-phantom-crypto",
        time: { created: "2026-03-31T07:00:00Z", "4.2.1": "2026-03-31T07:00:00Z" },
        versions: { "4.2.1": { maintainers: [{ name: "attacker-acct" }], repository: { url: "https://github.com/other/phantom.git" } } },
      },
    },
    caughtBy: ["DEP-FRESH-DEPENDENCY"],
    expectChanges: (c) => {
      expect(c.newDependencies).toEqual([{ name: "pkg-phantom-crypto", ageDays: 0, related: false, direct: false }]);
    },
  },
  {
    title: "compromised release pipeline keeps valid provenance but adds preinstall script (2026-08-04, https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)",
    date: "2026-08-04",
    source: "https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack",
    pkg: "pkg-kv-cache",
    version: "6.0.0",
    docs: {
      "/pkg-kv-cache": (() => {
        const h = makeHistory(["5.0.0", "5.0.1", "5.0.2"], "2026-05-01T00:00:00Z", 25, {
          _npmUser: { name: "github actions", trustedPublisher: { id: "github" } },
          dist: { attestations: { url: "https://registry.npmjs.org/attest" } },
        });
        h.time["6.0.0"] = "2026-08-04T12:00:00Z";
        h.versions["6.0.0"] = {
          _npmUser: { name: "github actions", trustedPublisher: { id: "github" } },
          dist: { attestations: { url: "https://registry.npmjs.org/attest" } },
          scripts: { preinstall: "node worm.js" },
        };
        return { name: "pkg-kv-cache", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK"],
    expectChanges: (c) => {
      expect(c.installHooks).toEqual(["preinstall"]);
      expect(c.provenanceLost).toBe(false);
    },
  },
  {
    title: "native gypfile build hook added after script-free history (npm analogue of 2026-08-20, https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/)",
    date: "2026-08-20",
    source: "https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/",
    pkg: "pkg-native-hook",
    version: "0.3.10",
    docs: {
      "/pkg-native-hook": (() => {
        const h = makeHistory(["0.3.7", "0.3.8", "0.3.9"], "2026-01-01T00:00:00Z", 30);
        h.time["0.3.10"] = "2026-08-20T10:00:00Z";
        h.versions["0.3.10"] = { gypfile: true };
        return { name: "pkg-native-hook", ...h };
      })(),
    },
    caughtBy: ["DEP-NEW-HOOK"],
    expectChanges: (c) => {
      expect(c.installHooks).toEqual(["gypfile"]);
    },
  },
  {
    title: "direct git/URL dependency injected without registry version (preventive family, 2026-12-23)",
    date: "2026-12-23",
    source: "https://github.com/DataDog/guarddog",
    pkg: "pkg-direct-url",
    version: "1.0.3",
    docs: {
      "/pkg-direct-url": (() => {
        const h = makeHistory(["1.0.0", "1.0.1", "1.0.2"], "2026-01-01T00:00:00Z", 30);
        h.time["1.0.3"] = "2026-05-01T00:00:00Z";
        h.versions["1.0.3"] = { dependencies: { "pkg-remote": "git+https://example.invalid/evil.git" } };
        return { name: "pkg-direct-url", ...h };
      })(),
    },
    caughtBy: ["DEP-FRESH-DEPENDENCY"],
    expectChanges: (c) => {
      expect(c.newDependencies).toEqual([{ name: "pkg-remote", ageDays: null, related: false, direct: true }]);
    },
  },
];

// Honest map: incidents no metadata-diff rule catches in ido today.
const UNCAUGHT: UncaughtIncident[] = [
  { id: "INC-03", date: "2019-03-26", ecosystem: "RubyGems", source: "https://github.com/twbs/bootstrap-sass/issues/1195", whyUncaught: "changes not computed for RubyGems; runtime RCE backdoor" },
  { id: "INC-04", date: "2019-07-08", ecosystem: "RubyGems", source: "https://github.com/advisories/GHSA-5h5r-ffc4-c455", whyUncaught: "changes not computed for RubyGems" },
  { id: "INC-05", date: "2019-08-14", ecosystem: "RubyGems", source: "https://github.com/rest-client/rest-client/issues/713", whyUncaught: "changes not computed for RubyGems" },
  { id: "INC-06", date: "2020-03-01", ecosystem: "build-tool", source: "https://www.solarwinds.com/sa-overview/securityadvisory", whyUncaught: "signed vendor binary outside package registries" },
  { id: "INC-07", date: "2021-01-31", ecosystem: "build-tool", source: "https://about.codecov.io/security-update/", whyUncaught: "remote curl | bash CI script outside lockfiles" },
  { id: "INC-11", date: "2021-11-01", ecosystem: "Go", source: "https://github.com/advisories/GHSA-9gmm-c6g7-rqg9", whyUncaught: "Go proxy gives no reliable metadata timeline" },
  { id: "INC-12", date: "2022-01-08", ecosystem: "npm", source: "https://github.com/advisories/GHSA-5rqg-jm4f-cqx7", whyUncaught: "same-maintainer runtime infinite loop without hook, dep, or provenance drop" },
  { id: "INC-14", date: "2022-05-02", ecosystem: "crates.io", source: "https://blog.rust-lang.org/2022/05/10/malicious-crate-rustdecimal.html", whyUncaught: "changes not computed for crates.io; typosquat" },
  { id: "INC-15", date: "2022-05-15", ecosystem: "PyPI", source: "https://github.com/advisories/GHSA-67r3-h899-9w95", whyUncaught: "changes not computed for PyPI; expired email domain not checked" },
  { id: "INC-16", date: "2022-12-25", ecosystem: "PyPI", source: "https://pytorch.org/blog/compromised-nightly-dependency/", whyUncaught: "changes not computed for PyPI; dependency confusion" },
  { id: "INC-17", date: "2024-02-23", ecosystem: "build-tool", source: "https://nvd.nist.gov/vuln/detail/CVE-2024-3094", whyUncaught: "C release tarball M4 macro outside package registries" },
  { id: "INC-18", date: "2024-06-25", ecosystem: "build-tool", source: "https://sansec.io/research/polyfill-supply-chain-attack", whyUncaught: "external browser CDN script outside lockfiles" },
  { id: "INC-21", date: "2024-12-04", ecosystem: "PyPI", source: "https://github.com/advisories/GHSA-7x29-qqmq-v6qc", whyUncaught: "PEP 740 attestations not in PyPI JSON endpoint fetched by ido" },
  { id: "INC-23", date: "2025-03-11", ecosystem: "GitHub Actions", source: "https://nvd.nist.gov/vuln/detail/CVE-2025-30154", whyUncaught: "mutable action tag; covered preventively by niwa K001 CI-PIN, not ido" },
  { id: "INC-24", date: "2025-03-14", ecosystem: "GitHub Actions", source: "https://nvd.nist.gov/vuln/detail/CVE-2025-30066", whyUncaught: "mutable action tag; covered preventively by niwa K001 CI-PIN, not ido" },
  { id: "INC-25", date: "2025-05-25", ecosystem: "crates.io", source: "https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln/", whyUncaught: "changes not computed for crates.io; runtime typosquat" },
  { id: "INC-27", date: "2025-07-28", ecosystem: "PyPI", source: "https://github.com/advisories/GHSA-jxr6-qrxx-2ph2", whyUncaught: "PEP 740 attestations not in PyPI JSON endpoint fetched by ido" },
  { id: "INC-31", date: "2025-09-25", ecosystem: "MCP server", source: "https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft", whyUncaught: "runtime BCC exfil without hook, dep, or provenance drop" },
  { id: "INC-32", date: "2025-10-17", ecosystem: "editor-extension", source: "https://www.koi.security/blog/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace", whyUncaught: "editor extension marketplace outside lockfiles" },
  { id: "INC-34", date: "2026-02-05", ecosystem: "agent-skill", source: "https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/", whyUncaught: "agent skill pack outside lockfiles" },
  { id: "INC-35", date: "2026-03-19", ecosystem: "GitHub Actions", source: "https://nvd.nist.gov/vuln/detail/CVE-2026-33634", whyUncaught: "mutable action tag; covered preventively by niwa K001 CI-PIN, not ido" },
  { id: "INC-36", date: "2026-03-24", ecosystem: "PyPI", source: "https://docs.litellm.ai/blog/security-update-march-2026", whyUncaught: ".pth startup hook requires archive inspection; PEP 740 not in fetched JSON" },
  { id: "INC-39", date: "2026-08-20", ecosystem: "crates.io", source: "https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/", whyUncaught: "changes not computed for crates.io; only npm gypfile analogue is caught" },
  { id: "INC-40", date: "2026-10-21", ecosystem: "PyPI", source: "https://www.wiz.io/blog/threes-a-crowd-teampcp-trojanizes-litellm-in-continuation-of-campaign", whyUncaught: "extra wheel files vs git tag not visible in fetched PyPI JSON" },
];

describe("real incident families (fabricated fixtures)", () => {
  test.each(CAUGHT)("$title", async (c) => {
    const w = world((_, path) => {
      const body = Object.hasOwn(c.docs, path) ? c.docs[path] : undefined;
      return body === undefined ? undefined : Response.json(body);
    });
    stop = w.stop;
    const lookup: Lookup = { key: `npm|${c.pkg}|${c.version}`, ecosystem: "npm", name: c.pkg, version: c.version };
    const { found, errors } = await registryFacts([lookup], w.outside.endpoints, new Cache(join(tempDir(), "c")), w.outside.http);
    expect(errors).toEqual([]);
    const changes = found.get(lookup.key)?.changes;
    expect(changes).toBeDefined();
    expect(changes).not.toBeNull();
    c.expectChanges(changes!);
  });

  test("uncaught incident map is explicit and documented", () => {
    expect(UNCAUGHT.length).toBeGreaterThan(0);
    for (const u of UNCAUGHT) {
      expect(u.source).toMatch(/^https:\/\//);
      expect(u.whyUncaught.length).toBeGreaterThan(10);
    }
  });
});

// Regression suite for K013 judgment of real supply-chain incident families (2018-2026).
// Neutral names only; fabricated facts only. To add a new incident, append one line to CAUGHT or UNCAUGHT.
import { describe, expect, test } from "bun:test";
import { DEFAULTS, check } from "../kata/K013-dependency-health/check";
import type { Finding } from "../src/run";
import { NOW, facts, homeWith, lock, pkg, repoFacts, daysAgo } from "./facts";

const APP = "github.com/acme/app";
const judge = (key: string, changes: object, age = 30) => {
  const out = check(homeWith(facts([repoFacts(APP, lock([key]))], { [key]: pkg({ publishedAt: daysAgo(age), changes }) })), DEFAULTS, {}, NOW) as { findings: Finding[] };
  return out.findings.map((f) => `${f.rule} ${f.severity}`).sort();
};

const CAUGHT: { title: string; key: string; changes: object; expected: string[] }[] = [
  {
    title: "stolen maintainer token adds postinstall (2018-07-12, https://eslint.org/blog/2018/07/postmortem-for-malicious-package-publishes/)",
    key: "npm|pkg-linter-scope|3.7.2",
    changes: { since: "3.7.1", installHooks: ["postinstall"], provenanceLost: false, newDependencies: [], dormantDays: 12, newPublisher: true },
    expected: ["DEP-NEW-HOOK high"],
  },
  {
    title: "dormant handoff adds fresh unrelated dep (2018-09-09, https://blog.npmjs.org/post/180565383195/details-about-the-event-stream-incident)",
    key: "npm|pkg-stream|3.3.6",
    changes: { since: "3.3.5", installHooks: [], provenanceLost: false, newDependencies: [{ name: "pkg-stream-helper", ageDays: 1, related: false, direct: false }], dormantDays: 700, newPublisher: true },
    expected: ["DEP-FRESH-DEPENDENCY high", "DEP-TAKEOVER low"],
  },
  {
    title: "hijacked account adds preinstall without changing publisher (2021-10-22, https://github.com/faisalman/ua-parser-js/issues/536)",
    key: "npm|pkg-ua-parser|0.7.29",
    changes: { since: "0.7.28", installHooks: ["preinstall"], provenanceLost: false, newDependencies: [], dormantDays: 15, newPublisher: false },
    expected: ["DEP-NEW-HOOK high"],
  },
  {
    title: "dormant account hijack adds preinstall after 1+ year (2021-11-04, https://github.com/veged/coa/issues/99)",
    key: "npm|pkg-cli-opts|2.0.3",
    changes: { since: "2.0.2", installHooks: ["preinstall"], provenanceLost: false, newDependencies: [], dormantDays: 970, newPublisher: true },
    expected: ["DEP-NEW-HOOK high", "DEP-TAKEOVER low"],
  },
  {
    title: "same-maintainer sabotage adds fresh unrelated dep (2022-03-15, https://github.com/advisories/GHSA-97m3-w2cp-4xx6)",
    key: "npm|pkg-ipc|10.1.1",
    changes: { since: "10.1.0", installHooks: [], provenanceLost: false, newDependencies: [{ name: "pkg-protest-dep", ageDays: 2, related: false, direct: false }], dormantDays: 20, newPublisher: false },
    expected: ["DEP-FRESH-DEPENDENCY high"],
  },
  {
    title: "phished token drops provenance with runtime payload (2024-12-03, https://github.com/advisories/GHSA-jcxm-7wvp-g6p5)",
    key: "npm|pkg-wallet-sdk|1.95.6",
    changes: { since: "1.95.5", installHooks: [], provenanceLost: true, newDependencies: [], dormantDays: 10, newPublisher: true },
    expected: ["DEP-PROVENANCE-LOST medium"],
  },
  {
    title: "stolen CI token drops provenance and adds postinstall (2025-08-26, https://nx.dev/blog/s1ngularity-postmortem)",
    key: "npm|pkg-monorepo-cli|21.5.0",
    changes: { since: "21.4.2", installHooks: ["postinstall"], provenanceLost: true, newDependencies: [], dormantDays: 5, newPublisher: true },
    expected: ["DEP-NEW-HOOK high", "DEP-PROVENANCE-LOST medium"],
  },
  {
    title: "compromised maintainer injects brand-new phantom dep (2026-03-31, https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan)",
    key: "npm|pkg-http-client|1.14.1",
    changes: { since: "1.14.0", installHooks: [], provenanceLost: false, newDependencies: [{ name: "pkg-phantom-crypto", ageDays: 0, related: false, direct: false }], dormantDays: 14, newPublisher: false },
    expected: ["DEP-FRESH-DEPENDENCY high"],
  },
  {
    title: "compromised CI pipeline keeps valid provenance but adds preinstall (2026-08-04, https://www.aikido.dev/blog/keyv-and-friends-compromised-in-npm-supply-chain-attack)",
    key: "npm|pkg-kv-cache|6.0.0",
    changes: { since: "5.0.2", installHooks: ["preinstall"], provenanceLost: false, newDependencies: [], dormantDays: 30, newPublisher: null },
    expected: ["DEP-NEW-HOOK high"],
  },
  {
    title: "native gypfile hook added after script-free history (npm analogue of 2026-08-20, https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/)",
    key: "npm|pkg-native-hook|0.3.10",
    changes: { since: "0.3.9", installHooks: ["gypfile"], provenanceLost: false, newDependencies: [], dormantDays: 40, newPublisher: false },
    expected: ["DEP-NEW-HOOK high"],
  },
  {
    title: "direct git/URL dependency injected (preventive family, https://github.com/DataDog/guarddog)",
    key: "npm|pkg-direct-url|1.0.3",
    changes: { since: "1.0.2", installHooks: [], provenanceLost: false, newDependencies: [{ name: "pkg-remote", ageDays: null, related: false, direct: true }], dormantDays: 10, newPublisher: false },
    expected: ["DEP-FRESH-DEPENDENCY high"],
  },
];

// Honest list: incidents no K013 metadata-change rule catches.
const UNCAUGHT = [
  "INC-03 (2019-03-26, RubyGems, https://github.com/twbs/bootstrap-sass/issues/1195)",
  "INC-04 (2019-07-08, RubyGems, https://github.com/advisories/GHSA-5h5r-ffc4-c455)",
  "INC-05 (2019-08-14, RubyGems, https://github.com/rest-client/rest-client/issues/713)",
  "INC-06 (2020-03-01, build-tool, https://www.solarwinds.com/sa-overview/securityadvisory)",
  "INC-07 (2021-01-31, build-tool, https://about.codecov.io/security-update/)",
  "INC-11 (2021-11-01, Go, https://github.com/advisories/GHSA-9gmm-c6g7-rqg9)",
  "INC-12 (2022-01-08, npm, https://github.com/advisories/GHSA-5rqg-jm4f-cqx7)",
  "INC-14 (2022-05-02, crates.io, https://blog.rust-lang.org/2022/05/10/malicious-crate-rustdecimal.html)",
  "INC-15 (2022-05-15, PyPI, https://github.com/advisories/GHSA-67r3-h899-9w95)",
  "INC-16 (2022-12-25, PyPI, https://pytorch.org/blog/compromised-nightly-dependency/)",
  "INC-17 (2024-02-23, build-tool, https://nvd.nist.gov/vuln/detail/CVE-2024-3094)",
  "INC-18 (2024-06-25, build-tool, https://sansec.io/research/polyfill-supply-chain-attack)",
  "INC-21 (2024-12-04, PyPI, https://github.com/advisories/GHSA-7x29-qqmq-v6qc)",
  "INC-23 (2025-03-11, GH Actions, https://nvd.nist.gov/vuln/detail/CVE-2025-30154) - prevented by K001 CI-PIN",
  "INC-24 (2025-03-14, GH Actions, https://nvd.nist.gov/vuln/detail/CVE-2025-30066) - prevented by K001 CI-PIN",
  "INC-25 (2025-05-25, crates.io, https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln/)",
  "INC-27 (2025-07-28, PyPI, https://github.com/advisories/GHSA-jxr6-qrxx-2ph2)",
  "INC-31 (2025-09-25, MCP server, https://www.koi.security/blog/postmark-mcp-npm-malicious-backdoor-email-theft)",
  "INC-32 (2025-10-17, editor-extension, https://www.koi.security/blog/glassworm-first-self-propagating-worm-using-invisible-code-hits-openvsx-marketplace)",
  "INC-34 (2026-02-05, agent-skill, https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/)",
  "INC-35 (2026-03-19, GH Actions, https://nvd.nist.gov/vuln/detail/CVE-2026-33634) - prevented by K001 CI-PIN",
  "INC-36 (2026-03-24, PyPI, https://docs.litellm.ai/blog/security-update-march-2026)",
  "INC-39 (2026-08-20, crates.io, https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/)",
  "INC-40 (2026-10-21, PyPI, https://www.wiz.io/blog/threes-a-crowd-teampcp-trojanizes-litellm-in-continuation-of-campaign)",
];

test("a change of years ago is no news: only recent versions are judged", () => {
  const changes = { since: "1.0.0", installHooks: ["postinstall"], provenanceLost: true, newDependencies: [], dormantDays: 900, newPublisher: true };
  expect(judge("npm|a|1.1.0", changes, 180)).toHaveLength(3);
  expect(judge("npm|a|1.1.0", changes, 181)).toEqual([]);
});

describe("K013 real incident families", () => {
  test.each(CAUGHT)("$title", ({ key, changes, expected }) => {
    expect(judge(key, changes)).toEqual(expected);
  });

  test("uncaught incidents remain explicitly listed", () => {
    expect(UNCAUGHT.length).toBeGreaterThan(0);
  });
});

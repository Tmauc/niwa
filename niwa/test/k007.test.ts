import { describe, expect, test } from "bun:test";
import { utimesSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type WinStatus, WIN_SCRIPT, aptProblems, check, macFindings, parseAptConfig, parseAptSimulation, pendingKernel, windowsFindings } from "../kata/K007-updates/check";
import { parsePlist } from "../src/plist";
import { tempDir, tree } from "./helpers";

const WINDOWS = process.platform === "win32";
const NOW = new Date("2026-12-23T12:00:00Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
const rules = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""} ${f.severity}`) : out);

const APT_CONFIG = `APT "";
APT::Periodic "";
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Allowed-Origins "";
Unattended-Upgrade::Allowed-Origins:: "\${distro_id}:\${distro_codename}";
Unattended-Upgrade::Allowed-Origins:: "\${distro_id}:\${distro_codename}-security";
`;
const SIMULATION = `NOTE: This is only a simulation!
Inst libssl3t64 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-164-generic (6.8.0-164.164 Ubuntu:24.04/noble-security [amd64])
Inst vim [2:9.1.0016-1ubuntu7.8] (2:9.1.0016-1ubuntu7.9 Ubuntu:24.04/noble-updates [amd64])
Conf libssl3t64 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
`;

describe("K007 parsers", () => {
  test("apt-config: unattended upgrades on, off, incomplete", () => {
    const config = (dump: string) => parseAptConfig(dump);
    expect(aptProblems(config(APT_CONFIG), true, [])).toEqual([]);
    expect(aptProblems(config(""), false, [])).toHaveLength(3); // not installed, no refresh, no upgrade
    expect(aptProblems(config(APT_CONFIG.replace('Unattended-Upgrade "1"', 'Unattended-Upgrade "0"')), true, []).join()).toContain("Unattended-Upgrade is off");
    expect(aptProblems(config(`${APT_CONFIG}APT::Periodic::Enable "0";\n`), true, []).join()).toContain("Enable is 0");
    expect(aptProblems(config(APT_CONFIG.replace("-security", "-updates")), true, []).join()).toContain("no security origin");
    expect(aptProblems(config(APT_CONFIG), true, ["apt-daily-upgrade.timer"])).toEqual(["apt-daily-upgrade.timer is not enabled"]);
  });

  test("apt simulation: security archives apart, configuration lines and notes aside", () => {
    expect(parseAptSimulation(SIMULATION)).toEqual({ security: ["libssl3t64", "linux-image-6.8.0-164-generic"], other: ["vim"] });
  });

  test("kernel: newer of the same flavour, or running one removed", () => {
    expect(pendingKernel("6.8.0-163-generic", ["6.8.0-155-generic", "6.8.0-163-generic"])).toBeUndefined();
    expect(pendingKernel("6.8.0-99-generic", ["6.8.0-99-generic", "6.8.0-163-generic"])).toBe("6.8.0-163-generic");
    expect(pendingKernel("6.8.0-99-generic", ["6.8.0-99-generic", "6.8.0-163-lowlatency"])).toBeUndefined();
    expect(pendingKernel("6.10.3-arch1-2", ["6.11-arch1-1"])).toBe("6.11-arch1-1");
    expect(pendingKernel("6.10.3-arch1-2", [])).toBeUndefined(); // no modules at all: nothing to compare
  });

  test("property lists: nesting, entities, empty values, comments; anything else is undefined", () => {
    const xml = `<?xml version="1.0"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><!-- <key>No</key><true/> --><key>A &amp; B</key><array><string>x &lt; y &#x41;</string><string/><dict/></array>
<key>__proto__</key><string>p</string><key>On</key><true/><key>N</key><integer>-3</integer><key>D</key><date>2026-12-01T08:00:00Z</date></dict></plist>`;
    const value = parsePlist(xml) as Record<string, unknown>;
    expect(value["A & B"]).toEqual(["x < y A", "", {}]);
    expect([value.On, value.N, value.D]).toEqual([true, -3, "2026-12-01T08:00:00Z"]);
    expect(Object.getPrototypeOf(value)).toBe(Object.prototype);
    expect(parsePlist("<dict><key>a</key>")).toBeUndefined();
    expect(parsePlist("</dict>")).toBeUndefined();
    expect(parsePlist("<dict><key>a</key><string>1</string></array>")).toBeUndefined();
    expect(parsePlist("<string>a</string><string>b</string>")).toBeUndefined();
    expect(parsePlist("<array>".repeat(200) + "<true/>" + "</array>".repeat(200))).toBeUndefined();
    expect(parsePlist("hello")).toBeUndefined();
    const start = performance.now();
    parsePlist("<!--".repeat(30_000));
    parsePlist("<![CDATA[".repeat(30_000));
    expect(performance.now() - start).toBeLessThan(1000);
  });
});

describe.skipIf(WINDOWS)("K007 on Linux", () => {
  const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([n, b]) => [n, `#!/bin/sh\n${b}\n`])));
  const TIMERS = "echo 'apt-daily.timer enabled enabled'; echo 'apt-daily-upgrade.timer enabled enabled'";
  const cat = (text: string) => `cat <<'EOF'\n${text}\nEOF`;
  const aptBin = (over: Record<string, string> = {}) => bin({ cat: "exec /bin/cat", systemctl: TIMERS, "apt-config": cat(APT_CONFIG), "apt-get": "true", "systemd-detect-virt": "echo none; exit 1", ...over });
  const aptRoot = (files: Record<string, string> = {}, checked = ago(1)) => {
    const root = tree(tempDir(), { "etc/apt/sources.list": "", "var/lib/dpkg/status": "", "usr/bin/unattended-upgrade": "", "var/lib/apt/periodic/update-success-stamp": "", ...files });
    utimesSync(join(root, "var/lib/apt/periodic/update-success-stamp"), checked, checked);
    return root;
  };
  const run = (root: string, PATH: string) => check(DEFAULTS, { PATH }, "linux", root, NOW);

  test("apt: automatic updates on, checked yesterday, nothing waiting: compliant", () => {
    expect(run(aptRoot(), aptBin())).toEqual([]);
  });

  test("apt: security updates waiting, low while automatic updates work, medium otherwise; others alone are no finding", () => {
    expect(rules(run(aptRoot(), aptBin({ "apt-get": cat(SIMULATION) })))).toEqual(["PENDING security low"]);
    expect(rules(run(aptRoot(), aptBin({ "apt-get": cat(SIMULATION), systemctl: "echo 'apt-daily.timer enabled enabled'" })))).toEqual(["AUTO-UPDATES medium", "PENDING security medium"]);
    expect(run(aptRoot(), aptBin({ "apt-get": cat(SIMULATION.split("\n").filter((l) => l.includes("vim")).join("\n")) }))).toEqual([]);
  });

  test("apt: a failed command is unknown, never compliant", () => {
    expect(rules(run(aptRoot(), aptBin({ "apt-get": "exit 100", "apt-config": "exit 1" })))).toEqual(["AUTO-UPDATES medium", "UNREAD pending low"]);
    expect(run(aptRoot(), aptBin({ systemctl: "exit 1" }))).toMatchObject([{ rule: "AUTO-UPDATES", message: expect.stringContaining("timers state is unknown") }]);
  });

  test("apt: last check too old, or never", () => {
    expect(rules(run(aptRoot({}, ago(20)), aptBin()))).toEqual(["STALE check medium"]);
    const never = tree(tempDir(), { "etc/apt/x": "", "var/lib/dpkg/status": "", "usr/bin/unattended-upgrade": "" });
    expect(run(never, aptBin())).toMatchObject([{ rule: "STALE", message: expect.stringContaining("no trace") }]);
  });

  test("reboot: the flag with its packages, or a newer kernel; not in a container", () => {
    expect(run(aptRoot({ "run/reboot-required": "", "run/reboot-required.pkgs": "libc6\nlibc6\nlinux-base\n" }), aptBin())).toMatchObject([{ rule: "REBOOT", message: expect.stringContaining("libc6, linux-base") }]);
    const kernels = { "proc/sys/kernel/osrelease": "6.8.0-155-generic\n", "lib/modules/6.8.0-155-generic/modules.dep": "", "lib/modules/6.8.0-163-generic/modules.dep": "", "lib/modules/6.8.0-170-generic/leftover": "" };
    expect(run(aptRoot(kernels), aptBin())).toMatchObject([{ rule: "REBOOT", message: expect.stringContaining("kernel 6.8.0-163-generic is installed") }]);
    expect(run(aptRoot(kernels), aptBin({ "systemd-detect-virt": "echo lxc" }))).toEqual([]);
  });

  test("dnf: automatic updates that install, only report, or are absent; last transaction", () => {
    const root = (conf: string, last = ago(3)) => {
      const r = tree(tempDir(), { "etc/dnf/automatic.conf": conf, "usr/lib/sysimage/rpm/rpmdb.sqlite": "" });
      utimesSync(join(r, "usr/lib/sysimage/rpm/rpmdb.sqlite"), last, last);
      return r;
    };
    const on = bin({ systemctl: "echo 'dnf-automatic.timer enabled disabled'" });
    expect(run(root("[commands]\napply_updates = yes\n"), on)).toEqual([]);
    expect(run(root("[commands]\napply_updates = no\n"), on)).toMatchObject([{ rule: "AUTO-UPDATES", message: expect.stringContaining("only reports") }]);
    expect(rules(run(root("apply_updates = yes", ago(60)), bin({ systemctl: "true" })))).toEqual(["AUTO-UPDATES medium", "STALE update medium"]);
  });

  test("pacman: last full upgrade", () => {
    const root = (date: string) => tree(tempDir(), { "var/lib/pacman/local/ALPM_DB_VERSION": "9", "var/log/pacman.log": `[2025-01-01T10:00:00+0100] [PACMAN] starting full system upgrade\n[${date}T10:00:00+0100] [PACMAN] starting full system upgrade\n[2026-12-22T10:00:00+0100] [ALPM] installed vim\n` });
    expect(run(root("2026-12-20"), bin({}))).toEqual([]);
    expect(rules(run(root("2026-10-01"), bin({})))).toEqual(["STALE update medium"]);
  });

  test("application container, image-based and unknown systems are skipped", () => {
    const systems: Record<string, string>[] = [{ ".dockerenv": "" }, { "run/ostree-booted": "", "etc/dnf/x": "" }, { "etc/os-release": "" }];
    for (const files of systems) expect(run(tree(tempDir(), files), bin({}))).toMatchObject({ skip: expect.any(String) });
  });

  test("macOS: the property list is read from its folder, a management profile wins, a missing one is unknown", () => {
    const plist = (body: string) => `<plist version="1.0"><dict>${body}</dict></plist>`;
    const root = tree(tempDir(), {
      "Library/Preferences/com.apple.SoftwareUpdate.plist": plist("<key>AutomaticallyInstallMacOSUpdates</key><true/><key>LastSuccessfulDate</key><date>2026-12-22T08:00:00Z</date>"),
      "Library/Managed Preferences/com.apple.SoftwareUpdate.plist": plist("<key>CriticalUpdateInstall</key><false/>"),
    });
    expect(check(DEFAULTS, { PATH: bin({}) }, "darwin", root, NOW)).toMatchObject([{ rule: "AUTO-UPDATES", message: expect.stringContaining("CriticalUpdateInstall") }]);
    expect(rules(check(DEFAULTS, { PATH: bin({}) }, "darwin", tempDir(), NOW))).toEqual(["UNREAD settings medium"]);
    const binary = tree(tempDir(), { "Library/Preferences/com.apple.SoftwareUpdate.plist": "bplist00…" });
    const plutil = bin({ cat: "exec /bin/cat", plutil: cat(plist("<key>AutomaticallyInstallMacOSUpdates</key><true/><key>LastSuccessfulDate</key><date>2026-12-22T08:00:00Z</date>")) });
    expect(check(DEFAULTS, { PATH: plutil }, "darwin", binary, NOW)).toEqual([]);
  });

  test.if(process.platform === "linux")("the real check on this Linux machine: known rules or a skip", () => {
    const out = check();
    if (!Array.isArray(out)) return expect(out).toMatchObject({ skip: expect.any(String) });
    for (const f of out) expect(["AUTO-UPDATES", "PENDING", "REBOOT", "STALE", "UNREAD"]).toContain(f.rule);
  }, 60_000);
});

describe("K007 on macOS and Windows (fixtures)", () => {
  test("macOS: automatic updates, waiting updates, last check", () => {
    const good = { AutomaticallyInstallMacOSUpdates: true, LastSuccessfulDate: "2026-12-22T08:00:00Z", RecommendedUpdates: [] };
    expect(macFindings(good, DEFAULTS, NOW)).toEqual([]);
    expect(macFindings({ ...good, AutomaticallyInstallMacOSUpdates: undefined, AutomaticCheckEnabled: 0 }, DEFAULTS, NOW)[0]!.message).toContain("AutomaticCheckEnabled); macOS updates wait for you");
    expect(rules(macFindings({ ...good, RecommendedUpdates: [{ "Display Name": "macOS Tahoe", "Display Version": "26.2", Identifier: "MSU_UPDATE_25C56" }] }, DEFAULTS, NOW))).toEqual(["PENDING macOS Tahoe 26.2 medium"]);
    // As on a real Mac: the name already says the version.
    expect(rules(macFindings({ ...good, RecommendedUpdates: [{ "Display Name": "macOS 27.3", "Display Version": "27.3" }] }, DEFAULTS, NOW))).toEqual(["PENDING macOS 27.3 medium"]);
    expect(rules(macFindings({ ...good, LastSuccessfulDate: "2026-11-01T08:00:00Z" }, DEFAULTS, NOW))).toEqual(["STALE check medium"]);
    expect(rules(macFindings({ AutomaticallyInstallMacOSUpdates: 1 }, DEFAULTS, NOW))).toEqual(["STALE check medium"]);
  });

  const safe: WinStatus = { service: "Manual", noAutoUpdate: null, auOptions: null, pausedUntil: "", lastSearch: "2026-12-23T03:00:00Z", lastInstall: "2026-12-10T03:00:00Z", reboot: false, pending: [] };
  const update = (since: Date, security = true) => ({ title: "2026-12 Cumulative Update for Windows 11 (KB5072033)", kb: "5072033", security, since: since.toISOString() });
  const win = (over: Partial<WinStatus>) => rules(windowsFindings({ ...safe, ...over }, DEFAULTS, NOW));

  test("Windows: compliant, off, paused (a pause that ended aside), reboot, stale", () => {
    expect(win({})).toEqual([]);
    for (const off of [{ service: "Disabled" }, { noAutoUpdate: 1 }, { auOptions: 1 }, { auOptions: 2 }, { pausedUntil: "2027-01-10T10:00:00Z" }, { pausedFeatureUntil: "2027-01-10T10:00:00Z" }, { pausedQualityUntil: "2027-01-10T10:00:00Z" }]) expect(win(off)).toEqual(["AUTO-UPDATES medium"]);
    expect(win({ pausedUntil: "2026-11-10T10:00:00Z", auOptions: 4 })).toEqual([]);
    expect(win({ reboot: true })).toEqual(["REBOOT medium"]);
    expect(win({ lastSearch: "2026-11-23T03:00:00Z", lastInstall: null })).toEqual(["STALE check medium", "STALE update medium"]);
    // Seen on a real Windows Server that never installed one.
    expect(windowsFindings({ ...safe, lastInstall: "1601-01-01T00:00:00Z" }, DEFAULTS, NOW)[0]!.message).toContain("no trace of an installed update");
  });

  test("Windows: a recent update is left to the automatic ones, an old one or automatic updates off report it", () => {
    expect(win({ pending: [update(ago(3))] })).toEqual([]);
    expect(win({ pending: [update(ago(20))] })).toEqual(["PENDING KB5072033 medium"]);
    expect(win({ pending: [update(ago(20), false)] })).toEqual(["PENDING KB5072033 low"]);
    expect(win({ noAutoUpdate: 1, pending: [update(ago(3))] })).toEqual(["AUTO-UPDATES medium", "PENDING KB5072033 medium"]);
  });

  test("Windows: what is not reported is unknown; no PowerShell, a skip", () => {
    expect(win({ pending: null, reboot: null })).toEqual(["UNREAD pending updates, reboot low"]);
    expect(check(DEFAULTS, { PATH: tempDir(), SystemRoot: tempDir() }, "win32")).toMatchObject({ skip: expect.stringContaining("PowerShell not found") });
    expect(check(DEFAULTS, {}, "freebsd")).toMatchObject({ skip: expect.stringContaining("neither Linux") });
  });

  test("WIN_SCRIPT guards utc conversion, pending loop and reboot fallback", () => {
    expect(WIN_SCRIPT).toMatch(/function utc\(\$d, \$k\)\s*\{\s*try\s*\{[\s\S]*miss \$k/);
    expect(WIN_SCRIPT).toMatch(/\.Updates[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'pending'/);
    expect(WIN_SCRIPT).toMatch(/try\s*\{\s*\$o\.reboot\s*=[\s\S]*\}\s*catch\s*\{\}[\s\S]*RebootPending/);
  });

  test("Windows lost counts produce UNREAD findings; absent or empty lost adds none", () => {
    expect(win({})).toEqual([]);
    expect(win({ lost: {} })).toEqual([]);
    const out = windowsFindings({ ...safe, lost: { pending: 2, "pending-dates": 1, zero: 0 } }, DEFAULTS, NOW);
    expect(out.map((f) => `${f.rule} ${f.severity} ${f.id}`)).toEqual([
      "UNREAD low lost:pending",
      "UNREAD low lost:pending-dates",
    ]);
    expect(out[0]!.message).toContain("2 item(s)");
  });
});

test("K007 counts denied policy and pause reads without flagging absent optional keys", () => {
  for (const area of ["policy", "pause"]) {
    expect(WIN_SCRIPT).toContain("catch [System.Management.Automation.ItemNotFoundException] {} catch { miss '" + area + "' }");
  }
  expect(WIN_SCRIPT).toMatch(/RebootPending.*catch \{ miss 'reboot' \}/);
});

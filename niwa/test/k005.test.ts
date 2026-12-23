import { describe, expect, test } from "bun:test";
import { chmodSync } from "node:fs";
import { join } from "node:path";
import { DEFAULTS, type WinStatus, WIN_SCRIPT, check, isRootEncrypted, openListeners, parseSshdConfig, privilegedGroups, sudoersFindings, windowsFindings } from "../kata/K005-os-baseline/check";
import { WINDOWS, tempDir, tree } from "./helpers";

const bin = (scripts: Record<string, string>) => tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));
/** The fake commands are shell scripts, which Windows does not start. */
const withFakes = test.skipIf(WINDOWS);
const SAFE_MAC = {
  fdesetup: "echo 'FileVault is On.'",
  csrutil: "echo 'System Integrity Protection status: enabled.'",
  spctl: "echo 'assessments enabled'",
  socketfilterfw: "echo 'Firewall is enabled. (State = 1)'",
};
const LSOF = "printf 'p1\\ncControlCenter\\nf9\\nn*:7000\\np2\\ncnode\\nf20\\nn*:3000\\nf21\\nn127.0.0.1:5173\\np3\\ncMy\\\\x20App\\nf4\\nn[::]:8080\\n'";
const rules = (out: ReturnType<typeof check>) => (Array.isArray(out) ? out.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`) : out);

describe("K005 os-baseline", () => {
  test("lsof output: listeners on every interface, loopback ones aside", () => {
    expect(openListeners("p1\ncnode\nf20\nn*:3000\nf21\nn127.0.0.1:5173\np3\ncMy\\x20App\nn[::]:8080\nn0.0.0.0:8080\nn[::1]:9")).toEqual([
      ["node", "3000"],
      ["My App", "8080"],
    ]);
  });

  withFakes("macOS protections on, only allowed listeners: nothing", () => {
    expect(check(DEFAULTS, { PATH: bin({ ...SAFE_MAC, lsof: "printf 'p1\\ncControlCenter\\nn*:7000\\n'" }) }, "darwin")).toEqual([]);
  });

  withFakes("macOS protections off, open ports", () => {
    const off = bin({
      fdesetup: "echo 'FileVault is Off.'",
      csrutil: "echo 'System Integrity Protection status: disabled.'",
      spctl: "echo 'assessments disabled'",
      socketfilterfw: "echo 'Firewall is disabled. (State = 0)'",
      lsof: LSOF,
    });
    expect(rules(check(DEFAULTS, { PATH: off }, "darwin"))).toEqual(["FILEVAULT", "SIP", "GATEKEEPER", "FIREWALL", "OPEN-PORT node:3000", "OPEN-PORT My App:8080"]);
    expect(rules(check({ ...DEFAULTS, allowedListeners: ["node", "My App:8080"] }, { PATH: bin({ ...SAFE_MAC, lsof: LSOF }) }, "darwin"))).toEqual(["OPEN-PORT ControlCenter:7000"]);
  });

  test("a missing macOS command is a finding (unknown state), not a pass", () => {
    const out = check(DEFAULTS, { PATH: bin({ lsof: "true" }) }, "darwin");
    // socketfilterfw is also looked up in its own folder, outside the PATH: on a Mac, the real one answers.
    for (const rule of ["FILEVAULT", "SIP", "GATEKEEPER"]) expect(rules(out)).toContain(rule);
    expect(JSON.stringify(out)).toContain("not found");
  });

  withFakes("lsof exits 1 without a word when nothing listens, with one when it failed", () => {
    expect(check(DEFAULTS, { PATH: bin({ ...SAFE_MAC, lsof: "exit 1" }) }, "darwin")).toEqual([]);
    expect(rules(check(DEFAULTS, { PATH: bin({ ...SAFE_MAC, lsof: "echo denied >&2; exit 1" }) }, "darwin"))).toEqual(["UNREAD listeners"]);
  });

  test("missing lsof on macOS is UNREAD, never a silent pass", () => {
    expect(rules(check(DEFAULTS, { PATH: bin(SAFE_MAC) }, "darwin"))).toContain("UNREAD listeners");
  });

  withFakes("elsewhere: macOS checks left out, ports checked with lsof, skip without it", () => {
    expect(rules(check(DEFAULTS, { PATH: bin({ lsof: LSOF }) }, "freebsd"))).toEqual(["OPEN-PORT node:3000", "OPEN-PORT My App:8080"]);
    expect(check(DEFAULTS, { PATH: bin({}) }, "freebsd")).toMatchObject({ skip: expect.stringContaining("neither macOS nor lsof") });
  });

  test("isRootEncrypted: zfs_member alone is not proof of encryption", () => {
    expect(isRootEncrypted(JSON.stringify({ blockdevices: [{ type: "part", fstype: "zfs_member", mountpoints: ["/"] }] }))).toBeUndefined();
    expect(isRootEncrypted(JSON.stringify({ blockdevices: [{ type: "crypt", fstype: "ext4", mountpoints: ["/"] }] }))).toBe(true);
    expect(isRootEncrypted(JSON.stringify({ blockdevices: [{ type: "part", fstype: "ext4", mountpoints: ["/"] }] }))).toBe(false);
  });

  withFakes("Linux: unreadable sshd_config, KbdInteractiveAuthentication, partial systemctl, missing lsblk", () => {
    const uid = process.getuid?.() ?? 0;
    const root = tree(tempDir(), {
      "etc/passwd": `me:x:${uid}:1000::/home/me:/bin/sh\n`,
      "etc/group": "me:x:1000:\n",
      "etc/ufw/ufw.conf": "ENABLED=yes\n",
      "sys/module/apparmor/parameters/enabled": "Y\n",
      "etc/ssh/sshd_config": "PasswordAuthentication no\nKbdInteractiveAuthentication yes\n",
      "run/systemd/system/.keep": "",
    });
    const tools = bin({
      "systemd-detect-virt": "echo none; exit 1",
      systemctl: "echo active", // partial output
      ss: "printf 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\\n'",
    });
    const out = rules(check({ ...DEFAULTS, allowedListeners: ["unknown process:22"] }, { PATH: tools }, "linux", root));
    expect(out).toContain("UNREAD disk-encryption");
    expect(out).toContain("UNREAD firewall");
    expect(out).toContain("SSH-PASSWORD KbdInteractiveAuthentication");

    const lockedRoot = tree(tempDir(), {
      "etc/passwd": `me:x:${uid}:1000::/home/me:/bin/sh\n`,
      "etc/group": "me:x:1000:\n",
      "etc/ssh/sshd_config": "PasswordAuthentication no\n",
      "sys/module/apparmor/parameters/enabled": "Y\n",
      "etc/ufw/ufw.conf": "ENABLED=yes\n",
    });
    if (uid !== 0) {
      chmodSync(join(lockedRoot, "etc/ssh/sshd_config"), 0o000);
      expect(rules(check({ ...DEFAULTS, allowedListeners: ["unknown process:22"] }, { PATH: tools }, "linux", lockedRoot))).toContain("UNREAD sshd_config");
    }
    expect(parseSshdConfig(root)?.kbdinteractiveauthentication).toBe("yes");
  });

  test("Linux: privileged groups (docker, lxd, incus-admin, disk, libvirt; not incus) and allowedPrivilegedGroups", () => {
    const root = tree(tempDir(), {
      "etc/passwd": "me:x:1000:1000::/home/me:/bin/sh\n",
      "etc/group": "me:x:1000:\ndocker:x:988:me\nlxd:x:105:me\nincus:x:106:me\nincus-admin:x:107:me\ndisk:x:6:me\nlibvirt:x:108:me\n",
    });
    const found = privilegedGroups(root, 1000, [1000, 988, 105, 106, 107, 6, 108], DEFAULTS);
    expect(found.map((f) => `${f.rule} ${f.severity} ${f.id}`)).toEqual([
      "PRIVILEGED-GROUP high disk",
      "PRIVILEGED-GROUP high docker",
      "PRIVILEGED-GROUP high incus-admin",
      "PRIVILEGED-GROUP high libvirt",
      "PRIVILEGED-GROUP high lxd",
    ]);
    expect(privilegedGroups(root, 1000, [1000, 988, 105], { ...DEFAULTS, allowedPrivilegedGroups: ["docker", "lxd", "incus-admin", "disk", "libvirt"] })).toEqual([]);
  });

  // Shown as /etc/sudoers.d/<file>: a path only a POSIX system builds.
  test.skipIf(WINDOWS)("Linux: passwordless sudo in readable sudoers, UNREAD when unreadable, silenced by allowPasswordlessSudo", () => {
    const root = tree(tempDir(), {
      "etc/passwd": "me:x:1000:1000::/home/me:/bin/sh\n",
      "etc/group": "me:x:1000:\nsudo:x:27:me\n",
      "etc/sudoers": "# comment\nme ALL=(ALL:ALL) NOPASSWD: ALL\n",
      "etc/sudoers.d/team": "%sudo ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n",
      "etc/sudoers.d/ignored.bak": "me ALL=(ALL) NOPASSWD: ALL\n",
    });
    const found = sudoersFindings(root, 1000, [1000, 27], DEFAULTS);
    expect(found.map((f) => `${f.rule} ${f.severity} ${f.path}`)).toEqual([
      "SUDO-NOPASSWD high /etc/sudoers",
      "SUDO-NOPASSWD high /etc/sudoers.d/team",
    ]);
    expect(sudoersFindings(root, 1000, [1000, 27], { ...DEFAULTS, allowPasswordlessSudo: true })).toEqual([]);
    // A wider rule under a first one of the same file and the same user: its own finding, its own fingerprint.
    const two = tree(tempDir(), { "etc/passwd": "me:x:1000:1000::/home/me:/bin/sh\n", "etc/group": "", "etc/sudoers": "me ALL=(ALL) NOPASSWD: /usr/bin/apt\nme  ALL=(ALL) NOPASSWD: ALL\n" });
    const prints = sudoersFindings(two, 1000, [1000], DEFAULTS).map((f) => f.fingerprint);
    expect(prints).toHaveLength(2);
    expect(new Set(prints).size).toBe(2);
    const empty = tree(tempDir(), {});
    expect(sudoersFindings(empty, 1000, [1000], DEFAULTS)).toEqual([]);
  });

  test("Windows: Defender 'Not running' and empty firewall list are findings, never ok", () => {
    const bad: WinStatus = {
      bitlocker: 1,
      defender: { mode: "Not running", av: false, rtp: false },
      firewall: [],
      listeners: [],
    };
    expect(rules(windowsFindings(bad))).toEqual(["DEFENDER", "FIREWALL"]);
  });

  test("WIN_SCRIPT isolates per-element failures in firewall and listeners", () => {
    expect(WIN_SCRIPT).toMatch(/Get-NetFirewallProfile[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'firewall'/);
    expect(WIN_SCRIPT).toMatch(/Get-NetTCPConnection[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'listeners'/);
  });

  test("Windows lost counts produce UNREAD findings; absent or empty lost adds none", () => {
    const ok: WinStatus = {
      bitlocker: 1,
      defender: { mode: "Normal", av: true, rtp: true },
      firewall: [{ name: "Private", enabled: "True" }],
      listeners: [],
    };
    expect(windowsFindings(ok)).toEqual([]);
    expect(windowsFindings({ ...ok, lost: {} })).toEqual([]);
    const withLoss = windowsFindings({ ...ok, lost: { firewall: 1, listeners: 2, empty: 0 } });
    expect(withLoss.map((f) => `${f.rule} ${f.severity} ${f.id}`)).toEqual([
      "UNREAD low lost:firewall",
      "UNREAD low lost:listeners",
    ]);
    expect(withLoss[0]!.message).toContain("1 item(s)");
    expect(withLoss[1]!.message).toContain("2 item(s)");
  });
});

test("K005 counts inaccessible listener owners while retaining the listening port", () => {
  expect(WIN_SCRIPT).toMatch(/Get-Process -Id \$_\.OwningProcess -ErrorAction Stop.*catch \{ miss 'listeners'; \$null \}/);
});

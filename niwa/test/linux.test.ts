// Linux paths of niwa: pure functions and mocked Linux environments tested on every OS, real Linux behavior on Linux only.
import { describe, expect, test } from "bun:test";
import { DEFAULTS, check, isRootEncrypted, openSsListeners, parseSshdConfig } from "../kata/K005-os-baseline/check";
import { WINDOWS, tempDir, tree } from "./helpers";

const LINUX = process.platform === "linux";

const bin = (scripts: Record<string, string>) =>
  tree(tempDir(), Object.fromEntries(Object.entries(scripts).map(([name, body]) => [name, `#!/bin/sh\n${body}\n`])));

const rules = (out: ReturnType<typeof check>) =>
  Array.isArray(out) ? out.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""}`) : out;

/** Fake `systemctl is-active ...`: prints "active" for each listed active unit, "inactive" for the rest. */
const systemctl = (active: string[]) =>
  `shift
rc=0
for u in "$@"; do
  case " ${active.join(" ")} " in
    *" $u "*) echo active ;;
    *) echo inactive; rc=3 ;;
  esac
done
exit $rc`;

const SS_DEVBOX = `printf '%s\\n' \
  'LISTEN 0      511        127.0.0.1:36167 0.0.0.0:* users:(("MainThread",pid=31185,fd=37))' \
  'LISTEN 0      511          0.0.0.0:3773  0.0.0.0:* users:(("t3",pid=31186,fd=26))' \
  'LISTEN 0      4096         0.0.0.0:22    0.0.0.0:*' \
  'LISTEN 0      4096      127.0.0.54:53    0.0.0.0:*' \
  'LISTEN 0      511     192.168.1.48:6768  0.0.0.0:* users:(("MainThread",pid=31185,fd=56))' \
  'LISTEN 0      4096   127.0.0.53%lo:53    0.0.0.0:*' \
  'LISTEN 0      4096            [::]:22       [::]:*'`;

const LSBLK_PLAIN = JSON.stringify({
  blockdevices: [
    { name: "sda", type: "disk", fstype: null, mountpoints: [null], children: [{ name: "sda1", type: "part", fstype: "ext4", mountpoints: ["/"] }] },
  ],
});

const LSBLK_LUKS = JSON.stringify({
  blockdevices: [
    {
      name: "nvme0n1",
      type: "disk",
      fstype: null,
      children: [
        {
          name: "nvme0n1p2",
          type: "part",
          fstype: "crypto_LUKS",
          children: [
            {
              name: "luks-root",
              type: "crypt",
              fstype: "LVM2_member",
              children: [{ name: "vg-root", type: "lvm", fstype: "ext4", mountpoints: ["/"] }],
            },
          ],
        },
      ],
    },
  ],
});

describe("K005 Linux parsers", () => {
  test("openSsListeners: parses IPv4/IPv6 wildcard listeners, deduplicates, skips loopback and specific IPs", () => {
    const sample = [
      "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process",
      'LISTEN 0 511 127.0.0.1:36167 0.0.0.0:* users:(("MainThread",pid=1,fd=5))',
      'LISTEN 0 511 0.0.0.0:3773 0.0.0.0:* users:(("t3",pid=2,fd=6))',
      "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*",
      "LISTEN 0 4096 [::]:22 [::]:*",
      'LISTEN 0 4096 :::8080 :::* users:(("My App",pid=3,fd=7))',
      'tcp LISTEN 0 128 *:3000 *:* users:(("node",pid=4,fd=8),("node",pid=5,fd=8))',
      "LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*",
      "LISTEN 0 511 192.168.1.48:6768 0.0.0.0:*",
      "LISTEN 0 128 0.0.0.0%eth0:80 0.0.0.0:*",
      "LISTEN 0 128 [::1]:5432 [::]:*",
    ].join("\n");
    expect(openSsListeners(sample)).toEqual([
      ["t3", "3773"],
      ["unknown process", "22"],
      ["My App", "8080"],
      ["node", "3000"],
    ]);
  });

  test("isRootEncrypted: distinguishes plain partitions, LUKS/dm-crypt (including LVM-on-LUKS), ZFS and missing root", () => {
    expect(isRootEncrypted(LSBLK_PLAIN)).toBe(false);
    expect(isRootEncrypted(LSBLK_LUKS)).toBe(true);
    expect(
      isRootEncrypted(JSON.stringify({ blockdevices: [{ name: "sda1", type: "part", fstype: "ext4", mountpoint: "/" }] })),
    ).toBe(false);
    expect(
      isRootEncrypted(JSON.stringify({ blockdevices: [{ name: "zpool", type: "part", fstype: "zfs_member", mountpoint: "/" }] })),
    ).toBeUndefined();
    expect(isRootEncrypted(JSON.stringify({ blockdevices: [] }))).toBeUndefined();
    expect(isRootEncrypted("not json")).toBeUndefined();
  });

  test("parseSshdConfig: follows Include globs in lexical order, first value wins, stops at Match", () => {
    const root = tree(tempDir(), {
      "etc/ssh/sshd_config": [
        "# Main config",
        "Include /etc/ssh/sshd_config.d/*.conf",
        "PasswordAuthentication yes",
        "PermitRootLogin=no",
        "Match User admin",
        "  PermitRootLogin yes",
      ].join("\n"),
      "etc/ssh/sshd_config.d/50-early.conf": "PasswordAuthentication no\n",
      "etc/ssh/sshd_config.d/60-late.conf": "PasswordAuthentication yes\n",
    });
    expect(parseSshdConfig(root)).toEqual({
      passwordauthentication: "no",
      permitrootlogin: "no",
    });
    expect(parseSshdConfig(tempDir())).toBeUndefined();
  });
});

// Its fake commands are shell scripts, which Windows does not start.
describe.skipIf(WINDOWS)("K005 on Linux", () => {
  const vmBaseRoot = () =>
    tree(tempDir(), {
      "sys/module/apparmor/parameters/enabled": "Y\n",
      "etc/ufw/ufw.conf": "ENABLED=yes\nLOGLEVEL=low\n",
      "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n",
      "etc/ssh/sshd_config.d/60-cloudimg-settings.conf": "PasswordAuthentication no\n",
    });

  const vmVirt = 'if [ "$1" = "--container" ]; then echo none; exit 1; fi; echo kvm; exit 0';
  const bareMetalVirt = 'echo none; exit 1';
  const containerVirt = 'echo docker; exit 0';

  test("hardened Linux VM (AppArmor on, UFW enabled, SSH hardened, no wildcard listeners): compliant", () => {
    const root = vmBaseRoot();
    const path = bin({
      "systemd-detect-virt": vmVirt,
      systemctl: systemctl(["ufw", "ssh"]),
      ss: "echo 'LISTEN 0 511 127.0.0.1:3000 0.0.0.0:* users:((\"node\",pid=1,fd=3))'",
      lsblk: `echo '${LSBLK_PLAIN}'`,
    });
    expect(check(DEFAULTS, { PATH: path }, "linux", root)).toEqual([]);
    // The same machine without the tools that tell a VM and the open ports: unknown, never compliant.
    expect(rules(check(DEFAULTS, { PATH: bin({ systemctl: systemctl(["ufw", "ssh"]) }) }, "linux", root))).toEqual(["UNREAD disk-encryption", "UNREAD listeners"]);
  });

  test("Ubuntu VM trap: ufw.service active but ufw.conf ENABLED=no reports FIREWALL, plus open ports from ss", () => {
    const root = tree(tempDir(), {
      "sys/module/apparmor/parameters/enabled": "Y\n",
      "etc/ufw/ufw.conf": "ENABLED=no\n",
      "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\n",
      "etc/ssh/sshd_config.d/60-cloudimg-settings.conf": "PasswordAuthentication no\n",
    });
    const path = bin({
      "systemd-detect-virt": vmVirt,
      systemctl: systemctl(["ufw", "ssh"]),
      ss: SS_DEVBOX,
    });
    const findings = check(DEFAULTS, { PATH: path }, "linux", root);
    expect(rules(findings)).toEqual(["FIREWALL", "OPEN-PORT t3:3773", "OPEN-PORT unknown process:22"]);
    expect(JSON.stringify(findings)).toContain("ENABLED=no");
    expect(JSON.stringify(findings)).toContain("sudo ufw allow OpenSSH");
    // allowedListeners silences explicitly permitted ports
    expect(rules(check({ ...DEFAULTS, allowedListeners: ["t3:3773", "unknown process:22"] }, { PATH: path }, "linux", root))).toEqual(["FIREWALL"]);
  });

  test("firewalld or nftables active satisfies FIREWALL without UFW", () => {
    const root = tree(tempDir(), { "sys/fs/selinux/enforce": "1\n" });
    const path = bin({
      "systemd-detect-virt": vmVirt,
      systemctl: systemctl(["firewalld"]),
      ss: "true",
    });
    expect(check(DEFAULTS, { PATH: path }, "linux", root)).toEqual([]);
  });

  test("MAC: SELinux permissive or neither AppArmor nor SELinux active is reported", () => {
    const permissiveRoot = tree(tempDir(), { "sys/fs/selinux/enforce": "0\n", "etc/ufw/ufw.conf": "ENABLED=yes\n" });
    const path = bin({ "systemd-detect-virt": vmVirt, systemctl: systemctl(["ufw"]), ss: "true" });
    const perm = check(DEFAULTS, { PATH: path }, "linux", permissiveRoot);
    expect(rules(perm)).toEqual(["MAC"]);
    expect(JSON.stringify(perm)).toContain("permissive");

    const offRoot = tree(tempDir(), { "sys/module/apparmor/parameters/enabled": "N\n", "etc/ufw/ufw.conf": "ENABLED=yes\n" });
    expect(rules(check(DEFAULTS, { PATH: path }, "linux", offRoot))).toEqual(["MAC"]);
  });

  test("SSH hardening: reports PasswordAuthentication unset/yes, PermitRootLogin yes, PermitEmptyPasswords yes only when sshd is active", () => {
    const root = tree(tempDir(), {
      "sys/module/apparmor/parameters/enabled": "Y\n",
      "etc/ufw/ufw.conf": "ENABLED=yes\n",
      "etc/ssh/sshd_config": "PermitRootLogin yes\nPermitEmptyPasswords yes\n",
    });
    const activePath = bin({ "systemd-detect-virt": vmVirt, systemctl: systemctl(["ufw", "sshd"]), ss: "true" });
    expect(rules(check(DEFAULTS, { PATH: activePath }, "linux", root))).toEqual([
      "SSH-PASSWORD",
      "SSH-PASSWORD PermitEmptyPasswords",
      "SSH-ROOT",
    ]);

    const inactivePath = bin({ "systemd-detect-virt": vmVirt, systemctl: systemctl(["ufw"]), ss: "true" });
    expect(check(DEFAULTS, { PATH: inactivePath }, "linux", root)).toEqual([]);
  });

  test("DISK-ENCRYPTION: checked on physical Linux only (LUKS passes, plain root reports; VMs skip it)", () => {
    const root = vmBaseRoot();
    const plainPhysical = bin({
      "systemd-detect-virt": bareMetalVirt,
      systemctl: systemctl(["ufw", "ssh"]),
      ss: "true",
      lsblk: `echo '${LSBLK_PLAIN}'`,
    });
    expect(rules(check(DEFAULTS, { PATH: plainPhysical }, "linux", root))).toEqual(["DISK-ENCRYPTION"]);

    const luksPhysical = bin({
      "systemd-detect-virt": bareMetalVirt,
      systemctl: systemctl(["ufw", "ssh"]),
      ss: "true",
      lsblk: `echo '${LSBLK_LUKS}'`,
    });
    expect(check(DEFAULTS, { PATH: luksPhysical }, "linux", root)).toEqual([]);
  });

  test("containers skip host-kernel checks (DISK-ENCRYPTION, MAC, FIREWALL) but still check OPEN-PORT", () => {
    const path = bin({
      "systemd-detect-virt": containerVirt,
      ss: 'echo \'LISTEN 0 128 0.0.0.0:8000 0.0.0.0:* users:(("python3",pid=1,fd=3))\'',
    });
    expect(rules(check(DEFAULTS, { PATH: path }, "linux", tempDir()))).toEqual(["OPEN-PORT python3:8000"]);
  });

  test("falls back to lsof when ss is absent, and skips when no Linux signal exists", () => {
    const root = tree(tempDir(), { "sys/module/apparmor/parameters/enabled": "Y\n", "etc/ufw/ufw.conf": "ENABLED=yes\n" });
    const lsofPath = bin({
      "systemd-detect-virt": vmVirt,
      lsof: "printf 'p1\\ncnode\\nn*:3000\\n'",
    });
    expect(rules(check(DEFAULTS, { PATH: lsofPath }, "linux", root))).toEqual(["OPEN-PORT node:3000"]);
    expect(check(DEFAULTS, { PATH: bin({}) }, "linux", tempDir())).toMatchObject({ skip: expect.stringContaining("no Linux security tools") });
  });

  test.if(LINUX)("the real check on this Linux machine: a list of findings with known rules (or skip in minimal containers)", () => {
    const out = check();
    if (Array.isArray(out)) {
      for (const f of out) {
        expect(["DISK-ENCRYPTION", "MAC", "FIREWALL", "SSH-PASSWORD", "SSH-ROOT", "PRIVILEGED-GROUP", "SUDO-NOPASSWD", "UNREAD", "OPEN-PORT"]).toContain(f.rule);
      }
    } else {
      expect(out).toMatchObject({ skip: expect.any(String) });
    }
  });
});

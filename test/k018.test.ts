import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { findKata, loadCatalog } from "../src/catalog";
import { ConfigError, parseConfig } from "../src/config";
import {
  type BackupSnapshot,
  type Params,
  analyzeBackups,
  detectFromCommand,
  isRemoteTarget,
  parseBorgmaticConfig,
  parseDuplicityFilenameDate,
  parseIsoDate,
  parseKopiaConfig,
  parseSnapperConfig,
  parseSystemdTimestamp,
  parseTimeMachineDate,
  parseTimeshiftConfig,
  parseTimeshiftDirDate,
  sanitizeLocalPath,
} from "../kata/K018-backups/analyze";
import { DEFAULTS, WIN_SCRIPT, type WinBackupStatus, check, parseLaunchctlList, parseMacTimeMachine, parseSystemdShow, parseWinBackups } from "../kata/K018-backups/check";
import { WINDOWS, cli, tempDir, tree } from "./helpers";

const NOW = new Date("2026-12-23T12:00:00Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000);
const summary = (out: ReturnType<typeof check>) =>
  Array.isArray(out) ? out.map((f) => `${f.rule}${f.id ? ` ${f.id}` : ""} ${f.severity}`) : out;
const bin = (scripts: Record<string, string>) =>
  tree(
    tempDir(),
    Object.fromEntries(Object.entries(scripts).map(([n, b]) => [n, `#!/bin/sh\n${b}\n`])),
  );
const catScript = (text: string) => `cat <<'EOF'\n${text}\nEOF`;

const SECRET_PASS = "MARKER_PASSWORD_9x7k2";
const SECRET_URL_PW = "MARKER_URLPW_8q4m1";
const SECRET_KEY = "MARKER_APIKEY_5v3z9";
const SECRET_ENV = "MARKER_ENVFILE_2p6w4";
const SECRET_RCLONE = "MARKER_RCLONE_7t1b8";

const noMarkers = (out: unknown) => {
  const s = JSON.stringify(out);
  for (const m of [SECRET_PASS, SECRET_URL_PW, SECRET_KEY, SECRET_ENV, SECRET_RCLONE]) {
    expect(s).not.toContain(m);
  }
};

describe("K018 command & config parsers", () => {
  test("detectFromCommand recognizes backup jobs and strips wrappers without leaking secrets", () => {
    expect(
      detectFromCommand(`env RESTIC_PASSWORD=${SECRET_PASS} nice -n 10 /usr/bin/restic -r s3:https://u:${SECRET_URL_PW}@s3.example.invalid/b backup /home/mauc`),
    ).toEqual({ tool: "restic", localPath: undefined });
    expect(detectFromCommand("restic -r /mnt/usb/restic backup /home")).toEqual({
      tool: "restic",
      localPath: "/mnt/usb/restic",
    });
    expect(detectFromCommand("flock -n /run/borg.lock borg create /backups/borg::auto /home")).toEqual({
      tool: "borg",
      localPath: "/backups/borg",
    });
    expect(detectFromCommand("borg create user@backup.example.invalid:repo::auto /home")).toEqual({
      tool: "borg",
      localPath: undefined,
    });
    expect(detectFromCommand("/bin/sh -c 'borgmatic --verbosity 1'")).toEqual({ tool: "borgmatic" });
    expect(detectFromCommand("kopia snapshot create /home/mauc")).toEqual({ tool: "kopia" });
    expect(detectFromCommand(`duplicity /home sftp://alice:${SECRET_URL_PW}@host.invalid/bak`)).toEqual({
      tool: "duplicity",
      localPath: undefined,
    });
    expect(detectFromCommand("duplicity /home file:///mnt/ext/dup")).toEqual({
      tool: "duplicity",
      localPath: "/mnt/ext/dup",
    });
    expect(detectFromCommand("rclone sync /home/mauc remote:bucket --exclude .cache")).toEqual({
      tool: "rclone",
      localPath: undefined,
    });
    expect(detectFromCommand("timeshift --create --comments daily")).toEqual({ tool: "timeshift" });
    expect(detectFromCommand("deja-dup --backup")).toEqual({ tool: "deja-dup" });
    expect(detectFromCommand("snapper -c root create --description auto")).toEqual({ tool: "snapper" });

    // Non-backup subcommands ignored
    expect(detectFromCommand("restic snapshots")).toBeUndefined();
    expect(detectFromCommand("borg list /backups/borg")).toBeUndefined();
    expect(detectFromCommand("borgmatic list")).toBeUndefined();
    expect(detectFromCommand("kopia snapshot list")).toBeUndefined();
    expect(detectFromCommand("duplicity list-current-files file:///mnt/dup")).toBeUndefined();
    expect(detectFromCommand("rclone mount remote:media /mnt/media")).toBeUndefined();
    expect(detectFromCommand("timeshift --list")).toBeUndefined();
    expect(detectFromCommand("snapper list")).toBeUndefined();
  });

  test("restic simulations cannot prove a successful backup", () => {
    for (const flag of ["-n", "--dry-run", "--dry-run=true"]) {
      expect(detectFromCommand(`restic -r /repo backup ${flag} /home`)).toBeUndefined();
    }
    expect(detectFromCommand("restic backup --dry-run=false /home")?.tool).toBe("restic");
  });

  test("a restic tag or path named backup is not a backup subcommand", () => {
    expect(detectFromCommand("restic snapshots --tag backup")).toBeUndefined();
    expect(detectFromCommand("restic -r /repo restore latest --target backup")).toBeUndefined();
    expect(detectFromCommand("restic -r /repo backup /home")?.tool).toBe("restic");
  });

  test("sanitizeLocalPath and isRemoteTarget reject credentialed URLs and keep local paths", () => {
    expect(sanitizeLocalPath("/mnt/backup/repo")).toBe("/mnt/backup/repo");
    expect(sanitizeLocalPath("file:///Volumes/TM")).toBe("/Volumes/TM");
    expect(sanitizeLocalPath("D:\\Backups\\restic")).toBe("D:\\Backups\\restic");
    expect(sanitizeLocalPath(`https://u:${SECRET_URL_PW}@example.com/repo`)).toBeUndefined();
    expect(sanitizeLocalPath("sftp://user@host/repo")).toBeUndefined();
    expect(sanitizeLocalPath("user@host:/repo")).toBeUndefined();
    expect(sanitizeLocalPath("s3:my-bucket/prefix")).toBeUndefined();
    expect(isRemoteTarget("s3:bucket")).toBe(true);
    expect(isRemoteTarget("D:\\Backups")).toBe(false);
    expect(isRemoteTarget("file:///mnt/bak")).toBe(false);
  });

  test("date parsers handle valid tool formats and ignore epoch/never placeholders", () => {
    expect(parseSystemdTimestamp("Wed 2026-12-23 03:00:12 UTC")?.toISOString()).toBe("2026-12-23T03:00:12.000Z");
    expect(parseSystemdTimestamp("n/a")).toBeUndefined();
    expect(parseSystemdTimestamp("")).toBeUndefined();
    expect(parseDuplicityFilenameDate("duplicity-inc.20261220T030000Z.to.20261222T040000Z.manifest.gpg")?.toISOString()).toBe(
      "2026-12-22T04:00:00.000Z",
    );
    expect(parseDuplicityFilenameDate("duplicity-full-signatures.20261210T010203Z.sigtar.gz")?.toISOString()).toBe(
      "2026-12-10T01:02:03.000Z",
    );
    expect(parseTimeMachineDate("/Volumes/Backup/Backups.backupdb/MyMac/2026-12-20-143022")?.toISOString()).toBe(
      "2026-12-20T14:30:22.000Z",
    );
    expect(parseTimeMachineDate("/Volumes/Backup/2026-12-19-081500.backup")?.toISOString()).toBe("2026-12-19T08:15:00.000Z");
    expect(parseTimeshiftDirDate("2026-12-18_05-00-01")?.toISOString()).toBe("2026-12-18T05:00:01.000Z");
    expect(parseIsoDate("1601-01-01T00:00:00Z")).toBeUndefined();
    expect(parseIsoDate("1999-11-30T00:00:00Z")).toBeUndefined();
    expect(parseIsoDate("2026-12-18 05:00:01")?.toISOString()).toBe("2026-12-18T05:00:01.000Z");
  });

  test("config parsers discard secrets and extract only safe targets", () => {
    const yaml = [
      "repositories:",
      "  - path: /mnt/local/borg",
      "    label: local",
      `  - path: ssh://user:${SECRET_URL_PW}@backup.invalid/repo`,
      `encryption_passphrase: ${SECRET_PASS}`,
      `ssh_command: ssh -i /root/.ssh/key_${SECRET_KEY}`,
    ].join("\n");
    const bm = parseBorgmaticConfig(yaml);
    expect(bm).toEqual({ localPaths: ["/mnt/local/borg"], hasRemote: true });
    noMarkers(bm);

    const kopia = parseKopiaConfig(
      JSON.stringify({
        storage: {
          type: "s3",
          config: { bucket: "secret-bucket", accessKeyID: SECRET_KEY, secretAccessKey: SECRET_PASS },
        },
        username: SECRET_URL_PW,
      }),
    );
    expect(kopia).toEqual({ storageType: "s3" });
    noMarkers(kopia);

    const kopiaFs = parseKopiaConfig(JSON.stringify({ storage: { type: "filesystem", config: { path: "/tmp/kopia-repo" } } }));
    expect(kopiaFs).toEqual({ storageType: "filesystem", localPath: "/tmp/kopia-repo" });

    expect(parseTimeshiftConfig(JSON.stringify({ btrfs_mode: "true", backup_device_uuid: "ABC-123", schedule_daily: "true" }))).toEqual({
      btrfsMode: true,
      backupDeviceUuid: "ABC-123",
      scheduled: true,
    });
    expect(parseSnapperConfig('SUBVOLUME="/"\nTIMELINE_CREATE="yes"\n')).toEqual({ subvolume: "/", timelineCreate: true });

    const show = parseSystemdShow(
      "Id=a.service\nActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp=Tue 2026-12-22 03:00:00 UTC\n\nId=b.service\nActiveState=failed\nResult=exit-code\nExecMainStatus=2\n",
    );
    expect(show.get("a.service")?.result).toBe("success");
    expect(show.get("b.service")?.execMainStatus).toBe("2");
  });
});

describe("K018 analyzeBackups rules and stability", () => {
  test("no tool produces medium NO-BACKUP mentioning hypervisor; backedUpElsewhere replaces it", () => {
    const empty: BackupSnapshot = { platform: "linux", records: [], unread: [] };
    const found = analyzeBackups(empty, DEFAULTS, NOW);
    expect(found).toHaveLength(1);
    expect(found[0]!.rule).toBe("NO-BACKUP");
    expect(found[0]!.severity).toBe("medium");
    expect(found[0]!.message).toContain("hypervisor");
    expect(found[0]!.message).toContain("backedUpElsewhere");

    expect(analyzeBackups(empty, { ...DEFAULTS, backedUpElsewhere: "Proxmox Backup Server on pve" }, NOW)).toEqual([]);
  });

  test("staleness thresholds, unknown proof, failed job, same-disk, and stable IDs without dates", () => {
    const params: Params = { maxAgeDays: 7, highAgeDays: 30, backedUpElsewhere: "" };
    const ok = analyzeBackups(
      {
        platform: "linux",
        unread: [],
        records: [{ tool: "restic", source: "restic-backup.service", via: "systemd", lastSuccess: ago(2), proofSource: "cache" }],
      },
      params,
      NOW,
    );
    expect(ok).toEqual([]);

    const med = analyzeBackups(
      {
        platform: "linux",
        unread: [],
        records: [{ tool: "restic", source: "restic-backup.service", via: "systemd", lastSuccess: ago(10), proofSource: "cache" }],
      },
      params,
      NOW,
    );
    const high = analyzeBackups(
      {
        platform: "linux",
        unread: [],
        records: [{ tool: "restic", source: "restic-backup.service", via: "systemd", lastSuccess: ago(40), proofSource: "cache" }],
      },
      params,
      NOW,
    );
    expect(summary(med)).toEqual(["BACKUP-STALE restic:restic-backup.service medium"]);
    expect(summary(high)).toEqual(["BACKUP-STALE restic:restic-backup.service high"]);
    // Stable ID must not contain dates.
    expect(med[0]!.id).toBe(high[0]!.id);
    expect(med[0]!.id).not.toMatch(/\d{4}/);

    const unknown = analyzeBackups(
      { platform: "linux", unread: [], records: [{ tool: "rclone", source: "crontab", via: "user crontab" }] },
      params,
      NOW,
    );
    expect(summary(unknown)).toEqual(["BACKUP-UNKNOWN rclone low"]);
    expect(unknown[0]!.message).toContain("last success unknown");

    const failedAndSame = analyzeBackups(
      {
        platform: "linux",
        unread: [{ id: "snapper-root", detail: "/.snapshots is unreadable" }],
        records: [
          {
            tool: "snapper",
            source: "root",
            via: "/etc/snapper/configs/root",
            failed: true,
            failureDetail: "exit 1",
            sameDisk: true,
            sameDiskReason: "same volume as /",
          },
        ],
      },
      params,
      NOW,
    );
    expect(summary(failedAndSame)).toEqual([
      "UNREAD snapper-root low",
      "BACKUP-FAILED snapper:root high",
      "BACKUP-UNKNOWN snapper low",
      "BACKUP-SAME-DISK snapper:root medium",
    ]);
    expect(failedAndSame[3]!.message).toContain("does not protect against a dead disk or theft");
  });

  test("a fresh tool cache cannot override the recorded age of a stale job", () => {
    const out = analyzeBackups({
      platform: "linux", unread: [],
      records: [{ tool: "restic", source: "nightly.service", via: "systemd", lastSuccess: ago(40) }],
      cacheDates: { restic: { date: ago(1), label: "restic cache" } },
    }, DEFAULTS, NOW);
    expect(summary(out)).toEqual(["BACKUP-STALE restic:nightly.service high"]);
  });

  test("backup reports omit local repository paths and account addresses in task labels", () => {
    const out = analyzeBackups({
      platform: "win32", unread: [],
      records: [{ tool: "restic", source: "daily-private-user@example.org", via: "Windows scheduled task",
        failed: true, sameDisk: true, localPath: "C:/Users/private-account/Documents" }],
    }, DEFAULTS, NOW);
    expect(out).toHaveLength(3);
    expect(JSON.stringify(out)).not.toContain("private-");
  });

  test("validates parameter bounds", () => {
    const empty: BackupSnapshot = { platform: "linux", records: [], unread: [] };
    expect(() => analyzeBackups(empty, { maxAgeDays: 30, highAgeDays: 7, backedUpElsewhere: "" }, NOW)).toThrow();
    expect(() => analyzeBackups(empty, { maxAgeDays: -1, highAgeDays: 7, backedUpElsewhere: "" }, NOW)).toThrow();
  });
});

describe.skipIf(WINDOWS)("K018 on Linux (fabricated folders and commands)", () => {
  test("slow Time Machine queries share the three-second command budget", () => {
    const env = { PATH: bin({ tmutil: "exec /bin/sleep 1.8", launchctl: "exit 0" }) };
    const start = performance.now();
    const out = check(tempDir(), DEFAULTS, env, "darwin", tempDir(), NOW);
    expect(performance.now() - start).toBeLessThan(3_100);
    expect(summary(out)).toContain("UNREAD time-machine low");
  }, 6_000);

  test("Windows backup probing does not inherit the 55-second PowerShell timeout", () => {
    const env = { PATH: bin({ powershell: "exec /bin/sleep 3.6" }) };
    expect(() => check(tempDir(), DEFAULTS, env, "win32")).toThrow(/timed out/);
  }, 6_000);

  test("an unrelated file does not establish a successful restic backup", () => {
    const home = tree(tempDir(), { [`.cache/restic/${"a".repeat(64)}/snapshots/.DS_Store`]: "" });
    expect(summary(check(home, DEFAULTS, { PATH: tempDir() }, "linux", tempDir(), NOW))).toEqual(["NO-BACKUP none medium"]);
  });

  test("an unreadable system crontab is reported alongside the readable jobs", () => {
    const root = tree(tempDir(), { "etc/crontab/bad": "", "etc/cron.d/daily": "@daily root restic backup /home\n" });
    expect(summary(check(tempDir(), DEFAULTS, { PATH: tempDir() }, "linux", root, NOW))).toEqual([
      "UNREAD etc-crontab low", "BACKUP-UNKNOWN restic low",
    ]);
  });

  test("systemctl success without the requested unit is incomplete visibility", () => {
    const root = tree(tempDir(), {
      "etc/systemd/system/timers.target.wants/nightly.timer": "[Timer]\nOnCalendar=daily\n",
      "etc/systemd/system/nightly.service": "[Service]\nExecStart=/usr/bin/restic backup /home\n",
    });
    const env = { PATH: bin({ systemctl: "echo Id=other.service" }) };
    expect(summary(check(tempDir(), DEFAULTS, env, "linux", root, NOW))).toEqual([
      "UNREAD systemd-system low", "BACKUP-UNKNOWN restic low",
    ]);
  });

  test("a failed Deja Dup settings read is visible", () => {
    const env = { PATH: bin({ gsettings: 'if [ "$1" = list-schemas ]; then echo org.gnome.DejaDup; else exit 1; fi' }) };
    expect(summary(check(tempDir(), DEFAULTS, env, "linux", tempDir(), NOW))).toContain("UNREAD deja-dup low");
  });

  test("a failed PowerShell call does not echo private task or Kopia output", () => {
    for (const script of [`echo '${SECRET_PASS}'`, `echo '${SECRET_PASS}' >&2; exit 1`]) {
      const env = { PATH: bin({ powershell: script }) };
      expect(() => check(tempDir(), DEFAULTS, env, "win32")).toThrow(/PowerShell/);
      try {
        check(tempDir(), DEFAULTS, env, "win32");
      } catch (error) {
        noMarkers(String(error));
      }
    }
  });

  test("systemctl treats a unit beginning with a dash as data", () => {
    const root = tree(tempDir(), {
      "etc/systemd/system/timers.target.wants/-Hdaily.timer": "[Timer]\nOnCalendar=daily\n",
      "etc/systemd/system/-Hdaily.service": "[Service]\nExecStart=/usr/bin/restic backup /home\n",
    });
    const env = { PATH: bin({ systemctl: `case " $* " in
      *" -- -Hdaily.service "*) echo Id=-Hdaily.service ;;
      *) exit 1 ;;
    esac` }) };
    expect(summary(check(tempDir(), DEFAULTS, env, "linux", root, NOW))).toEqual(["BACKUP-UNKNOWN restic low"]);
  });

  test("systemd Result respects SuccessExitStatus for an accepted nonzero status", () => {
    const root = tree(tempDir(), {
      "etc/systemd/system/timers.target.wants/nightly.timer": "[Timer]\nOnCalendar=daily\n",
      "etc/systemd/system/nightly.service": "[Service]\nExecStart=/usr/bin/restic backup /home\nSuccessExitStatus=3\n",
    });
    const env = { PATH: bin({ systemctl: "echo 'Id=nightly.service\nActiveState=inactive\nResult=success\nExecMainStatus=3\nExecMainExitTimestamp=Tue 2026-12-22 03:00:00 UTC'" }) };
    expect(summary(check(tempDir(), DEFAULTS, env, "linux", root, NOW))).toEqual(["BACKUP-UNKNOWN restic low"]);
  });

  test("oversized crontab output is incomplete even when the command succeeds", () => {
    const env = { PATH: bin({ crontab: "exec /usr/bin/head -c 6291456 /dev/zero" }) };
    expect(summary(check(tempDir(), DEFAULTS, env, "linux", tempDir(), NOW))).toContain("UNREAD crontab low");
  });

  test("oversized PowerShell output cannot exhaust the private JSON reader", () => {
    const env = { PATH: bin({ powershell: "/usr/bin/head -c 18874368 /dev/zero | /usr/bin/tr '\\000' ' '; echo '{}'" }) };
    expect(() => check(tempDir(), DEFAULTS, env, "win32")).toThrow(/PowerShell/);
  });

  test("systemd timer + service: success recent, failed, stale, and EnvironmentFile never read", () => {
    const home = tempDir();
    const root = tree(tempDir(), {
      [`etc/systemd/system/secrets.env`]: `RESTIC_PASSWORD=${SECRET_ENV}\n`,
      "etc/systemd/system/restic-backup.timer": "[Unit]\nDescription=Restic\n[Timer]\nOnCalendar=daily\nUnit=restic-backup.service\n",
      "etc/systemd/system/restic-backup.service": `[Service]\nEnvironmentFile=/etc/systemd/system/secrets.env\nExecStart=/usr/bin/restic -r s3:https://u:${SECRET_URL_PW}@s3.invalid/repo backup /home\n`,
    });
    mkdirSync(join(root, "etc/systemd/system/timers.target.wants"), { recursive: true });
    writeFileSync(join(root, "etc/systemd/system/timers.target.wants/restic-backup.timer"), "[Timer]\nUnit=restic-backup.service\n");

    const okPath = bin({
      cat: "exec /bin/cat",
      systemctl: catScript("Id=restic-backup.service\nActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainExitTimestamp=Tue 2026-12-22 03:00:00 UTC"),
      crontab: "echo 'no crontab for user' >&2; exit 1",
    });
    const okRes = check(home, DEFAULTS, { PATH: okPath }, "linux", root, NOW);
    expect(okRes).toEqual([]);
    noMarkers(okRes);

    const failPath = bin({
      cat: "exec /bin/cat",
      systemctl: catScript("Id=restic-backup.service\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nExecMainExitTimestamp=Tue 2026-12-22 03:00:00 UTC"),
      crontab: "echo 'no crontab for user' >&2; exit 1",
    });
    const failRes = check(home, DEFAULTS, { PATH: failPath }, "linux", root, NOW);
    expect(summary(failRes)).toEqual(["BACKUP-FAILED restic:restic-backup.service high", "BACKUP-UNKNOWN restic low"]);
    noMarkers(failRes);
  });

  test("a job named backup that runs a script: its failure is told, its success never counts as a backup", () => {
    const home = tempDir(), names = ["nas-backup", "dpkg-db-backup"];
    const root = tree(tempDir(), Object.fromEntries(names.flatMap((n) => [
      [`etc/systemd/system/${n}.timer`, "[Timer]\nOnCalendar=daily\n"], [`etc/systemd/system/${n}.service`, "[Service]\nExecStart=/usr/local/bin/save.sh\n"],
      [`etc/systemd/system/timers.target.wants/${n}.timer`, "[Timer]\n"],
    ])));
    const run = (state: string) => summary(check(home, DEFAULTS, { PATH: bin({ cat: "exec /bin/cat", crontab: "echo 'no crontab for user' >&2; exit 1", systemctl: catScript(`Id=nas-backup.service\n${state}\nExecMainExitTimestamp=Tue 2026-12-22 03:00:00 UTC`) }) }, "linux", root, NOW));
    expect(run("ActiveState=inactive\nResult=success\nExecMainStatus=0")).toEqual(["NO-BACKUP none medium"]);
    expect(run("ActiveState=failed\nResult=exit-code\nExecMainStatus=1")).toContain("BACKUP-FAILED backup job:nas-backup.service high");
  });

  test("inserting an unrelated cron job preserves a same-disk exception", () => {
    const home = tempDir();
    const id = (extra: string) => {
      const env = { PATH: bin({ crontab: `echo '${extra}@daily restic -r ${home} backup /data'` }) };
      const out = check(home, DEFAULTS, env, "linux", tempDir(), NOW);
      return Array.isArray(out) && out.find((f) => f.rule === "BACKUP-SAME-DISK")?.id;
    };
    expect(id("")).toBeTruthy();
    expect(id("@daily borg create remote:repo::archive /data\n")).toBe(id(""));
  });

  test("cron job with inline secret, unreadable crontab, and rclone.conf never read", () => {
    const home = tree(tempDir(), {
      ".config/rclone/rclone.conf": `[remote]\ntoken = ${SECRET_RCLONE}\n`,
    });
    const root = tempDir();
    const cronPath = bin({
      crontab: `echo "0 3 * * * RESTIC_PASSWORD=${SECRET_PASS} restic -r s3:https://u:${SECRET_URL_PW}@s3.invalid/b backup /home"`,
    });
    const res = check(home, DEFAULTS, { PATH: cronPath }, "linux", root, NOW);
    expect(summary(res)).toEqual(["BACKUP-UNKNOWN restic low"]);
    noMarkers(res);

    const badCron = bin({ crontab: "echo 'permission denied' >&2; exit 1" });
    expect(summary(check(home, DEFAULTS, { PATH: badCron }, "linux", root, NOW))).toEqual(["UNREAD crontab low", "NO-BACKUP none medium"]);
  });

  test("caches (restic fanout & flat, borg, duplicity) use stat/filenames only; marker inside file is never read", () => {
    const home = tempDir();
    const repoId = "a".repeat(64);
    const borgId = "c".repeat(64);
    const snapFile = join(home, ".cache/restic", repoId, "snapshots", "5d", "5d" + "b".repeat(62));
    const borgFiles = join(home, ".cache/borg", borgId, "files");
    tree(home, {
      [`.cache/restic/${repoId}/snapshots/5d/${"5d" + "b".repeat(62)}`]: `SECRET=${SECRET_KEY}`,
      [`.cache/borg/${borgId}/files`]: `SECRET=${SECRET_ENV}`,
      [`.cache/duplicity/abc/duplicity-inc.20261201T010000Z.to.20261210T020000Z.manifest`]: `SECRET=${SECRET_PASS}`,
    });
    const old = ago(15);
    const veryOld = ago(45);
    utimesSync(snapFile, old, old);
    utimesSync(join(home, ".cache/restic", repoId, "snapshots", "5d"), old, old);
    utimesSync(borgFiles, veryOld, veryOld);

    const res = check(home, DEFAULTS, { PATH: bin({ crontab: "echo 'no crontab for user' >&2; exit 1" }) }, "linux", tempDir(), NOW);
    expect(summary(res)).toEqual(["BACKUP-STALE borg high", "BACKUP-STALE duplicity medium", "BACKUP-STALE restic medium"]);
    noMarkers(res);
  });

  test("timeshift BTRFS, snapper unreadable .snapshots, borgmatic local repo, and deja-dup gsettings", () => {
    const home = tree(tempDir(), {
      ".config/borgmatic/config.yaml": `repositories:\n  - path: ${join(tempDir(), "local-repo")}\nencryption_passphrase: ${SECRET_PASS}\n`,
    });
    // Put borgmatic local repo inside home so it is definitely on the same disk.
    const localRepo = join(home, "borg-local");
    mkdirSync(localRepo, { recursive: true });
    writeFileSync(
      join(home, ".config/borgmatic/config.yaml"),
      `repositories:\n  - path: ${localRepo}\nencryption_passphrase: ${SECRET_PASS}\n`,
    );
    const root = tree(tempDir(), {
      "etc/timeshift/timeshift.json": JSON.stringify({ btrfs_mode: "true", schedule_daily: "true" }),
      "timeshift/snapshots/2026-12-21_03-00-00/info.json": "{}",
      "etc/snapper/configs/root": 'SUBVOLUME="/"\nTIMELINE_CREATE="yes"\n',
      ".snapshots/1/info.xml": "<snapshot><date>2026-12-22 04:00:00</date></snapshot>",
    });
    const gsPath = bin({
      cat: "exec /bin/cat",
      crontab: "echo 'no crontab for user' >&2; exit 1",
      gsettings: `case "$1 $2 $3" in
  "list-schemas  ") echo "org.gnome.DejaDup" ;;
  "get org.gnome.DejaDup last-backup") echo "'2026-11-01T09:00:00Z'" ;;
  "get org.gnome.DejaDup backend") echo "'local'" ;;
  "get org.gnome.DejaDup periodic") echo "true" ;;
  "get org.gnome.DejaDup.Local folder") echo "'${home}/deja-local'" ;;
esac`,
    });
    mkdirSync(join(home, "deja-local"), { recursive: true });

    const res = check(home, DEFAULTS, { PATH: gsPath }, "linux", root, NOW);
    expect(summary(res)).toEqual([
      "BACKUP-UNKNOWN borgmatic low",
      "BACKUP-SAME-DISK borgmatic:config-local medium",
      "BACKUP-STALE deja-dup high",
      "BACKUP-SAME-DISK deja-dup medium",
      "BACKUP-SAME-DISK snapper:root medium",
      "BACKUP-SAME-DISK timeshift medium",
    ]);
    noMarkers(res);
  });

  test("unreadable snapper .snapshots directory is reported as UNREAD", () => {
    // Only enforceable when not running as root.
    if (process.getuid?.() === 0) return;
    const home = tempDir();
    const root = tree(tempDir(), {
      "etc/snapper/configs/root": 'SUBVOLUME="/"\nTIMELINE_CREATE="yes"\n',
      ".snapshots/1/info.xml": "<snapshot><date>2026-12-22 04:00:00</date></snapshot>",
    });
    const snapDir = join(root, ".snapshots");
    chmodSync(snapDir, 0o000);
    try {
      const res = check(home, DEFAULTS, { PATH: bin({ crontab: "echo 'no crontab for user' >&2; exit 1" }) }, "linux", root, NOW);
      expect(summary(res)).toContain("UNREAD snapper-root-snapshots low");
    } finally {
      chmodSync(snapDir, 0o755);
    }
  });
});

describe("K018 on macOS and Windows (simulated)", () => {
  test("macOS Time Machine: recent, stale, unknown, same-disk, unreadable", () => {
    const root = tempDir();
    const home = tempDir();
    const recent = parseMacTimeMachine(
      { AutoBackup: true, Destinations: [{ MountPoint: "/Volumes/TM", SnapshotDates: ["2026-12-22T09:00:00Z"] }] },
      "/Volumes/TM/Backups.backupdb/Mac/2026-12-22-090000",
      "Name : TM",
      home,
      root,
    );
    expect(analyzeBackups({ platform: "darwin", records: [recent.record!], unread: [] }, DEFAULTS, NOW)).toEqual([]);

    const stale = parseMacTimeMachine(
      { AutoBackup: true, Destinations: [{ MountPoint: "/Volumes/TM", SnapshotDates: ["2026-11-10T09:00:00Z"] }] },
      undefined,
      "Name : TM",
      home,
      root,
    );
    expect(summary(analyzeBackups({ platform: "darwin", records: [stale.record!], unread: [] }, DEFAULTS, NOW))).toEqual([
      "BACKUP-STALE time-machine high",
    ]);

    const sameDisk = parseMacTimeMachine(
      { AutoBackup: true, Destinations: [{ MountPoint: home }] },
      undefined,
      `Name : Local\nKind : Local\nMount Point : ${home}`,
      home,
      root,
    );
    expect(summary(analyzeBackups({ platform: "darwin", records: [sameDisk.record!], unread: [] }, DEFAULTS, NOW))).toEqual([
      "BACKUP-UNKNOWN time-machine low",
      "BACKUP-SAME-DISK time-machine medium",
    ]);

    const unread = parseMacTimeMachine(undefined, undefined, undefined, home, root);
    expect(unread.unread?.id).toBe("time-machine");
  });

  // The fake commands are shell scripts.
  test.skipIf(WINDOWS)("launchctl list failure is visible for an installed backup agent", () => {
    const home = tree(tempDir(), {
      "Library/LaunchAgents/daily.plist": "<plist><dict><key>Label</key><string>daily</string><key>ProgramArguments</key><array><string>restic</string><string>backup</string><string>/Users</string></array></dict></plist>",
    });
    const env = { PATH: bin({ tmutil: "echo 'No destinations configured'", launchctl: "exit 1" }) };
    expect(summary(check(home, DEFAULTS, env, "darwin", tempDir(), NOW))).toEqual([
      "UNREAD launchctl low", "BACKUP-UNKNOWN restic low",
    ]);
  });

  test("tmutil distinguishes a currently mounted disk from an unplugged destination", () => {
    const home = tempDir(), root = tempDir();
    const info = "Name          : Disk\nKind          : Local\n";
    const mounted = parseMacTimeMachine(undefined, undefined, info + `Mount Point   : ${home}\nID            : 123\n`, home, root);
    expect(mounted.record?.sameDisk).toBe(true);
    const offline = parseMacTimeMachine({ Destinations: [{ MountPoint: home, SnapshotDates: [ago(1).toISOString()] }] },
      undefined, info + "ID            : 123\n", home, root);
    expect(offline.record?.sameDisk).toBe(false);
    expect(offline.record?.lastSuccess).toEqual(ago(1));
  });

  test("macOS launchctl parser detects failed backup agent", () => {
    const exits = parseLaunchctlList("PID\tStatus\tLabel\n-\t1\tcom.example.restic\n-\t-15\tcom.example.borg\n123\t0\tcom.apple.Finder\n");
    expect(exits.get("com.example.restic")).toBe(1);
    expect(exits.get("com.example.borg")).toBe(-15);
    expect(exits.get("com.apple.Finder")).toBe(0);
  });

  // The fake commands are shell scripts.
  test.skipIf(WINDOWS)("macOS full check via fake tmutil, launchctl, and LaunchAgents plist (marker in env never leaked)", () => {
    const home = tree(tempDir(), {
      "Library/LaunchAgents/com.example.restic.plist": `<plist version="1.0"><dict>
<key>Label</key><string>com.example.restic</string>
<key>ProgramArguments</key><array><string>/opt/homebrew/bin/restic</string><string>-r</string><string>s3:https://u:${SECRET_URL_PW}@s3.invalid/b</string><string>backup</string><string>/Users/me</string></array>
<key>EnvironmentVariables</key><dict><key>RESTIC_PASSWORD</key><string>${SECRET_PASS}</string></dict>
</dict></plist>`,
    });
    const root = tree(tempDir(), {
      "Library/Preferences/com.apple.TimeMachine.plist": `<plist version="1.0"><dict>
<key>AutoBackup</key><true/>
<key>Destinations</key><array><dict><key>MountPoint</key><string>/Volumes/BackupDisk</string><key>SnapshotDates</key><array><date>2026-12-22T09:00:00Z</date></array></dict></array>
</dict></plist>`,
    });
    const macBin = bin({
      cat: "exec /bin/cat",
      tmutil: 'case "$1" in destinationinfo) echo "Name : BackupDisk";; latestbackup) echo "/Volumes/BackupDisk/2026-12-22-090000.backup";; esac',
      launchctl: 'echo "PID\tStatus\tLabel"; echo "-\t2\tcom.example.restic"',
      crontab: "echo 'no crontab for user' >&2; exit 1",
    });
    const res = check(home, DEFAULTS, { PATH: macBin }, "darwin", root, NOW);
    expect(summary(res)).toEqual(["BACKUP-FAILED restic:com.example.restic high", "BACKUP-UNKNOWN restic low"]);
    noMarkers(res);
  });

  test("Windows scheduled actions preserve executable and repository paths", () => {
    for (const exe of ["C:\\Tools\\restic.exe", '"C:\\Program Files\\restic.exe"']) {
      const tasks = [{ name: "Daily", command: exe + ' -r "C:\\Local Backups" backup D:\\Work', lastRunTime: ago(1).toISOString(), lastTaskResult: 0 }];
      expect(parseWinBackups({ tasks }).records).toMatchObject([{ tool: "restic", sameDisk: true, localPath: "C:\\Local Backups" }]);
    }
  });

  test("a scheduled task without readable status differs from a task that has never run", () => {
    const task = { name: "Daily", command: "restic backup D:/Work", lastRunTime: null };
    const status = (lastTaskResult: number | null) => parseWinBackups({ tasks: [{ ...task, lastTaskResult }] });
    expect(status(null).unread.map((u) => u.id)).toContain("tasks");
    expect(status(0x00041303).unread.map((u) => u.id)).not.toContain("tasks");
  });

  test("a task result above 2^31 (an HRESULT, 0x80070002) is a failure, and does not lose the list of tasks", () => {
    const tasks = [{ name: "Daily", command: "restic backup D:/Work", lastRunTime: ago(1).toISOString(), lastTaskResult: 0x80070002 }];
    expect(analyzeBackups(parseWinBackups({ tasks }), DEFAULTS, NOW).map((f) => f.rule)).toContain("BACKUP-FAILED");
    // [int] threw on seven tasks of a real PC, and every task was gone with them.
    expect(WIN_SCRIPT).not.toContain("[int]$info");
  });

  test("WIN_SCRIPT isolates per-element failures and never turns null LastTaskResult into 0", () => {
    // [long]$null evaluates to 0 (S_OK) in PowerShell, falsely marking an unreadable result as success.
    expect(WIN_SCRIPT).not.toMatch(/if\s*\(\$info\)\s*\{\s*\[long\]\$info\.LastTaskResult/);
    expect(WIN_SCRIPT).toContain("$null -ne $info.LastTaskResult");
    expect(WIN_SCRIPT).toMatch(/Get-ScheduledTask[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'task-actions'[\s\S]*miss 'task-times'[\s\S]*miss 'task-results'[\s\S]*miss 'tasks'/);
    expect(WIN_SCRIPT).toMatch(/try\s*\{\s*if\s*\(Test-Path -LiteralPath \$cat\)[\s\S]*\$fh\.unread = \$true; miss 'file-history'/);
    expect(WIN_SCRIPT).toMatch(/resticCacheDates = @\(Get-ChildItem[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'restic-cache'/);
    expect(WIN_SCRIPT).not.toContain("-ErrorAction SilentlyContinue");
  });

  test("Windows lost counts produce UNREAD findings; absent or empty lost adds none", () => {
    const base: WinBackupStatus = {
      fileHistory: { configured: true, enabled: true, targetPath: "D:\\FH", lastBackup: ago(1).toISOString(), lastFailed: false, unread: false },
      windowsBackup: { configured: false, targetDrive: null, lastBackup: null, lastFailed: null, unread: false },
      tasks: [],
    };
    expect(analyzeBackups(parseWinBackups(base), DEFAULTS, NOW)).toEqual([]);
    expect(analyzeBackups(parseWinBackups({ ...base, lost: {} }), DEFAULTS, NOW)).toEqual([]);
    const out = analyzeBackups(parseWinBackups({ ...base, lost: { tasks: 2, "restic-cache": 1, zero: 0 } }), DEFAULTS, NOW);
    expect(summary(out)).toEqual(["UNREAD lost-tasks low", "UNREAD lost-restic-cache low"]);
    expect(out[0]!.message).toContain("2 item(s)");
  });

  test("queued and ready tasks have no completed run to call a failure", () => {
    for (const lastTaskResult of [0x00041300, 0x00041325]) {
      const tasks = [{ name: "Daily", command: "restic backup D:/Work", lastRunTime: ago(1).toISOString(), lastTaskResult }];
      expect(parseWinBackups({ tasks }).records[0]).toMatchObject({ failed: false, lastSuccess: undefined });
    }
  });

  test("a missing Windows task list is reported as unread", () => {
    const unread = parseWinBackups({}).unread.map((u) => u.id);
    expect(unread).toContain("tasks");
  });

  test("Windows File History, Windows Backup, scheduled tasks, and Kopia", () => {
    const status: WinBackupStatus = {
      systemDrive: "C:",
      fileHistory: {
        configured: true,
        enabled: true,
        targetPath: "C:\\Backups\\FH",
        lastBackup: ago(12).toISOString(),
        lastFailed: true,
        unread: false,
      },
      windowsBackup: {
        configured: true,
        targetDrive: "D:",
        lastBackup: null,
        lastFailed: false,
        unread: true,
      },
      tasks: [
        {
          name: "\\User\\ResticDaily",
          command: `restic.exe -r s3:https://u:${SECRET_URL_PW}@s3.invalid/b backup C:\\Users\\me`,
          lastRunTime: ago(1).toISOString(),
          lastTaskResult: 0,
        },
        {
          name: "\\User\\BorgWeekly",
          command: "borg.exe create D:\\Borg::auto C:\\Users\\me",
          lastRunTime: "1999-11-30T00:00:00Z",
          lastTaskResult: 0x00041303,
        },
        {
          name: "\\User\\RcloneOffsite",
          command: "rclone.exe sync C:\\Data remote:backup",
          lastRunTime: ago(2).toISOString(),
          lastTaskResult: 1,
        },
      ],
      kopiaConfig: JSON.stringify({
        storage: { type: "filesystem", config: { path: "C:\\KopiaRepo", secretAccessKey: SECRET_KEY } },
      }),
    };
    const snap = parseWinBackups(status);
    const res = analyzeBackups(snap, DEFAULTS, NOW);
    expect(summary(res)).toEqual([
      "UNREAD windows-backup low",
      "BACKUP-UNKNOWN borg low",
      "BACKUP-FAILED file-history high",
      "BACKUP-STALE file-history medium",
      "BACKUP-SAME-DISK file-history medium",
      "BACKUP-UNKNOWN kopia low",
      "BACKUP-SAME-DISK kopia medium",
      "BACKUP-FAILED rclone:User-RcloneOffsite high",
      "BACKUP-UNKNOWN rclone low",
      "BACKUP-UNKNOWN windows-backup low",
    ]);
    noMarkers(res);

    expect(check(tempDir(), DEFAULTS, { PATH: tempDir(), SystemRoot: tempDir() }, "win32")).toMatchObject({
      skip: expect.stringContaining("PowerShell not found"),
    });
    expect(check(tempDir(), DEFAULTS, {}, "freebsd")).toMatchObject({
      skip: expect.stringContaining("neither Linux"),
    });
  });
});

describe("K018 through niwa CLI", () => {
  test("catalog lists K018 as machine scope and validates config params", () => {
    const catalog = loadCatalog();
    expect(findKata(catalog, "K018")?.scopes).toEqual(["machine"]);
    expect(() => parseConfig({ kata: { K018: { maxAgeDays: -1 } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K018: { backedUpElsewhere: "   " } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K018: { unknown: true } } }, catalog)).toThrow(ConfigError);
    expect(parseConfig({ kata: { K018: { maxAgeDays: 3, highAgeDays: 14, backedUpElsewhere: "pve PBS" } } }, catalog).kata.K018?.params).toEqual({
      maxAgeDays: 3,
      highAgeDays: 14,
      backedUpElsewhere: "pve PBS",
    });
    expect(cli(["list"]).out).toContain("K018");
  });

  test("niwa check K018 --json with backedUpElsewhere reports ok", () => {
    const home = tempDir();
    const cfg = join(home, "niwa.json");
    writeFileSync(cfg, JSON.stringify({ kata: { K018: { backedUpElsewhere: "Proxmox Backup Server" } } }));
    const res = cli(["check", "K018", "--config", cfg, "--json"], home, {}, home);
    const parsed = JSON.parse(res.out) as { kata: string; status: string; findings: { rule: string }[] }[];
    const r = parsed.find((x) => x.kata === "K018")!;
    expect(r).toBeDefined();
    expect(r.findings.some((f) => f.rule === "NO-BACKUP")).toBe(false);
  });
});

test("K018 counts unavailable event, task and optional backup sources", () => {
  expect(WIN_SCRIPT).toMatch(/Get-ScheduledTaskInfo.*catch \{ miss 'task-info' \}/);
  expect(WIN_SCRIPT).toContain("catch { miss 'file-history-events' }");
  expect(WIN_SCRIPT).toContain("catch { miss 'kopia' }");
  expect(WIN_SCRIPT).toMatch(/miss 'restic-cache'[\s\S]+catch \{ miss 'restic-cache' \}/);
});

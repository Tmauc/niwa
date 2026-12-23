// Tests for machine-scope apply: K002 (real chmod on temporary HOME only, TOCTOU, rollback,
// owner/hardlink/symlink/FIFO/umask/EROFS/ignores) and K005 (display-only commands, no --write,
// rollback, SSH_CONNECTION lockout warnings, hostile input sanitization).
import { describe, expect, test } from "bun:test";
import { chmodSync, fchmodSync, linkSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { BY_HAND as K002_BY_HAND, plan as planK002 } from "../kata/K002-credentials-hygiene/apply";
import { DEFAULTS as K002_DEFAULTS, check as checkK002 } from "../kata/K002-credentials-hygiene/check";
import { commandsFor, formatGuides } from "../kata/K005-os-baseline/apply";
import { windowsFindings } from "../kata/K005-os-baseline/check";
import { findKata, loadCatalog } from "../src/catalog";
import { chmodVerified, inspectMode } from "../src/edit";
import { type CheckResult, type Finding, runCheck } from "../src/run";
import { unexpected } from "../src/apply";
import { PRIVATE_KEY, WINDOWS, cli, git, repo, tempDir, tree } from "./helpers";

const KEY = PRIVATE_KEY;
const KEY_BODY = KEY.split("\n")[1]!;
const NETRC_SECRET = "machine example.org login u password SENTINEL_NETRC_PASS_8822\n";
const AWS_SECRET = "[default]\naws_secret_access_key = SENTINEL_AWS_KEY_7733\n";
const mode = (path: string) => statSync(path).mode & 0o7777;
const K002 = findKata(loadCatalog(), "K002")!;
const applyK002 = (home: string, args: string[] = [], conf: object = {}, cwd = tempDir()) => {
  const cfg = join(tree(tempDir(), { "c.json": JSON.stringify(conf) }), "c.json");
  return cli(["apply", "K002", "--config", cfg, ...args], cwd, {}, home);
};
const k002Result = (home: string, params = K002_DEFAULTS): CheckResult => {
  const out = checkK002(home, "machine", params);
  return {
    kata: "K002",
    target: home,
    identity: "machine:test",
    status: Array.isArray(out) && out.length > 0 ? "findings" : "ok",
    findings: Array.isArray(out) ? out.map((f) => ({ ...f, key: "" })) : [],
  };
};

// Windows has no POSIX modes: apply K002 says so and writes nothing.
describe.skipIf(WINDOWS)("K002 apply (temporary HOME only, real chmod)", () => {
  const makeHome = (modes: Record<string, number>) => {
    const home = tree(tempDir(), {
      ".ssh/id_ed25519": KEY,
      ".ssh/id_ed25519.pub": "ssh-ed25519 AAAA\n",
      ".ssh/config": "Host example\n",
      ".netrc": NETRC_SECRET,
      ".aws/credentials": AWS_SECRET,
      ".config/gcloud/application_default_credentials.json": '{"type":"authorized_user"}\n',
    });
    for (const [rel, m] of Object.entries(modes)) chmodSync(join(home, rel), m);
    return home;
  };

  test("dry-run shows path: 0644 -> 0600, writes nothing, never leaks contents; --write tightens and is idempotent", () => {
    const home = makeHome({
      ".ssh": 0o755,
      ".ssh/id_ed25519": 0o644,
      ".ssh/id_ed25519.pub": 0o644,
      ".ssh/config": 0o644,
      ".netrc": 0o644,
      ".aws/credentials": 0o660,
      ".config/gcloud/application_default_credentials.json": 0o666,
    });
    const dry = applyK002(home);
    expect(dry.code).toBe(0);
    expect(dry.out).toContain(".ssh: 0755 -> 0700");
    expect(dry.out).toContain(".ssh/id_ed25519: 0644 -> 0600");
    expect(dry.out).toContain(".netrc: 0644 -> 0600");
    expect(dry.out).toContain(".aws/credentials: 0660 -> 0600");
    expect(dry.out).toContain(".config/gcloud/application_default_credentials.json: 0666 -> 0600");
    expect(dry.out).toContain("Nothing written. Run again with --write");
    for (const secret of [KEY_BODY, "SENTINEL_NETRC_PASS_8822", "SENTINEL_AWS_KEY_7733"]) {
      expect(dry.out).not.toContain(secret);
      expect(dry.err).not.toContain(secret);
    }
    expect(mode(join(home, ".ssh"))).toBe(0o755);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o644);
    expect(mode(join(home, ".netrc"))).toBe(0o644);

    // Explicit --dry-run behaves identically
    expect(applyK002(home, ["--dry-run"]).out).toBe(dry.out);

    const written = applyK002(home, ["--write"]);
    expect(written).toMatchObject({ code: 0, err: "" });
    expect(mode(join(home, ".ssh"))).toBe(0o700);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o600);
    expect(mode(join(home, ".ssh/id_ed25519.pub"))).toBe(0o644);
    expect(mode(join(home, ".ssh/config"))).toBe(0o644);
    expect(mode(join(home, ".netrc"))).toBe(0o600);
    expect(mode(join(home, ".aws/credentials"))).toBe(0o600);
    expect(mode(join(home, ".config/gcloud/application_default_credentials.json"))).toBe(0o600);
    for (const secret of [KEY_BODY, "SENTINEL_NETRC_PASS_8822", "SENTINEL_AWS_KEY_7733"]) {
      expect(written.out).not.toContain(secret);
      expect(written.err).not.toContain(secret);
    }

    // Idempotence: second run does nothing
    const again = applyK002(home, ["--write"]);
    expect(again).toMatchObject({ code: 0, err: "", out: expect.stringContaining("Nothing to write.") });
    expect(mode(join(home, ".ssh"))).toBe(0o700);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o600);
  });

  test("only removes permission bits, never adds one (0444 -> 0400, 0755 file -> 0600, forged bit-add refused)", async () => {
    const home = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o444, ".netrc": 0o755, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const dry = applyK002(home);
    expect(dry.out).toContain(".ssh/id_ed25519: 0444 -> 0400");
    expect(dry.out).toContain(".netrc: 0755 -> 0600");
    expect(applyK002(home, ["--write"]).code).toBe(0);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o400);
    expect(mode(join(home, ".netrc"))).toBe(0o600);

    // Forged ModeChange trying to add 0o066 bits is refused
    const forged = inspectMode(home, ".netrc", false);
    const problems = await chmodVerified(home, [{ ...forged, to: 0o666 }], async () => []);
    expect(problems.join("\n")).toContain("refusing to add permission bits");
    expect(mode(join(home, ".netrc"))).toBe(0o600);
  });

  test("repo findings stay by hand with their reason while machine permissions are fixed", () => {
    const home = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const dir = repo({ ".env": "API=1\n", ".npmrc": "//registry.npmjs.org/:_authToken=npm_abcdefghijkl\n" }, "https://me:s3cr3tpass@github.com/acme/app.git");
    git(dir, "config", "user.email", "wrong@example.org");
    const conf = { kata: { K002: { identities: [{ path: dir, email: "right@example.org" }] } } };
    tree(home, { ".ssh/id_ed25519": PRIVATE_KEY, ".ssh/config": "Host lab\n  User root\n" });
    chmodSync(join(home, ".ssh"), 0o700);
    chmodSync(join(home, ".ssh/id_ed25519"), 0o600);
    const out = applyK002(home, ["--repo", dir, "--write"], conf);
    expect(out.code).toBe(0);
    expect(mode(join(home, ".netrc"))).toBe(0o600);
    for (const rule of Object.keys(K002_BY_HAND)) expect(out.out).toContain(rule);
    expect(out.out).toContain("by hand:");
    expect(out.out).not.toContain("s3cr3tpass");
    expect(out.out).not.toContain("abcdefghijkl");
    // Repo files untouched
    expect(readFileSync(join(dir, ".env"), "utf8")).toBe("API=1\n");
  });

  test("symlinks are refused before planning and when swapped between plan and write", async () => {
    const outside = tree(tempDir(), { "victim": "secret", "victim-dir/id_ed25519": KEY });
    chmodSync(join(outside, "victim"), 0o644);
    chmodSync(join(outside, "victim-dir"), 0o755);

    // 1. Pre-existing symlink file & symlink dir
    const home1 = tempDir();
    symlinkSync(join(outside, "victim"), join(home1, ".netrc"));
    symlinkSync(join(outside, "victim-dir"), join(home1, ".ssh"));
    const out1 = applyK002(home1, ["--write"]);
    expect(out1.code).toBe(0);
    expect(out1.out).toContain("symbolic link");
    expect(mode(join(outside, "victim"))).toBe(0o644);
    expect(mode(join(outside, "victim-dir"))).toBe(0o755);

    // 2. Linked HOME root itself
    const realHome = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const homeAlias = join(tempDir(), "alias");
    symlinkSync(realHome, homeAlias);
    const outAlias = applyK002(homeAlias, ["--write"]);
    expect(outAlias.out).toContain("symbolic link to home folder");
    expect(mode(join(realHome, ".netrc"))).toBe(0o644);

    // 3. Symlink swapped between plan and write (file + earlier file rolled back)
    const home2 = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o644, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const planned2 = planK002(home2, K002_DEFAULTS, k002Result(home2), []);
    expect(planned2.changes.map((c) => c.path)).toEqual([".netrc", ".ssh/id_ed25519"]);
    unlinkSync(join(home2, ".ssh/id_ed25519"));
    symlinkSync(join(outside, "victim"), join(home2, ".ssh/id_ed25519"));
    const problems2 = await chmodVerified(home2, planned2.changes, async () => []);
    expect(problems2.join("\n")).toContain("symbolic link");
    expect(mode(join(outside, "victim"))).toBe(0o644);
    expect(mode(join(home2, ".netrc"))).toBe(0o644);

    // 4. Intermediate directory (.config) swapped to symlink between plan and write
    const home3 = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o600, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o644 });
    const planned3 = planK002(home3, K002_DEFAULTS, k002Result(home3), []);
    const outsideConfig = tree(tempDir(), { "gcloud/application_default_credentials.json": "{}" });
    chmodSync(join(outsideConfig, "gcloud/application_default_credentials.json"), 0o644);
    rmSync(join(home3, ".config"), { recursive: true, force: true });
    symlinkSync(outsideConfig, join(home3, ".config"));
    const problems3 = await chmodVerified(home3, planned3.changes, async () => []);
    expect(problems3.join("\n")).toContain("symbolic link");
    expect(mode(join(outsideConfig, "gcloud/application_default_credentials.json"))).toBe(0o644);

    // 5. .ssh directory swapped to symlink to outside dir between plan and write
    const home4 = makeHome({ ".ssh": 0o755, ".ssh/id_ed25519": 0o600, ".netrc": 0o600, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const planned4 = planK002(home4, K002_DEFAULTS, k002Result(home4), []);
    rmSync(join(home4, ".ssh"), { recursive: true, force: true });
    symlinkSync(join(outside, "victim-dir"), join(home4, ".ssh"));
    const problems4 = await chmodVerified(home4, planned4.changes, async () => []);
    expect(problems4.join("\n")).toContain("symbolic link");
    expect(mode(join(outside, "victim-dir"))).toBe(0o755);

    // 6. Regular file replaced with another inode (same mode) between plan and write
    const home5 = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const planned5 = planK002(home5, K002_DEFAULTS, k002Result(home5), []);
    const swapped = join(home5, ".netrc.new");
    writeFileSync(swapped, "different inode\n");
    chmodSync(swapped, 0o644);
    expect(statSync(swapped).ino).not.toBe(planned5.changes[0]!.identity.ino);
    renameSync(swapped, join(home5, ".netrc"));
    const problems5 = await chmodVerified(home5, planned5.changes, async () => []);
    expect(problems5.join("\n")).toContain("changed meanwhile");
    expect(mode(join(home5, ".netrc"))).toBe(0o644);
  });

  test("hard links, special bits, owner-unreadable, other owner (simulated uid), FIFO, and paths outside home are refused", async () => {
    const home = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o644, ".config/gcloud/application_default_credentials.json": 0o244 });
    Bun.spawnSync(["chmod", "4644", join(home, ".aws/credentials")]); // chmodSync of Bun 1.3 drops the special bits
    const otherName = join(tempDir(), "hardlink-netrc");
    linkSync(join(home, ".netrc"), otherName);

    const planned = planK002(home, K002_DEFAULTS, k002Result(home), []);
    const reasons = planned.byHand.map((b) => `${b.finding.path}: ${b.why}`).join("\n");
    expect(reasons).toContain(".netrc: file not changed: hard link (2 names)");
    expect(reasons).toContain(".aws/credentials: file not changed: special permission bits");
    expect(reasons).toContain(".config/gcloud/application_default_credentials.json: file not changed: ");
    expect(planned.changes).toEqual([]);
    expect(mode(otherName)).toBe(0o644);
    expect(mode(join(home, ".aws/credentials"))).toBe(0o4644);
    expect(mode(join(home, ".config/gcloud/application_default_credentials.json"))).toBe(0o244);

    // Hard link added between plan and write
    const homeRace = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const racePlan = planK002(homeRace, K002_DEFAULTS, k002Result(homeRace), []);
    const raceLink = join(tempDir(), "netrc-link");
    linkSync(join(homeRace, ".netrc"), raceLink);
    const raceProblems = await chmodVerified(homeRace, racePlan.changes, async () => []);
    expect(raceProblems.join("\n")).toContain("hard link");
    expect(mode(raceLink)).toBe(0o644);

    // Other owner (honest simulation: clean home owned by current uid, checked against uid + 1 on both branches)
    const homeOwner = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const ownerChanges = planK002(homeOwner, K002_DEFAULTS, k002Result(homeOwner), []).changes;
    const fakeUid = (process.getuid?.() ?? 0) + 1;
    for (const platform of [process.platform, "darwin"] as const) {
      const ownerPlan = planK002(homeOwner, K002_DEFAULTS, k002Result(homeOwner), [], { uid: fakeUid, platform });
      expect(ownerPlan.changes).toEqual([]);
      expect(ownerPlan.byHand[0]?.why).toContain("home folder owned by another user");
      const ownerProblems = await chmodVerified(homeOwner, ownerChanges, async () => [], { uid: fakeUid, platform });
      expect(ownerProblems.join("\n")).toContain("home folder owned by another user");
    }

    // Path traversal / outside home / unknown path in spoofed findings
    const hostileResult: CheckResult = {
      kata: "K002",
      target: homeRace,
      identity: "machine:test",
      status: "findings",
      findings: [
        { rule: "CRED-PERMS", path: "../outside", message: "x", key: "" },
        { rule: "CRED-PERMS", path: "/etc/passwd", message: "x", key: "" },
        { rule: "SSH-PERMS", path: ".ssh/../.netrc", message: "x", key: "" },
        { rule: "CRED-PERMS", path: "not-in-list", message: "x", key: "" },
        { rule: "SSH-PERMS", path: ".ssh/nested/key", message: "x", key: "" },
      ],
    };
    const hostilePlan = planK002(homeRace, K002_DEFAULTS, hostileResult, []);
    expect(hostilePlan.changes).toEqual([]);
    expect(hostilePlan.byHand.every((b) => b.why.includes("outside K002 permission scope or invalid"))).toBe(true);

    // FIFO (named pipe) does not hang and is refused
    const fifoHome = tempDir();
    mkdirSync(fifoHome, { recursive: true });
    const fifo = join(fifoHome, ".netrc");
    const mk = Bun.spawnSync(["mkfifo", fifo]);
    if (mk.exitCode === 0) {
      chmodSync(fifo, 0o644);
      expect(() => inspectMode(fifoHome, ".netrc", false)).toThrow("not a regular file");
    }
  });

  test("restore on failed verification, concurrent replacement, symlink swap during verify, and simulated EROFS", async () => {
    const home = makeHome({ ".ssh": 0o755, ".ssh/id_ed25519": 0o444, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const before = k002Result(home);
    const { changes, fixed } = planK002(home, K002_DEFAULTS, before, []);
    expect(changes.map((c) => c.path)).toEqual([".ssh", ".netrc", ".ssh/id_ed25519"]);

    // 1. Finding stays / new finding appears -> all restored
    const problems1 = await chmodVerified(home, changes, async () => {
      // Simulate a new loose file appearing during check
      writeFileSync(join(home, ".pypirc"), "[pypi]\n");
      chmodSync(join(home, ".pypirc"), 0o644);
      const after = await runCheck(K002, home, K002_DEFAULTS as unknown as Record<string, unknown>, { scope: "machine" });
      return unexpected(before.findings, fixed, after);
    });
    expect(problems1.join("\n")).toContain("new finding: CRED-PERMS .pypirc");
    expect(mode(join(home, ".ssh"))).toBe(0o755);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o444);
    expect(mode(join(home, ".netrc"))).toBe(0o644);
    unlinkSync(join(home, ".pypirc"));

    // 2. Concurrent replacement during verify -> replacement left alone, others restored
    const replacement = join(tempDir(), "new-netrc");
    writeFileSync(replacement, "replaced");
    chmodSync(replacement, 0o644);
    const problems2 = await chmodVerified(home, changes, async () => {
      renameSync(replacement, join(home, ".netrc"));
      return ["forced failure"];
    });
    expect(problems2.join("\n")).toContain(".netrc not restored: changed meanwhile");
    expect(readFileSync(join(home, ".netrc"), "utf8")).toBe("replaced");
    expect(mode(join(home, ".netrc"))).toBe(0o644);
    expect(mode(join(home, ".ssh"))).toBe(0o755);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o444);

    // 3. Symlink swapped during verify -> victim untouched
    const outside = join(tempDir(), "victim-verify");
    writeFileSync(outside, "victim");
    chmodSync(outside, 0o644);
    const home3 = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o644, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const plan3 = planK002(home3, K002_DEFAULTS, k002Result(home3), []);
    const problems3 = await chmodVerified(home3, plan3.changes, async () => {
      unlinkSync(join(home3, ".netrc"));
      symlinkSync(outside, join(home3, ".netrc"));
      return ["boom"];
    });
    expect(problems3.join("\n")).toContain(".netrc not restored: changed meanwhile");
    expect(lstatSync(join(home3, ".netrc")).isSymbolicLink()).toBe(true);
    expect(mode(outside)).toBe(0o644);
    expect(mode(join(home3, ".ssh/id_ed25519"))).toBe(0o644);

    // 4. A file system that applies another mode than the one asked: put back too, not only reported
    const partial = await chmodVerified(home3, [inspectMode(home3, ".ssh/id_ed25519", false)], async () => [], {
      fchmod: (fd, m) => fchmodSync(fd, m === 0o600 ? 0o640 : m),
    });
    expect(partial).toEqual([".ssh/id_ed25519: mode did not change as expected"]);
    expect(mode(join(home3, ".ssh/id_ed25519"))).toBe(0o644);

    // 5. A folder's link count moves with what is created in it (any entry on APFS): not a replacement
    chmodSync(join(home3, ".ssh"), 0o755);
    const loose = inspectMode(home3, ".ssh", true);
    expect(await chmodVerified(home3, [loose], async () => (mkdirSync(join(home3, ".ssh/sockets")), []))).toEqual([]);
    expect(mode(join(home3, ".ssh"))).toBe(0o700);

    // 6. Simulated EROFS on second fchmod -> first file restored
    const home4 = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o644, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    const plan4 = planK002(home4, K002_DEFAULTS, k002Result(home4), []);
    let calls = 0;
    const problems4 = await chmodVerified(home4, plan4.changes, async () => [], {
      fchmod: (fd, m) => {
        if (++calls === 2) throw Object.assign(new Error("EROFS: read-only file system"), { code: "EROFS" });
        fchmodSync(fd, m);
      },
    });
    expect(problems4.join("\n")).toContain("EROFS");
    expect(mode(join(home4, ".netrc"))).toBe(0o644);
    expect(mode(join(home4, ".ssh/id_ed25519"))).toBe(0o644);
  });

  test("SIGINT and SIGTERM during verify restore modes", () => {
    for (const signal of ["SIGINT", "SIGTERM"]) {
      const home = makeHome({ ".ssh": 0o755, ".ssh/id_ed25519": 0o644, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
      const code = `
        import { chmodVerified, inspectMode } from ${JSON.stringify(join(import.meta.dir, "../src/edit.ts"))};
        const changes = [
          inspectMode(${JSON.stringify(home)}, ".ssh", true),
          inspectMode(${JSON.stringify(home)}, ".netrc", false),
        ];
        const problems = await chmodVerified(${JSON.stringify(home)}, changes, async () => {
          process.kill(process.pid, "${signal}");
          await Bun.sleep(75);
          return [];
        });
        console.log(problems.join("\\n"));
      `;
      const proc = Bun.spawnSync([process.execPath, "--no-env-file", "-e", code]);
      expect(proc.stdout.toString()).toContain(signal);
      expect(mode(join(home, ".ssh"))).toBe(0o755);
      expect(mode(join(home, ".netrc"))).toBe(0o644);
    }
  });

  test("umask independence (0000, 0022, 0077)", () => {
    for (const mask of [0o000, 0o022, 0o077]) {
      const home = makeHome({ ".ssh": 0o755, ".ssh/id_ed25519": 0o444, ".netrc": 0o666, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
      const code = `
        import { chmodVerified, inspectMode } from ${JSON.stringify(join(import.meta.dir, "../src/edit.ts"))};
        process.umask(${mask});
        const changes = [
          inspectMode(${JSON.stringify(home)}, ".ssh", true),
          inspectMode(${JSON.stringify(home)}, ".ssh/id_ed25519", false),
          inspectMode(${JSON.stringify(home)}, ".netrc", false),
        ];
        const problems = await chmodVerified(${JSON.stringify(home)}, changes, async () => []);
        if (problems.length) throw new Error(problems.join(", "));
      `;
      const proc = Bun.spawnSync([process.execPath, "--no-env-file", "-e", code]);
      expect(proc.exitCode).toBe(0);
      expect(mode(join(home, ".ssh"))).toBe(0o700);
      expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o400);
      expect(mode(join(home, ".netrc"))).toBe(0o600);
    }
  });

  test("ignores are respected, expired ignores are not", () => {
    const home = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o644, ".netrc": 0o644, ".aws/credentials": 0o644, ".config/gcloud/application_default_credentials.json": 0o600 });
    const conf = {
      ignore: [
        { kata: "K002", rule: "CRED-PERMS", path: ".netrc", reason: "shared on purpose" },
        { kata: "K002", rule: "CRED-PERMS", path: ".aws/credentials", reason: "old exception", until: "2020-01-01" },
      ],
    };
    const out = applyK002(home, ["--write"], conf);
    expect(out.code).toBe(0);
    expect(out.out).toContain("Ignored by the config, left as is");
    expect(out.out).toContain("CRED-PERMS .netrc");
    expect(mode(join(home, ".netrc"))).toBe(0o644);
    expect(mode(join(home, ".ssh/id_ed25519"))).toBe(0o600);
    expect(mode(join(home, ".aws/credentials"))).toBe(0o600);
  });

  test("Windows refusal and macOS fallback branch (simulated platform option)", async () => {
    const home = makeHome({ ".ssh": 0o700, ".ssh/id_ed25519": 0o600, ".netrc": 0o644, ".aws/credentials": 0o600, ".config/gcloud/application_default_credentials.json": 0o600 });
    expect(() => inspectMode(home, ".netrc", false, { platform: "win32" })).toThrow("Windows");
    expect((await chmodVerified(home, [], async () => [], { platform: "win32" }))[0]).toContain("Windows");

    // Exercise macOS non-/proc/self/fd branch on Linux
    const macChange = inspectMode(home, ".netrc", false, { platform: "darwin" });
    expect(macChange.from).toBe(0o644);
    expect(macChange.to).toBe(0o600);
    expect(await chmodVerified(home, [macChange], async () => [], { platform: "darwin" })).toEqual([]);
    expect(mode(join(home, ".netrc"))).toBe(0o600);

    // Symlink still refused on macOS branch
    const victim = join(tempDir(), "v");
    writeFileSync(victim, "x");
    chmodSync(victim, 0o644);
    unlinkSync(join(home, ".netrc"));
    symlinkSync(victim, join(home, ".netrc"));
    expect(() => inspectMode(home, ".netrc", false, { platform: "darwin" })).toThrow("symbolic link");
    expect(mode(victim)).toBe(0o644);
  });
});

describe("K005 apply (display only, no --write)", () => {
  const f = (rule: string, message: string, id?: string, path?: string): Finding => ({ rule, severity: "high", message, ...(id ? { id } : {}), ...(path ? { path } : {}) });

  test("Linux commands, rollback instructions, and SSH_CONNECTION lockout warnings", () => {
    const findings: Finding[] = [
      f("DISK-ENCRYPTION", "root filesystem (/) is not on an encrypted volume"),
      f("MAC", "SELinux is in permissive mode"),
      f("MAC", "neither AppArmor nor SELinux is enforcing"),
      f("FIREWALL", "UFW is installed but disabled (/etc/ufw/ufw.conf: ENABLED=no)"),
      f("FIREWALL", "no active firewall detected"),
      f("SSH-PASSWORD", "SSH server allows password authentication"),
      f("SSH-PASSWORD", "KbdInteractiveAuthentication yes", "KbdInteractiveAuthentication"),
      f("SSH-PASSWORD", "PermitEmptyPasswords yes", "PermitEmptyPasswords"),
      f("SSH-ROOT", "PermitRootLogin yes"),
      f("PRIVILEGED-GROUP", "docker", "docker"),
      f("SUDO-NOPASSWD", "nopasswd", "me", "/etc/sudoers.d/dev"),
      f("OPEN-PORT", "node listens", "node:3000"),
      f("UNREAD", "sudoers unreadable", "sudoers"),
    ];
    const local = commandsFor(findings, "linux", {});
    expect(local.every((g) => g.commands.length > 0 && g.rollback.length > 0)).toBe(true);
    const localText = formatGuides(local);
    // One chain: the firewall never goes up when the SSH rule failed (the OpenSSH profile exists only with Debian's package).
    expect(localText).toContain("    sudo ufw allow 22/tcp && sudo ufw enable && sudo systemctl enable --now ufw");
    expect(localText).not.toContain("sudo ufw allow OpenSSH");
    // firewall-cmd exits "FirewallD is not running" here, by definition of the finding.
    expect(localText).toContain("sudo firewall-offline-cmd --add-service=ssh && sudo systemctl enable --now firewalld");
    // sshd keeps the first value read, in lexical order: a 99- file loses to 50-cloud-init.conf.
    expect(localText).toContain("/etc/ssh/sshd_config.d/00-niwa.conf");
    expect(localText).not.toContain("99-hardening");
    expect(localText).toContain("sudo sshd -T | grep -i kbdinteractiveauthentication");
    // apparmor.service has ConditionSecurity=apparmor: it does nothing until the kernel enables AppArmor.
    expect(localText).toContain("apparmor=1 security=apparmor");
    expect(localText).toContain("sudo rm /etc/default/grub.d/apparmor.cfg && sudo update-grub");
    // setenforce fails when SELinux is disabled; permissive first, then a reboot that relabels.
    expect(localText).toMatch(/SELINUX=permissive.*reboot/);
    // Neither the finding nor our own commands lose a word to the secret mask.
    expect(localText).not.toContain("***");
    expect(localText).toContain("sudo ufw disable");
    expect(localText).toContain("sudo sshd -t && sudo systemctl reload ssh");
    expect(localText).toContain("sudo usermod -aG docker");
    expect(localText).toContain("sudo visudo -f /etc/sudoers.d/dev");
    expect(localText).not.toContain("SSH session detected via SSH_CONNECTION");

    const remote = formatGuides(commandsFor(findings, "linux", { SSH_CONNECTION: "192.168.1.10 50000 192.168.1.20 22" }));
    expect(remote).toContain("LOCKOUT RISK (SSH session detected via SSH_CONNECTION)");
    // The port of this very session, never a guess; a hostile value falls back to 22.
    expect(formatGuides(commandsFor(findings, "linux", { SSH_CONNECTION: "10.0.0.1 50000 10.0.0.2 2222" }))).toContain("sudo ufw allow 2222/tcp && sudo ufw enable");
    expect(formatGuides(commandsFor(findings, "linux", { SSH_CONNECTION: "a b c 22;id" }))).toContain("sudo ufw allow 22/tcp && sudo ufw enable");
  });

  test("macOS and Windows commands with rollback", () => {
    const mac = commandsFor(
      [f("FILEVAULT", "off"), f("SIP", "off"), f("GATEKEEPER", "off"), f("FIREWALL", "off"), f("OPEN-PORT", "node", "node:3000")],
      "darwin",
      { SSH_CONNECTION: "1.2.3.4 1 5.6.7.8 22" },
    );
    expect(mac.every((g) => g.commands.length > 0 && g.rollback.length > 0)).toBe(true);
    const macText = formatGuides(mac);
    expect(macText).toContain("sudo fdesetup enable");
    expect(macText).toContain("sudo fdesetup disable");
    expect(macText).toContain("csrutil enable");
    expect(macText).toContain("sudo spctl --global-enable");
    expect(macText).toContain("socketfilterfw --setglobalstate on");
    expect(macText).toMatch(/--global-disable.*Anywhere/); // since macOS 15 the command only reveals the setting
    expect(macText).toContain("SSH session detected via SSH_CONNECTION");

    const win = commandsFor(
      [f("BITLOCKER", "off"), f("DEFENDER", "off"), f("FIREWALL", "off", "Public"), f("OPEN-PORT", "node", "node:3000")],
      "win32",
      {},
    );
    expect(win.every((g) => g.commands.length > 0 && g.rollback.length > 0)).toBe(true);
    const winText = formatGuides(win);
    expect(winText).toContain("Enable-BitLocker");
    expect(winText).toContain("Disable-BitLocker");
    // The TPM unlocks the system drive at boot; the recovery password alone would be asked at every start.
    expect(winText).toMatch(/Enable-BitLocker .*-TpmProtector$/m);
    expect(winText).toContain("Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector");
    const real = (bitlocker: number | null) => formatGuides(commandsFor(windowsFindings({ bitlocker, defender: null, firewall: null, listeners: null }), "win32", {}));
    expect(real(5)).toContain("Resume-BitLocker -MountPoint $env:SystemDrive");
    expect(real(5)).not.toContain("Enable-BitLocker");
    expect(real(null)).not.toContain("Enable-BitLocker"); // unknown: look first
    expect(real(null)).toContain("Get-BitLockerVolume");
    expect(real(2)).not.toContain("***");
    expect(winText).toContain("Set-MpPreference -DisableRealtimeMonitoring $false");
    expect(winText).toContain("Set-NetFirewallProfile -Profile Public -Enabled True");
  });

  test("hostile values in findings are never interpolated into commands or terminal escapes", () => {
    const hostile = commandsFor(
      [
        f("PRIVILEGED-GROUP", "evil", "docker; rm -rf /"),
        f("SUDO-NOPASSWD", "evil", "me", "/etc/sudoers; id"),
        f("OPEN-PORT", "evil \x1b[31m\u202e", "app:80;id"),
      ],
      "linux",
      {},
    );
    const out = formatGuides(hostile);
    // The head line names the finding, path included (data); nothing of it reaches a line to paste.
    const pasted = hostile.flatMap((g) => [...g.commands, ...g.rollback]).join("\n");
    expect(pasted).not.toContain("rm -rf");
    expect(pasted).not.toContain("/etc/sudoers; id");
    expect(pasted).not.toContain("80;id");
    expect(out).not.toMatch(/[\x1b\u202e]/);

    const hostileWin = formatGuides(commandsFor([f("FIREWALL", "evil", "Public; whoami")], "win32", {}));
    expect(hostileWin).not.toContain("whoami");
    expect(hostileWin).not.toContain("<"); // a reserved operator in PowerShell: the line would not even parse
    expect(hostileWin).toContain("Get-NetFirewallProfile");
  });

  test("CLI: K005 refuses --write (exit 2), direct apply.ts refuses --write, niwa list wording matches", () => {
    const cfg = join(tree(tempDir(), { "c.json": "{}" }), "c.json");
    const refused = cli(["apply", "K005", "--write", "--config", cfg]);
    expect(refused.code).toBe(2);
    expect(refused.err).toContain("--write is not accepted");

    const direct = Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "../kata/K005-os-baseline/apply.ts"), tempDir(), "--write"]);
    expect(direct.exitCode).toBe(2);

    const shown = cli(["apply", "K005", "--config", cfg]);
    expect([0, 3]).toContain(shown.code);
    // A container has nothing K005 can check: it says so instead.
    if (shown.code === 0) expect(shown.out).toMatch(/display only|K005: skipped — no Linux security tools/);

    const list = cli(["list"]);
    expect(list.out).toMatch(/^K001 .*\(niwa apply: mechanical fixes, the rest by hand\)$/m);
    expect(list.out).toMatch(/^K002 .*\(niwa apply: mechanical fixes, the rest by hand\)$/m);
    expect(list.out).toMatch(/^K005 .*\(niwa apply: prints commands to run by hand, no --write\)$/m);
    expect(list.out).toMatch(/^K004 .*\(fixes by hand: see its KATA\.md\)$/m);
  }, 60_000); // the real check: PowerShell is slow to start on Windows
});

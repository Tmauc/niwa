import { describe, expect, test } from "bun:test";
import { mkdtempSync, chmodSync, linkSync, mkdirSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding } from "../src/run";
import { DEFAULTS, type Options, type Params, cacheSpecs, check, checkDisks, parseDockerDf, parseHumanBytes, parseWorktrees, tempPrefix, validateParams, worktreeCommand } from "../kata/K015-clutter/check";
import { GiB, MiB, formatBytes, measurePath, parseDf, parseWinDrives } from "../kata/K015-clutter/measure";
import { findKata, loadCatalog } from "../src/catalog";
import { ConfigError, parseConfig } from "../src/config";
import { cli, git, gitEnv, repo, tempDir, tree } from "./helpers";

const WINDOWS = process.platform === "win32";
const DAY = 86_400_000;
const NOW = Date.now();
const OLD_DAYS = 45;

const writeSized = (file: string, bytes: number, ageDays = 0) => {
  mkdirSync(join(file, ".."), { recursive: true });
  writeFileSync(file, Buffer.alloc(bytes, 0x61));
  if (ageDays > 0) {
    const t = new Date(NOW - ageDays * DAY);
    utimesSync(file, t, t);
  }
};

const ageDir = (dir: string, ageDays: number) => {
  const t = new Date(NOW - ageDays * DAY);
  utimesSync(dir, t, t);
};

const baseParams = (overrides: Partial<Params> = {}): Params => ({
  ...DEFAULTS,
  minCacheMb: 1,
  minRepoMb: 1,
  minTempMb: 1,
  staleDays: 30,
  tempDays: 7,
  roots: [],
  exclude: [],
  ...overrides,
});

const emptyEnv = (home: string, extra: Record<string, string | undefined> = {}) => ({
  HOME: home,
  // Windows names it Path: an empty PATH beside it would hide git from every test.
  ...(Object.keys(extra).some((k) => k.toUpperCase() === "PATH") ? {} : { PATH: "" }),
  TMPDIR: join(home, "tmp"),
  XDG_CACHE_HOME: join(home, ".cache"),
  XDG_DATA_HOME: join(home, ".local", "share"),
  ...extra,
});

describe("K015 helpers & parsers", () => {
  test("formatBytes formats exact and truncated sizes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2 KB");
    expect(formatBytes(5 * MiB)).toBe("5.0 MB");
    expect(formatBytes(42 * MiB)).toBe("42 MB");
    expect(formatBytes(2.5 * GiB)).toBe("2.5 GB");
    expect(formatBytes(12 * GiB, true)).toBe("at least 12 GB");
  });

  test("parseDf handles normal lines, wrapped filesystem names and spaces in mount points", () => {
    const out = [
      "Filesystem 1024-blocks Used Available Capacity Mounted on",
      "/dev/nvme0n1p2 487586368 450000000 37586368 92% /",
      "/dev/mapper/very-long-volume-group-name",
      "  104857600 99000000 5857600 96% /home/my user",
    ].join("\n");
    const parsed = parseDf(out);
    expect(parsed).toHaveLength(2);
    expect(parsed[0]).toMatchObject({ filesystem: "/dev/nvme0n1p2", mount: "/", usedPct: 92 });
    expect(parsed[1]).toMatchObject({ filesystem: "/dev/mapper/very-long-volume-group-name", mount: "/home/my user", usedPct: 96 });
  });

  test("parseWinDrives handles single object and array from PowerShell", () => {
    expect(parseWinDrives({ Name: "C", Root: "C:\\", Used: 92, Free: 8 })).toMatchObject([{ mount: "C:\\", usedPct: 92 }]);
    const many = parseWinDrives([
      { Name: "C", Root: "C:\\", Used: 50, Free: 50 },
      { Name: "D", Root: "D:\\", Used: 97, Free: 3 },
    ]);
    expect(many.map((d) => [d.mount, d.usedPct])).toEqual([["C:\\", 50], ["D:\\", 97]]);
  });

  test("parseHumanBytes and parseDockerDf parse docker system df JSON lines", () => {
    expect(parseHumanBytes("4.2GB (65%)")).toBe(4_200_000_000);
    expect(parseHumanBytes("512MB")).toBe(512_000_000);
    expect(parseHumanBytes("1.5GiB")).toBe(Math.round(1.5 * GiB));
    const stdout = [
      JSON.stringify({ Type: "Images", Size: "10GB", Reclaimable: "6GB (60%)" }),
      JSON.stringify({ Type: "Build Cache", Size: "2GB", Reclaimable: "1.5GB" }),
      JSON.stringify({ Type: "Volumes", Size: "1GB", Reclaimable: "0B" }),
    ].join("\n");
    const df = parseDockerDf(stdout);
    expect(df?.reclaimableBytes).toBe(7_500_000_000);
    expect(df?.totalBytes).toBe(13_000_000_000);
    expect(df?.parts).toHaveLength(2);
  });

  test("parseWorktrees parses main, normal, locked and prunable entries", () => {
    const out = [
      "worktree /repo",
      "HEAD aaaa",
      "branch refs/heads/main",
      "",
      "worktree /repo-wt1",
      "HEAD bbbb",
      "branch refs/heads/feat",
      "locked on removable drive",
      "",
      "worktree /repo-wt2",
      "HEAD cccc",
      "detached",
      "prunable gitdir file points to non-existent location",
    ].join("\n");
    expect(parseWorktrees(out)).toEqual([
      { path: "/repo", head: "aaaa", branch: "refs/heads/main" },
      { path: "/repo-wt1", head: "bbbb", branch: "refs/heads/feat", locked: true },
      { path: "/repo-wt2", head: "cccc", detached: true, prunable: "gitdir file points to non-existent location" },
    ]);
  });

  test("tempPrefix produces stable prefixes stripped of random/numeric suffixes", () => {
    expect(tempPrefix("niwa-test-aBc123")).toBe("niwa-test");
    expect(tempPrefix("playwright_chromiumdev_profile-XYZ123")).toBe("playwright-chromiumdev-profile");
    expect(tempPrefix("bun-node-48123")).toBe("bun-node");
    expect(tempPrefix("vscode-typescript1000")).toBe("vscode-typescript");
    expect(tempPrefix("tmp.a1b2c3d4e5")).toBe("tmp");
    expect(tempPrefix("pip-unpack-7fk3m2a1")).toBe("pip-unpack");
    expect(tempPrefix("123456")).toBe("other");
  });

  test("parameter validation rejects invalid bounds via validateParams and parseConfig", () => {
    expect(() => validateParams(baseParams({ diskMediumPct: 98, diskHighPct: 95 }))).toThrow("diskMediumPct");
    expect(() => validateParams(baseParams({ diskHighPct: 101 }))).toThrow("diskHighPct");
    const catalog = loadCatalog();
    expect(() => parseConfig({ kata: { K015: { staleDays: -1 } } }, catalog)).toThrow(ConfigError);
    expect(() => parseConfig({ kata: { K015: { unknownParam: 1 } } }, catalog)).toThrow(ConfigError);
  });
});

describe("K015 measurePath", () => {
  test("counts hard links once, ignores symlinks, and reports truncation on entry budget", () => {
    const dir = tempDir();
    const outside = tempDir();
    writeSized(join(outside, "huge.bin"), 4 * MiB);
    writeSized(join(dir, "a.bin"), 1 * MiB);
    linkSync(join(dir, "a.bin"), join(dir, "a-hardlink.bin"));
    if (!WINDOWS) symlinkSync(join(outside, "huge.bin"), join(dir, "link-to-huge.bin"));

    const m = measurePath(dir, { deadline: Date.now() + 5_000, maxEntries: 100 });
    expect(m).toBeDefined();
    expect(m!.truncated).toBe(false);
    // Hard link counted once; symlink ignored. Allocated blocks on POSIX are ~1 MiB (never 2 MiB or 5 MiB).
    expect(m!.bytes).toBeGreaterThanOrEqual(1 * MiB);
    expect(m!.bytes).toBeLessThan(1.5 * MiB);

    // Entry budget hit
    writeSized(join(dir, "b.bin"), 1 * MiB);
    writeSized(join(dir, "c.bin"), 1 * MiB);
    const bounded = measurePath(dir, { deadline: Date.now() + 5_000, maxEntries: 2 });
    expect(bounded!.truncated).toBe(true);
    expect(formatBytes(bounded!.bytes, bounded!.truncated)).toStartWith("at least ");

    // Already-expired time budget
    const timedOut = measurePath(dir, { deadline: Date.now() - 1, maxEntries: 100 });
    expect(timedOut!.truncated).toBe(true);
  });

  test("records unreadable directories without throwing", () => {
    if (WINDOWS || process.getuid?.() === 0) return;
    const dir = tempDir();
    const locked = join(dir, "locked");
    mkdirSync(locked);
    chmodSync(locked, 0o000);
    try {
      const m = measurePath(dir, { deadline: Date.now() + 5_000, maxEntries: 100 });
      expect(m!.unreadable).toEqual([locked]);
    } finally {
      chmodSync(locked, 0o755);
    }
  });
});

describe("K015 disks", () => {
  test("reports medium above diskMediumPct, high above diskHighPct, stable ID without pct/size", () => {
    const f1 = checkDisks(
      [
        { filesystem: "/dev/a", mount: "/", usedPct: 90, usedBytes: 90, availBytes: 10, totalBytes: 100 },
        { filesystem: "/dev/b", mount: "/home", usedPct: 91, usedBytes: 91, availBytes: 9, totalBytes: 100 },
        { filesystem: "/dev/c", mount: "/data", usedPct: 96, usedBytes: 96, availBytes: 4, totalBytes: 100 },
      ],
      DEFAULTS,
    );
    expect(f1.map((f) => [f.rule, f.severity, f.id])).toEqual([
      ["DISK", "medium", "/home"],
      ["DISK", "high", "/data"],
    ]);
    // Usage changing from 91% to 93% keeps the exact same id.
    const f2 = checkDisks([{ filesystem: "/dev/b", mount: "/home", usedPct: 93, usedBytes: 93, availBytes: 7, totalBytes: 100 }], DEFAULTS);
    expect(f2[0]?.id).toBe(f1[0]?.id);
  });
});

describe("K015 caches across Linux, macOS and Windows", () => {
  test("cacheSpecs resolves expected default paths for all three systems", () => {
    const linux = Object.fromEntries(cacheSpecs("/home/u", {}, "linux").map((s) => [s.id, s.paths]));
    expect(linux.pnpm).toContain("/home/u/.local/share/pnpm/store");
    expect(linux.npm).toContain("/home/u/.npm");
    expect(linux.yarn).toContain("/home/u/.cache/yarn");
    expect(linux.bun).toContain("/home/u/.bun/install/cache");
    expect(linux.uv).toContain("/home/u/.cache/uv");
    expect(linux.pip).toContain("/home/u/.cache/pip");
    expect(linux["cargo-registry"]).toEqual(["/home/u/.cargo/registry/cache", "/home/u/.cargo/registry/src"]);
    expect(linux["go-build"]).toContain("/home/u/.cache/go-build");
    expect(linux["go-mod"]).toContain("/home/u/go/pkg/mod");
    expect(linux.homebrew).toContain("/home/u/.cache/Homebrew");
    expect(linux.playwright).toContain("/home/u/.cache/ms-playwright");

    const mac = Object.fromEntries(cacheSpecs("/Users/u", {}, "darwin").map((s) => [s.id, s.paths]));
    expect(mac.pnpm).toContain("/Users/u/Library/pnpm/store");
    expect(mac.yarn).toContain("/Users/u/Library/Caches/Yarn");
    expect(mac.pip).toContain("/Users/u/Library/Caches/pip");
    expect(mac["go-build"]).toContain("/Users/u/Library/Caches/go-build");
    expect(mac.homebrew).toContain("/Users/u/Library/Caches/Homebrew");
    expect(mac.playwright).toContain("/Users/u/Library/Caches/ms-playwright");

    const win = Object.fromEntries(cacheSpecs("C:\\Users\\u", { LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" }, "win32").map((s) => [s.id, s.paths]));
    expect(win.pnpm).toContain("C:\\Users\\u\\AppData\\Local\\pnpm\\store");
    expect(win.npm).toContain("C:\\Users\\u\\AppData\\Local\\npm-cache");
    expect(win.uv).toContain("C:\\Users\\u\\AppData\\Local\\uv\\cache");
    expect(win.pip).toContain("C:\\Users\\u\\AppData\\Local\\pip\\Cache");
    expect(win.playwright).toContain("C:\\Users\\u\\AppData\\Local\\ms-playwright");
    expect(win.homebrew).toBeUndefined();

    // PLAYWRIGHT_BROWSERS_PATH=0 skips playwright browsers cache.
    const pwLocal = cacheSpecs("/home/u", { PLAYWRIGHT_BROWSERS_PATH: "0" }, "linux").find((s) => s.id === "playwright");
    expect(pwLocal).toBeUndefined();
  });

  test("reports caches with official commands, never suggests rm -rf, stable IDs across size changes", () => {
    const home = tempDir();
    writeSized(join(home, ".local/share/pnpm/store/v10/file.bin"), 2 * MiB);
    writeSized(join(home, ".npm/_cacache/index.bin"), 2 * MiB);
    writeSized(join(home, ".cache/yarn/v6/a.tgz"), 2 * MiB);
    writeSized(join(home, ".yarn/berry/cache/b.zip"), 2 * MiB);
    writeSized(join(home, ".bun/install/cache/c.bin"), 2 * MiB);
    writeSized(join(home, ".cache/uv/archive.bin"), 2 * MiB);
    writeSized(join(home, ".cache/pip/http.bin"), 2 * MiB);
    writeSized(join(home, ".cargo/registry/cache/crate.crate"), 1 * MiB);
    writeSized(join(home, ".cargo/registry/src/lib.rs"), 1 * MiB);
    writeSized(join(home, ".cache/go-build/00/obj"), 2 * MiB);
    writeSized(join(home, "go/pkg/mod/mod.zip"), 2 * MiB);
    writeSized(join(home, ".cache/Homebrew/pkg.tar.gz"), 2 * MiB);
    writeSized(join(home, ".cache/ms-playwright/chromium/chrome"), 2 * MiB);
    // Docker rootless readable dir on Linux
    writeSized(join(home, ".local/share/docker/data.bin"), 2 * MiB);

    const found = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const ids = found.filter((f) => f.rule === "CACHE").map((f) => f.id).sort();
    expect(ids).toEqual([
      "bun",
      "cargo-registry",
      "docker",
      "go-build",
      "go-mod",
      "homebrew",
      "npm",
      "pip",
      "playwright",
      "pnpm",
      "uv",
      "yarn",
      "yarn-berry",
    ]);
    for (const f of found) {
      expect(f.severity).toBe("low");
      expect(f.message).not.toContain("rm -rf");
    }
    const byId = new Map(found.map((f) => [f.id, f.message]));
    expect(byId.get("pnpm")).toContain("pnpm store prune");
    expect(byId.get("npm")).toContain("npm cache clean --force");
    expect(byId.get("yarn")).toContain("yarn cache clean");
    expect(byId.get("yarn-berry")).toContain("yarn cache clean --all");
    expect(byId.get("bun")).toContain("bun pm cache rm");
    expect(byId.get("uv")).toContain("uv cache prune");
    expect(byId.get("pip")).toContain("pip cache purge");
    expect(byId.get("go-build")).toContain("go clean -cache");
    expect(byId.get("go-mod")).toContain("go clean -modcache");
    expect(byId.get("homebrew")).toContain("brew cleanup");
    expect(byId.get("playwright")).toContain("npx playwright uninstall --all");
    expect(byId.get("docker")).toContain("docker system df");

    // Growing a cache keeps the same ID.
    writeSized(join(home, ".bun/install/cache/d.bin"), 3 * MiB);
    const again = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    expect(again.find((f) => f.id === "bun")?.id).toBe("bun");
  });

  test("mise and asdf report older version directories only, ignoring symlinks and single versions", () => {
    const home = tempDir();
    writeSized(join(home, ".local/share/mise/installs/node/18.20.4/bin/node"), 2 * MiB);
    writeSized(join(home, ".local/share/mise/installs/node/22.14.0/bin/node"), 2 * MiB);
    writeSized(join(home, ".local/share/mise/installs/go/1.23.0/bin/go"), 2 * MiB); // single version -> ignored
    if (!WINDOWS) symlinkSync("22.14.0", join(home, ".local/share/mise/installs/node/latest"));

    writeSized(join(home, ".asdf/installs/python/3.10.0/bin/python"), 2 * MiB);
    writeSized(join(home, ".asdf/installs/python/3.12.0/bin/python"), 2 * MiB);

    const found = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const byId = new Map(found.map((f) => [f.id, f.message]));
    expect(byId.get("mise")).toContain("1 older version folder(s)");
    expect(byId.get("mise")).toContain("mise prune --dry-run");
    expect(byId.get("mise")).not.toContain("go (");
    expect(byId.get("asdf")).toContain("asdf uninstall <tool> <version>");
  });

  test("macOS Docker.raw image is detected without running a daemon", () => {
    const home = tempDir();
    writeSized(join(home, "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"), 2 * MiB);
    const found = check(home, baseParams(), emptyEnv(home), { platform: "darwin", root: tempDir(), disks: [], now: NOW });
    const docker = found.find((f) => f.id === "docker");
    expect(docker).toBeDefined();
    expect(docker!.message).toContain("Docker.raw");
    expect(docker!.message).toContain("docker system prune");
  });

  test("Docker CLI is queried when a socket exists, and refusal falls back cleanly", () => {
    if (WINDOWS) return;
    const home = tempDir();
    const bin = join(home, "bin");
    const sockDir = join(home, "run");
    mkdirSync(bin, { recursive: true });
    mkdirSync(sockDir, { recursive: true });
    const sock = join(sockDir, "docker.sock");
    writeFileSync(sock, ""); // stands in for an existing socket path

    // 1. CLI reports reclaimable space
    writeFileSync(
      join(bin, "docker"),
      `#!/bin/sh\necho '{"Type":"Images","Size":"1GB","Reclaimable":"512MB (50%)"}'\n`,
    );
    chmodSync(join(bin, "docker"), 0o755);
    const ok = check(home, baseParams(), emptyEnv(home, { PATH: bin, DOCKER_HOST: `unix://${sock}` }), {
      platform: "linux",
      root: tempDir(),
      disks: [],
      now: NOW,
    });
    const docker = ok.find((f) => f.id === "docker");
    expect(docker).toBeDefined();
    expect(docker!.message).toContain("Docker reclaimable data");
    expect(docker!.message).toContain("docker system prune");

    // 2. CLI refuses (permission denied / daemon stopped) -> no crash, no error
    writeFileSync(join(bin, "docker"), "#!/bin/sh\nexit 1\n");
    chmodSync(join(bin, "docker"), 0o755);
    const refused = check(home, baseParams(), emptyEnv(home, { PATH: bin, DOCKER_HOST: `unix://${sock}` }), {
      platform: "linux",
      root: tempDir(),
      disks: [],
      now: NOW,
    });
    expect(refused.filter((f) => f.id === "docker")).toEqual([]);
  });
});

describe("K015 repo artifacts", () => {
  test("groups stale build/dependency folders per repository, respects exclude, and ignores fresh ones", () => {
    const home = tempDir();
    const rootsDir = join(home, "repos");
    const r1 = repo({ "package.json": "{}" }, "https://github.com/acme/old-app.git", join(rootsDir, "old-app"));
    const r2 = repo({ "package.json": "{}" }, "https://github.com/acme/active-app.git", join(rootsDir, "active-app"));
    const r3 = repo({ "package.json": "{}" }, "https://github.com/acme/excluded-app.git", join(rootsDir, "excluded-app"));

    writeSized(join(r1, "node_modules/pkg/index.js"), 1 * MiB, OLD_DAYS);
    ageDir(join(r1, "node_modules/pkg"), OLD_DAYS);
    ageDir(join(r1, "node_modules"), OLD_DAYS);
    writeSized(join(r1, "target/debug/app"), 1 * MiB, OLD_DAYS);
    ageDir(join(r1, "target/debug"), OLD_DAYS);
    ageDir(join(r1, "target"), OLD_DAYS);

    writeSized(join(r2, "node_modules/pkg/index.js"), 2 * MiB, 1); // fresh
    writeSized(join(r3, "node_modules/pkg/index.js"), 2 * MiB, OLD_DAYS);
    ageDir(join(r3, "node_modules/pkg"), OLD_DAYS);
    ageDir(join(r3, "node_modules"), OLD_DAYS);

    const found = check(home, baseParams({ roots: [rootsDir], exclude: [r3] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const artifacts = found.filter((f) => f.rule === "REPO-ARTIFACTS");
    expect(artifacts).toHaveLength(1);
    expect(artifacts[0]!.id).toBe("github.com/acme/old-app");
    expect(artifacts[0]!.message).toContain("2 folder(s)");
    expect(artifacts[0]!.message).toContain("cargo clean");
  });
});

describe("K015 git worktrees", () => {
  test("reports missing and clean merged worktrees, NEVER dirty, unpushed or locked worktrees", () => {
    // A finding leaves out the commands that do not fit: the temporary folder of macOS has a very long path.
    const home = process.platform === "darwin" ? mkdtempSync("/private/tmp/niwa-test-") : tempDir();
    const rootsDir = join(home, "repos");
    const bare = tempDir();
    git(bare, "init", "-q", "--bare");
    const main = repo({ "a.txt": "hello\n" }, bare, join(rootsDir, "app"));
    git(main, "push", "-q", "-u", "origin", "main");

    // 1. Merged & pushed worktree (clean) -> SHOULD report
    const wtMerged = join(rootsDir, "app-merged");
    git(main, "worktree", "add", "-q", "-b", "merged", wtMerged, "main");
    tree(wtMerged, { "m.txt": "m" });
    git(wtMerged, "add", "m.txt");
    git(wtMerged, "commit", "-q", "-m", "m");
    git(main, "merge", "-q", "--ff-only", "merged");
    git(main, "push", "-q", "origin", "main");

    // 2. Dirty worktree -> MUST NOT report
    const wtDirty = join(rootsDir, "app-dirty");
    git(main, "worktree", "add", "-q", "-b", "dirty", wtDirty, "main");
    tree(wtDirty, { "uncommitted.txt": "wip" });

    // 3. Unpushed worktree -> MUST NOT report
    const wtUnpushed = join(rootsDir, "app-unpushed");
    git(main, "worktree", "add", "-q", "-b", "unpushed", wtUnpushed, "main");
    tree(wtUnpushed, { "local.txt": "local" });
    git(wtUnpushed, "add", "local.txt");
    git(wtUnpushed, "commit", "-q", "-m", "local");

    // 4. Locked worktree -> MUST NOT report
    const wtLocked = join(rootsDir, "app-locked");
    git(main, "worktree", "add", "-q", "-b", "locked", wtLocked, "main");
    git(main, "worktree", "lock", wtLocked);

    // 5. Missing/prunable worktree -> SHOULD report
    const wtGone = join(rootsDir, "app-gone");
    git(main, "worktree", "add", "-q", "-b", "gone", wtGone, "main");
    rmSync(wtGone, { recursive: true, force: true });

    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const wts = found.filter((f) => f.rule === "WORKTREE");
    expect(wts).toHaveLength(1);
    const msg = wts[0]!.message;
    expect(msg).toContain("app-merged");
    expect(msg).toContain("worktree remove");
    expect(msg).toContain("app-gone");
    expect(msg).toContain("worktree prune");
    expect(msg).not.toContain("app-dirty");
    expect(msg).not.toContain("app-unpushed");
    expect(msg).not.toContain("app-locked");
  });

  test.each(["staged", "deleted"])("leaves a merged worktree with a %s file alone", (change) => {
    const home = tempDir(), rootsDir = join(home, "repos");
    const main = repo({ "a.txt": "hello\n" }, undefined, join(rootsDir, "app"));
    const wt = join(rootsDir, "app-wip");
    git(main, "worktree", "add", "-q", "-b", "wip", wt, "main");
    if (change === "staged") {
      tree(wt, { "a.txt": "new contents" });
      git(wt, "add", "a.txt");
    } else rmSync(join(wt, "a.txt"));
    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    expect(found.filter((f) => f.rule === "WORKTREE")).toEqual([]);
  });

  test("a worktree with an ignored local file is not disposable", () => {
    const home = tempDir(), rootsDir = join(home, "repos");
    const main = repo({ ".gitignore": "drafts/\n" }, undefined, join(rootsDir, "app"));
    const wt = join(rootsDir, "app-drafts");
    git(main, "worktree", "add", "-q", "-b", "drafts", wt, "main");
    tree(wt, { "drafts/notes.txt": "unfinished" });
    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    expect(found.filter((f) => f.rule === "WORKTREE")).toEqual([]);
  });

  test("a detached worktree that is gone is only pruned when its commit is kept elsewhere", () => {
    const home = tempDir(), rootsDir = join(home, "repos");
    const main = repo({ "a.txt": "hello\n" }, undefined, join(rootsDir, "app"));
    const kept = join(rootsDir, "app-kept"), alone = join(rootsDir, "app-alone");
    for (const wt of [kept, alone]) git(main, "worktree", "add", "-q", "--detach", wt, "main");
    tree(alone, { "w.txt": "unique" });
    git(alone, "add", "w.txt");
    git(alone, "commit", "-q", "-m", "only here");
    for (const wt of [kept, alone]) rmSync(wt, { recursive: true, force: true });
    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const [wt] = found.filter((f) => f.rule === "WORKTREE");
    expect(wt!.message).toContain("app-kept");
    expect(wt!.message).not.toContain("app-alone");
    // Pruning applies to every missing worktree, including the one with the unique commit.
    expect(wt!.message).toContain("worktree prune --dry-run --verbose`");
  });

  test.skipIf(WINDOWS)("a long worktree path never leaves a half-printed command in the finding", () => {
    const home = tempDir(), rootsDir = join(home, "repos");
    const main = repo({ "a.txt": "hello\n" }, undefined, join(rootsDir, "app"));
    const wt = join(rootsDir, "w".repeat(150));
    git(main, "worktree", "add", "-q", "-b", "wip", wt, "main");
    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const msg = found.find((f) => f.rule === "WORKTREE")!.message;
    expect(msg.split("`").length % 2).toBe(1);
    expect(msg).not.toContain("…");
  });

  test("does not offer a command when the report would collapse spaces in the path", () => {
    expect(worktreeCommand("/repo", "remove", "/my  project")).toContain("no command");
    expect(worktreeCommand("/my  project", "prune")).toContain("no command");
  });

  test("a path chosen by the repository never ends in a command to copy", () => {
    expect(worktreeCommand("/home/a/my app", "remove", "C:\\code\\wt-1")).toBe('`git -C "/home/a/my app" worktree remove "C:\\code\\wt-1"`');
    for (const path of ["/tmp/$(id)", "/tmp/`id`", '/tmp/a" ; id "', "/tmp/a\nid", "/tmp/%PATH%", "--force"]) {
      expect(worktreeCommand("/repo", "remove", path)).toContain("no command");
      expect(worktreeCommand(path, "prune")).toContain("no command");
    }
  });

  test("no-remote repo never reports unmerged worktree as useless", () => {
    const home = tempDir();
    const rootsDir = join(home, "repos");
    const main = repo({ "a.txt": "hello\n" }, undefined, join(rootsDir, "local"));
    const wt = join(rootsDir, "local-wip");
    git(main, "worktree", "add", "-q", "-b", "wip", wt, "main");
    tree(wt, { "w.txt": "unique" });
    git(wt, "add", "w.txt");
    git(wt, "commit", "-q", "-m", "unique");

    const found = check(home, baseParams({ roots: [rootsDir] }), emptyEnv(home, gitEnv), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    expect(found.filter((f) => f.rule === "WORKTREE")).toEqual([]);
  });
});

describe("K015 temp leftovers & unread", () => {
  test("groups old user-owned temp entries by prefix and skips recent or other-user entries", () => {
    const home = tempDir();
    const tmp = join(home, "tmp");
    mkdirSync(tmp, { recursive: true });
    writeSized(join(tmp, "niwa-test-abc123/big.bin"), 1 * MiB, 20);
    ageDir(join(tmp, "niwa-test-abc123"), 20);
    writeSized(join(tmp, "niwa-test-def456/big2.bin"), 1 * MiB, 15);
    ageDir(join(tmp, "niwa-test-def456"), 15);
    // Recent entry -> skipped
    writeSized(join(tmp, "fresh-tool-123/file.bin"), 2 * MiB, 1);
    ageDir(join(tmp, "fresh-tool-123"), 1);

    const found = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW });
    const temps = found.filter((f) => f.rule === "TEMP-LEFTOVERS");
    expect(temps).toHaveLength(1);
    expect(temps[0]!.id).toBe("niwa-test");
    expect(temps[0]!.message).toContain("2 item(s)");

    // Different UID -> all skipped
    const otherUid = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW, uid: 999999 });
    expect(otherUid.filter((f) => f.rule === "TEMP-LEFTOVERS")).toEqual([]);
  });

  test("many entries are reported whatever their names, even recent, empty, or out of the time budget", () => {
    const home = tempDir(), tmp = join(home, "tmp");
    for (let i = 10; i < 30; i++) mkdirSync(join(tmp, `suite-test-Ab${i}xY`), { recursive: true });
    for (let i = 0; i < 10; i++) mkdirSync(join(tmp, `tmpq${"ghijklmnop"[i]}rstuv`)); // Python's tempfile
    const run = (tempMany: number, extra: Partial<Options> = {}) =>
      check(home, baseParams({ tempMany }), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], budgetMs: 0, ...extra });
    const many = (found: Finding[]) => found.filter((f) => f.rule === "TEMP-MANY");
    const [f] = many(run(30));
    expect([f?.id, f?.severity]).toEqual(["many", "medium"]);
    expect(f?.message).toStartWith("30 items of yours in ");
    expect(f?.message).toContain('mostly "suite-test" (20)');
    expect(many(run(31))).toEqual([]);
    expect(many(run(0))).toEqual([]);
    if (!WINDOWS) expect(many(run(30, { uid: 999999 }))).toEqual([]);
    // Old leftovers not looked at for lack of time are said, never taken for none.
    expect(run(0).find((x) => x.rule === "UNREAD")?.message).toContain("time limit reached");
  });

  test("caches that take the whole budget leave the old temp items their share", () => {
    const home = tempDir();
    for (let i = 0; i < 40; i++) writeSized(join(home, `.cache/uv/f${i}`), 10, 1);
    writeSized(join(home, "tmp/old-prog-AbCdEf/big.bin"), 2 * MiB, 20);
    ageDir(join(home, "tmp/old-prog-AbCdEf"), 20);
    const found = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW, maxGlobalEntries: 20 });
    expect(found.filter((f) => f.rule === "TEMP-LEFTOVERS").map((f) => f.id)).toEqual(["old-prog"]);
    expect(found.filter((f) => f.message.includes("time limit"))).toEqual([]);
  });

  test("unreadable cache folder yields a single UNREAD finding", () => {
    if (WINDOWS || process.getuid?.() === 0) return;
    const home = tempDir();
    const locked = join(home, ".cache/uv");
    mkdirSync(locked, { recursive: true });
    chmodSync(locked, 0o000);
    try {
      const found = check(home, baseParams(), emptyEnv(home), { platform: "linux", root: tempDir(), disks: [], now: NOW });
      const unread = found.filter((f) => f.rule === "UNREAD");
      expect(unread).toHaveLength(1);
      expect(unread[0]!.message).toContain("uv");
    } finally {
      chmodSync(locked, 0o755);
    }
  });
});

describe("K015 through niwa CLI", () => {
  test("catalog lists K015 as machine scope with readsRoots", () => {
    const kata = findKata(loadCatalog(), "K015");
    expect(kata?.scopes).toEqual(["machine"]);
    expect(kata?.readsRoots).toBe(true);
    const listRes = cli(["list"]);
    expect(listRes.code).toBe(0);
    expect(listRes.out).toContain("K015");
  });

  test("niwa check K015 --json runs cleanly with fake HOME and df", () => {
    if (WINDOWS) return;
    const home = tempDir();
    const bin = join(home, "bin");
    const cfg = join(home, "config.json");
    mkdirSync(bin, { recursive: true });
    writeFileSync(
      join(bin, "df"),
      "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted on'\necho '/dev/fake 1000000 960000 40000 96% /'\n",
    );
    chmodSync(join(bin, "df"), 0o755);
    writeFileSync(cfg, JSON.stringify({ kata: { K015: { minCacheMb: 1, minTempMb: 1 } } }));
    writeSized(join(home, ".cache/uv/blob.bin"), 2 * MiB);

    const res = cli(["check", "K015", "--config", cfg, "--json"], home, {
      PATH: bin,
      XDG_CACHE_HOME: join(home, ".cache"),
      XDG_DATA_HOME: join(home, ".local/share"),
      TMPDIR: join(home, "tmp"),
    }, home);
    expect(res.code).toBe(1);
    const parsed = JSON.parse(res.out) as { kata: string; status: string; findings: { rule: string; severity: string; id?: string }[] }[];
    const r = parsed.find((x) => x.kata === "K015")!;
    expect(r.status).toBe("findings");
    expect(r.findings.some((f) => f.rule === "DISK" && f.severity === "high" && f.id === "/")).toBe(true);
    expect(r.findings.some((f) => f.rule === "CACHE" && f.severity === "low" && f.id === "uv")).toBe(true);
  });
});

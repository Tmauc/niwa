import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fingerprint } from "../src/run";
import { findKata, loadCatalog } from "../src/catalog";
import { WIN_SCRIPT, check, collectLinux } from "../kata/K016-running-processes/check";
import {
  MAX_FINDINGS,
  type ProcessInfo,
  analyzeProcesses,
  normalizePath,
  parseLinuxProcEntry,
  parseMacPs,
  parseProcStat,
  parseProcUid,
  parseWinProcesses,
  redactCommandLine,
} from "../kata/K016-running-processes/detect";
import { WINDOWS, cli, tempDir } from "./helpers";

const summary = (findings: ReturnType<typeof analyzeProcesses>) =>
  findings.map((f) => `${f.rule} ${f.severity} ${f.id}`);

describe("K016 parsers", () => {
  test("Linux /proc stat handles spaces and parentheses in comm", () => {
    const stat = "4242 (my (weird) proc) S 1 4242 4242 0 -1 4194304 100 0 0 0 10 20 0 0 20 0 1 0 12345 1000 50";
    expect(parseProcStat(stat)).toEqual({ ppid: 1, state: "S", flags: 4194304 });
    expect(parseProcStat("broken")).toBeUndefined();
    expect(parseProcUid("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n")).toBe(1000);
  });

  test("PID 2 and its children can be ordinary user processes in a PID namespace", () => {
    for (const pid of [2, 3]) {
      const proc = parseLinuxProcEntry({ pid, comm: "kswapd0", exe: "/opt/worker", stat: `${pid} (kswapd0) S ${pid - 1} 1 1 0 -1 4194304` })!;
      expect(summary(analyzeProcesses({ platform: "linux", processes: [proc], unreadTotal: 0 }))).toEqual(["MASQUERADE high masquerade:kswapd0:/opt"]);
    }
  });

  test("Linux /proc entry parses kernel threads, deleted binaries, and NUL cmdline", () => {
    const kthread = parseLinuxProcEntry({
      pid: 88,
      comm: "kworker/0:1-events\n",
      stat: "88 (kworker/0:1-eve) I 2 0 0 0 -1 69238880 0 0 0 0 0 5 0 0 0 -20 1 0 10 0 0",
      status: "Uid:\t0\t0\t0\t0\n",
      exeUnreadable: true,
    })!;
    expect(kthread.isKernelThread).toBe(true);

    const userProc = parseLinuxProcEntry({
      pid: 500,
      comm: "runner\n",
      stat: "500 (runner) S 1 500 500 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 10 0 0",
      status: "Uid:\t1000\t1000\t1000\t1000\n",
      exe: "/opt/custom/runner (deleted)",
      cmdlineRaw: "/opt/custom/runner\0--flag\0val\0",
    })!;
    expect(userProc.isKernelThread).toBe(false);
    expect(userProc.deleted).toBe(true);
    expect(userProc.exe).toBe("/opt/custom/runner");
    expect(userProc.argv0).toBe("/opt/custom/runner");
    expect(userProc.cmdline).toBe("/opt/custom/runner --flag val");
    expect(userProc.uid).toBe(1000);
  });

  test("macOS ps accounting-name fallback reports unavailable executable and arguments", () => {
    const parsed = parseMacPs("  77  1  0  Ss  (syslogd)", "  77  (syslogd)");
    expect(parsed.processes[0]).toMatchObject({ name: "syslogd", exeUnreadable: true, cmdlineUnreadable: true });
    expect(parseMacPs("  78  1  0  S  /usr/bin/test").processes[0]?.cmdlineUnreadable).toBe(true);
  });

  test("macOS ps parser keeps spaces in paths and counts malformed or unreadable entries", () => {
    const commOut = [
      "    1     0     0 Ss   /sbin/launchd",
      "  501     1   501 S    /Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "  600     1   501 Z    <defunct>",
      "  700     1     0 S    /usr/sbin/syslogd",
      "  malformed line",
    ].join("\n");
    const argsOut = [
      "    1 /sbin/launchd",
      "  501 /Applications/Google Chrome.app/Contents/MacOS/Google Chrome --type=renderer",
    ].join("\n");
    const parsed = parseMacPs(commOut, argsOut);
    expect(parsed.unread).toBe(1);
    expect(parsed.processes).toHaveLength(4);
    expect(parsed.processes[1]!.exe).toBe("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");
    expect(parsed.processes[1]!.name).toBe("Google Chrome");
    expect(parsed.processes[2]!.zombie).toBe(true);
    expect(parsed.processes[2]!.cmdlineUnreadable).toBe(false);
    expect(parsed.processes[3]!.cmdlineUnreadable).toBe(true);
  });

  test("Windows CIM parser handles array, single object, kernel skips, and unreadable elevated rows", () => {
    const single = parseWinProcesses({
      pid: 4200,
      ppid: 1000,
      name: "helper.exe",
      exe: "C:\\Users\\alice\\AppData\\Local\\Temp\\helper.exe",
      cmd: "\"C:\\Users\\alice\\AppData\\Local\\Temp\\helper.exe\" --run",
    });
    expect(single.processes).toHaveLength(1);
    expect(single.processes[0]!.argv0).toBe("C:\\Users\\alice\\AppData\\Local\\Temp\\helper.exe");

    const multi = parseWinProcesses([
      { pid: 0, ppid: 0, name: "System Idle Process", exe: "", cmd: "" },
      { pid: 4, ppid: 0, name: "System", exe: "", cmd: "" },
      { pid: 800, ppid: 4, name: "smss.exe", exe: "", cmd: "" },
      "bad-row",
    ]);
    expect(multi.unread).toBe(1);
    expect(multi.processes).toHaveLength(1);
    expect(multi.processes[0]!.exeUnreadable).toBe(true);
    expect(multi.processes[0]!.cmdlineUnreadable).toBe(true);
  });
});

describe("K016 miner detection & redaction", () => {
  test("renamed binary with stratum pool URL is critical; ID drops credentials and PID", () => {
    const fakeToken = ["ghp", "1234567890abcdef"].join("_");
    const p1: ProcessInfo = {
      pid: 1001,
      ppid: 1,
      name: "nginx",
      exe: "/usr/bin/nginx",
      cmdline: `nginx -o stratum+ssl://alice:p@ssword123@pool.example.invalid:443 -u wallet_super_secret -p rigpass --token=${fakeToken}`,
    };
    const p2: ProcessInfo = { ...p1, pid: 9999 };
    const f1 = analyzeProcesses({ platform: "linux", processes: [p1], unreadTotal: 0 });
    const f2 = analyzeProcesses({ platform: "linux", processes: [p2], unreadTotal: 0 });
    expect(summary(f1)).toEqual(["MINER critical pool:stratum+ssl://pool.example.invalid:443"]);
    expect(f1[0]!.id).toBe(f2[0]!.id);
    const out = JSON.stringify(f1);
    expect(out).not.toContain("p@ssword123");
    expect(out).not.toContain("wallet_super_secret");
    expect(out).not.toContain("rigpass");
    expect(out).not.toContain(fakeToken);
    expect(out).not.toMatch(/kill -9/i);
    expect(out).toMatch(/inspect/i);
  });

  test("a shell or a reader that quotes a pool is not a miner; the same name elsewhere, or the miner itself, is", () => {
    const pool = "stratum+tcp://pool.example.invalid:3333", rules = (exe: string, cmdline: string, platform: NodeJS.Platform = "linux") =>
      analyzeProcesses({ platform, processes: [{ pid: 10, ppid: 1, name: "x", exe, cmdline }], unreadTotal: 0 }).filter((f) => f.rule === "MINER").length;
    for (const exe of ["/usr/bin/bash", "/bin/zsh", "/usr/bin/grep"]) expect(rules(exe, `${exe} -c "echo ${pool}"`)).toBe(0);
    expect(rules("C:\\Windows\\System32\\cmd.exe", `cmd /c echo ${pool}`, "win32")).toBe(0);
    for (const exe of ["/home/a/bin/bash", "/tmp/grep", "/opt/homebrew/bin/rg", "/usr/bin/python3"]) expect(rules(exe, `${exe} -o ${pool}`)).toBe(1);
  });

  test("miner findings never repeat arbitrary argument values or pool credentials", () => {
    for (const pool of ["stratum://pool.test:3333/private-path?x=private-query", "private-user:private-pass@pool:3333"]) {
      const cmdline = `worker -o ${pool} --pass private-first private-second --note private-note`;
      const out = analyzeProcesses({ platform: "linux", processes: [{ pid: 7, ppid: 1, name: "worker", cmdline }], unreadTotal: 0 });
      expect(out[0]?.severity).toBe("critical");
      expect(JSON.stringify(out)).not.toContain("private-");
    }
  });

  test("a quoted prompt passed as one Linux agent argument is not a pool connection", () => {
    const proc = parseLinuxProcEntry({
      pid: 10, stat: "10 (codex) S 1 1 1 0 -1 4194304", exe: "/home/dev/.local/bin/codex",
      cmdlineRaw: "codex\0exec\0Explain worker -o stratum://pool.test:3333 --algo randomx\0",
    })!;
    expect(analyzeProcesses({ platform: "linux", home: "/home/dev", processes: [proc], unreadTotal: 0 })).toEqual([]);
  });

  test("long dotted arguments do not restart a pool search at every label", () => {
    const processes = Array.from({ length: 4 }, (_, pid) => ({ pid, ppid: 1, name: "dev", cmdline: "dev " + "a.".repeat(8000) }));
    const start = performance.now();
    expect(analyzeProcesses({ platform: "linux", processes, unreadTotal: 0 })).toEqual([]);
    expect(performance.now() - start).toBeLessThan(500);
  });

  test("a pool option must be a whole argument, not the end of another flag", () => {
    const processes = [{ pid: 7, ppid: 1, name: "worker", cmdline: "worker --output-o pool.test:8080 --data-a randomx" }];
    expect(analyzeProcesses({ platform: "linux", processes, unreadTotal: 0 })).toEqual([]);
  });

  test("a miner process title does not copy arguments into its name finding", () => {
    const proc = parseLinuxProcEntry({
      pid: 44, stat: "44 (worker) S 1 1 1 0 -1 4194304", exe: "/usr/bin/worker",
      cmdlineRaw: "xmrig-6 --user private-wallet --pass private-pass\0",
    })!;
    const out = analyzeProcesses({ platform: "linux", processes: [proc], unreadTotal: 0 });
    expect(summary(out)).toEqual(["MINER high name:xmrig-6"]);
    expect(JSON.stringify(out)).not.toContain("private-");
  });

  test("known pool domain with port triggers critical; algo, flags, and name alone trigger high", () => {
    const procs: ProcessInfo[] = [
      { pid: 1, ppid: 0, name: "worker", exe: "/usr/bin/worker", cmdline: "worker --url gulf.moneroocean.stream:10128" },
      { pid: 2, ppid: 0, name: "calc", exe: "/usr/bin/calc", cmdline: "calc --algo rx/0 --threads 4" },
      { pid: 3, ppid: 0, name: "svc", exe: "/usr/bin/svc", cmdline: "svc --donate-level 1 --huge-pages" },
      { pid: 4, ppid: 0, name: "xmrig", exe: "/usr/local/bin/xmrig", cmdline: "xmrig --config /etc/a.json" },
      { pid: 5, ppid: 0, name: "node", exe: "/usr/bin/node", cmdline: "node app.js --threads 4 --opencl" },
      { pid: 6, ppid: 0, name: "docs", exe: "/usr/bin/grep", cmdline: "grep supportxmr.com README.md" },
    ];
    const found = analyzeProcesses({ platform: "linux", processes: procs, unreadTotal: 0 });
    expect(summary(found)).toEqual([
      "MINER critical pool:gulf.moneroocean.stream:10128",
      "MINER high algo:rx/0",
      "MINER high flags:svc",
      "MINER high name:xmrig",
    ]);
  });

  test("redactCommandLine masks miner flags and standard secret shapes", () => {
    const fakeKey = ["sk", "abc12345"].join("-");
    const fakeJwt = ["eyJhbGciOiJIUzI1NiJ9", "e30", "sig"].join(".");
    const red = redactCommandLine(`runner -u 44WalletAddr -p "my secret" --pass=s3cr3t --api-key=${fakeKey} Authorization: Bearer ${fakeJwt}`);
    expect(red).not.toContain("44WalletAddr");
    expect(red).not.toContain("my secret");
    expect(red).not.toContain("s3cr3t");
    expect(red).not.toContain(fakeKey);
    expect(red).not.toContain("eyJhbGciOiJIUzI1NiJ9");
  });
});

describe("K016 deleted binaries & suspicious locations", () => {
  test("Linux excludes routine deleted updates and standard dev tool dirs, flags temp/hidden/memfd/world-writable", () => {
    const home = "/home/dev";
    const procs: ProcessInfo[] = [
      // Excluded: system / browser / runtime deleted binaries after update
      { pid: 1, ppid: 1, name: "chrome", exe: "/opt/google/chrome/chrome", deleted: true },
      { pid: 2, ppid: 1, name: "node", exe: "/usr/bin/node", deleted: true },
      { pid: 3, ppid: 1, name: "bun", exe: `${home}/.local/share/mise/installs/bun/1.5.0/bin/bun`, deleted: true },
      { pid: 40, ppid: 1, name: "codex", exe: `${home}/.npm-global/lib/node_modules/@openai/codex/bin/codex` },
      { pid: 4, ppid: 1, name: "orca", exe: `${home}/.orca-remote/orcad-0.1.0/bin/orca-terminal-host` },
      { pid: 5, ppid: 1, name: "t3", exe: `${home}/.t3/runtime/versions/0.1.17/t3` },
      // Excluded: AppImage FUSE mount
      { pid: 6, ppid: 1, name: "obsidian", exe: "/tmp/.mount_ObsidiAb1234/obsidian" },
      // Flagged
      { pid: 10, ppid: 1, name: "x", exe: "/tmp/abcd1234ef56/x", deleted: true },
      { pid: 11, ppid: 1, name: "mem", exe: "/memfd:payload123456 (deleted)", deleted: true },
      { pid: 12, ppid: 1, name: "custom", exe: "/opt/custom/custom", deleted: true },
      { pid: 13, ppid: 1, name: "main", exe: "/tmp/go-build987654321/b001/exe/main" },
      { pid: 14, ppid: 1, name: "app", exe: "/tmp/_MEIxyz789/app" },
      { pid: 15, ppid: 1, name: "sneak", exe: `${home}/.cache/sneak` },
      { pid: 16, ppid: 1, name: "dl", exe: `${home}/Downloads/installer` },
      { pid: 17, ppid: 1, name: "ww", exe: "/opt/app/ww", worldWritable: true },
      { pid: 18, ppid: 1, name: "dot", exe: `${home}/.local/bin/.hidden-bin` },
      { pid: 19, ppid: 1, name: "wwd", exe: "/opt/open/wwd", dirWorldWritable: true },
    ];
    const found = analyzeProcesses({ platform: "linux", home, processes: procs, unreadTotal: 0 });
    expect(summary(found)).toEqual([
      "DELETED-BINARY high deleted:/tmp/<tmp>/x",
      "DELETED-BINARY high deleted:memfd:payload<id>",
      `SUSPICIOUS-LOCATION high hidden:/home/<user-${fingerprint({ account: "dev" })}>/.local/bin/.hidden-bin`,
      "SUSPICIOUS-LOCATION high temp:/tmp/<tmp>/x",
      "SUSPICIOUS-LOCATION high ww:/opt/app/ww",
      "SUSPICIOUS-LOCATION high ww:/opt/open/wwd",
      "DELETED-BINARY medium deleted:/opt/custom/custom",
      `SUSPICIOUS-LOCATION medium download:/home/<user-${fingerprint({ account: "dev" })}>/Downloads/installer`,
      `SUSPICIOUS-LOCATION medium hidden:/home/<user-${fingerprint({ account: "dev" })}>/.cache/sneak`,
      "SUSPICIOUS-LOCATION low temp:/tmp/_MEI*/app",
      "SUSPICIOUS-LOCATION low temp:/tmp/go-build-*/b*/exe/main",
    ]);
  });

  test("Windows temp, public, and Downloads executables are flagged cleanly", () => {
    const procs: ProcessInfo[] = [
      { pid: 100, ppid: 4, name: "drop.exe", exe: "C:\\Users\\Public\\drop.exe" },
      { pid: 101, ppid: 4, name: "tmp.exe", exe: "C:\\Users\\alice\\AppData\\Local\\Temp\\12345678-1234-1234-1234-1234567890ab\\tmp.exe" },
      { pid: 102, ppid: 4, name: "setup.exe", exe: "C:\\Users\\alice\\Downloads\\setup.exe" },
    ];
    const found = analyzeProcesses({ platform: "win32", processes: procs, unreadTotal: 0 });
    expect(summary(found)).toEqual([
      `SUSPICIOUS-LOCATION high temp:C:\\Users\\<user-${fingerprint({ account: "alice" })}>\\AppData\\Local\\Temp\\<uuid>\\tmp.exe`,
      "SUSPICIOUS-LOCATION high temp:C:\\Users\\Public\\drop.exe",
      `SUSPICIOUS-LOCATION medium download:C:\\Users\\<user-${fingerprint({ account: "alice" })}>\\Downloads\\setup.exe`,
    ]);
  });

  test("masquerade IDs normalize a temporary directory immediately above the binary", () => {
    const ids = (dir: string) => analyzeProcesses({
      platform: "linux", unreadTotal: 0, processes: [{ pid: 9, ppid: 1, name: "sshd", exe: `/tmp/${dir}/sshd` }],
    }).map((f) => [f.id, f.path]);
    expect(ids("abcdef123456")).toEqual(ids("abcdef234567"));
  });

  test("process findings omit home account names on each platform", () => {
    for (const [platform, exe] of [
      ["linux", "/home/private-account/Downloads/worker"],
      ["darwin", "/Users/private-account/Downloads/worker"],
      ["win32", "C:\\Users\\private-account\\Downloads\\worker.exe"],
    ] as const) {
      const home = exe.split(/[/\\]Downloads/)[0];
      const out = analyzeProcesses({ platform, home, unreadTotal: 0, processes: [{ pid: 7, ppid: 1, name: "worker", exe }] });
      expect(out).toHaveLength(1);
      expect(JSON.stringify(out)).not.toContain("private-account");
    }
  });

  test("VS Code Insiders runtime folders are standard developer locations", () => {
    const home = "/home/dev";
    const processes = [".vscode-insiders", ".vscode-server-insiders"].map((folder, pid) => ({
      pid, ppid: 1, name: "node", exe: `${home}/${folder}/bin/node`, deleted: true,
    }));
    expect(analyzeProcesses({ platform: "linux", home, processes, unreadTotal: 0 })).toEqual([]);
  });

  test("normalizePath keeps IDs stable across random temp folders", () => {
    expect(normalizePath("/tmp/go-build111/b001/exe/srv", "linux")).toBe(normalizePath("/tmp/go-build222/b002/exe/srv", "linux"));
    expect(normalizePath("/tmp/_MEIaaaa/app", "linux")).toBe(normalizePath("/tmp/_MEIbbbb/app", "linux"));
    expect(normalizePath("/memfd:drop-abcdef", "linux")).toBe("memfd:drop-<id>");
    expect(normalizePath("/memfd:payload123456 (deleted)", "linux")).toBe("memfd:payload<id>");
  });
});

describe("K016 masquerading across Linux, macOS, and Windows", () => {
  test("process names inherited from Object do not crash the system path lookup", () => {
    for (const platform of ["linux", "darwin"]) {
      const processes = ["constructor", "__proto__", "toString"].map((name) => ({ pid: 9, ppid: 1, name, exe: `/opt/${name}` }));
      expect(analyzeProcesses({ platform, processes, unreadTotal: 0 })).toEqual([]);
    }
  });

  test("Linux flags bracketed user-space names, fake kworker, and fake sshd; skips real kernel threads", () => {
    const procs: ProcessInfo[] = [
      { pid: 20, ppid: 2, name: "kworker/0:1", isKernelThread: true },
      { pid: 21, ppid: 1, name: "runner", exe: "/var/local/runner", argv0: "[kworker/0:1]" },
      { pid: 22, ppid: 1, name: "kswapd0", exe: "/opt/evil/kswapd0" },
      { pid: 23, ppid: 1, name: "sshd", exe: "/opt/evil/sshd" },
      { pid: 24, ppid: 1, name: "sshd", exe: "/usr/sbin/sshd" },
      { pid: 25, ppid: 1, name: "dbus-daemon", exe: "/usr/bin/dbus-daemon" },
    ];
    expect(summary(analyzeProcesses({ platform: "linux", processes: procs, unreadTotal: 0 }))).toEqual([
      "MASQUERADE high masquerade:[kworker/0:1]:/var/local",
      "MASQUERADE high masquerade:kswapd0:/opt/evil",
      "MASQUERADE high masquerade:sshd:/opt/evil",
    ]);
  });

  test("macOS flags launchd outside /sbin/launchd and allows real /sbin/launchd", () => {
    const procs: ProcessInfo[] = [
      { pid: 1, ppid: 0, name: "launchd", exe: "/sbin/launchd" },
      { pid: 900, ppid: 1, name: "launchd", exe: "/Users/alice/bin/launchd" },
      { pid: 901, ppid: 1, name: "helper", exe: "/Users/alice/bin/helper", argv0: "[kworker/0:0]" },
    ];
    expect(summary(analyzeProcesses({ platform: "darwin", home: "/Users/alice", processes: procs, unreadTotal: 0 }))).toEqual([
      `MASQUERADE high masquerade:[kworker/0:0]:/Users/<user-${fingerprint({ account: "alice" })}>/bin`,
      `MASQUERADE high masquerade:launchd:/Users/<user-${fingerprint({ account: "alice" })}>/bin`,
    ]);
  });

  test("Windows flags svchost/explorer outside system directories and allows System32/Windows", () => {
    const procs: ProcessInfo[] = [
      { pid: 500, ppid: 400, name: "svchost.exe", exe: "C:\\Windows\\System32\\svchost.exe" },
      { pid: 501, ppid: 400, name: "explorer.exe", exe: "C:\\Windows\\explorer.exe" },
      { pid: 502, ppid: 400, name: "svchost.exe", exe: "C:\\Users\\alice\\AppData\\Local\\svchost.exe" },
      { pid: 503, ppid: 400, name: "explorer.exe", exe: "C:\\ProgramData\\explorer.exe" },
    ];
    expect(summary(analyzeProcesses({ platform: "win32", processes: procs, unreadTotal: 0 }))).toEqual([
      "MASQUERADE high masquerade:explorer:C:\\ProgramData",
      `MASQUERADE high masquerade:svchost:C:\\Users\\<user-${fingerprint({ account: "alice" })}>\\AppData\\Local`,
    ]);
  });
});

describe("K016 unread visibility, deduplication, bounds, and Linux /proc integration", () => {
  test("unreadable processes are counted with a stable id and never treated as clean", () => {
    const procs: ProcessInfo[] = [
      { pid: 10, ppid: 1, name: "gpg-agent", uid: 1000, exeUnreadable: true },
      { pid: 11, ppid: 1, name: "sshd", uid: 0, exeUnreadable: true, cmdlineUnreadable: true },
      { pid: 12, ppid: 2, name: "kworker/0:1", isKernelThread: true, exeUnreadable: true },
    ];
    const found = analyzeProcesses({ platform: "linux", currentUid: 1000, processes: procs, unreadTotal: 2 });
    expect(found).toHaveLength(1);
    expect(found[0]!.rule).toBe("UNREAD");
    expect(found[0]!.severity).toBe("low");
    expect(found[0]!.id).toBe("processes");
    expect(found[0]!.message).toContain("2 process(es) unreadable");
    expect(found[0]!.message).toContain("1 own-user executable path(s) unreadable");
    expect(found[0]!.message).toContain("1 other-user/system executable path(s) unreadable");
    expect(found[0]!.message).toContain("1 command line(s) unreadable");
  });

  test("duplicate findings are collapsed with count and output is capped at MAX_FINDINGS", () => {
    const procs: ProcessInfo[] = Array.from({ length: MAX_FINDINGS + 15 }, (_, i) => ({
      pid: 1000 + i,
      ppid: 1,
      name: `xmrig-${i}`,
      exe: `/usr/local/bin/xmrig-${i}`,
    }));
    // Replace first two with identical binary name to verify count collapsing
    procs[0] = { pid: 1, ppid: 1, name: "xmrig", exe: "/usr/local/bin/xmrig" };
    procs[1] = { pid: 2, ppid: 1, name: "xmrig", exe: "/usr/local/bin/xmrig" };
    const found = analyzeProcesses({ platform: "linux", processes: procs, unreadTotal: 0 });
    expect(found.filter((f) => f.rule === "MINER")).toHaveLength(MAX_FINDINGS);
    expect(found.find((f) => f.rule === "UNREAD")?.message).toContain("omitted");
    expect(found.some((f) => f.id === "name:xmrig" && f.message.includes("2 matching processes"))).toBe(true);
  });

  test.skipIf(WINDOWS)("Linux reports a truncated command without showing its private tail", () => {
    const root = tempDir();
    const dir = join(root, "20");
    mkdirSync(dir);
    writeFileSync(join(dir, "stat"), "20 (worker) S 1 1 1 0 -1 4194304");
    writeFileSync(join(dir, "cmdline"), "worker\0" + "x".repeat(16_384) + "\0private-tail\0");
    symlinkSync("/usr/bin/worker", join(dir, "exe"));
    const out = analyzeProcesses(collectLinux(root));
    expect(summary(out)).toEqual(["UNREAD low processes"]);
    expect(out[0]!.message).toContain("truncated");
    expect(JSON.stringify(out)).not.toContain("private-tail");
  });

  test.skipIf(WINDOWS)("collectLinux reads a fabricated /proc tree including world-writable exe and EACCES counts", () => {
    const procRoot = tempDir();
    const binDir = tempDir();
    const fakeBin = join(binDir, "badtool");
    writeFileSync(fakeBin, "x");
    chmodSync(fakeBin, 0o757);
    const pDir = join(procRoot, "123");
    mkdirSync(pDir, { recursive: true });
    writeFileSync(join(pDir, "stat"), "123 (badtool) S 1 123 123 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\n");
    writeFileSync(join(pDir, "comm"), "badtool\n");
    writeFileSync(join(pDir, "status"), "Uid:\t1000\t1000\t1000\t1000\n");
    writeFileSync(join(pDir, "cmdline"), `${fakeBin}\0--ok\0`);
    symlinkSync(fakeBin, join(pDir, "exe"));

    if (process.getuid?.() !== 0) {
      const hiddenDir = join(procRoot, "456");
      mkdirSync(hiddenDir, { recursive: true });
      writeFileSync(join(hiddenDir, "stat"), "456 (secret) S 1 456 456 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\n");
      chmodSync(join(hiddenDir, "stat"), 0o000);
    }

    const snap = collectLinux(procRoot, tempDir(), 1000);
    const found = analyzeProcesses(snap);
    const expectedBin = normalizePath(fakeBin, "linux");
    if (process.getuid?.() !== 0) {
      expect(summary(found)).toEqual([
        `SUSPICIOUS-LOCATION high ww:${expectedBin}`,
        "UNREAD low processes",
      ]);
      expect(found[1]!.message).toContain("1 process(es) unreadable");
    } else {
      expect(summary(found)).toEqual([`SUSPICIOUS-LOCATION high ww:${expectedBin}`]);
    }
  });

  test.skipIf(WINDOWS)("CIM failures never quote process arguments", () => {
    const dir = tempDir();
    const file = join(dir, "powershell");
    writeFileSync(file, "#!/bin/sh\necho 'private command line'\n");
    chmodSync(file, 0o755);
    expect(() => check(tempDir(), { PATH: dir }, "win32")).toThrow(/^Windows PowerShell: unreadable output \(JSON expected\)$/);
  });

  test("catalog lists K016 as machine scope and CLI runs cleanly", () => {
    const kata = findKata(loadCatalog(), "K016");
    expect(kata?.scopes).toEqual(["machine"]);
    const res = cli(["check", "K016", "--json"]);
    expect([0, 1]).toContain(res.code);
    const parsed = JSON.parse(res.out) as { kata: string; status: string; findings: unknown[] }[];
    const r = parsed.find((x) => x.kata === "K016")!;
    expect(["ok", "findings"]).toContain(r.status);
  });

  test("WIN_SCRIPT uses [long] for uint32 PIDs and isolates per-process failures", () => {
    expect(WIN_SCRIPT).not.toContain("[int]$_.ProcessId");
    expect(WIN_SCRIPT).not.toContain("[int]$_.ParentProcessId");
    expect(WIN_SCRIPT).toContain("[long]$_.ProcessId");
    expect(WIN_SCRIPT).toMatch(/Win32_Process[\s\S]*ForEach-Object\s*\{\s*try\s*\{[\s\S]*miss 'processes'/);
  });

  test("Windows lost counts are reported as UNREAD; wrapped empty lost and legacy array add none", () => {
    const row = { pid: 4200, ppid: 1000, name: "app.exe", exe: "C:\\Program Files\\App\\app.exe", cmd: "\"C:\\Program Files\\App\\app.exe\"" };
    expect(parseWinProcesses([row])).toMatchObject({ unread: 0 });
    expect(parseWinProcesses({ processes: [row], lost: {} })).toMatchObject({ unread: 0 });
    const parsed = parseWinProcesses({ processes: [row], lost: { processes: 2, zero: 0 } });
    expect(parsed.processes).toHaveLength(1);
    expect(parsed.unread).toBe(2);
    const out = analyzeProcesses({ platform: "win32", processes: parsed.processes, unreadTotal: parsed.unread });
    expect(summary(out)).toEqual(["UNREAD low processes"]);
    expect(out[0]!.message).toContain("2 process(es) unreadable");
  });
});

test("K016 missing Windows process ids are unreadable, not idle processes", () => {
  expect(parseWinProcesses([{ ProcessId: null }, { pid: -1 }, { pid: 0 }])).toEqual({ processes: [], unread: 2 });
  expect(WIN_SCRIPT).toContain("if ($null -eq $_.ProcessId) { miss 'processes'; return }");
});

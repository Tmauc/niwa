// macOS-only Seatbelt startup diagnostic: runs before feature assertions so a single CI log tells us
// why a binary failed to start (exit/signal, profile + -D params, unified log denials, crash report, and single-rule retries).
// Not part of the product.
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { SANDBOX_EXEC, buildSeatbeltProfile, macosSeatbeltSpec } from "../src/run/seatbelt";

const folders: string[] = [];
afterEach(() => { for (const d of folders.splice(0)) rmSync(d, { recursive: true, force: true }); });

const MAX_LINES = 60;
const MAX_CHARS = 6000;

function clip(text: string, maxLines = MAX_LINES, maxChars = MAX_CHARS): string {
  const lines = text.split("\n");
  const head = lines.slice(0, maxLines).join("\n");
  const trimmed = head.length > maxChars ? `${head.slice(0, maxChars)}\n...[truncated]` : head;
  return lines.length > maxLines ? `${trimmed}\n...[+${lines.length - maxLines} lines]` : trimmed;
}

const CANDIDATE_RULES: readonly [string, string][] = [
  ["file-read* literal /", '(allow file-read* (literal "/"))'],
  ["file-read-metadata literal /System/Volumes/Data", '(allow file-read-metadata (literal "/System/Volumes/Data"))'],
  ["file-read-metadata (all)", "(allow file-read-metadata)"],
  ["file-read* /System", '(allow file-read* (subpath "/System"))'],
  ["file-read* /System/Volumes/Preboot", '(allow file-read* (subpath "/System/Volumes/Preboot"))'],
  ["file-read* /Library", '(allow file-read* (subpath "/Library"))'],
  ["file-read* /private/var/run", '(allow file-read* (subpath "/private/var/run"))'],
  ["file-read* /private/var/db", '(allow file-read* (subpath "/private/var/db"))'],
  ["file-read* /dev", '(allow file-read* (subpath "/dev"))'],
  ["file-read* / (broad diagnostic)", '(allow file-read* (subpath "/"))'],
  ["file-write* /dev/tty", '(allow file-write* (literal "/dev/tty"))'],
  ["process-exec (all)", "(allow process-exec)"],
  ["process-exec* (all)", "(allow process-exec*)"],
  ["process-info* (all)", "(allow process-info*)"],
  // Without the exception, a git that finds no developer tools opens Apple's "install the tools" window on the user's screen.
  ["mach-lookup (all)", '(allow mach-lookup)(deny mach-lookup (global-name "com.apple.dt.CommandLineTools.installondemand"))'],
  ["mach-priv-task-port self", "(allow mach-priv-task-port (target self))"],
  ["ipc-posix-shm* (all)", "(allow ipc-posix-shm*)"],
  ["file-test-existence (all)", "(allow file-test-existence)"],
  ["syscall-unix (all)", "(allow syscall-unix)"],
  ["system-fcntl (all)", "(allow system-fcntl)"],
  ["user-preference-read (all)", "(allow user-preference-read)"],
  ["iokit-open (all)", "(allow iokit-open)"],
  ["file-read-xattr (all)", "(allow file-read-xattr)"],
];

function runWithProfile(profile: string, params: [string, string][], cmd: string[], cwd: string, env: Record<string, string>) {
  const args: string[] = [];
  for (const [k, v] of params) args.push("-D", `${k}=${v}`);
  args.push("-p", profile, "--", ...cmd);
  const r = spawnSync(SANDBOX_EXEC, args, { cwd, env, encoding: "utf8", timeout: 3_000 });
  const exit = r.status ?? (r.signal ? `signal:${r.signal}` : `err:${r.error?.message ?? "unknown"}`);
  return { ok: r.status === 0, exit, status: r.status, signal: r.signal, out: r.stdout ?? "", err: r.stderr ?? "" };
}

function readRecentDenials(programName: string): string {
  const r = spawnSync(
    "/usr/bin/log",
    ["show", "--style", "compact", "--last", "2m", "--predicate", 'eventMessage CONTAINS "deny"'],
    { encoding: "utf8", timeout: 8_000, maxBuffer: 2 * 1024 * 1024 },
  );
  if (r.status !== 0 && !r.stdout) return `(log show exit=${r.status} signal=${r.signal} err=${(r.stderr || r.error?.message || "").trim()})`;
  const needle = programName.toLowerCase();
  const lines = (r.stdout || "").split("\n");
  const matched = lines.filter((l) => {
    const lower = l.toLowerCase();
    return lower.includes("sandbox") && (lower.includes(needle) || lower.includes("sandbox-exec"));
  });
  const chosen = matched.length > 0 ? matched : lines.filter((l) => l.toLowerCase().includes("sandbox"));
  return chosen.length > 0 ? clip(chosen.slice(-MAX_LINES).join("\n")) : "(no matching Sandbox deny lines in last 2m)";
}

function readRecentCrashReport(programName: string): string {
  const realHome = process.env.HOME || "";
  const dirs = [join(realHome, "Library/Logs/DiagnosticReports"), "/Library/Logs/DiagnosticReports"];
  const cutoff = Date.now() - 120_000;
  const candidates: { path: string; mtime: number }[] = [];
  for (const dir of dirs) {
    if (!existsSync(dir)) continue;
    try {
      for (const name of readdirSync(dir)) {
        if (!name.endsWith(".ips") && !name.endsWith(".crash")) continue;
        const lower = name.toLowerCase();
        if (!lower.includes(programName.toLowerCase()) && !lower.includes("sandbox-exec")) continue;
        const full = join(dir, name);
        const st = statSync(full);
        if (st.mtimeMs >= cutoff) candidates.push({ path: full, mtime: st.mtimeMs });
      }
    } catch {}
  }
  if (candidates.length === 0) return "(no recent crash report found)";
  candidates.sort((a, b) => b.mtime - a.mtime);
  const newest = candidates[0]!.path;
  try {
    const raw = readFileSync(newest, "utf8");
    if (newest.endsWith(".ips")) {
      const nl = raw.indexOf("\n");
      const body = nl >= 0 ? JSON.parse(raw.slice(nl + 1)) : JSON.parse(raw);
      const summary = {
        file: newest,
        procName: body.procName,
        procPath: body.procPath,
        exception: body.exception,
        termination: body.termination,
        asi: body.asi,
        vmSummary: typeof body.vmSummary === "string" ? body.vmSummary.slice(0, 400) : undefined,
        topFrames: body.threads?.[body.faultingThread ?? 0]?.frames?.slice(0, 12)?.map((f: { symbol?: string; imageIndex?: number }) => f.symbol ?? `img#${f.imageIndex}`),
      };
      return clip(JSON.stringify(summary, null, 2));
    }
    return clip(`file: ${newest}\n${raw}`);
  } catch (err) {
    return `(failed to read ${newest}: ${(err as Error).message})`;
  }
}

describe.skipIf(process.platform !== "darwin")("00 macOS Seatbelt startup diagnostics", () => {
  test("baseline binaries start under the real Seatbelt profile (diagnoses failures in one run)", () => {
    const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
    mkdirSync(base, { recursive: true });
    const root = realpathSync(mkdtempSync(join(base, "diag-")));
    folders.push(root);
    const home = join(root, "home");
    const project = join(root, "project");
    const runTmp = join(root, "run-tmp");
    for (const d of [home, project, runTmp]) mkdirSync(d, { recursive: true });
    mkdirSync(join(project, ".git"), { recursive: true });
    writeFileSync(join(project, ".git/config"), "[core]\n");

    const gitBin = Bun.which("git") ?? "/usr/bin/git";
    const nodeBin = Bun.which("node");
    const bunBin = process.execPath;
    const readDirs = [...new Set([dirname(realpathSync(bunBin)), ...(nodeBin ? [dirname(realpathSync(nodeBin))] : [])])];

    const { spec } = macosSeatbeltSpec({
      home,
      project,
      tmpDir: runTmp,
      read: readDirs,
      write: [],
      network: false,
      terminal: false,
    });
    const { profile, params } = buildSeatbeltProfile(spec);
    const env: Record<string, string> = { PATH: process.env.PATH!, HOME: home, TMPDIR: runTmp, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };

    const checks: { name: string; cmd: string[] }[] = [
      { name: "true", cmd: ["/usr/bin/true"] },
      { name: "sh", cmd: ["/bin/sh", "-c", ":"] },
      { name: "ls", cmd: ["/bin/ls", "/"] },
      { name: "git", cmd: [gitBin, "--version"] },
      { name: "bun", cmd: [bunBin, "-e", "0"] },
      ...(nodeBin ? [{ name: "node", cmd: [nodeBin, "-e", "0"] }] : []),
    ];

    const failures: string[] = [];
    let dumpedProfile = false;
    let sweeps = 0;
    let logDumps = 0;

    for (const check of checks) {
      const r = runWithProfile(profile, params, check.cmd, project, env);
      if (r.ok) {
        console.log(`[diag] PASS ${check.name}: ${check.cmd.join(" ")}`);
        continue;
      }
      failures.push(`${check.name} (exit=${r.exit})`);
      console.log(`\n[diag] FAIL ${check.name}: ${check.cmd.join(" ")} -> exit=${r.exit} stdout=${JSON.stringify(r.out.slice(0, 300))} stderr=${JSON.stringify(r.err.slice(0, 300))}`);
      if (!dumpedProfile) {
        dumpedProfile = true;
        console.log("[diag] --- generated profile ---");
        console.log(clip(profile, 220, 16_000));
        console.log("[diag] --- -D parameters ---");
        console.log(clip(params.map(([k, v]) => `${k}=${v}`).join("\n"), 220, 16_000));
      }
      if (logDumps < 2) {
        logDumps++;
        console.log(`[diag] --- log show denials (${check.name}) ---`);
        console.log(readRecentDenials(basename(check.cmd[0]!)));
      }
      console.log(`[diag] --- crash report (${check.name}) ---`);
      console.log(readRecentCrashReport(basename(check.cmd[0]!)));

      if (sweeps < 3) {
        sweeps++;
        console.log(`[diag] --- single-rule retry sweep (${check.name}) ---`);
        for (const [label, rule] of CANDIDATE_RULES) {
          const retry = runWithProfile(`${profile}\n${rule}\n`, params, check.cmd, project, env);
          const extra = retry.err.trim() ? ` stderr=${JSON.stringify(retry.err.trim().slice(0, 120))}` : "";
          console.log(`[diag]   ${retry.ok ? "PASS" : "FAIL"} + ${label} (exit=${retry.exit})${extra}`);
        }
      }
    }

    expect(failures, `Programs failed to start under Seatbelt: ${failures.join(", ")}`).toEqual([]);
  }, 55_000);
});

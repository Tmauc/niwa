// Disposable 100-repository fixture generator and benchmark script (not executed by bun test).
// Usage: bun test/scale.ts [--keep] [--kata K001,K002,...] [--strace]
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findRepos, uniqueRepos } from "../src/discover";
import { GIT_ENV } from "./helpers";

const NIWA = join(import.meta.dir, "..", "niwa");
const gitEnv = { ...process.env, ...GIT_ENV };

function runGit(dir: string, ...args: string[]): void {
  const proc = Bun.spawnSync(["git", "-C", dir, ...args], { env: gitEnv });
  if (proc.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${proc.stderr.toString()}`);
}

function writeFiles(root: string, count: number, prefix: string, ext = "ts"): void {
  for (let i = 0; i < count; i++) {
    const sub = join(root, prefix, `d${i % 20}`);
    mkdirSync(sub, { recursive: true });
    writeFileSync(join(sub, `f${i}.${ext}`), `export const v${i} = ${i};\n`);
  }
}

function initRepo(dir: string, remote?: string): void {
  mkdirSync(dir, { recursive: true });
  runGit(dir, "init", "-q", "-b", "main");
  if (remote) runGit(dir, "remote", "add", "origin", remote);
}

function commitAll(dir: string, message = "init"): void {
  runGit(dir, "add", "-A");
  runGit(dir, "commit", "-q", "-m", message);
}

function makeStandardRepo(dir: string, idx: number): void {
  initRepo(dir, `https://github.com/acme/repo-${idx}.git`);
  writeFileSync(join(dir, ".gitignore"), "node_modules/\ndist/\n.env\n");
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: `repo-${idx}`, version: "1.0.0", packageManager: "bun@1.3.10", engines: { bun: "1.3.10" } }),
  );
  writeFileSync(join(dir, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n");
  writeFileSync(join(dir, "bun.lock"), "{}\n");
  mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
  writeFileSync(
    join(dir, ".github", "workflows", "ci.yml"),
    "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - run: bun install --frozen-lockfile\n",
  );
  if (idx % 3 === 0) {
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "index.ts"), `export const repo = ${idx};\n`);
  }
  if (idx % 5 === 0) {
    mkdirSync(join(dir, ".claude"), { recursive: true });
    writeFileSync(join(dir, ".claude", "settings.local.json"), JSON.stringify({ permissions: { allow: ["Bash(git status)", "Bash(git push:*)"] } }));
  }
  if (idx % 7 === 0) {
    writeFileSync(join(dir, "Dockerfile"), "FROM node:22.14.0-alpine\nWORKDIR /app\n");
  }
  commitAll(dir);
}

export function generateRepos(root: string): { root: string; home: string; configPath: string; count: number } {
  const reposRoot = join(root, "repos");
  const home = join(root, "home");
  const stateDir = join(root, "state");
  mkdirSync(reposRoot, { recursive: true });
  mkdirSync(join(home, ".claude"), { recursive: true });
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ permissions: { ask: ["Bash(git push:*)"] } }));

  let count = 0;
  // 70 standard small repos
  for (let i = 0; i < 70; i++) {
    makeStandardRepo(join(reposRoot, `group-${i % 7}`, `app-${i}`), i);
    count++;
  }
  // 10 nested/duplicate-remote repos (exercise uniqueRepos & discovery depth)
  for (let i = 0; i < 10; i++) {
    const dir = join(reposRoot, "clones", `d${i % 3}`, `dup-${i}`);
    makeStandardRepo(dir, i < 5 ? i : 100 + i);
    count++;
  }
  // 10 medium repos (300 tracked + 300 ignored node_modules files each)
  for (let i = 0; i < 10; i++) {
    const dir = join(reposRoot, "medium", `med-${i}`);
    initRepo(dir, `https://github.com/acme/med-${i}.git`);
    writeFileSync(join(dir, ".gitignore"), "node_modules/\n");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: `med-${i}` }));
    writeFiles(dir, 300, "src");
    commitAll(dir);
    writeFiles(dir, 300, "node_modules/pkg", "js");
    count++;
  }
  // 5 large repos (2500 tracked + 500 ignored files each)
  for (let i = 0; i < 5; i++) {
    const dir = join(reposRoot, "large", `big-${i}`);
    initRepo(dir, `https://github.com/acme/big-${i}.git`);
    writeFileSync(join(dir, ".gitignore"), "node_modules/\n");
    writeFileSync(join(dir, "package.json"), JSON.stringify({ name: `big-${i}` }));
    writeFiles(dir, 2500, "src");
    commitAll(dir);
    writeFiles(dir, 500, "node_modules/huge", "js");
    count++;
  }
  // 5 pathological repos
  // 1. No commit, no remote
  initRepo(join(reposRoot, "pathological", "empty-repo"));
  count++;
  // 2. Shallow clone without remote
  const source = join(root, "shallow-src");
  initRepo(source);
  writeFileSync(join(source, "a.txt"), "hello\n");
  commitAll(source);
  const shallow = join(reposRoot, "pathological", "shallow-no-remote");
  const clone = Bun.spawnSync(["git", "clone", "-q", "--depth=1", `file://${source}`, shallow], { env: gitEnv });
  if (clone.exitCode !== 0) throw new Error(`shallow clone failed: ${clone.stderr.toString()}`);
  runGit(shallow, "remote", "remove", "origin");
  count++;
  // 3. Symlink loop + broken symlink + nested agent dirs
  const symlinks = join(reposRoot, "pathological", "symlinks");
  initRepo(symlinks, "https://github.com/acme/path-symlinks.git");
  writeFileSync(join(symlinks, "README.md"), "symlinks\n");
  symlinkSync(".", join(symlinks, "loop"));
  symlinkSync("/nonexistent/niwa-missing-target", join(symlinks, "broken"));
  mkdirSync(join(symlinks, "packages", "a", ".claude"), { recursive: true });
  writeFileSync(join(symlinks, "packages", "a", ".claude", "settings.json"), JSON.stringify({ permissions: { allow: ["Bash(curl:*)"] } }));
  mkdirSync(join(symlinks, "packages", "b", ".codex", "rules"), { recursive: true });
  writeFileSync(join(symlinks, "packages", "b", ".codex", "rules", "allow.rules"), 'prefix_rule(pattern=["git", "push"], decision="allow")\n');
  writeFileSync(join(symlinks, "AGENTS.md"), "# agents\n");
  commitAll(symlinks);
  count++;
  // 4. Many dirty + untracked files
  const dirty = join(reposRoot, "pathological", "many-dirty");
  initRepo(dirty, "https://github.com/acme/path-dirty.git");
  writeFileSync(join(dirty, ".gitignore"), "ignored/\n");
  writeFiles(dirty, 300, "src");
  commitAll(dirty);
  for (let i = 0; i < 100; i++) writeFileSync(join(dirty, "src", `d${i % 20}`, `f${i}.ts`), `export const changed = ${i};\n`);
  for (let i = 0; i < 100; i++) writeFileSync(join(dirty, `untracked-${i}.txt`), `u${i}\n`);
  count++;
  // 5. No remote + extra branches + detached HEAD
  const detached = join(reposRoot, "pathological", "detached");
  initRepo(detached);
  writeFileSync(join(detached, "file.txt"), "one\n");
  commitAll(detached);
  runGit(detached, "checkout", "-q", "--detach", "HEAD");
  for (let b = 0; b < 5; b++) {
    runGit(detached, "branch", `wip-${b}`);
  }
  count++;

  const configPath = join(root, "config.json");
  writeFileSync(configPath, JSON.stringify({ roots: [reposRoot], stateDir }, null, 2));
  return { root: reposRoot, home, configPath, count };
}

interface MeasureResult {
  label: string;
  ms: number;
  maxRssKb: number;
  exitCode: number | null;
  procs?: Record<string, number>;
  results?: number;
  errors?: number;
}

function measureCmd(label: string, args: string[], home: string, useStrace: boolean): MeasureResult {
  const { NIWA_CONFIG, XDG_CONFIG_HOME, XDG_STATE_HOME, CLAUDE_CONFIG_DIR, CODEX_HOME, ...rest } = process.env;
  const env = { ...rest, HOME: home, ...GIT_ENV };
  const t0 = performance.now();
  const cmd = useStrace
    ? ["strace", "-f", "-e", "trace=execve", "-o", "/dev/stderr", ...args]
    : ["/usr/bin/time", "-f", "MAXRSS=%M", ...args];
  const proc = Bun.spawnSync(cmd, { env, stdout: "pipe", stderr: "pipe", maxBuffer: 64 * 1024 * 1024 });
  const ms = Math.round(performance.now() - t0);
  const err = proc.stderr.toString();
  const out = proc.stdout.toString();
  let maxRssKb = 0;
  const rssMatch = /MAXRSS=(\d+)/.exec(err);
  if (rssMatch) maxRssKb = Number(rssMatch[1]);
  let procs: Record<string, number> | undefined;
  if (useStrace) {
    procs = {};
    for (const m of err.matchAll(/execve\("([^"]+)"/g)) {
      const bin = m[1]!.split("/").pop()!;
      procs[bin] = (procs[bin] ?? 0) + 1;
    }
  }
  let results: number | undefined;
  let errors: number | undefined;
  try {
    const parsed = JSON.parse(out) as { status: string }[];
    results = parsed.length;
    errors = parsed.filter((r) => r.status === "error").length;
  } catch {
    // ignore non-JSON
  }
  return { label, ms, maxRssKb, exitCode: proc.exitCode, procs, results, errors };
}

function fmtProcs(procs?: Record<string, number>): string {
  if (!procs) return "-";
  const total = Object.values(procs).reduce((a, b) => a + b, 0);
  const top = Object.entries(procs)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([k, v]) => `${k}:${v}`)
    .join(", ");
  return `${total} (${top})`;
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  const keep = args.includes("--keep");
  const useStrace = args.includes("--strace");
  const kataIdx = args.indexOf("--kata");
  const katas = kataIdx !== -1 && args[kataIdx + 1] ? args[kataIdx + 1]!.split(",") : ["K001", "K002", "K003", "K004", "K011", "K012"];
  const dirIdx = args.indexOf("--dir");
  const existing = dirIdx !== -1 ? args[dirIdx + 1] : undefined;
  const dir = existing ?? mkdtempSync(join(tmpdir(), "niwa-scale-"));
  try {
    let root: string, home: string, configPath: string, count: number;
    if (existing) {
      root = join(dir, "repos");
      home = join(dir, "home");
      configPath = join(dir, "config.json");
      count = findRepos([root]).length;
      console.log(`Reusing ${count} repos at ${dir}`);
    } else {
      const tGen = performance.now();
      ({ root, home, configPath, count } = generateRepos(dir));
      console.log(`Generated ${count} repos in ${Math.round(performance.now() - tGen)} ms at ${dir}`);
    }

    const tFind = performance.now();
    const dirs = findRepos([root]);
    const findMs = Math.round(performance.now() - tFind);
    const tUnique = performance.now();
    const uniq = uniqueRepos(dirs);
    const uniqueMs = Math.round(performance.now() - tUnique);
    console.log(`findRepos: ${dirs.length} dirs in ${findMs} ms; uniqueRepos: ${uniq.length} unique in ${uniqueMs} ms`);

    const skipAll = args.includes("--no-all");
    const printRow = (r: MeasureResult) => {
      console.log(`| ${r.label} | ${r.ms} | ${r.maxRssKb ? (r.maxRssKb / 1024).toFixed(1) : "-"} | ${r.results ?? "-"} | ${r.errors ?? "-"} | ${r.exitCode} | ${fmtProcs(r.procs)} |`);
    };
    console.log("\n| Target | Time (ms) | Max RSS (MB) | Results | Errors | Exit | Processes |");
    console.log("| --- | ---: | ---: | ---: | ---: | ---: | --- |");
    for (const k of katas) {
      printRow(measureCmd(k, [NIWA, "check", k, "--config", configPath, "--json"], home, useStrace));
    }
    if (!skipAll) {
      printRow(measureCmd("ALL(" + katas.join(",") + ")", [NIWA, "check", ...katas, "--config", configPath, "--json"], home, useStrace));
    }
  } finally {
    if (keep || existing) console.log(`Kept fixture at ${dir}`);
    else rmSync(dir, { recursive: true, force: true });
  }
}

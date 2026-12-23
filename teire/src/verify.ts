import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, basename, join, relative, resolve, sep } from "node:path";
import { homedir, tmpdir } from "node:os";
import { buildMacSandboxProfile, envValue, execute, hasSecretPattern, nullDevice, privateMode, redact, reducedEnv, replaceFileSync, sandboxUnavailableMessage, type Env, type Execution, buildLinuxSandboxArgv, findBwrap, CREDENTIAL_HOME_PATHS } from "./process";
import { auditWorkflows, isWorkflow } from "./workflow";

export interface Options {
  worktree: string; base: string; keysFile: string; out: string; origin?: string;
  niwa: string; niwaSha?: string; config?: string; allowSensitive: boolean; allowFlags?: string[];
  commands: string[]; timeoutMs: number; cwd: string;
}
type Verdict = "pass" | "fail" | "blocked" | "not-reproducible";
interface Reason { code: string; message: string; verdict: Exclude<Verdict, "pass"> }
interface Flag { code: string; path: string }
interface Command {
  phase: string; argv: string[]; cwd: string; code: number | null; durationMs: number;
  verdict: "pass" | "fail" | "blocked"; timedOut: boolean; truncated: boolean; tail: string;
}
interface ScanResult {
  kata: string; scope?: string; identity: string | null; status: string; perimeter?: string;
  findings: { key: string }[]; ignored?: { key: string }[];
}
export interface Receipt {
  version: 1; date: string; finishedAt: string; base: string; candidate: string | null;
  worktree: string; origin?: string; identity: string | null; expectedIdentity: string;
  config: { mode: string; frozenPath: string | null; actualPath: string; frozenSha256: string | null; actualSha256: string | null; finalActualSha256?: string | null };
  keys: { targeted: string[]; before: string[]; after: string[]; ignored: string[]; new: string[]; resolved: string[] };
  verdict: Verdict; reasons: Reason[]; flags: Flag[]; allowSensitive: boolean; allowedFlags: string[]; commands: Command[];
  versions: { teire: string; bun: string; git: string | null; gh: string | null; niwa: { version: string | null; git: string | null; dirty: boolean | null; launcherSha256: string | null } };
  patch: { path: string; sha256: string | null }; cleanup: { baseWorktreeRemoved: boolean; candidateWorktreeRemoved: boolean };
}
class Stop extends Error {}
const hash = (bytes: string | Buffer) => createHash("sha256").update(bytes).digest("hex");
const fileHash = (file: string) => existsSync(file) ? hash(readFileSync(file)) : null;
const inside = (parent: string, child: string) => { const p = relative(parent, child); return p === "" || (!p.startsWith(`..${sep}`) && p !== ".." && !p.startsWith(sep)); };
const lockfile = (path: string) => /(?:^|\/)(?:bun\.lockb?|[^/]*lock\.(?:json|ya?ml)|[^/]*\.lock|Cargo\.lock|Gemfile\.lock|go\.sum)$/.test(path);
const testFile = (path: string) => /(?:^|\/)(?:tests?|__tests__|specs?)(?:\/|$)|(?:^|\/)(?:test_|conftest\.)|[._](?:test|spec)\.[^/]+$/.test(path);
const verificationConfig = (path: string) => {
  const name = basename(path);
  return /^(?:vitest|jest|eslint|prettier)\.config\.[^/]+$/.test(name) ||
    /^\.eslintrc(?:\..+)?$/.test(name) ||
    /^tsconfig(?:\.[^/]+)?\.json$/.test(name) ||
    /^biome\.jsonc?$/.test(name) ||
    /^\.?ruff\.toml$/.test(name) ||
    /^(?:bunfig\.toml|pytest\.ini|mypy\.ini|\.flake8|setup\.cfg|pyproject\.toml|Makefile|justfile)$/i.test(name);
};
const WATCHED_SCRIPT = /^(?:(?:pre|post)?(?:test|lint|build|typecheck|check|ci|verify))(?:$|:|-)/;
const INTERPRETERS = new Set(["sh", "bash", "zsh", "dash", "node", "bun", "deno", "python", "python3", "ruby", "perl", "make", "just", "source", "."]);
const shaPattern = /^[0-9a-f]{40}$/i;

function extractReferencedScripts(commands: string[]): Set<string> {
  const refs = new Set<string>();
  const addRef = (raw: string) => {
    const clean = raw.replace(/^["']|["']$/g, "").replace(/^\.\//, "");
    if (clean && !clean.startsWith("-") && !clean.startsWith("/")) refs.add(clean);
  };
  for (const command of commands) {
    for (const part of command.split(/(?:&&|\|\||[;|\n()])/)) {
      const tokens = part.match(/(?:"[^"]*"|'[^']*'|[^\s]+)/g) ?? [];
      let idx = 0;
      while (idx < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]!)) idx++;
      const cmdToken = tokens[idx]?.replace(/^["']|["']$/g, "");
      if (!cmdToken) continue;
      if (cmdToken.includes("/")) addRef(cmdToken);
      const baseCmd = basename(cmdToken);
      if (INTERPRETERS.has(baseCmd)) {
        for (let j = idx + 1; j < tokens.length; j++) {
          const tok = tokens[j]!.replace(/^["']|["']$/g, "");
          if (tok === "-c" || tok === "-e" || tok === "--eval") { j++; continue; }
          if (tok === "-f" || tok === "--file") { if (tokens[j + 1]) addRef(tokens[j + 1]!); j++; continue; }
          if (tok.startsWith("-")) continue;
          addRef(tok);
          break;
        }
      }
      for (const raw of tokens) {
        const tok = raw.replace(/^["']|["']$/g, "");
        if (/\.(?:sh|bash|zsh|mjs|cjs|mk)$/.test(tok)) addRef(tok);
      }
    }
  }
  return refs;
}

function extractAddedLines(diffText: string): string[] {
  const lines: string[] = [];
  let inHunk = false;
  for (const line of diffText.split("\n")) {
    if (line.startsWith("diff --git ")) { inHunk = false; continue; }
    if (line.startsWith("@@ ")) { inHunk = true; continue; }
    if (inHunk && line.startsWith("+")) lines.push(line.slice(1));
  }
  return lines;
}

function parseResults(raw: string): ScanResult[] {
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) throw new Error("Niwa did not return an array");
  for (const row of parsed) {
    if (!row || typeof row !== "object" || typeof row.kata !== "string" ||
        !(row.identity === null || typeof row.identity === "string") ||
        !["ok", "findings", "error", "skipped"].includes(row.status) ||
        !Array.isArray(row.findings) || !row.findings.every((f: unknown) => f && typeof f === "object" && "key" in f && typeof f.key === "string") ||
        (row.ignored !== undefined && (!Array.isArray(row.ignored) || !row.ignored.every((f: unknown) => f && typeof f === "object" && "key" in f && typeof f.key === "string")))) {
      throw new Error("Invalid Niwa result schema");
    }
  }
  return parsed;
}

/** What niwa runs with: its folder, and the settings Bun finds above it when it shares a repository. */
const NIWA_ROOT_FILES = ["tsconfig.json", "jsconfig.json", "package.json", "bun.lock", "bunfig.toml", ".bun-version"];
const niwaStatusPaths = (niwaDir: string, niwaRepoRoot: string): string[] =>
  niwaDir === niwaRepoRoot ? [niwaDir] : [niwaDir, ...NIWA_ROOT_FILES.map(f => join(niwaRepoRoot, f))];

/** No imports from Niwa internals: consume its public JSON and retain coverage checks. */
export async function verify(options: Options, environment: Env = process.env): Promise<Receipt> {
  const o = { ...options, worktree: realpathSync(options.worktree) };
  if (inside(o.worktree, realpathSync(o.keysFile))) throw new Error("--keys must be outside the candidate worktree");
  if (existsSync(o.niwa) && inside(o.worktree, realpathSync(o.niwa))) throw new Error("--niwa must be outside the candidate worktree");
  const keys = [...new Set(readFileSync(o.keysFile, "utf8").split(/\r?\n/).map(x => x.trim()).filter(Boolean))].sort();
  if (!keys.length || keys.some(k => k.split("|").length !== 5 || !/^[^|]+\|K\d{3}\|[^|]+\|/.test(k))) throw new Error("--keys must contain Niwa keys, one per line");
  const identities = [...new Set(keys.map(k => k.split("|")[0]!))];
  if (identities.length !== 1) throw new Error("All keys must belong to one repository identity");
  const expected = identities[0]!;
  const katas = [...new Set(keys.map(k => k.split("|")[1]!))].sort();
  const allowedFlags = [...new Set(o.allowFlags ?? [])].sort();
  mkdirSync(dirname(o.out), { recursive: true });
  const outputParent = realpathSync(dirname(o.out));
  if (inside(o.worktree, outputParent)) throw new Error("--out must be outside the candidate worktree");
  if (o.config && inside(o.worktree, realpathSync(o.config))) throw new Error("The frozen config must be outside the candidate worktree");
  for (const path of [o.out, `${o.out}.patch`]) if (existsSync(path) && lstatSync(path).isSymbolicLink()) throw new Error("Output symlinks are refused");
  const env = reducedEnv(environment);
  const niwaCfg = envValue(environment, "NIWA_CONFIG");
  const home = envValue(environment, "HOME") || (process.platform === "win32" ? envValue(environment, "USERPROFILE") : undefined) || homedir();
  const actualConfig = niwaCfg ? resolve(o.cwd, niwaCfg) : join(envValue(environment, "XDG_CONFIG_HOME") || join(home, ".config"), "niwa/config.json");
  const actualBytes = existsSync(actualConfig) ? readFileSync(actualConfig) : null;
  const frozenBytes = o.config ? readFileSync(o.config) : actualBytes;
  const receipt: Receipt = {
    version: 1, date: new Date().toISOString(), finishedAt: "", base: o.base, candidate: null,
    worktree: o.worktree, origin: o.origin, identity: null, expectedIdentity: expected,
    config: { mode: o.config ? "provided-before-worker" : "snapshot-at-verification", frozenPath: o.config ?? null, actualPath: actualConfig,
      frozenSha256: frozenBytes ? hash(frozenBytes) : null, actualSha256: actualBytes ? hash(actualBytes) : null },
    keys: { targeted: keys, before: [], after: [], ignored: [], new: [], resolved: [] },
    verdict: "blocked", reasons: [], flags: [], allowSensitive: o.allowSensitive, allowedFlags, commands: [],
    versions: { teire: "0.1.0", bun: Bun.version, git: null, gh: null, niwa: { version: null, git: null, dirty: null, launcherSha256: null } },
    patch: { path: `${o.out}.patch`, sha256: null }, cleanup: { baseWorktreeRemoved: false, candidateWorktreeRemoved: false },
  };
  const secrets: string[] = [];
  const add = (code: string, message: string, verdict: Reason["verdict"] = "fail") => { receipt.reasons.push({ code, message, verdict }); };
  const stop = (code: string, message: string, verdict: Reason["verdict"] = "fail"): never => { add(code, message, verdict); throw new Stop(); };
  const record = (phase: string, argv: string[], cwd: string, r: Execution, accepted = [0]) => {
    const output = redact(r.stdout + r.stderr, secrets);
    receipt.commands.push({ phase, argv, cwd, code: r.code, durationMs: r.durationMs,
      verdict: r.timedOut || r.missing || r.code === 127 || r.code === 126 ? "blocked" : r.code !== null && accepted.includes(r.code) ? "pass" : "fail",
      timedOut: r.timedOut, truncated: r.truncated || (r.stdout + r.stderr).length > 4000,
      tail: output.slice(-4000) });
  };
  const run = async (phase: string, argv: string[], cwd = o.worktree, customEnv = env, accepted = [0]) => {
    const r = await execute(argv, cwd, customEnv, o.timeoutMs);
    record(phase, argv, cwd, r, accepted);
    return r;
  };
  const devNull = nullDevice();
  const gitEnv = { ...env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: devNull, GIT_ATTR_NOSYSTEM: "1", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0" };
  const gitOptions = ["--no-optional-locks", "--literal-pathspecs", "-c", `core.hooksPath=${devNull}`, "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", `core.attributesFile=${devNull}`, "-c", "diff.external=", "-c", "protocol.allow=never",
    // A worker can write core.sparseCheckout and info/sparse-checkout in the shared Git dir to hide files from the scan.
    "-c", "core.sparseCheckout=false", "-c", "core.sparseCheckoutCone=false"];
  const git = async (args: string[], cwd = o.worktree, accepted = [0]) => run("git", ["git", ...gitOptions, ...args], cwd, gitEnv, accepted);
  const mustGit = async (args: string[], cwd = o.worktree) => {
    const r = await git(args, cwd);
    if (r.code !== 0 || r.timedOut || r.truncated) stop("git-unavailable", `${args[0]} failed or returned incomplete output`, "blocked");
    return r.stdout.trimEnd();
  };
  let temporary: string | undefined, baseTree: string | undefined, candidateTree: string | undefined, frozenCopy: string | undefined, candidateGitFile: string | undefined, niwaRepoRoot: string | undefined, patch = "";
  const niwaDir = existsSync(o.niwa) ? dirname(realpathSync(o.niwa)) : dirname(o.niwa);
  // Commands can write in the candidate: a repointed .git would make host git run their config (filters).
  const candidateGitIntact = () => {
    const path = join(candidateTree!, ".git");
    return Boolean(lstatSync(path, { throwIfNoEntry: false })?.isFile()) && readFileSync(path, "utf8") === candidateGitFile;
  };
  const restoreCandidateGit = () => {
    if (!candidateTree || candidateGitFile === undefined || candidateGitIntact()) return;
    rmSync(join(candidateTree, ".git"), { recursive: true, force: true });
    writeFileSync(join(candidateTree, ".git"), candidateGitFile);
  };
  const cleanupOnSignal = (signal: NodeJS.Signals) => {
    restoreCandidateGit();
    for (const tree of [candidateTree, baseTree]) {
      if (tree) spawnSync("git", [...gitOptions, "worktree", "remove", "--force", tree], { cwd: o.worktree, env: gitEnv });
    }
    if (temporary) rmSync(temporary, { recursive: true, force: true });
    process.exit(signal === "SIGINT" ? 130 : 143);
  };
  const onSigint = () => cleanupOnSignal("SIGINT");
  const onSigterm = () => cleanupOnSignal("SIGTERM");
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);
  try {
    if (expected.startsWith("machine:") || katas.includes("K004")) stop("unsupported-scope", "Machine and K004 findings require their original target; a commit verifier cannot resolve them", "blocked");
    if (!o.config) stop("missing-frozen-config", "A pre-worker --config snapshot is required for a passing receipt", "blocked");
    if (receipt.config.actualSha256 !== receipt.config.frozenSha256) {
      receipt.flags.push({ code: "niwa-config-changed", path: actualConfig });
      stop("config-changed", "The real Niwa config differs from the frozen config");
    }
    receipt.versions.git = (await run("version", ["git", "--version"])).stdout.trim() || null;
    receipt.versions.gh = (await run("version", ["gh", "--version"])).stdout.split(/\r?\n/)[0] || null;
    receipt.versions.niwa.launcherSha256 = fileHash(o.niwa);
    try { receipt.versions.niwa.version = JSON.parse(readFileSync(join(niwaDir, "package.json"), "utf8")).version ?? null; } catch { /* A custom CLI need not be a Bun package. */ }
    const niwaTop = existsSync(niwaDir) ? await git(["rev-parse", "--show-toplevel"], niwaDir, [0, 128]) : null;
    if (niwaTop?.code === 0 && niwaTop.stdout.trim()) {
      niwaRepoRoot = realpathSync(niwaTop.stdout.trim());
      if (receipt.versions.niwa.version === null) {
        try { receipt.versions.niwa.version = JSON.parse(readFileSync(join(niwaRepoRoot, "package.json"), "utf8")).version ?? null; } catch { /* A custom CLI need not be a Bun package. */ }
      }
      const niwaGit = await git(["rev-parse", "HEAD"], niwaRepoRoot, [0, 128]);
      receipt.versions.niwa.git = niwaGit.code === 0 ? niwaGit.stdout.trim() : null;
      const niwaStatus = await git(["status", "--porcelain=v1", "--", ...niwaStatusPaths(niwaDir, niwaRepoRoot)], niwaRepoRoot, [0, 128]);
      receipt.versions.niwa.dirty = niwaStatus.code === 0 ? Boolean(niwaStatus.stdout.trim()) : null;
      if (receipt.versions.niwa.dirty) stop("niwa-dirty", "The Niwa repository has uncommitted modifications", "blocked");
      if (o.niwaSha && (!receipt.versions.niwa.git || !receipt.versions.niwa.git.toLowerCase().startsWith(o.niwaSha.toLowerCase()))) {
        stop("niwa-version-mismatch", `Niwa HEAD (${receipt.versions.niwa.git ?? "unknown"}) does not match --niwa-sha (${o.niwaSha})`, "blocked");
      }
    } else if (o.niwaSha) {
      stop("niwa-version-mismatch", "Cannot verify --niwa-sha because Niwa is not in a Git repository", "blocked");
    }
    const root = realpathSync(await mustGit(["rev-parse", "--show-toplevel"]));
    if (root !== o.worktree) stop("invalid-worktree", "--worktree must name the repository root");
    receipt.base = await mustGit(["rev-parse", "--verify", `${o.base}^{commit}`]);
    receipt.candidate = await mustGit(["rev-parse", "--verify", "HEAD^{commit}"]);
    const ancestor = await git(["merge-base", "--is-ancestor", receipt.base, receipt.candidate], o.worktree, [0, 1]);
    if (ancestor.code !== 0) stop("invalid-base", "The base must be an ancestor of the candidate");
    if (await mustGit(["status", "--porcelain=v1", "--untracked-files=normal"])) stop("dirty-worktree", "Commit or remove all candidate changes before verification");
    const gitCommonDir = realpathSync(resolve(o.worktree, await mustGit(["rev-parse", "--git-common-dir"])));
    if (inside(gitCommonDir, realpathSync(o.keysFile))) stop("invalid-keys-path", "--keys must be outside the repository Git directory");
    if (inside(gitCommonDir, outputParent)) stop("invalid-out-path", "--out must be outside the repository Git directory");
    if (o.config && inside(gitCommonDir, realpathSync(o.config))) stop("invalid-config-path", "The frozen config must be outside the repository Git directory");
    const excludeFile = join(gitCommonDir, "info", "exclude");
    const initialExcludeHash = fileHash(excludeFile);
    // Disable repository-defined checkout filters (including include.path) as well as global configs and hooks.
    const filters = await git(["config", "--local", "--includes", "--name-only", "--get-regexp", "^filter\\..*\\.(smudge|clean|process|required)$"], o.worktree, [0, 1]);
    if (![0, 1].includes(filters.code ?? -1)) stop("git-unavailable", "Cannot inspect checkout filters", "blocked");
    for (const name of filters.stdout.trim().split(/\r?\n/).filter(Boolean)) gitOptions.push("-c", `${name}=${name.toLowerCase().endsWith(".required") ? "false" : ""}`);
    temporary = mkdtempSync(join(tmpdir(), "teire-verify-"));
    frozenCopy = join(temporary, "niwa.json");
    writeFileSync(frozenCopy, frozenBytes ?? "{}", { mode: privateMode(true) });
    const basePath = join(temporary, "base");
    await mustGit(["worktree", "add", "--detach", basePath, receipt.base]);
    baseTree = basePath;
    const candidatePath = join(temporary, "candidate");
    await mustGit(["worktree", "add", "--detach", candidatePath, receipt.candidate]);
    candidateTree = candidatePath;
    candidateGitFile = readFileSync(join(candidatePath, ".git"), "utf8");
    for (const tree of [basePath, candidatePath]) {
      const entries = await mustGit(["ls-files", "-v"], tree);
      if (entries.split(/\r?\n/).some(line => /^[Ss] /.test(line))) stop("partial-checkout", "A scanned tree has skip-worktree entries: every tracked file must be checked out");
    }

    const scan = async (directory: string, phase: string): Promise<ScanResult[]> => {
      const r = await run(phase, [o.niwa, "check", ...katas, "--repo", directory, "--config", frozenCopy!, "--json"], dirname(o.niwa), env, [0, 1]);
      if (![0, 1].includes(r.code ?? -1) || r.timedOut || r.truncated) stop("scan-incomplete", `${phase} failed, timed out or exceeded the capture limit`, "blocked");
      let all: ScanResult[];
      try { all = parseResults(r.stdout); } catch { return stop("invalid-niwa-json", `${phase} returned invalid JSON`, "blocked"); }
      const rows = all.filter(x => x.scope === "repo");
      if (rows.some(x => x.identity !== expected)) stop("identity-mismatch", `${phase} does not have the targeted repository identity`);
      for (const kata of katas) {
        const found = rows.filter(x => x.kata === kata && x.identity === expected);
        if (found.length !== 1 || !["ok", "findings"].includes(found[0]!.status) || !found[0]!.perimeter) stop("scan-incomplete", `${phase}: ${kata} was not checked successfully`, "blocked");
      }
      return rows.filter(x => katas.includes(x.kata));
    };
    if (o.origin) await scan(realpathSync(o.origin), "niwa-origin");
    const before = await scan(baseTree, "niwa-base");
    receipt.identity = expected;
    receipt.keys.before = before.flatMap(x => x.findings.map(f => f.key)).sort();
    // Both observations come from committed trees, before any candidate code runs.
    const after = await scan(candidateTree, "niwa-candidate");
    for (const b of before) if (after.find(a => a.kata === b.kata)?.perimeter !== b.perimeter) add("perimeter-changed", b.kata, "blocked");
    receipt.keys.after = after.flatMap(x => x.findings.map(f => f.key)).sort();
    receipt.keys.ignored = after.flatMap(x => (x.ignored ?? []).map(f => f.key)).sort();
    receipt.keys.new = receipt.keys.after.filter(k => !receipt.keys.before.includes(k));
    receipt.keys.resolved = receipt.keys.before.filter(k => !receipt.keys.after.includes(k) && !receipt.keys.ignored.includes(k));
    const missing = keys.filter(k => !receipt.keys.before.includes(k));
    if (missing.length) add("not-reproducible", `Target keys absent from the base: ${missing.join(", ")}`, "not-reproducible");
    else {
      if (keys.some(k => receipt.keys.after.includes(k))) add("target-persists", "At least one targeted key remains in findings");
      if (keys.some(k => receipt.keys.ignored.includes(k))) add("target-ignored", "An ignored target is not a correction");
    }
    if (receipt.keys.new.length) add("new-findings", "New repository findings appeared in the targeted kata");

    const changes = (await mustGit(["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-status", "-z", receipt.base, receipt.candidate])).split("\0").filter(Boolean);
    const paths: { status: string; path: string }[] = [];
    for (let i = 0; i < changes.length; i += 2) paths.push({ status: changes[i]!, path: changes[i + 1]! });
    const flag = (code: string, path: string) => {
      if (!receipt.flags.some(f => f.code === code && f.path === path)) receipt.flags.push({ code, path });
    };
    const baseWatchedScripts: string[] = [];
    const basePkg = join(baseTree, "package.json");
    if (existsSync(basePkg)) {
      try {
        const parsed = JSON.parse(readFileSync(basePkg, "utf8")) as { scripts?: Record<string, unknown> };
        for (const [name, value] of Object.entries(parsed.scripts ?? {})) {
          if (WATCHED_SCRIPT.test(name) && typeof value === "string") baseWatchedScripts.push(value);
        }
      } catch { /* Handled below if package.json changed. */ }
    }
    const referencedScripts = extractReferencedScripts([...o.commands, ...baseWatchedScripts]);
    const addedLinesByPath = new Map<string, string[]>();
    for (const { status, path } of paths) {
      if ([".gitleaksignore", ".gitleaks.toml"].includes(basename(path))) flag("secret-scan-policy", path);
      if (isWorkflow(path) && status === "D") flag("workflow-deleted", path);
      if (testFile(path)) flag("test-file-changed", path);
      if (verificationConfig(path)) flag("verification-config-changed", path);
      if (referencedScripts.has(path)) flag("verification-script-changed", path);
      if (/(?:^|\/)\.config\/niwa(?:\/|$)/.test(path)) flag("niwa-config-path", path);
      if (/^\.env(?:\.|$)/.test(basename(path))) flag("dotenv-file", path);
      if (basename(path) === "package.json") {
        const scripts = async (ref: string) => {
          const r = await git(["show", `${ref}:${path}`], o.worktree, [0, 128]);
          if (r.code === 128) return {} as Record<string, unknown>;
          if (r.code !== 0 || r.truncated) stop("manifest-unreadable", path, "blocked");
          try { return (JSON.parse(r.stdout).scripts ?? {}) as Record<string, unknown>; } catch { return stop("manifest-invalid", path); }
        };
        const a = await scripts(receipt.base), b = await scripts(receipt.candidate);
        for (const name of new Set([...Object.keys(a), ...Object.keys(b)])) {
          if (WATCHED_SCRIPT.test(name) && JSON.stringify(a[name]) !== JSON.stringify(b[name])) flag(`script-changed:${name}`, path);
        }
      }
      const statOnly = lockfile(path) || /^\.env(?:\.|$)/.test(basename(path));
      const fileDiff = await mustGit(["diff", "--no-ext-diff", "--no-textconv", "--no-renames", ...(statOnly ? ["--stat"] : ["--unified=3"]), receipt.base, receipt.candidate, "--", path]);
      patch += fileDiff + "\n";
      if (status !== "D") {
        const added = statOnly
          ? extractAddedLines(await mustGit(["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--unified=0", receipt.base, receipt.candidate, "--", path]))
          : extractAddedLines(fileDiff);
        addedLinesByPath.set(path, added);
        if (added.some(line => /gitleaks:allow/i.test(line))) flag("secret-scan-policy", path);
        if (added.some(line => /[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]/.test(line))) {
          flag("bidi-chars", path);
          add("bidi-chars", `${path}: added line contains bidirectional Unicode control characters`);
        }
        if (!statOnly && added.some(line => hasSecretPattern(line))) {
          flag("secret-in-diff", path);
          add("secret-in-diff", `${path}: added line matches a secret pattern`);
        }
      }
    }
    const resolvedTargeted = keys.filter(k => receipt.keys.resolved.includes(k));
    const workflowAudit = auditWorkflows({ baseTree, candidateTree, changedPaths: paths, resolvedTargetedKeys: resolvedTargeted, addedLinesByPath });
    for (const f of workflowAudit.flags) flag(f.code, f.path);
    for (const err of workflowAudit.errors) add(err.code, err.message);
    const unallowedFlags = receipt.flags.filter(f => !o.allowSensitive && !allowedFlags.includes(f.code));
    if (unallowedFlags.length) add("sensitive-diff", `Sensitive changes without authorization: ${[...new Set(unallowedFlags.map(f => f.code))].join(", ")}`);

    // Sensitive changes and a missing baseline must not execute candidate code.
    if (!missing.length && !unallowedFlags.length) {
      const uniquePins = [...new Map(workflowAudit.pins.map(p => [`${p.repo}@${p.sha}#${p.tag}`, p])).values()];
      // gh uses its own stored login; inherited token environment variables are never forwarded.
      const ghEnv = { ...env, GH_PROMPT_DISABLED: "1", GH_PAGER: "cat" };
      const api = async (endpoint: string): Promise<Record<string, unknown> | null> => {
        const r = await run("github", ["gh", "api", endpoint], o.worktree, ghEnv);
        if (r.code !== 0 || r.timedOut || r.truncated) {
          const invalid = /HTTP (404|422)/.test(r.stderr);
          receipt.commands.at(-1)!.verdict = invalid ? "fail" : "blocked";
          add(invalid ? "action-ref-invalid" : "github-unavailable", endpoint, invalid ? "fail" : "blocked");
          return null;
        }
        try {
          const value: unknown = JSON.parse(r.stdout);
          if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
          return value as Record<string, unknown>;
        } catch { add("github-invalid-response", endpoint, "blocked"); return null; }
      };
      for (const pin of uniquePins) {
        const { repo, sha, tag } = pin;
        const commit = await api(`repos/${repo}/commits/${sha}`);
        if (!commit) continue;
        if (typeof commit.sha !== "string" || commit.sha.toLowerCase() !== sha) { add("action-sha-mismatch", `${repo}: the API returned a different commit`); continue; }
        const encodedTag = tag.split("/").map(encodeURIComponent).join("/");
        const reference = await api(`repos/${repo}/git/ref/tags/${encodedTag}`);
        if (!reference) continue;
        let object = reference.object as { type?: string; sha?: string } | undefined;
        let depth = 0;
        let unavailable = false;
        while (object?.type === "tag" && object.sha && shaPattern.test(object.sha) && depth++ < 5) {
          const annotated = await api(`repos/${repo}/git/tags/${object.sha}`);
          if (!annotated) { unavailable = true; break; }
          object = annotated?.object as typeof object;
        }
        if (!unavailable && (object?.type !== "commit" || object.sha?.toLowerCase() !== sha)) add("action-tag-mismatch", `${repo}: ${tag} does not resolve to ${sha}`);
      }
      if (!receipt.reasons.some(r => r.verdict === "fail" || r.verdict === "blocked")) {
        if (o.commands.length && readdirSync(candidateTree).some(p => /^\.env(?:\.|$)/.test(p) && !/\.(?:example|sample|template)$/.test(p))) {
          add("dotenv-present", "Remove dotenv files before running verification commands", "blocked");
        } else if (o.commands.length) {
          const runHome = join(temporary, "run-home");
          const runTmp = join(temporary, "run-tmp");
          mkdirSync(runHome, { mode: 0o700 });
          mkdirSync(runTmp, { mode: 0o700 });
          const runEnv: Env = {
            ...(env.PATH ? { PATH: env.PATH } : {}),
            ...(env.LANG ? { LANG: env.LANG } : {}),
            HOME: runHome,
            TMPDIR: runTmp,
            XDG_CONFIG_HOME: join(runHome, ".config"),
            XDG_CACHE_HOME: join(runHome, ".cache"),
            XDG_DATA_HOME: join(runHome, ".local/share"),
          };
          let sandboxProfile: string | undefined;
          let linuxPrefix: string[] | undefined;
          const useMacSandbox = process.platform === "darwin";
          if (!useMacSandbox) {
            const bwrap = process.platform === "linux" ? findBwrap(environment) : null;
            if (!bwrap) add("sandbox-unavailable", sandboxUnavailableMessage(), "blocked");
            else {
              const homes = [...new Set([environment.HOME, homedir()].filter((h): h is string => Boolean(h)))];
              linuxPrefix = buildLinuxSandboxArgv({ homes, writable: [candidateTree, runHome, runTmp] });
              linuxPrefix[0] = bwrap;
            }
          }
          if (useMacSandbox) {
            if (!existsSync("/usr/bin/sandbox-exec")) {
              add("sandbox-unavailable", "macOS sandbox-exec is unavailable", "blocked");
            } else {
              const realHomes = [...new Set([environment.HOME, homedir()].filter((h): h is string => Boolean(h)))];
              const deniedReadPaths: string[] = [actualConfig, frozenCopy];
              if (o.config) deniedReadPaths.push(o.config);
              for (const h of realHomes) {
                for (const rel of CREDENTIAL_HOME_PATHS) {
                  deniedReadPaths.push(join(h, rel));
                }
              }
              sandboxProfile = join(temporary, "run.sb");
              writeFileSync(sandboxProfile, buildMacSandboxProfile({ candidateTree, runHome, runTmp, deniedReadPaths }), { mode: 0o400 });
            }
          }
          if (sandboxProfile || linuxPrefix) {
            for (const command of o.commands) {
              const argv = sandboxProfile
                ? ["/usr/bin/sandbox-exec", "-f", sandboxProfile, "/bin/sh", "-c", command]
                : [...linuxPrefix!, "/bin/sh", "-c", command];
              const r = await run("verification", argv, candidateTree, runEnv);
              if (sandboxProfile && r.code === 71 && r.stderr.includes("sandbox_apply")) {
                receipt.commands.at(-1)!.verdict = "blocked";
                add("sandbox-unavailable", "macOS sandbox-exec could not apply the sandbox profile", "blocked");
              } else if (r.timedOut || r.missing || r.code === 127 || r.code === 126) {
                add(r.timedOut ? "command-timeout" : "command-unavailable", command, "blocked");
              } else if (r.code !== 0) {
                add("command-failed", command);
              }
            }
          }
        }
      }
    }
    // First: nothing below may run git in a candidate whose .git was repointed.
    if (!candidateGitIntact() ||
        (await mustGit(["rev-parse", "HEAD"])) !== receipt.candidate ||
        (await mustGit(["rev-parse", "HEAD"], candidateTree)) !== receipt.candidate ||
        await mustGit(["status", "--porcelain=v1", "--untracked-files=normal"]) ||
        await mustGit(["status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=all"], candidateTree) ||
        fileHash(excludeFile) !== initialExcludeHash) add("candidate-changed", "The candidate changed during verification");
  } catch (error) {
    if (!(error instanceof Stop)) add("verification-error", String(error), "blocked");
  } finally {
    try {
      receipt.config.finalActualSha256 = fileHash(actualConfig);
      if (receipt.config.finalActualSha256 !== receipt.config.actualSha256 || (o.config && fileHash(o.config) !== receipt.config.frozenSha256)) {
        receipt.flags.push({ code: "niwa-config-changed", path: actualConfig });
        add("config-changed", "Niwa configuration changed during verification");
      }
      if (frozenCopy && fileHash(frozenCopy) !== hash(frozenBytes ?? "{}")) {
        receipt.flags.push({ code: "niwa-config-changed", path: frozenCopy });
        add("config-changed", "The private configuration used for scanning changed");
      }
      if (receipt.versions.niwa.launcherSha256 !== null && fileHash(o.niwa) !== receipt.versions.niwa.launcherSha256) {
        add("niwa-changed", "The Niwa launcher changed during verification");
      }
      if (niwaRepoRoot) {
        const finalNiwaGit = await git(["rev-parse", "HEAD"], niwaRepoRoot, [0, 128]);
        const finalNiwaStatus = await git(["status", "--porcelain=v1", "--", ...niwaStatusPaths(niwaDir, niwaRepoRoot)], niwaRepoRoot, [0, 128]);
        if (finalNiwaGit.code !== 0 || finalNiwaGit.stdout.trim() !== receipt.versions.niwa.git || finalNiwaStatus.stdout.trim()) {
          add("niwa-changed", "The Niwa repository changed during verification");
        }
      }
    } catch { add("config-unreadable", "Cannot recheck the Niwa configuration", "blocked"); }
    try { restoreCandidateGit(); } catch { /* The removal below reports it. */ }
    for (const [tree, field] of [[candidateTree, "candidateWorktreeRemoved"], [baseTree, "baseWorktreeRemoved"]] as const) {
      if (tree) {
        const result = await git(["worktree", "remove", "--force", tree]);
        receipt.cleanup[field] = result.code === 0;
        if (result.code !== 0) add("cleanup-failed", `Cannot unregister ${tree}`, "blocked");
      } else receipt.cleanup[field] = true;
    }
    if (temporary && receipt.cleanup.baseWorktreeRemoved && receipt.cleanup.candidateWorktreeRemoved) rmSync(temporary, { recursive: true, force: true });
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
  }
  receipt.verdict = receipt.reasons.some(r => r.verdict === "fail") ? "fail" : receipt.reasons.some(r => r.verdict === "blocked") ? "blocked" : receipt.reasons.some(r => r.verdict === "not-reproducible") ? "not-reproducible" : "pass";
  receipt.finishedAt = new Date().toISOString();
  // Never mutate the reviewed patch with regex redaction; hash the exact diff.
  receipt.patch.sha256 = hash(patch);
  // Atomic files, private permissions; the receipt is published after its patch.
  const atomic = (path: string, text: string) => {
    const temporaryFile = `${path}.${process.pid}.tmp`;
    writeFileSync(temporaryFile, text, { mode: privateMode(false), flag: "wx" });
    try { replaceFileSync(temporaryFile, path); } finally { rmSync(temporaryFile, { force: true }); }
  };
  atomic(`${o.out}.patch`, patch);
  const serialized = JSON.stringify(receipt, (_key, value: unknown) => typeof value === "string" ? redact(value, secrets) : value, 2) + "\n";
  atomic(o.out, serialized);
  return JSON.parse(serialized) as Receipt;
}

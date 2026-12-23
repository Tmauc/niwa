// K003 local-secrets. Repo scope: a thin wrapper around gitleaks (when installed) on the files git
// sees in the working tree (tracked, and untracked not ignored); the secrets themselves never leave this script (see fingerprinter). Machine scope: the active kubectl context, gcloud
// configuration and aws profile must not point to production (a word of productionPatterns).
// What the commands may run: gitleaks reads the repository's .gitleaks.toml and .gitleaksignore
// (regular expressions and allowlists: they can hide that repository's own findings, never run
// anything), does not follow symbolic links, and sends its report through a private pipe.
// Only the input tree uses a temporary folder (see visibleTree). `kubectl config current-context` only reads the kubeconfig: no server contacted, so no
// credential plugin (users[].exec) runs. gcloud and aws are never run: their files are read.
import { scryptSync } from "node:crypto";
import { copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import type { Scope } from "../../src/catalog";
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, finding, git, lstat, main, read, realPath, rel, run, scopeOf, which, within } from "../../src/kit";
import { type Finding, plural } from "../../src/run";
import { type LineSpan, type TestGroup, classifyTestGroup, inSpans, isTestPath, rustCfgTestSpans } from "./classify";

export interface Params {
  productionPatterns: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

type Leak = { RuleID?: string; Description?: string; File?: string; StartLine?: number; EndLine?: number; Fingerprint?: string; Secret?: string };
type ClassifiedLeak = { path: string; leak: Leak; group?: TestGroup };

const MAX_RUST_BYTES = 2 * 1024 * 1024;
const LISTED_FILES = 5;
const TEST_GROUPS: readonly TestGroup[] = ["generic-api-key", "private-key-stub"];

const GROUP_REASON: Record<TestGroup, string> = {
  "generic-api-key": "generic-api-key, test code, no provider prefix",
  "private-key-stub": "private-key, test code, no plausible key body",
};

const listed = (items: string[], max = LISTED_FILES) =>
  `${items.slice(0, max).join(", ")}${items.length > max ? ` and ${items.length - max} more` : ""}`;

const matchesText = (n: number) => `${n} ${n === 1 ? "match" : "matches"}`;

/** Beyond, the findings have no fingerprint (an ignore cannot name them one by one): ~40 ms each, within the runner's 60 s. */
const MAX_FINGERPRINTS = 100;

/**
 * Which secret a finding is about, for an ignore to cover that one and not the next. It is shown in
 * reports, so it must not give a weak secret away: scrypt makes each guess slow, the salt (rule and
 * path) rules out precomputed tables, and only 24 bits are kept: whatever the computing power, many
 * candidates share them, and a new secret has one chance in 16 million to be covered by an old ignore.
 */
function fingerprinter(): (rule: string, path: string, secret: string) => string | undefined {
  const known = new Map<string, string>();
  return (rule, path, secret) => {
    const key = [rule, path, secret].join("\0");
    if (!known.has(key) && known.size < MAX_FINGERPRINTS) known.set(key, scryptSync(secret, `niwa K003\0${rule}\0${path}`, 3).toString("hex"));
    return known.get(key);
  };
}

/**
 * The files git sees in the working tree (tracked, and untracked not ignored: never node_modules,
 * .next, dist or an ignored .env), hard-linked into `into` (a copy across volumes). gitleaks dir takes
 * one folder and reads it all, gitleaks stdin loses the file names: a tree of links keeps paths and
 * lines for the cost of a link per file. The index is the repository's, so hostile: a path absolute or
 * with `..`, a file reached through a linked folder (its real path outside the repository's), a link,
 * anything but a regular file (FIFO, device), a name colliding with one already linked (case) or a file
 * that cannot be linked or copied is passed over in silence, as an unreadable file is everywhere.
 */
function visibleTree(dir: string, into: string, env: Env): void {
  const realDir = realpathSync(dir);
  const made = new Set<string>();
  const realDirs = new Map<string, string>();
  const parentReal = (parent: string) => {
    let cached = realDirs.get(parent);
    if (cached === undefined) {
      cached = realPath(parent);
      realDirs.set(parent, cached);
    }
    return cached;
  };
  for (const path of new Set(git(dir, ["ls-files", "-z", "-co", "--exclude-standard"], env).out.split("\0").filter(Boolean))) {
    if (isAbsolute(path) || path.split(/[\\/]/).includes("..")) continue;
    const from = join(dir, path);
    const dirReal = parentReal(dirname(from));
    if (!within(dirReal, realDir)) continue;
    const fromStat = lstat(from);
    if (!fromStat || fromStat.isSymbolicLink() || !fromStat.isFile()) continue;
    const real = join(dirReal, basename(from));
    if (!within(real, realDir)) continue;
    const to = join(into, path);
    if (!within(to, into)) continue;
    try {
      if (!made.has(dirname(to))) {
        mkdirSync(dirname(to), { recursive: true });
        made.add(dirname(to));
      }
      linkSync(real, to);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EXDEV") continue; // EEXIST: a case collision, already linked
      try {
        copyFileSync(real, to);
      } catch {
        // unreadable: passed over
      }
    }
  }
}

function isLeak(value: unknown): value is Leak {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const leak = value as Leak;
  return typeof leak.RuleID === "string" && typeof leak.File === "string"
    && [leak.Secret, leak.Description, leak.Fingerprint].every((v) => v === undefined || typeof v === "string")
    && (leak.StartLine === undefined || Number.isInteger(leak.StartLine))
    && (leak.EndLine === undefined || Number.isInteger(leak.EndLine));
}

/** Never save or echo the report, including on parse errors and process failure. */
function leaksOf(dir: string, env: Env): ClassifiedLeak[] {
  const out = mkdtempSync(join(tmpdir(), "niwa-gitleaks-"));
  const tree = join(out, "tree");
  const cleanup = () => rmSync(out, { recursive: true, force: true });
  const onInt = () => {
    cleanup();
    process.exit(130);
  };
  const onTerm = () => {
    cleanup();
    process.exit(143);
  };
  process.on("SIGINT", onInt);
  process.on("SIGTERM", onTerm);
  try {
    mkdirSync(tree);
    visibleTree(dir, tree, env);
    // Run from the tree on ".": paths and fingerprints (.gitleaksignore) relative to the repository, as in it.
    const r = run("gitleaks", ["dir", ".", "--no-banner", "--exit-code", "0", "--log-level", "error", "--report-format", "json", "--report-path", "-"], env, { timeout: 50_000, cwd: tree, maxBuffer: 16 * 1024 * 1024 });
    if (!r) throw new Error("gitleaks not found");
    if (r.code === null) throw new Error("gitleaks: process killed, timeout (50 s) or output limit (16 MB) exceeded");
    if (r.code !== 0) throw new Error(`gitleaks failed (exit ${r.code}): gitleaks 8.19 or newer expected (dir command)`);
    const text = r.out.trim();
    if (!text) throw new Error("gitleaks: empty report (JSON on stdout expected)");
    let leaks: unknown;
    try {
      leaks = JSON.parse(text) ?? [];
    } catch {
      throw new Error("gitleaks: unreadable JSON report");
    }
    if (!Array.isArray(leaks) || !leaks.every(isLeak)) throw new Error("gitleaks: unexpected report (list of findings expected)");
    const rustSpans = new Map<string, LineSpan[]>();
    const spansFor = (resolved: string): LineSpan[] => {
      let cached = rustSpans.get(resolved);
      if (cached === undefined) {
        const source = within(resolved, tree) ? read(resolved, MAX_RUST_BYTES) : undefined;
        cached = source !== undefined ? rustCfgTestSpans(source) : [];
        rustSpans.set(resolved, cached);
      }
      return cached;
    };
    return leaks.map((leak) => {
      const resolved = resolve(tree, leak.File ?? "");
      const path = rel(tree, resolved);
      const id = leak.RuleID ?? "?";
      const inTestCode = isTestPath(path) || (path.endsWith(".rs") && (id === "generic-api-key" || id === "private-key") && inSpans(spansFor(resolved), leak.StartLine, leak.EndLine));
      const group = classifyTestGroup(id, leak.Secret, inTestCode);
      return { path, leak, ...(group ? { group } : {}) };
    });
  } finally {
    process.off("SIGINT", onInt);
    process.off("SIGTERM", onTerm);
    cleanup();
  }
}

function gitleaks(dir: string, env: Env): Outcome {
  if (!which("gitleaks", env)) return { skip: "gitleaks missing: install it (brew install gitleaks, or a release from https://github.com/gitleaks/gitleaks) to search repositories for secrets" };
  const fingerprint = fingerprinter();
  const out: Finding[] = [];
  const grouped = new Map<TestGroup, ClassifiedLeak[]>();
  for (const entry of leaksOf(dir, env)) {
    if (entry.group) {
      const bucket = grouped.get(entry.group) ?? [];
      bucket.push(entry);
      grouped.set(entry.group, bucket);
      continue;
    }
    const { path, leak: l } = entry;
    const mask = (text: string) => l.Secret ? text.replaceAll(l.Secret, "***") : text;
    const id = l.RuleID ?? "?";
    const print = l.Secret ? fingerprint(id, path, l.Secret) : undefined;
    out.push({
      ...finding("SECRET", "high",
        `probable secret (gitleaks ${mask(id)}: ${mask(l.Description ?? "")}): remove it from the file and read it from the environment; if it was committed or shared, revoke it. False positive: add "${mask(l.Fingerprint ?? "")}" to .gitleaksignore${print ? `, or ignore fingerprint ${print} in the niwa config` : ""}.`,
        mask(path), mask(id), l.StartLine),
      ...(print ? { fingerprint: print } : {}),
    });
  }
  for (const group of TEST_GROUPS) {
    const entries = grouped.get(group);
    if (!entries || entries.length === 0) continue;
    const secrets = [...new Set(entries.map((e) => e.leak.Secret).filter((s): s is string => Boolean(s)))];
    const maskAll = (text: string) => secrets.reduce((acc, s) => acc.replaceAll(s, "***"), text);
    const files = [...new Set(entries.map((e) => maskAll(e.path)))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    out.push(finding(
      "SECRET-TEST",
      "low",
      `${matchesText(entries.length)} in ${plural(files.length, "file")} (${GROUP_REASON[group]}): ${listed(files)}. Check with \`gitleaks dir <file> --redact\`. Ignore group: rule "SECRET-TEST", id "${group}".`,
      undefined,
      group,
    ));
  }
  return out;
}

/** A pattern as a whole word: no letter or digit before it, no letter after it (prod01 and eu-prod1 are production, products is not). */
const production = (patterns: string[]) => (name: string) =>
  patterns.some((p) => new RegExp(`(^|[^a-z0-9])${p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z]|$)`, "i").test(name));

/** `key = value` of one [section] of an INI file (gcloud, aws). */
function ini(text: string, section: string): Record<string, string> {
  const out: Record<string, string> = {};
  let current = "";
  for (const line of text.split("\n")) {
    const head = /^\s*\[(.+)\]\s*$/.exec(line);
    if (head) current = head[1]!.trim();
    else if (current === section) {
      const kv = /^\s*([\w.-]+)\s*=\s*(.*?)\s*$/.exec(line);
      if (kv) out[kv[1]!] = kv[2]!;
    }
  }
  return out;
}

function machine(home: string, params: Params, env: Env): Outcome {
  const isProd = production(params.productionPatterns);
  const out: Finding[] = [];
  let seen = false;

  const kube = run("kubectl", ["config", "current-context"], env);
  if (kube) seen = true;
  const context = kube?.code === 0 ? kube.out.trim() : "";
  // No context at all is also an exit 1, and a good one.
  if (kube && kube.code !== 0 && !/current-context is not set/i.test(kube.err)) {
    out.push(finding("UNREAD", "low", `active kubectl context unknown (kubectl config current-context ${kube.code === null ? "timed out" : `exits ${kube.code}`}): run it to see why.`, undefined, "kubectl"));
  }
  if (context && isProd(context)) {
    out.push(finding("KUBE-PROD", "high",
      `active kubectl context "${context}" (production): every kubectl command, an agent's included, targets it. Switch back to a non-production context (kubectl config use-context <other>) or keep none (kubectl config unset current-context); target production explicitly (--context ${context}).`,
      undefined, "kubectl"));
  }

  const gdir = env.CLOUDSDK_CONFIG || (process.platform === "win32" && env.APPDATA ? join(env.APPDATA, "gcloud") : join(home, ".config", "gcloud"));
  if (existsSync(gdir) || env.CLOUDSDK_CORE_PROJECT || env.CLOUDSDK_ACTIVE_CONFIG_NAME) {
    seen = true;
    const active = env.CLOUDSDK_ACTIVE_CONFIG_NAME || read(join(gdir, "active_config"))?.trim() || "default";
    const project = env.CLOUDSDK_CORE_PROJECT || ini(read(join(gdir, "configurations", `config_${active}`)) ?? "", "core").project || "";
    if (isProd(active) || (project && isProd(project))) {
      out.push(finding("GCLOUD-PROD", "high",
        `active gcloud configuration "${active}"${project ? `, project "${project}"` : ""} (production): every gcloud command targets it. Activate a non-production configuration (gcloud config configurations activate <other>) or remove the project (gcloud config unset project); target production explicitly (--project).`,
        undefined, "gcloud"));
    }
  }

  const awsConfig = env.AWS_CONFIG_FILE || join(home, ".aws", "config");
  const variable = env.AWS_PROFILE ? "AWS_PROFILE" : env.AWS_DEFAULT_PROFILE ? "AWS_DEFAULT_PROFILE" : undefined;
  const profile = (variable && env[variable]) || "default";
  if (variable || existsSync(awsConfig)) seen = true;
  // The active profile's section: [default], or [profile <name>].
  const section = ini(read(awsConfig) ?? "", profile === "default" ? "default" : `profile ${profile}`);
  const hit = ["role_arn", "source_profile", "sso_account_name", "sso_session", "sso_role_name"].find((k) => section[k] && isProd(section[k]!));
  if (variable && isProd(profile)) {
    out.push(finding("AWS-PROD", "high",
      `active aws profile "${profile}" (variable ${variable}): production. Remove it from the shell environment (unset AWS_PROFILE AWS_DEFAULT_PROFILE, and from ~/.zshrc or ~/.bashrc); target production explicitly (--profile ${profile}).`,
      undefined, "aws"));
  } else if (hit) {
    out.push(finding("AWS-PROD", "high",
      `the active aws profile "${profile}"${variable ? ` (variable ${variable})` : ""} (${rel(home, awsConfig)}) targets production (${hit} = ${section[hit]}): every aws command without --profile hits it. ${variable ? `Remove ${variable} from the shell environment` : "Rename this profile (for example [profile prod]) and keep a non-production default or none"}; target production explicitly (--profile).`,
      rel(home, awsConfig), "aws"));
  }
  return seen ? out : { skip: "no kubectl, no gcloud or aws configuration: no cloud context to check" };
}

export function check(target: string, scope: Scope, params: Params = DEFAULTS, env: Env = process.env): Outcome {
  if (params.productionPatterns.length === 0 || !params.productionPatterns.every((p) => typeof p === "string" && p.trim() !== "")) {
    throw new Error("productionPatterns: list of non-blank words expected");
  }
  return scope === "repo" ? gitleaks(target, env) : machine(target, params, env);
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir(), scopeOf(process.env)));

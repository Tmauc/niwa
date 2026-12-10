// K003 local-secrets. Repo scope: a thin wrapper around gitleaks (when installed) on the files git
// sees in the working tree (tracked, and untracked not ignored), secrets redacted by gitleaks itself. Machine scope: the active kubectl context, gcloud
// configuration and aws profile must not point to production (a word of productionPatterns).
// What the commands may run: gitleaks reads the repository's .gitleaks.toml and .gitleaksignore
// (regular expressions and allowlists: they can hide that repository's own findings, never run
// anything), does not follow symbolic links, and writes only its report, in a private temporary
// folder, where the files it reads are linked (see visibleTree). `kubectl config current-context` only reads the kubeconfig: no server contacted, so no
// credential plugin (users[].exec) runs. gcloud and aws are never run: their files are read.
import { copyFileSync, existsSync, linkSync, mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import type { Scope } from "../../src/catalog";
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, finding, git, lstat, main, read, realPath, rel, run, scopeOf, which, within } from "../../src/kit";
import type { Finding } from "../../src/run";

export interface Params {
  productionPatterns: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);

type Leak = { RuleID?: string; Description?: string; File?: string; StartLine?: number; Fingerprint?: string };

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
  // ponytail: one link per file, ~15 s for 42k files on a loaded machine; such a repository may still pass niwa's 60 s only when run alone. Scan the subfolders holding nothing ignored as wholes if it matters.
  const realDir = realpathSync(dir);
  const made = new Set<string>();
  for (const path of new Set(git(dir, ["ls-files", "-z", "-co", "--exclude-standard"], env).out.split("\0").filter(Boolean))) {
    if (isAbsolute(path) || path.split(/[\\/]/).includes("..")) continue;
    const from = join(dir, path);
    const real = realPath(from);
        if (!within(real, realDir) || lstat(from)?.isSymbolicLink() || !lstat(real)?.isFile()) continue;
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

function gitleaks(dir: string, env: Env): Outcome {
  if (!which("gitleaks", env)) return { skip: "gitleaks missing: install it (brew install gitleaks, or a release from https://github.com/gitleaks/gitleaks) to search repositories for secrets" };
  const out = mkdtempSync(join(tmpdir(), "niwa-gitleaks-"));
  const report = join(out, "report.json");
  const tree = join(out, "tree");
  try {
    mkdirSync(tree);
    visibleTree(dir, tree, env);
    // Run from the tree on ".": paths and fingerprints (.gitleaksignore) relative to the repository, as in it.
    const r = run("gitleaks", ["dir", ".", "--no-banner", "--redact", "--exit-code", "0", "--log-level", "error", "--report-format", "json", "--report-path", report], env, { timeout: 50_000, cwd: tree });
    if (!r) throw new Error("gitleaks not found");
    if (r.code === null) throw new Error("gitleaks: timeout exceeded (50 s) on this repository");
    if (r.code !== 0) throw new Error(`gitleaks failed (exit ${r.code}): gitleaks 8.19 or newer expected (dir command)`);
    // No leak may be written as [], null (a nil Go slice) or nothing at all.
    const text = read(report)?.trim();
    let leaks: unknown;
    try {
      leaks = JSON.parse(text || "[]") ?? [];
    } catch {
      throw new Error("gitleaks: unreadable JSON report");
    }
    if (!Array.isArray(leaks)) throw new Error("gitleaks: unexpected report (list expected)");
    return (leaks as Leak[]).map((l) => {
      const path = rel(tree, resolve(tree, l.File ?? ""));
      return finding("SECRET", "high",
        `probable secret (gitleaks ${l.RuleID}: ${l.Description ?? ""}): remove it from the file and read it from the environment; if it was committed or shared, revoke it. False positive: add "${l.Fingerprint ?? ""}" to .gitleaksignore.`,
        path, l.RuleID ?? "?", l.StartLine);
    });
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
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

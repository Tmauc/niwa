// The K001 findings niwa can fix by itself: the edit follows from the rule and the parameters, without
// network nor judgement. Pure text to text. Each edit is a line changed or inserted, then proven: the
// file is parsed before and after, and only the expected settings may differ. Otherwise: by hand.
import { basename, dirname } from "node:path";
import { asObject } from "../../src/kit";
import type { Finding } from "../../src/run";
import { POLICY, type Params, composeImages, ecosystems, isComposeFile, isDockerfile, updatesOf } from "./check";

export type Fix = { path: string; text: string } | { byHand: string };

export interface Repo {
  params: Params;
  /** Paths of every file, with /. */
  files: Set<string>;
  /** Text of a file with the previous fixes applied, undefined when missing. */
  read(path: string): string | undefined;
  /** Text of a file as found. */
  original(path: string): string | undefined;
  /** Whether an ignore of the config covers a finding. */
  ignored(f: Pick<Finding, "rule" | "path" | "id">): boolean;
}

const WORKSPACE = "pnpm-workspace.yaml";
const BUNFIG = "bunfig.toml";
const byHand = (why: string): Fix => ({ byHand: why });

// ---------- Text edits, line endings kept ----------

const append = (text: string, added: string[]) => {
  const eol = /\r?\n/.exec(text)?.[0] ?? "\n";
  return (text === "" || text.endsWith("\n") ? text : text + eol) + added.map((l) => l + eol).join("");
};

function insertAfter(text: string, at: number, added: string[]): string {
  const lines = text.split("\n");
  if (at === lines.length - 1) return append(text, added);
  const cr = lines[at]!.endsWith("\r") ? "\r" : "";
  lines.splice(at + 1, 0, ...added.map((l) => l + cr));
  return lines.join("\n");
}

const replaceLine = (text: string, at: number, line: string) => text.split("\n").with(at, line).join("\n");

/** Sets `key: value` at the top level of a YAML file; undefined when the key is there in a form not understood. */
function setYaml(text: string, key: string, value: string): string | undefined {
  const lines = text.split("\n");
  const at = lines.flatMap((l, i) => (new RegExp(`^\\uFEFF?["']?${key}["']?\\s*:`).test(l) ? [i] : []));
  if (at.length === 0) return append(text, [`${key}: ${value}`]);
  const m = new RegExp(`^(${key}:[ \\t]+)(["']?)[\\w.-]+\\2((?:[ \\t]+#.*)?\\s*)$`).exec(lines[at[0]!]!);
  return at.length === 1 && m ? replaceLine(text, at[0]!, `${m[1]}${value}${m[3]}`) : undefined;
}

/** Sets `key = value` in a table of a TOML file; undefined when the table or the key is in a form not understood. */
function setToml(text: string, table: string, key: string, value: string): string | undefined {
  const lines = text.split("\n");
  const name = table.replaceAll(".", "\\.");
  const heads = lines.flatMap((l, i) => (new RegExp(`^\\s*\\[\\s*${name}\\s*\\]\\s*(?:#.*)?\\s*$`).test(l) ? [i] : []));
  if (heads.length === 0) {
    const known = table.split(".").reduce<unknown>((o, k) => asObject(o)[k], Bun.TOML.parse(text));
    // The table exists without its header: fine through a sub-table ([tool.uv.sources]), else written in another form.
    if (known !== undefined && !lines.some((l) => new RegExp(`^\\s*\\[\\[?${name}\\.`).test(l))) return undefined;
    return append(text, [...(text.trim() === "" || /\n\r?\n$/.test(text) ? [] : [""]), `[${table}]`, `${key} = ${value}`]);
  }
  const start = heads[0]!;
  const next = lines.findIndex((l, i) => i > start && /^\s*\[/.test(l));
  const at = lines.flatMap((l, i) => (i > start && (next < 0 || i < next) && new RegExp(`^\\s*["']?${key}["']?\\s*=`).test(l) ? [i] : []));
  if (heads.length > 1 || at.length > 1) return undefined;
  if (at.length === 0) return insertAfter(text, start, [`${key} = ${value}`]);
  const m = new RegExp(`^(\\s*${key}\\s*=\\s*)(?:\\d[\\d_]*|true|false|"[^"\\\\]*"|'[^']*')(\\s*(?:#.*)?\\s*)$`).exec(lines[at[0]!]!);
  return m ? replaceLine(text, at[0]!, `${m[1]}${value}${m[2]}`) : undefined;
}

// ---------- Proof: only the expected settings differ ----------

/** Every scalar (or empty container) of a parsed file by its path (/jobs/a/steps/0/run). Bounded: YAML aliases can expand without end. */
function leaves(value: unknown): Map<string, string> {
  const out = new Map<string, string>();
  let budget = 20_000_000;
  const visit = (v: unknown, path: string) => {
    const entries = typeof v === "object" && v !== null ? Object.entries(v) : [];
    if (entries.length > 0) return entries.forEach(([k, child]) => visit(child, `${path}/${k.replaceAll("/", "~1")}`));
    const text = JSON.stringify(v) ?? "";
    budget -= path.length + text.length + 100;
    if (budget < 0) throw new Error("too large once parsed");
    out.set(path, text);
  };
  visit(value, "");
  return out;
}

/** The fix when `after` differs from `before` only in settings `expected` accepts (value: JSON, undefined when gone), by hand otherwise. */
function proven(path: string, before: string, after: string | undefined, expected: (path: string, value: string | undefined, previous: string | undefined) => boolean): Fix {
  const parser = path.endsWith(".toml") ? Bun.TOML : Bun.YAML;
  if (after === undefined) return byHand("the setting is written in a form niwa does not edit");
  let from: Map<string, string>;
  let to: Map<string, string>;
  try {
    [from, to] = [leaves(parser.parse(before)), leaves(parser.parse(after))];
  } catch {
    return byHand("the file is not in a form niwa can parse");
  }
  const changed = [...new Set([...from.keys(), ...to.keys()])].filter((k) => from.get(k) !== to.get(k));
  // An empty table (or file) is a leaf, gone once a setting is added in it.
  const filled = (k: string) => !to.has(k) && ["null", "{}"].includes(from.get(k)!) && [...to.keys()].some((c) => c.startsWith(`${k}/`));
  const fine = changed.length > 0 && changed.every((k) => expected(k, to.get(k), from.get(k)) || filled(k));
  return fine ? { path, text: after } : byHand("the edit would change something else in the file");
}

const setting = (path: string, value: string) => (p: string, v: string | undefined) => p === path && v === value;

// ---------- Versions ----------

/** [major, minor] of the package manager pinned in package.json, undefined when not pinned. */
function pinned(repo: Repo, name: string): [number, number] | undefined {
  const pkg = asObject(JSON.parse(repo.read("package.json") || "{}"));
  const dev = asObject(asObject(pkg.devEngines).packageManager);
  const version = dev.name === name ? String(dev.version) : String(pkg.packageManager ?? "").startsWith(`${name}@`) ? String(pkg.packageManager).slice(name.length + 1) : "";
  const m = /^\D{0,3}(\d+)\.(\d+)/.exec(version);
  return m ? [Number(m[1]), Number(m[2])] : undefined;
}

const older = (v: [number, number] | undefined, [major, minor]: [number, number]) => v !== undefined && (v[0] < major || (v[0] === major && v[1] < minor));

// ---------- One function per rule ----------

function workspace(repo: Repo, key: string, value: string): Fix {
  if (older(pinned(repo, "pnpm"), [10, 16])) return byHand("the pinned pnpm is older than 10.16, which ignores minimumReleaseAge: upgrade it first");
  const text = repo.read(WORKSPACE);
  if (text === undefined) return byHand(`no ${WORKSPACE}`);
  // pnpm resolves YAML merges and rejects duplicate keys, while Bun may silently take the last value.
  const keys = new Set<string>();
  for (const line of text.split(/\r?\n/)) {
    const key = /^\uFEFF?["']?([\w.-]+|<<)["']?\s*:/.exec(line)?.[1];
    if (/^(?:---|\.\.\.)(?:\s|$)/.test(line) || key === "<<" || (key && keys.has(key))) return byHand("ambiguous workspace YAML: check merged keys, duplicate keys and document boundaries");
    if (key) keys.add(key);
  }
  return proven(WORKSPACE, text, setYaml(text, key, value), setting(`/${key}`, /^\d+$|^true$/.test(value) ? value : JSON.stringify(value)));
}

function jsAge(repo: Repo): Fix {
  const minutes = String(repo.params.minReleaseAgeDays * 24 * 60);
  if (repo.read(WORKSPACE) !== undefined) return workspace(repo, "minimumReleaseAge", minutes);
  if (!repo.files.has("pnpm-lock.yaml")) return byHand("no pnpm-lock.yaml: moving a repository to pnpm is a choice");
  const version = pinned(repo, "pnpm");
  if (!version || older(version, [10, 16])) return byHand(`pin pnpm 10.16 or newer first: an older one ignores these settings, or refuses a ${WORKSPACE} without packages`);
  const policies = Object.entries(POLICY).filter(([id]) => !repo.ignored({ rule: "JS-POLICY", path: WORKSPACE, id }));
  return { path: WORKSPACE, text: append("", [["minimumReleaseAge", minutes], ...policies].map(([k, v]) => `${k}: ${v}`)) };
}

function bunfig(repo: Repo, key: string, value: string): Fix {
  const text = repo.read(BUNFIG) ?? "";
  try {
    return proven(BUNFIG, text, setToml(text, "install", key, value), setting(`/install/${key}`, value));
  } catch {
    return byHand("the file is not in a form niwa can parse");
  }
}

const OWN_SCRIPTS = ["preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare"];

function bunBuilds(repo: Repo): Fix {
  const scripts = (path: string) => asObject(asObject(JSON.parse(repo.read(path) || "{}")).scripts);
  const root = asObject(JSON.parse(repo.read("package.json") || "{}"));
  const packages = root.workspaces ? [...repo.files].filter((f) => basename(f) === "package.json") : ["package.json"];
  for (const path of packages) {
    const own = OWN_SCRIPTS.find((s) => s in scripts(path));
    if (own) return byHand(`ignoreScripts would also skip the "${own}" script of ${path}: choose it, or a trustedDependencies allowlist`);
  }
  return bunfig(repo, "ignoreScripts", "true");
}

function pyAge(repo: Repo): Fix {
  if (repo.files.has("uv.toml")) return byHand("uv.toml takes precedence over [tool.uv]: set exclude-newer there");
  const path = "pyproject.toml";
  const text = repo.read(path) ?? "";
  const days = `"${repo.params.minReleaseAgeDays} days"`;
  try {
    if (!repo.files.has("uv.lock") && asObject(asObject(Bun.TOML.parse(text)).tool).uv === undefined) return byHand("neither uv.lock nor [tool.uv]: moving a project to uv is a choice");
    return proven(path, text, setToml(text, "tool.uv", "exclude-newer", days), setting("/tool/uv/exclude-newer", days));
  } catch {
    return byHand("the file is not in a form niwa can parse");
  }
}

const INSTALLS: Record<string, { command: RegExp; flag: string; locks: string[] }> = {
  "pnpm install": { command: /\bpnpm (?:install|i)\b/g, flag: "--frozen-lockfile", locks: ["pnpm-lock.yaml"] },
  "bun install": { command: /\bbun (?:install|i)\b/g, flag: "--frozen-lockfile", locks: ["bun.lock", "bun.lockb"] },
  "uv sync": { command: /\buv sync\b/g, flag: "--locked", locks: ["uv.lock"] },
};
/** Options that say nothing about which versions are installed. Any other word (a package name, -g, --upgrade) is by hand. */
const HARMLESS = /^--(?:prefer-offline|offline|ignore-scripts|silent|verbose|recursive|prod|production|dev|no-dev|no-optional|no-progress|all-extras|all-groups|all-packages|(?:reporter|extra|group|no-group|python)=[\w.-]+)$/;

/** Check what the shell receives after YAML folding and unquoting, including the preceding lines. */
function plainInstall(before: string, after: string, install: { command: RegExp; flag: string }): boolean {
  const lines = before.split("\n");
  const changed = after.split("\n");
  const at = lines.findIndex((line, i) => line !== changed[i]);
  if (at < 0 || lines.length !== changed.length || /<<|['"`\\$]|\b(?:cd|pushd)\b/.test(before)) return false;
  const line = lines[at]!;
  let plain = true;
  const edited = line.replace(install.command, (command, pos: number) => {
    const prefix = line.slice(0, pos);
    const rest = line.slice(pos + command.length);
    const options = rest.split(/&&|\|\||[;|]|\s+#/, 1)[0]!;
    plain &&= !prefix.includes("#") && /(?:^|&&|\|\||;)\s*$/.test(prefix) && /^(?:\s|$)/.test(options)
      && options.split(/\s+/).filter(Boolean).every((o) => HARMLESS.test(o));
    return `${command} ${install.flag}`;
  });
  return plain && lines.with(at, edited).join("\n") === after;
}

function ciFrozen(f: Finding, repo: Repo): Fix {
  const path = f.path ?? "";
  const install = INSTALLS[(f.id ?? "").replace(/#\d+$/, "")];
  const text = repo.read(path);
  const line = text?.split("\n")[(f.line ?? 0) - 1];
  if (!install || text === undefined || line === undefined) return byHand("command not found in the file");
  if (!install.locks.some((l) => repo.files.has(l))) return byHand(`no ${install.locks[0]} at the root: a frozen install would fail`);
  if (/^\s*working-directory:/m.test(text)) return byHand("the workflow uses working-directory: check that the lockfile is in the folder of this step");
  let clear = !(text.split("\n")[f.line! - 2] ?? "").trimEnd().endsWith("\\");
  const edited = line.replace(install.command, (command, at: number) => {
    const before = line.slice(0, at).replace(/^\s*(?:-\s+)?(?:run:\s*["']?)?/, "");
    const options = line.slice(at + command.length).split(/&&|\|\||[;|#"')]/, 1)[0]!;
    clear &&= /^$|(?:&&|\|\||;)\s*$/.test(before) && /^(?:\s|$)/.test(options) && options.split(/\s+/).filter(Boolean).every((o) => HARMLESS.test(o));
    return `${command} ${install.flag}`;
  });
  if (!clear) return byHand("not a plain install command: niwa cannot tell where the option goes");
  let runs = 0;
  return proven(path, text, replaceLine(text, f.line! - 1, edited), (p, script, previous) => {
    runs++;
    // One run script changed, which stays in the root folder and embeds no other text.
    return runs === 1 && /^\/jobs\/[^/]+\/steps\/\d+\/run$/.test(p) && script?.startsWith('"') === true && previous?.startsWith('"') === true
      && plainInstall(JSON.parse(previous), JSON.parse(script), install);
  });
}

// ---------- Dependabot ----------

const dependabot = (repo: Repo) => (repo.files.has(".github/dependabot.yml") || !repo.files.has(".github/dependabot.yaml") ? ".github/dependabot.yml" : ".github/dependabot.yaml");
const indent = (line: string) => /^ */.exec(line)![0].length;
const blank = (line: string) => line.trim() === "";
const comment = (line: string) => line.trimStart().startsWith("#");

/** The entries of `updates`: first line, column of the dash and of the keys, ecosystem, and whether the delay is too short (as the check reads it). */
function understood(text: string, days: number) {
  const lines = text.split("\n");
  const starts = lines.flatMap((l, i) => {
    const m = /^( *)(- +)package-ecosystem:\s*["']?([\w-]+)/.exec(l);
    return m ? [{ line: i, dash: m[1]!.length, keys: m[1]!.length + m[2]!.length, name: m[3]! }] : [];
  });
  const updates = updatesOf(text, days);
  if (!starts.length || starts.length !== updates.length || starts.some((s, i) => s.name !== updates[i]!.name)) return undefined;
  return starts.map((s, i) => {
    // Up to the next line that is not deeper than the dash.
    const end = lines.findIndex((l, n) => n > s.line && !blank(l) && !comment(l) && indent(l) <= s.dash);
    return { ...s, end: end < 0 ? lines.length : end, short: updates[i]!.short };
  });
}

const NOT_UNDERSTOOD = byHand("the updates list is written in a form niwa does not edit");

function cooldown(f: Finding, repo: Repo): Fix {
  const days = repo.params.minReleaseAgeDays;
  const path = dependabot(repo);
  const text = repo.read(path) ?? "";
  // "npm#2": the second npm entry with the finding, counted in the file as found. Entries keep their rank.
  const [, name, rank] = /^(.*?)(?:#(\d+))?$/.exec(f.id ?? "")!;
  const at = updatesOf(repo.original(path) ?? "", days).flatMap((e, i) => (e.short && e.name === name ? [i] : []))[Number(rank ?? 1) - 1];
  const entry = at === undefined ? undefined : understood(text, days)?.[at];
  if (!entry) return NOT_UNDERSTOOD;
  const lines = text.split("\n");
  const inside = (from: number, column: number, re: RegExp) => lines.findIndex((l, i) => i > from && i < entry.end && (column < 0 || indent(l) === column) && re.test(l));
  const head = inside(entry.line, entry.keys, /^ *cooldown:/);
  let after: string | undefined;
  if (head < 0) after = insertAfter(text, entry.line, [`${" ".repeat(entry.keys)}cooldown:`, `${" ".repeat(entry.keys + 2)}default-days: ${days}`]);
  else if (/^ *cooldown:\s*(?:#.*)?\s*$/.test(lines[head]!)) {
    const own = inside(head, -1, /^ *default-days:/);
    const child = lines.slice(head + 1, entry.end).find((l) => !blank(l) && !comment(l));
    const column = child && indent(child) > entry.keys ? indent(child) : entry.keys + 2;
    after = own < 0 ? insertAfter(text, head, [`${" ".repeat(column)}default-days: ${days}`]) : replaceLine(text, own, lines[own]!.replace(/(default-days:\s*)\d+/, `$1${days}`));
  }
  const place = `/updates/${at}/cooldown`;
  return proven(path, text, after, setting(`${place}/default-days`, String(days)));
}

const RENOVATE = ["renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", ".github/renovate.json", ".github/renovate.json5"];

const dirOf = (f: string) => (dirname(f) === "." ? "/" : `/${dirname(f)}`);

function safeRead(repo: Repo, path: string): string | undefined {
  try {
    return repo.read(path);
  } catch {
    return undefined;
  }
}

function composeDirs(repo: Repo): string[] {
  const dirs = new Set<string>();
  for (const f of repo.files) {
    if (!isComposeFile(f)) continue;
    const text = safeRead(repo, f);
    if (text !== undefined && composeImages(text).length > 0) dirs.add(dirOf(f));
  }
  return [...dirs].sort();
}

/** A Dependabot entry: weekly (Dependabot's own usual interval), at the root, or where the Dockerfiles / Compose files are. */
function newEntry(name: string, repo: Repo): string[] {
  const found =
    name === "docker"
      ? [...new Set([...repo.files].filter(isDockerfile).map(dirOf))].sort()
      : name === "docker-compose"
        ? composeDirs(repo)
        : ["/"];
  const dirs = found.length > 0 ? found : ["/"];
  const quoted = dirs.map((d) => (/^[\w./-]+$/.test(d) ? d : JSON.stringify(d)));
  return [
    `- package-ecosystem: ${name}`,
    ...(quoted.length === 1 ? [`  directory: ${quoted[0]}`] : ["  directories:", ...quoted.map((d) => `    - ${d}`)]),
    "  schedule:",
    "    interval: weekly",
    "  cooldown:",
    `    default-days: ${repo.params.minReleaseAgeDays}`,
  ];
}

function depsBot(f: Finding, repo: Repo): Fix {
  const renovate = RENOVATE.find((r) => repo.files.has(r));
  if (renovate) return byHand(`${renovate}: Renovate already does it, turn off the dependabot family or ignore the rule`);
  const path = dependabot(repo);
  const text = repo.read(path);
  const { checks, minReleaseAgeDays: days } = repo.params;
  if (text === undefined) {
    const needed = ecosystems(repo.files, {
      js: checks.includes("js") && repo.files.has("package.json"),
      python: checks.includes("python") && repo.files.has("pyproject.toml"),
      docker: checks.includes("docker"),
      dockerCompose: checks.includes("docker") && composeDirs(repo).length > 0,
    }).filter((id) => !repo.ignored({ rule: "DEPS-BOT", path, id }));
    if (needed.length === 0) return byHand("every ecosystem is ignored by the config");
    return { path, text: append("", ["version: 2", "updates:", ...needed.flatMap((e) => newEntry(e, repo)).map((l) => `  ${l}`)]) };
  }
  const found = understood(text, days);
  const last = found?.at(-1);
  if (!f.id || !found || !last) return NOT_UNDERSTOOD;
  // After the last line of the last entry, its indented comments included.
  const lines = text.split("\n");
  let end = last.end - 1;
  while (end > last.line && (blank(lines[end]!) || indent(lines[end]!) <= last.dash)) end--;
  const after = insertAfter(text, end, newEntry(f.id, repo).map((l) => " ".repeat(last.dash) + l));
  return proven(path, text, after, (p, v) => p.startsWith(`/updates/${found.length}/`) && v !== undefined);
}

export const FIXERS: Record<string, (f: Finding, repo: Repo) => Fix> = {
  "JS-AGE": (_, repo) => jsAge(repo),
  "JS-POLICY": (f, repo) => workspace(repo, f.id ?? "", POLICY[f.id ?? ""] ?? ""),
  "BUN-AGE": (_, repo) =>
    older(pinned(repo, "bun"), [1, 3]) ? byHand("the pinned Bun is older than 1.3, which ignores minimumReleaseAge: upgrade it first") : bunfig(repo, "minimumReleaseAge", String(repo.params.minReleaseAgeDays * 24 * 60 * 60)),
  "BUN-BUILDS": (_, repo) => bunBuilds(repo),
  "PY-AGE": (_, repo) => pyAge(repo),
  "CI-FROZEN": ciFrozen,
  "DEPS-BOT": depsBot,
  "DEPS-COOLDOWN": cooldown,
};

/** Why the other rules are left to a person. */
export const BY_HAND: Record<string, string> = {
  SECRET: "revoke the token, then reference an environment variable (${VAR}) in .npmrc",
  "DOCKER-PIPE": "replace curl/wget | sh with COPY --from=<pinned image> (e.g. ghcr.io/astral-sh/uv:<ver>) or a pinned download with checksum verification",
  "JS-BUILDS": "remove dangerouslyAllowAllBuilds and list only reviewed packages in allowBuilds (find candidates with pnpm ignored-builds)",
  "JS-BUILDS-FORM": "replace onlyBuiltDependencies with allowBuilds (<pkg>: true) after reviewing each package; find blocked ones with pnpm ignored-builds",
  "BUN-LOCK": "resolving a lockfile needs the network: run bun install --save-text-lockfile to generate bun.lock and remove any foreign lockfile",
  "JS-LOCK": "resolving a lockfile needs the network: run pnpm import (from npm/yarn) or pnpm install, and diff resolved versions",
  "PY-LOCK": "resolving a lockfile needs the network: run uv lock and commit uv.lock",
  "JS-PNPM": "migrate from npm/yarn in its own commit: run pnpm import, delete the foreign lockfile, and check scripts and CI",
  "PY-PIN": "pin every line in requirements*.txt with == (or migrate to pyproject.toml + uv.lock)",
  "PY-UV": 'set required-version = ">=0.9.17" after checking local machines and CI: older uv ignores relative exclude-newer',
  "DOCKER-PIP": "pin versions with ==/--require-hashes, or install with uv sync --locked",
  "DOCKER-UNREAD": "review the Compose file and check uninspected images by hand",
  "DOCKER-PIN": "pin image to an exact version tag (or tag@sha256:digest) >= 7 days old; when replacing a floating tag, prefer the exact tag with the same digest",
  "DOCKER-NPM": "replace npm in the Dockerfile with pnpm install --frozen-lockfile or bun install --frozen-lockfile",
  "CI-PIN": "pin to a 40-char commit SHA (# vX.Y.Z) of a release >= 7 days old: list releases with gh api repos/<o>/<r>/releases, then gh api repos/<o>/<r>/commits/<tag> --jq .sha",
  "CI-NPM": "replace npm in CI with pnpm install --frozen-lockfile (pnpm/action-setup reads devEngines/packageManager when version is omitted) or bun install --frozen-lockfile",
  "CI-NODE": "replace node-version with node-version-file: .nvmrc (or .node-version) so CI and local share one Node pin",
  "BUN-PIN": "pick a Bun release >= 7 days old and pin it in devEngines.packageManager (onFail: error), packageManager, or .bun-version",
  "BUN-NPM": "add devEngines.packageManager (name: bun, exact version, onFail: error) in package.json so npm fails with EBADDEVENGINES",
  "JS-PIN": "pick a pnpm release >= 7 days old and set devEngines.packageManager (name, exact version, onFail: download) plus packageManager",
  "JS-NPM": "add devEngines.packageManager (name: pnpm, exact version, onFail: download) in package.json so npm fails with EBADDEVENGINES",
  "JS-NODE": 'pin Node (release >= 7 days old) in .nvmrc for local/CI, and engines.node (e.g. "24.x") in package.json for platforms that read it',
};

/** What a fix asks of the person who reviews it. */
export const NEXT: Record<string, string> = {
  "PY-AGE": "uv.lock records exclude-newer: run uv lock and commit it, or uv sync --locked fails. A uv older than 0.9.17 does not read this setting (PY-UV).",
  "JS-POLICY": "with strictDepBuilds, pnpm install fails while a dependency has a build script not listed in allowBuilds (run pnpm ignored-builds, then pnpm approve-builds or edit pnpm-workspace.yaml).",
  "BUN-BUILDS": "with ignoreScripts, a dependency that builds or downloads a binary at install no longer does: check the build.",
  "DEPS-BOT": "Dependabot opens weekly pull requests for the ecosystems added: adjust the interval or add groups if needed (cooldown never delays security updates).",
};

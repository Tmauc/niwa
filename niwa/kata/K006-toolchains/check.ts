// K006 toolchains. Languages, runtimes and package managers of the machine: past their end of life
// (dated table eol.json, niwa is offline), several copies on the PATH, a PATH entry another account can
// write, a relative or empty PATH entry. Versions come from folder names and version files only: no
// runtime found is ever executed.
import { homedir } from "node:os";
import { basename, dirname, join, posix, win32 } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, NO_POWERSHELL, type Outcome, asObject, envVar, finding, list, listOf, lstat, main, powershell, read, realPath, rel, run, within } from "../../src/kit";
import type { Finding } from "../../src/run";
import { exposed, me } from "../../src/trust";
import table from "./eol.json";

export interface Params {
  maxTableAgeDays: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const DAY = 86_400_000;

/** End of support per product and cycle: a date, true (ended, no date) or false (supported). */
type Cycles = Record<string, string | boolean>;
const PRODUCTS: Record<string, Cycles> = table.products;

/** Released every few weeks, the previous version ending at once: only one long past its end is reported. */
const GRACE_DAYS: Record<string, number> = { rust: 180, deno: 180 };

const numbers = (v: string) => v.split(".").map(Number);
export function compareVersions(a: string, b: string): number {
  const [x, y] = [numbers(a), numbers(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
  return 0;
}

/** Whether a version is past its end of life, its cycle in the table; undefined when the table cannot tell. */
export function pastEnd(product: string, version: string, now: Date, cycles: Cycles = PRODUCTS[product] ?? {}): { cycle: string; ended: boolean; since?: string } | undefined {
  // Java 8 calls itself 1.8.
  const parts = (product === "java" ? version.replace(/^1\.(?=\d)/, "") : version).split(".");
  const upTo = (n: number) => parts.slice(0, n).join(".");
  const cycle = [3, 2, 1].map(upTo).find((c) => Object.hasOwn(cycles, c));
  if (cycle === undefined) {
    const known = Object.keys(cycles).sort(compareVersions);
    if (known.length === 0) return undefined;
    const short = upTo(2);
    if (compareVersions(short, known[0]!) < 0) return { cycle: short, ended: true };
    // Newer than the table: supported when it was released, the table's own age says the rest.
    return compareVersions(short, known.at(-1)!) > 0 ? { cycle: short, ended: false } : undefined;
  }
  const end = cycles[cycle]!;
  if (typeof end === "boolean") return { cycle, ended: end };
  return { cycle, ended: Date.parse(end) + (GRACE_DAYS[product] ?? 0) * DAY < now.getTime(), since: end };
}

export interface Install {
  product: string;
  version: string;
  path: string;
}

/** A tool folder of a version manager (python@3.11, nodejs-lts, openjdk@17, golang) as a product. */
export function productOf(name: string): string | undefined {
  const base = name.toLowerCase().replace(/@.*$/, "").replace(/^core-/, "");
  const alias: Record<string, string> = { nodejs: "node", "nodejs-lts": "node", golang: "go", openjdk: "java", "dotnet-core": "dotnet", "dotnet-sdk": "dotnet", rustc: "rust" };
  const product = alias[base] ?? base.replace(/\d+$/, "");
  return Object.hasOwn(PRODUCTS, product) ? product : undefined;
}

const folders = (dir: string) => (list(dir) ?? []).filter((e) => e.isDirectory()).map((e) => e.name);
const versionIn = (name: string) => /\d+(?:\.\d+)*/.exec(name)?.[0];

/** Runtimes installed by version managers, package managers and installers, read from their folders. Links (latest, current) are aliases. */
export function installs(home: string, env: Env, platform: string, root = "/"): Install[] {
  const win = platform === "win32";
  const from = (name: string, fallback: string) => envVar(env, name, platform as NodeJS.Platform) || fallback;
  const data = from("XDG_DATA_HOME", join(home, ".local", "share"));
  const appData = from("APPDATA", join(home, "AppData", "Roaming"));
  const localAppData = from("LOCALAPPDATA", join(home, "AppData", "Local"));
  const programs = from("ProgramFiles", "C:\\Program Files");
  const macData = join(home, "Library", "Application Support");
  const at = (p: string) => join(root, p);

  /** <dir>/<tool>/<version> */
  const byTool = [
    join(from("MISE_DATA_DIR", win ? join(localAppData, "mise") : join(data, "mise")), "installs"),
    join(from("ASDF_DATA_DIR", join(home, ".asdf")), "installs"),
    join(home, ".sdkman", "candidates"),
    join(from("VOLTA_HOME", win ? join(localAppData, "Volta") : join(home, ".volta")), "tools", "image"),
    ...(win ? [join(from("SCOOP", join(home, "scoop")), "apps")] : ["opt/homebrew/Cellar", "usr/local/Cellar", "home/linuxbrew/.linuxbrew/Cellar"].map(at)),
  ];
  /** [product, folder of versions, name of a version] */
  const byVersion: [string, string, RegExp][] = [
    ["node", join(from("NVM_DIR", join(home, ".nvm")), "versions", "node"), /^v\d/],
    ...[from("FNM_DIR", join(data, "fnm")), join(home, ".fnm"), join(macData, "fnm"), join(appData, "fnm")].map((d): [string, string, RegExp] => ["node", join(d, "node-versions"), /^v\d/]),
    ["node", join(from("PNPM_HOME", join(data, "pnpm")), "nodejs"), /^\d/],
    ["python", join(from("PYENV_ROOT", join(home, ".pyenv")), "versions"), /^\d/],
    ["python", from("UV_PYTHON_INSTALL_DIR", win ? join(appData, "uv", "python") : join(data, "uv", "python")), /^cpython-\d/],
    ["ruby", join(from("RBENV_ROOT", join(home, ".rbenv")), "versions"), /^\d/],
    ["ruby", join(home, ".rvm", "rubies"), /^ruby-\d/],
    ["dotnet", join(from("DOTNET_ROOT", join(home, ".dotnet")), "shared", "Microsoft.NETCore.App"), /^\d/],
    ...(win
      ? ([
          ["node", from("NVM_HOME", join(appData, "nvm")), /^v\d/],
          ["dotnet", join(programs, "dotnet", "shared", "Microsoft.NETCore.App"), /^\d/],
        ] as [string, string, RegExp][])
      : ([
          ["node", at("usr/local/n/versions/node"), /^\d/],
          ["python", at("Library/Frameworks/Python.framework/Versions"), /^\d/],
          ["dotnet", at("usr/local/share/dotnet/shared/Microsoft.NETCore.App"), /^\d/],
          ["dotnet", at("usr/share/dotnet/shared/Microsoft.NETCore.App"), /^\d/],
        ] as [string, string, RegExp][])),
  ];
  const jvms = win ? ["Java", "Eclipse Adoptium", "Microsoft", "Zulu", "Amazon Corretto"].map((d) => join(programs, d)) : [at("usr/lib/jvm"), at("Library/Java/JavaVirtualMachines"), join(home, "Library", "Java", "JavaVirtualMachines")];

  const out: Install[] = [];
  const add = (product: string, version: string | undefined, path: string) => version && out.push({ product, version, path });
  for (const dir of byTool)
    for (const tool of folders(dir)) {
      const product = productOf(tool);
      if (product) for (const v of folders(join(dir, tool))) add(product, versionIn(v), join(dir, tool, v));
    }
  for (const [product, dir, name] of byVersion) for (const v of folders(dir)) if (name.test(v)) add(product, versionIn(v), join(dir, v));
  for (const dir of jvms)
    for (const jvm of folders(dir))
      for (const jdk of [join(dir, jvm), join(dir, jvm, "Contents", "Home")]) {
        const release = read(join(jdk, "release")) ?? "";
        // A JVM of the distribution gets its fixes from it, whatever the upstream date.
        if (!/^IMPLEMENTOR="(?:Debian|Ubuntu|Red Hat|Fedora|Arch)/m.test(release)) add("java", /^JAVA_VERSION="([\d.]+)/m.exec(release)?.[1], jdk);
      }
  const toolchains = join(from("RUSTUP_HOME", join(home, ".rustup")), "toolchains");
  for (const t of folders(toolchains))
    if (!t.startsWith("nightly")) add("rust", /^\[pkg\.rustc\]\r?\nversion = "([\d.]+)/m.exec(read(join(toolchains, t, "lib", "rustlib", "multirust-channel-manifest.toml")) ?? "")?.[1], join(toolchains, t));
  if (win) {
    // Installers name the folder after the version, without a dot: Python312, Ruby33-x64.
    const dotted = (product: string, dir: string, name: RegExp) => folders(dir).forEach((d) => add(product, name.exec(d)?.slice(1).join("."), join(dir, d)));
    for (const dir of [join(localAppData, "Programs", "Python"), programs]) dotted("python", dir, /^Python(\d)(\d+)(?:-32|-arm64)?$/);
    dotted("ruby", "C:\\", /^Ruby(\d)(\d)(?:-x64)?$/);
  }
  for (const go of win ? [join(programs, "Go")] : [at("usr/local/go")]) add("go", goVersion(go), go);
  return out;
}

const goVersion = (dir: string) => /^go(\d[\d.]*)/.exec(read(join(dir, "VERSION")) ?? "")?.[1];

/** The version of a runtime found on the PATH, from the files installed with it; undefined when they do not tell. */
export function versionOf(product: string, real: string): string | undefined {
  const prefix = dirname(dirname(real));
  if (product === "node") {
    const h = read(join(prefix, "include", "node", "node_version.h")) ?? "";
    const parts = ["MAJOR", "MINOR", "PATCH"].map((p) => new RegExp(`#define NODE_${p}_VERSION (\\d+)`).exec(h)?.[1]);
    return parts.every(Boolean) ? parts.join(".") : undefined;
  }
  if (product === "go") return goVersion(prefix);
  if (product === "java") return /^JAVA_VERSION="([\d.]+)/m.exec(read(join(prefix, "release")) ?? "")?.[1];
  if (product === "pnpm" || product === "yarn") {
    for (let dir = dirname(real), i = 0; i < 4; dir = dirname(dir), i++) {
      const m = /"version"\s*:\s*"([\d.]+)/.exec(read(join(dir, "package.json")) ?? "");
      if (m) return m[1];
    }
    return undefined;
  }
  return /(\d+\.\d+)(?:\.exe)?$/.exec(basename(real))?.[1]; // python3.12, php8.3
}

/** Commands looked up on the PATH, and the product whose table applies. npm, npx, pip and cargo come with their runtime. */
const COMMANDS: Record<string, string> = {
  node: "node", bun: "bun", deno: "deno", python: "python", python3: "python", ruby: "ruby", go: "go", rustc: "rust", java: "java", php: "php", dotnet: "dotnet", pnpm: "pnpm", yarn: "yarn",
};
/** Tools whose file is checked too, not only the folder of the PATH they are in. */
const TOOLS = [...Object.keys(COMMANDS), "npm", "npx", "pip", "pip3", "uv", "uvx", "cargo", "rustup", "mise", "brew", "corepack", "gem", "composer"];

/** Programs that stand for the version they manage: what they run is in the folders `installs` reads. */
const PROXY = /[\\/]shims[\\/]|[\\/](?:mise|rustup|volta-shim|asdf)(?:\.exe)?$/;

export interface PathEntries {
  dirs: string[];
  relative: Finding[];
}

/** The absolute folders of a PATH, each once, and a finding per entry read from the current folder. */
export function pathEntries(path: string, platform: string): PathEntries {
  const win = platform === "win32";
  const { delimiter, isAbsolute } = win ? win32 : posix;
  const raw = path === "" ? [] : path.split(delimiter).map((e) => (win ? e.replace(/^"(.*)"$/, "$1") : e));
  // Windows drops an empty entry; elsewhere it means the current folder.
  const bad = [...new Set(raw.filter((e) => !isAbsolute(e) && !(win && e === "")))];
  return {
    dirs: [...new Set(raw.filter((e) => isAbsolute(e)))],
    relative: bad.map((e) =>
      finding("RELATIVE-PATH", "high",
        `the PATH has ${e === "" ? "an empty entry (a leading, trailing or double colon), which means the current folder" : `the relative entry "${e}"`}: a command typed in a cloned repository can run a file of that repository. Remove it from the shell profile that sets PATH.`,
        undefined, e || "empty")),
  };
}

/** Copies of a command on the PATH as [path, real file], the one that runs first; names of one file count once. */
export function copies(command: string, dirs: string[], platform: string): [string, string][] {
  const names = platform === "win32" ? [`${command}.exe`, `${command}.cmd`] : [command];
  const found = new Map<string, string>();
  for (const dir of dirs)
    for (const file of names.map((n) => join(dir, n))) {
      const real = realPath(file);
      const st = lstat(real);
      // Still a link once resolved: broken. On Unix, non-executable files are not commands.
      if (st?.isFile() && (platform === "win32" || (st.mode & 0o111) !== 0) && !found.has(real)) found.set(real, file);
    }
  return [...found].map(([real, file]) => [file, real]);
}

/** Folders of the PATH as Windows sees them: who may write there, and the Node.js version of its installer. */
export interface WinPath {
  me: string;
  dirs: { path: string; rules: { sid: string; rights: number }[] | null }[];
  node: string | null;
}

/** Read-only: Get-Acl reports the access rules (identities as SIDs, names are translated), Get-ItemProperty one registry key. */
export const WIN_SCRIPT = `$o = [ordered]@{ me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; dirs = @(); node = $null }
try { $o.node = [string](Get-ItemProperty 'HKLM:\\SOFTWARE\\Node.js').Version } catch {}
$o.dirs = @($env:PATH -split ';' | ForEach-Object { $_.Trim('"') } | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique | ForEach-Object {
  $rules = $null
  try { $rules = @((Get-Acl -LiteralPath $_).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.AccessControlType -eq 'Allow' -and -not ($_.PropagationFlags -band 2) } | ForEach-Object { [ordered]@{ sid = $_.IdentityReference.Value; rights = [int]$_.FileSystemRights } }) } catch {}
  [ordered]@{ path = $_; rules = $rules } })
$o | ConvertTo-Json -Depth 5 -Compress`;

/** Create a file, change the rules, take ownership, generic write or all. */
const WIN_WRITE = 0x2 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000;
const WIN_EVERYONE: Record<string, string> = { "S-1-1-0": "Everyone", "S-1-5-32-545": "Users", "S-1-5-11": "Authenticated Users", "S-1-5-4": "Interactive" };

/** Findings of the folders another account can write in; one whose rules cannot be read is unknown, never a pass. */
export function windowsWritable(status: WinPath): Finding[] {
  // One finding for them all: when Get-Acl itself fails, forty lines would bury the rest and hide that nothing was checked.
  const unread = status.dirs.filter((d) => d.rules === null).map((d) => d.path);
  const unknown = unread.length === 0 ? [] : [finding("UNREAD", "low",
    `access rules of ${unread.length} of the ${status.dirs.length} PATH folders unreadable, so not checked: ${unread.filter((_, i) => i < 3).join(", ")}${unread.length > 3 ? ` and ${unread.length - 3} more` : ""}. Check them with icacls "<folder>".`, undefined, "path-rules")];
  return [...unknown, ...status.dirs.flatMap(({ path, rules }) => {
    if (rules === null) return [];
    // Another account of the machine or domain, its built-in administrators aside.
    const other = listOf<{ sid: string; rights: number }>(rules)!.find(
      ({ sid, rights }) => rights & WIN_WRITE && (WIN_EVERYONE[sid] || (/^S-1-5-21-/.test(sid) && (!status.me || sid !== status.me) && !/-(?:500|512|519)$/.test(sid))));
    return other
      ? finding("WRITABLE", "high", `the PATH folder ${path} is writable by ${WIN_EVERYONE[other.sid] ?? `another account (${other.sid})`}: that account can add or replace a command you run. Remove that right (icacls "${path}") or the folder from PATH.`, path)
      : [];
  })];
}

/** Whether a real file comes with the system: it cannot be removed, and the system's updates maintain it. */
export function systemCopy(product: string, real: string, platform: string, root: string, env: Env): boolean {
  if (platform === "win32") return /[\\/]WindowsApps[\\/]/i.test(real); // the Store's stubs
  const realRoot = realPath(root);
  if (platform === "darwin") return ["usr/bin", "System"].some((d) => within(real, join(realRoot, d), platform));
  if (!within(real, join(realRoot, "usr"), platform) || within(real, join(realRoot, "usr/local"), platform)) return false;
  if (product !== "node") return true;
  // NodeSource installs its packages where the distribution would, and gives them the upstream dates.
  const cEnv: Env = { ...env, LC_ALL: "C" };
  const pkg = run("dpkg-query", ["-W", "-f=${Version}", "nodejs"], cEnv) ?? run("rpm", ["-q", "--qf", "%{VERSION}-%{RELEASE}", "nodejs"], cEnv);
  if (!pkg || pkg.code !== 0) return false;
  return !pkg.out.includes("nodesource");
}

export function check(target: string, params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform, root = "/", now = new Date()): Outcome {
  const out: Finding[] = [];
  const shown = (p: string) => (rel(target, p) === p ? p : `~/${rel(target, p)}`);
  const { dirs: all, relative } = pathEntries(envVar(env, "PATH", platform as NodeJS.Platform) ?? "", platform);
  out.push(...relative);
  // WSL adds the PATH of Windows, on a mount whose mode bits mean nothing.
  const wsl = platform === "linux" && /microsoft/i.test(read(join(root, "proc/version")) ?? "");
  const dirs = all.filter((d) => !(wsl && /^\/mnt\/[a-z](?:\/|$)/.test(d)));

  let winNode: string | null = null;
  if (platform === "win32") {
    const raw = powershell(WIN_SCRIPT, env);
    if (raw === undefined) return { skip: NO_POWERSHELL };
    const status = asObject(raw) as unknown as WinPath;
    winNode = status.node;
    out.push(...windowsWritable({ ...status, dirs: listOf(status.dirs) ?? [] }));
  } else {
    const who = me(platform, root);
    const seen = new Set<string>();
    for (const path of [...dirs, ...TOOLS.flatMap((t) => copies(t, dirs, platform).map(([file]) => file))]) {
      const bad = exposed(path, who);
      if (!bad || seen.has(bad.at)) continue;
      seen.add(bad.at);
      out.push(finding("WRITABLE", "high",
        `${bad.at === path ? path : `${path}, used through the PATH, depends on ${bad.at}, which`} is ${bad.why}: that account can add or replace a command you run. Restrict it (chmod go-w, chown) or remove the folder from PATH.`, rel(target, bad.at)));
    }
  }

  const found = installs(target, env, platform, root);
  const unread = new Set<string>();
  for (const [command, product] of Object.entries(COMMANDS)) {
    // Corepack's pnpm and yarn come with Node.js.
    const real = copies(command, dirs, platform).filter(([, r]) => !/[\\/]corepack[\\/]/.test(r) && !systemCopy(product, r, platform, root, env));
    const managed = (r: string) => found.some((i) => i.product === product && within(r, realPath(i.path)));
    // A manager puts both its shim and the version it chose on the PATH: one copy.
    const own = real.some(([, r]) => managed(r)) ? real.filter(([, r]) => !PROXY.test(r)) : real;
    for (const [file, real] of own) {
      if (PROXY.test(real) || managed(real)) continue;
      const version = product === "node" && winNode && /[\\/]nodejs[\\/]/i.test(real) ? winNode.replace(/^v/, "") : versionOf(product, real);
      if (version) found.push({ product, version, path: file });
      // A product without any dated end (bun) has nothing to compare.
      else if (Object.values(PRODUCTS[product]!).some(Boolean)) unread.add(command);
    }
    const [first, ...hidden] = own;
    for (const [file] of hidden)
      out.push(finding("SHADOWED", "low",
        `${command}: ${shown(file)} is hidden behind ${shown(first![0])}. It still runs where the PATH differs (cron, systemd, an editor, sudo) and is updated apart. Remove the copy you do not use.`, rel(target, file), command));
  }

  const seen = new Set<string>();
  for (const i of found) {
    const end = pastEnd(i.product, i.version, now);
    if (!end) unread.add(`${i.product} ${i.version}`);
    if (!end?.ended || seen.has(`${i.path} ${i.product}`)) continue;
    seen.add(`${i.path} ${i.product}`);
    out.push(finding("EOL", "medium",
      `${i.product} ${i.version} is past its end of life${end.since ? ` (${end.since}, ${table.source})` : ""}: no security fix is published any more. Move to a supported version, then uninstall this one.`, rel(target, i.path), `${i.product}@${end.cycle}`));
  }
  if (unread.size > 0)
    out.push(finding("UNREAD", "low", `no end-of-life check for ${[...unread].sort().join(", ")}: no file gives a version niwa knows, and niwa does not run it to ask. Compare it with ${table.source}.`, undefined, [...unread].sort().join(", ")));
  if (now.getTime() - Date.parse(table.fetched) > params.maxTableAgeDays * DAY)
    out.push(finding("EOL-TABLE", "medium", `the end-of-life table shipped with niwa dates from ${table.fetched}, more than ${params.maxTableAgeDays} days ago: a runtime that ended since is not reported. Update niwa, or refresh kata/K006-toolchains/eol.json (see its KATA.md).`));
  return out;
}

if (import.meta.main) main(() => check(process.argv[2] ?? homedir()));

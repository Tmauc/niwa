// mon doctor: does each package manager really ask the gate? Each one is asked for a package that
// cannot exist, and the gate tells whether the question came. Then the repository's files are read
// (never run) for what goes around the gate.
import { randomBytes } from "node:crypto";
import { existsSync, lstatSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { origin } from "./env";
import { PROBE } from "./gate/server";
import { probeAgentHooks } from "./guard/install";
import { loadPolicy, stateDir } from "./policy";

const PROBES: Record<string, (name: string) => string[]> = {
  npm: (p) => ["view", p, "version", "--fetch-retries=0"],
  pnpm: (p) => ["view", p, "version"],
  yarn: (p) => ["info", p],
  bun: (p) => ["info", p],
  uv: () => ["pip", "compile", "--no-cache", "probe.txt"],
  pip: (p) => ["download", "--no-deps", "--no-cache-dir", "--retries", "0", "-d", ".", p],
  cargo: () => ["generate-lockfile"],
};

/** A check downloads no tool: neither yarn through corepack, nor a Python. */
const OFFLINE = { COREPACK_ENABLE_NETWORK: "0", COREPACK_ENABLE_DOWNLOAD_PROMPT: "0", UV_PYTHON_DOWNLOADS: "never" };

export interface Bypass {
  file: string;
  what: string;
}

const MAX_FILE = 64 * 1024 * 1024;
/** Text from a repository, made inert for a terminal or a language model; URL credentials masked. */
const inert = (s: string) => s.replace(/\/\/[^/\s]*@/g, "//***@").replace(/[^\x20-\x7e]/g, "?").slice(0, 160);

const DEPENDENCIES = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "overrides", "resolutions"];
const DIRECT = /^(?:git\b|git\+|https?:|ssh:|github:|gitlab:|bitbucket:|gist:|[\w.-]+\/[\w.-]+(?:#|$))/;

/** What goes around the gate in a repository's files (by name), at `gate` (its origin). */
export function bypasses(files: Record<string, string>, gate: string): Bypass[] {
  const out: Bypass[] = [];
  const foreign = (url: string) => !(url === gate || url.startsWith(`${gate}/`));
  for (const [file, text] of Object.entries(files)) {
    const add = (what: string) => out.push({ file, what: inert(what) });
    const lines = text.split(/\r?\n/).filter((l) => !/^\s*[#;]/.test(l));
    const match = (pattern: RegExp, label: (m: RegExpExecArray) => string) => {
      for (const line of lines) {
        const m = pattern.exec(line);
        if (m && foreign(m.at(-1)!)) add(`${label(m)} ${m.at(-1)}`);
      }
    };
    /** Lockfiles: one line per host, not per package. */
    const hosts = (pattern: RegExp, ignored: string[] = []) => {
      const count = new Map<string, number>();
      for (const line of lines)
        for (const [, raw] of line.matchAll(pattern)) {
          // Yarn 2 and later write some of them encoded.
          const url = /^https?%3A/i.test(raw!) ? decode(raw!) : raw;
          const host = URL.parse(url!)?.host ?? "?";
          if (foreign(url!) && !ignored.includes(host)) count.set(host, (count.get(host) ?? 0) + 1);
        }
      for (const [host, n] of count) add(`${n} package file(s) locked to a direct URL on ${host}`);
    };

    if (file === ".npmrc") match(/^\s*(@[^:\s]+:)?registry\s*=\s*["']?(\S+?)["']?\s*$/, (m) => (m[1] ? `registry of the scope ${m[1].slice(0, -1)}:` : "registry:"));
    else if (file === ".yarnrc") match(/^\s*"?(@[^:\s]+:)?registry"?\s+"?([^"\s]+)/, () => "registry:");
    else if (file === ".yarnrc.yml") match(/npmRegistryServer:\s*["']?([^"'\s]+)/, () => "registry:");
    else if (file === "pnpm-workspace.yaml") match(/^\s*["']?(@?[\w.-]+)["']?:\s*["']?(https?:[^"'\s]+)/, (m) => `registry of ${m[1]}:`);
    else if (file === "bunfig.toml") match(/^[^#]*["'](https?:[^"']+)["']/, () => "registry:");
    else if (file === "package.json") {
      try {
        const json = JSON.parse(text) as Record<string, unknown>;
        for (const section of DEPENDENCIES)
          for (const [name, spec] of Object.entries((json[section] ?? {}) as object)) if (typeof spec === "string" && DIRECT.test(spec)) add(`${name}: not from a registry (${spec})`);
      } catch {
        add("not readable as JSON: not checked");
      }
    } else if (file === "pyproject.toml" || file === "uv.toml") {
      let section = "";
      for (const line of lines) {
        section = /^\s*\[+([^\]]+)\]/.exec(line)?.[1] ?? section;
        const m = /(?:index-url|extra-index-url|find-links|default-index)\s*=.*?["'](https?:[^"']+)/.exec(line) ?? (/index|sources/.test(section) ? /(?:url|git)\s*=\s*["']([^"']+)/.exec(line) : null) ?? /["'][\w.[\]-]+\s*@\s*((?:git\+|https?:)[^"']+)/.exec(line);
        if (m && foreign(m[1]!)) add(`index or direct source: ${m[1]}`);
      }
    } else if (/^requirements[\w.-]*\.txt$/.test(file)) match(/^\s*(?:(?:-i|--index-url|--extra-index-url|-f|--find-links)[=\s]+|.*@\s*|-e\s+)?((?:git\+|https?:)\S+)/, () => "index or direct URL:");
    // npm asks its own registry for URLs of registry.npmjs.org (replace-registry-host, on by default).
    else if (file === "package-lock.json" || file === "npm-shrinkwrap.json") hosts(/"resolved":\s*"((?:https?|git\+\w+):[^"]+)"/g, ["registry.npmjs.org"]);
    else if (file === "yarn.lock") hosts(/(?:resolved\s+"|resolution:\s*"(?:@?[^"@]+@)|__archiveUrl=)(https?(?::|%3A)[^"&]+)/gi);
    else if (file === "pnpm-lock.yaml") hosts(/(?:tarball|repo|url):\s*["']?((?:https?|git\+\w+):[^,}\s"']+)/g);
    else if (file === "bun.lock") hosts(/"((?:https?|git\+\w+):[^"]+)"/g);
    else if (file === "uv.lock") hosts(/(?:url|git)\s*=\s*"(https?:[^"]+)"/g);
    else if (file === "Cargo.lock") hosts(/source\s*=\s*"(?:(?:git|sparse)\+|registry\+(?!https:\/\/github\.com\/rust-lang\/crates\.io-index"))(https?:[^"]+)"/g);
  }
  return out;
}

/** As written when it is not a valid encoding: never a crash on a hostile lockfile. */
function decode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

const NAMES = [".npmrc", ".yarnrc", ".yarnrc.yml", "pnpm-workspace.yaml", "bunfig.toml", "package.json", "pyproject.toml", "uv.toml", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "uv.lock", "Cargo.lock"];

function read(repo: string): { files: Record<string, string>; unread: string[] } {
  const files: Record<string, string> = {};
  const unread: string[] = [];
  for (const name of readdirSync(repo).filter((n) => NAMES.includes(n) || /^requirements[\w.-]*\.txt$/.test(n))) {
    const stat = lstatSync(join(repo, name));
    if (stat.isFile() && stat.size <= MAX_FILE) files[name] = readFileSync(join(repo, name), "utf8");
    else unread.push(name);
  }
  return { files, unread };
}

/** Whether the tool, with this user's settings and environment, asks the gate. */
async function asksGate(tool: string, path: string, gate: string): Promise<{ seen: boolean; said: string }> {
  const name = PROBE + randomBytes(16).toString("hex");
  // An empty folder: the user's settings alone count, and nothing of a repository is run.
  const cwd = mkdtempSync(join(tmpdir(), "mon-doctor-"));
  try {
    writeFileSync(join(cwd, "probe.txt"), `${name}\n`);
    if (tool === "cargo") writeFileSync(join(cwd, "Cargo.toml"), `[package]\nname = "t"\nversion = "0.0.0"\n[lib]\npath = "probe.txt"\n[dependencies]\n${name} = "1"\n`);
    else writeFileSync(join(cwd, "package.json"), "{}");
    const proc = Bun.spawn([path, ...PROBES[tool]!(name)], { cwd, env: { ...process.env, ...OFFLINE }, stdin: "ignore", stdout: "pipe", stderr: "pipe", timeout: 30_000 });
    const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    const lines = `${err}\n${out}`.split("\n").filter((l) => l.trim() !== "");
    const { seen } = (await (await fetch(`${gate}/-/probe/${name}`)).json()) as { seen: boolean };
    return { seen, said: inert((lines.find((l) => /network access disabled/i.test(l)) ?? lines[0] ?? "").replaceAll(name, "<probe>")) };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

export async function gateAnswers(port: number): Promise<boolean> {
  try {
    const r = await fetch(`${origin(port)}/-/mon`, { signal: AbortSignal.timeout(2000) });
    return ((await r.json()) as { mon?: boolean }).mon === true;
  } catch {
    return false;
  }
}

export async function doctor(port: number, repo: string): Promise<number> {
  let problems = 0;
  const hooks = probeAgentHooks();
  for (const line of hooks.lines) console.log(line);
  if (hooks.mode) console.log(hooks.mode);
  if (!hooks.ok) problems++;

  const gate = origin(port);
  if (!(await gateAnswers(port))) {
    // Written by mon install: then the tools are pointed at a gate that is not there.
    const installed = existsSync(join(stateDir(), "install.json"));
    console.log(`✗ no gate on ${gate}: ${installed ? `every install fails until it runs again${process.platform === "linux" ? " (systemctl --user restart mon.service; journalctl --user -u mon.service)" : ""}, or until mon uninstall` : "start it with mon serve"}`);
    return 1;
  }
  console.log(`✓ gate on ${gate}`);
  const policy = loadPolicy();
  const own = Object.values(policy.minReleaseAgeDaysFor).flatMap((list) => Object.entries(list).map(([name, days]) => `${name} ${days} d`));
  console.log(`- versions wait ${policy.minReleaseAgeDays} d${own.length > 0 ? `, except: ${own.join(", ")}` : ""}`);
  const tools = Object.keys(PROBES).flatMap((tool) => {
    const path = Bun.which(tool) ?? (tool === "pip" ? Bun.which("pip3") : null);
    return path ? [{ tool, path }] : [];
  });
  const results = await Promise.all(tools.map(async ({ tool, path }) => ({ tool, ...(await asksGate(tool, path, gate).catch((e: Error) => ({ seen: false, said: inert(e.message) }))) })));
  for (const { tool, seen, said } of results) {
    if (!seen && /network access disabled/i.test(said)) {
      console.log(`- ${tool} not checked: only a corepack launcher, the tool itself was never downloaded`);
      continue;
    }
    if (!seen) problems++;
    console.log(seen ? `✓ ${tool} asks the gate` : `✗ ${tool} did not ask the gate${said ? ` (it said: ${said})` : ""}`);
  }
  const { files, unread } = read(repo);
  const found = bypasses(files, gate);
  console.log(`${found.length ? "✗" : "✓"} ${inert(repo)}: ${found.length ? "goes around the gate" : "nothing found that goes around the gate"}`);
  for (const b of found) console.log(`    ${b.file}  ${b.what}`);
  for (const name of unread) console.log(`    ${inert(name)}  not read (link, or too large)`);
  console.log("Not visible from here: a --registry or --index-url flag, a URL or git address given on a command line, a variable set in another shell, a package already in a local cache.");
  return problems + found.length + unread.length > 0 ? 1 : 0;
}

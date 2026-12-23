// Proof with the real package managers and the public registries: `bun run test:real` (network needed,
// so not part of `bun test`). Every client gets an environment built from nothing: a throwaway HOME,
// its own caches, install scripts disabled. npm only ever talks to the gate.
import { homedir } from "node:os";
import { mkdirSync } from "node:fs";
import { delimiter, dirname, join } from "node:path";
import { cargoConfig, variables } from "../src/env";
import { openGate } from "../src/gate/gate";
import { PUBLIC, type Upstreams } from "../src/gate/net";
import { OSV_URL, openOsv } from "../src/gate/osv";
import { serve } from "../src/gate/server";
import { openLog } from "../src/log";
import { DEFAULT_POLICY } from "../src/policy";
import { tempDir, world } from "./helpers";

const DAY = 86_400_000;

/** Nothing inherited but PATH: a variable such as PNPM_HOME or UV_CACHE_DIR would reach the real caches. */
export function cleanEnv(home: string, port?: number): Record<string, string> {
  const tools = ["node", "npm", "pnpm", "bun", "uv", "python3", "cargo"].flatMap((t) => Bun.which(t) ?? []).map((p) => dirname(p));
  return {
    HOME: home, USERPROFILE: home, TMPDIR: home,
    PATH: [...new Set([...tools, "/usr/bin", "/bin"])].join(delimiter),
    npm_config_ignore_scripts: "true", npm_config_audit: "false", npm_config_fund: "false", npm_config_update_notifier: "false", npm_config_fetch_retries: "0",
    // pnpm has its own age rule: off, so that what is refused is refused by the gate.
    pnpm_config_ignore_scripts: "true", pnpm_config_minimum_release_age: "0", pnpm_config_fetch_retries: "0", pnpm_config_store_dir: join(home, "store"),
    UV_CACHE_DIR: join(home, "uv"), UV_PYTHON_DOWNLOADS: "never", UV_HTTP_RETRIES: "0", BUN_INSTALL_CACHE_DIR: join(home, "bun"),
    CARGO_HOME: join(home, "cargo"), // The cargo of rustup finds its toolchain in the real home, whatever HOME says.
    RUSTUP_HOME: process.env.RUSTUP_HOME ?? join(homedir(), ".rustup"),
    ...(port ? Object.fromEntries(variables(port).map(([n, v]) => [n, v])) : {}),
  };
}

/** A real gate, in this process, on a free port. */
export function realGate({ osvUrl = OSV_URL, upstreams = PUBLIC, policy = DEFAULT_POLICY }: { osvUrl?: string; upstreams?: Upstreams; policy?: typeof DEFAULT_POLICY } = {}) {
  const dir = tempDir();
  const lines: string[] = [];
  const log = openLog(join(dir, "state"));
  const osv = openOsv({ url: osvUrl, dir: join(dir, "osv"), maxStaleHours: () => 24 });
  const gate = openGate({ policy: () => ({ policy, revision: "1" }), policyFile: join(dir, "policy.json"), osv, log, upstreams });
  const server = serve({ gate, log, port: 0, report: (l) => lines.push(l) });
  return { port: server.port!, lines, url: `http://127.0.0.1:${server.port}`, stop: () => server.stop(true) };
}

export async function run(command: string[], files: Record<string, string>, port?: number, home = tempDir()) {
  const cwd = join(tempDir(), "project");
  mkdirSync(cwd);
  for (const [name, content] of Object.entries(files)) await Bun.write(join(cwd, name), content);
  const start = performance.now();
  const proc = Bun.spawn(command, { cwd, env: cleanEnv(home, port), stdout: "pipe", stderr: "pipe", stdin: "ignore" });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { code, text: `${out}\n${err}`, cwd, ms: Math.round(performance.now() - start) };
}

const json = async <T>(url: string, accept = "application/json") => (await (await fetch(url, { headers: { accept } })).json()) as T;
interface NpmDoc { "dist-tags": { latest: string }; versions: Record<string, { dist: { integrity: string } }>; time: Record<string, string> }

export const manifest = (dependencies: Record<string, string>) => JSON.stringify({ name: "t", version: "1.0.0", dependencies });

/** The lockfiles each tool writes when it talks to the public registry, for one package without dependencies. */
export const lockfiles = (name: string, version: string, integrity: string): Record<string, Record<string, string>> => {
  const pkg = { "package.json": manifest({ [name]: version }) };
  return {
    pnpm: { ...pkg, "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n  excludeLinksFromLockfile: false\n\nimporters:\n\n  .:\n    dependencies:\n      ${name}:\n        specifier: ${version}\n        version: ${version}\n\npackages:\n\n  ${name}@${version}:\n    resolution: {integrity: ${integrity}}\n\nsnapshots:\n\n  ${name}@${version}: {}\n` },
    bun: { ...pkg, "bun.lock": JSON.stringify({ lockfileVersion: 1, configVersion: 1, workspaces: { "": { name: "t", dependencies: { [name]: version } } }, packages: { [name]: [`${name}@${version}`, "", {}, integrity] } }, null, 2) },
    npm: { ...pkg, "package-lock.json": JSON.stringify({ name: "t", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "": { name: "t", version: "1.0.0", dependencies: { [name]: version } }, [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity } } }) },
  };
};
export const FROZEN: Record<string, string[]> = { pnpm: ["pnpm", "install", "--frozen-lockfile"], bun: ["bun", "install", "--frozen-lockfile"], npm: ["npm", "ci"] };
const INSTALL: Record<string, string[]> = { pnpm: ["pnpm", "install"], bun: ["bun", "install"], npm: ["npm", "install"] };

const installed = async (cwd: string, name: string) => {
  const file = Bun.file(join(cwd, "node_modules", name, "package.json"));
  return (await file.exists()) ? ((await file.json()) as { version: string }).version : undefined;
};

async function main() {
  let failed = 0;
  const report = (name: string, ok: boolean, evidence: string) => {
    if (!ok) failed++;
    console.log(`${ok ? "✓" : "✗"} ${name}\n    ${evidence.trim().replaceAll("\n", "\n    ").slice(0, 700)}`);
  };
  const said = (text: string) => text.split("\n").filter((l) => /mon|40[0-9]|error|ERR/i.test(l)).slice(0, 3).join("\n");
  const tools = Object.keys(FROZEN).filter((t) => Bun.which(t));
  const gate = realGate();

  // A package whose latest version is younger than 7 days today.
  let fresh: { name: string; latest: string; old: string; doc: NpmDoc } | undefined;
  for (const name of ["electron-to-chromium", "underscore", "caniuse-lite", "typescript"]) {
    const doc = await json<NpmDoc>(`https://registry.npmjs.org/${name}`);
    const latest = doc["dist-tags"].latest;
    if (Date.parse(doc.time[latest]!) < Date.now() - 6.9 * DAY) continue;
    const filtered = await json<NpmDoc>(`${gate.url}/npm/${name}`);
    fresh = { name, latest, old: filtered["dist-tags"].latest, doc };
    break;
  }
  if (!fresh) throw new Error("no candidate package has a version younger than 7 days today");
  const { name, latest, old, doc } = fresh;
  console.log(`npm candidate: ${name}, latest ${latest} published ${doc.time[latest]}; the gate offers ${old} published ${doc.time[old]}\n`);

  await Promise.all(tools.map(async (tool) => {
    const r = await run(INSTALL[tool]!, { "package.json": manifest({ [name]: "*" }) }, gate.port);
    const got = await installed(r.cwd, name);
    report(`${tool}: "${name}": "*" resolves to an older version`, r.code === 0 && got === old, `exit ${r.code}, installed ${got} in ${r.ms} ms`);

    const good = await run(FROZEN[tool]!, lockfiles(name, old, doc.versions[old]!.dist.integrity)[tool]!, gate.port);
    report(`${tool}: frozen install from a public lockfile (${old})`, good.code === 0 && (await installed(good.cwd, name)) === old, `exit ${good.code}, installed ${await installed(good.cwd, name)}`);

    const bad = await run(FROZEN[tool]!, lockfiles(name, latest, doc.versions[latest]!.dist.integrity)[tool]!, gate.port);
    report(`${tool}: frozen install of the fresh ${latest} refused`, bad.code !== 0 && (await installed(bad.cwd, name)) === undefined, `exit ${bad.code}\n${said(bad.text)}`);
  }));

  // A fabricated package, on a fabricated registry, declared malware by a fabricated OSV.
  {
    using w = world();
    const evil = w.add("fabricated-evil", { "1.0.0": { days: 400 }, "1.0.1": { days: 300 } }, { latest: "1.0.1" }) as unknown as NpmDoc;
    w.state.vulns["fabricated-evil"] = [{ id: "MAL-0000-TEST", affected: [{ package: { ecosystem: "npm", name: "fabricated-evil" }, versions: ["1.0.1"] }] }];
    await Promise.all(tools.map(async (tool) => {
      const r = await run(INSTALL[tool]!, { "package.json": manifest({ "fabricated-evil": "*" }) }, w.port);
      report(`${tool}: malicious latest skipped`, (await installed(r.cwd, "fabricated-evil")) === "1.0.0", `exit ${r.code}, installed ${await installed(r.cwd, "fabricated-evil")}`);
      const pinned = await run(FROZEN[tool]!, lockfiles("fabricated-evil", "1.0.1", evil.versions["1.0.1"]!.dist.integrity)[tool]!, w.port);
      report(`${tool}: lockfile pinning the malicious version refused`, pinned.code !== 0 && (await installed(pinned.cwd, "fabricated-evil")) === undefined, `exit ${pinned.code}\n${said(pinned.text)}`);
    }));
    report("the malicious tarball was never asked to the registry", !w.seen.some((s) => s.path.endsWith("1.0.1.tgz")), w.reports[0] ?? "");
  }

  // A takeover nobody has reported yet: two releases in a row gain an install script.
  {
    using w = world();
    const hook = { scripts: { postinstall: "exit 1" } }, name = "fabricated-hooked";
    const doc = w.add(name, { "1.0.0": { days: 400 }, "1.0.1": { days: 300 }, "1.0.2": { days: 200 }, "1.0.3": { days: 12, manifest: hook }, "1.0.4": { days: 11, manifest: hook } }, { latest: "1.0.4" }) as unknown as NpmDoc;
    await Promise.all(tools.map(async (tool) => {
      const r = await run(INSTALL[tool]!, { "package.json": manifest({ [name]: "^1.0.0" }) }, w.port);
      report(`${tool}: versions that gain an install script skipped`, r.code === 0 && (await installed(r.cwd, name)) === "1.0.2", `exit ${r.code}, installed ${await installed(r.cwd, name)}`);
      const pinned = await run(FROZEN[tool]!, lockfiles(name, "1.0.4", doc.versions["1.0.4"]!.dist.integrity)[tool]!, w.port);
      report(`${tool}: lockfile pinning such a version refused`, pinned.code !== 0 && (await installed(pinned.cwd, name)) === undefined, `exit ${pinned.code}\n${said(pinned.text)}`);
    }));
    report("their tarballs were never asked to the registry", !w.seen.some((s) => /1\.0\.[34]\.tgz$/.test(s.path)), w.reports[0] ?? "");
  }

  // OSV cut off: nothing listens on port 1.
  {
    const cut = realGate({ osvUrl: "http://127.0.0.1:1" });
    await Promise.all([...tools.map((t) => [t, INSTALL[t]!, { "package.json": manifest({ [name]: "*" }) }] as const), ...(Bun.which("uv") ? [["uv", ["uv", "pip", "compile", "in.txt"], { "in.txt": "idna\n" }] as const] : [])].map(async ([tool, command, files]) => {
      const r = await run([...command], files, cut.port);
      report(`${tool}: OSV unreachable, refused`, r.code !== 0, `exit ${r.code}\n${said(r.text)}`);
    }));
    cut.stop();
  }

  if (Bun.which("uv")) {
    interface Page { files: { filename: string; "upload-time": string; url: string; hashes: { sha256: string }; size: number }[]; versions: string[] }
    const page = await json<Page>("https://pypi.org/simple/boto3/", "application/vnd.pypi.simple.v1+json");
    const wheels = page.files.filter((f) => f.filename.endsWith(".whl"));
    const newest = wheels.reduce((a, b) => (a["upload-time"] > b["upload-time"] ? a : b));
    const r = await run(["uv", "pip", "compile", "in.txt"], { "in.txt": "boto3\n" }, gate.port);
    const got = /boto3==(\S+)/.exec(r.text)?.[1];
    const when = wheels.find((f) => f.filename.startsWith(`boto3-${got}-`))?.["upload-time"] ?? "";
    report("uv: boto3 resolves to a version older than 7 days", r.code === 0 && Date.parse(when) < Date.now() - 7 * DAY && Date.parse(newest["upload-time"]) > Date.now() - 7 * DAY, `newest ${newest.filename} published ${newest["upload-time"]}\nresolved boto3==${got} published ${when}`);

    const project = (v: string) => `[project]\nname = "t"\nversion = "1"\nrequires-python = ">=3.10"\ndependencies = ["idna==${v}"]\n`;
    const home = tempDir();
    const locked = await run(["uv", "lock"], { "pyproject.toml": project("3.10") }, gate.port, home);
    const lock = await Bun.file(join(locked.cwd, "uv.lock")).text();
    const sync = await run(["uv", "sync", "--frozen"], { "pyproject.toml": project("3.10"), "uv.lock": lock }, gate.port);
    report("uv: frozen sync from a lockfile made through the gate", sync.code === 0, `exit ${sync.code}\n${sync.text.trim().split("\n").at(-1)}`);

    // The same kind of lockfile, pinning the fresh boto3 file on the gate.
    const version = newest.filename.split("-")[1]!;
    const freshLock = `version = 1\nrevision = 3\nrequires-python = ">=3.10"\n\n[[package]]\nname = "boto3"\nversion = "${version}"\nsource = { registry = "${gate.url}/pypi/simple/" }\nwheels = [\n    { url = "${gate.url}/pypi/files/boto3${new URL(newest.url).pathname}", hash = "sha256:${newest.hashes.sha256}", size = ${newest.size} },\n]\n\n[[package]]\nname = "t"\nversion = "1"\nsource = { virtual = "." }\ndependencies = [\n    { name = "boto3" },\n]\n`;
    const files = { "pyproject.toml": project("3.10").replace("idna==3.10", `boto3==${version}`), "uv.lock": freshLock };
    const refused = await run(["uv", "sync", "--frozen"], files, gate.port);
    report(`uv: lockfile pinning the fresh boto3 ${version} refused`, refused.code !== 0 && /40[13]/.test(refused.text), `exit ${refused.code}\n${said(refused.text)}`);

    // Known hole, shown rather than hidden: a uv.lock made on pypi.org names its files by full URL.
    const direct = { ...files, "uv.lock": freshLock.replace(`${gate.url}/pypi/files/boto3/`, "https://files.pythonhosted.org/").replace(`${gate.url}/pypi/simple/`, "https://pypi.org/simple") };
    const bypass = await run(["uv", "sync", "--frozen", "--no-install-project"], direct, gate.port);
    console.log(`! uv: the same lockfile with pypi.org URLs ${bypass.code === 0 ? "GOES AROUND the gate (documented; mon doctor reports it)" : `failed, exit ${bypass.code}: ${said(bypass.text)}`}`);

    if (Bun.which("python3")) {
      const pip = await run(["python3", "-m", "pip", "download", "--no-deps", "--only-binary", ":all:", "--retries", "0", "-d", "out", "boto3"], {}, gate.port);
      report("pip: boto3 downloads a version older than 7 days", pip.code === 0 && pip.text.includes(`boto3-${got}-`), `exit ${pip.code}, ${/boto3-\S+whl/.exec(pip.text)?.[0]}`);
    }
  }
  if (Bun.which("cargo")) {
    const lines = (await (await fetch("https://index.crates.io/li/bc/libc")).text()).trim().split("\n").map((l) => JSON.parse(l) as { vers: string; pubtime: string; cksum: string; yanked: boolean });
    const newest = lines.filter((l) => !l.yanked && l.vers.startsWith("0.2.")).at(-1)!;
    const files = { "Cargo.toml": '[package]\nname = "t"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\nlibc = "0.2"\n', "src/lib.rs": "", ".cargo/config.toml": cargoConfig(gate.port).join("\n") };
    const r = await run(["cargo", "fetch"], files);
    const got = /name = "libc"\nversion = "([^"]+)"/.exec(await Bun.file(join(r.cwd, "Cargo.lock")).text())?.[1];
    const when = lines.find((l) => l.vers === got)?.pubtime ?? "";
    report("cargo: libc resolves to a version older than 7 days", r.code === 0 && Date.parse(when) < Date.now() - 7 * DAY, `newest ${newest.vers} published ${newest.pubtime}\nresolved ${got} published ${when}`);
    if (newest.vers !== got) {
      const lock = `version = 4\n\n[[package]]\nname = "libc"\nversion = "${newest.vers}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${newest.cksum}"\n\n[[package]]\nname = "t"\nversion = "0.1.0"\ndependencies = [\n "libc",\n]\n`;
      const refused = await run(["cargo", "fetch", "--locked"], { ...files, "Cargo.lock": lock });
      report(`cargo: lockfile pinning the fresh libc ${newest.vers} refused`, refused.code !== 0, `exit ${refused.code}\n${refused.text.trim().split("\n").slice(0, 4).join("\n")}`);
    }
  }
  gate.stop();
  console.log(failed ? `\n${failed} failed` : "\nall as expected");
  process.exit(failed ? 1 : 0);
}

if (import.meta.main) await main();

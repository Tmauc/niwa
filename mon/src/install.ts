// mon install: a service that starts the gate at login, and the user settings that point the package
// managers at it. Every file touched is saved first; mon uninstall puts them back.
import { Database } from "bun:sqlite";
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { join, posix, resolve, win32 } from "node:path";
import { gateAnswers } from "./doctor";
import { cargoConfig, origin } from "./env";
import { HOST } from "./gate/server";
import { digest, writeAtomic } from "./guard/install";
import { home, stateDir } from "./policy";

type Env = Record<string, string | undefined>;

export interface Setting {
  tools: string[];
  path: string;
  lines: string[];
  /** Section the lines go in, when the file already has it or not. */
  section?: string;
  /** A setting already there that would contradict ours: the file is left alone. */
  conflict: RegExp;
}

export interface Service {
  path: string;
  content: string;
  /** Windows Task Scheduler reads UTF-16. */
  utf16?: boolean;
  start: string[][];
  stop: string[][];
}

const LABEL = "dev.mon.gate";
export const BEGIN = "# mon:begin (mon uninstall removes this block)";
export const END = "# mon:end";

/** User settings of each tool. A project file or a variable still wins over them: see mon doctor. */
export function settings(platform: NodeJS.Platform, port: number, env: Env): Setting[] {
  const path = platform === "win32" ? win32 : posix;
  const h = home(env);
  const config = platform === "win32" ? env.APPDATA || path.join(h, "AppData", "Roaming") : env.XDG_CONFIG_HOME || path.join(h, ".config");
  const npm = `${origin(port)}/npm/`;
  const simple = `${origin(port)}/pypi/simple/`;
  return [
    { tools: ["npm", "pnpm", "bun", "yarn"], path: path.join(h, ".npmrc"), lines: [`registry=${npm}`, "omit-lockfile-registry-resolved=true"], conflict: /^\s*registry\s*=/m },
    { tools: ["yarn"], path: path.join(h, ".yarnrc.yml"), lines: [`npmRegistryServer: "${npm.slice(0, -1)}"`, `unsafeHttpWhitelist: ["${HOST}"]`], conflict: /^(?:npmRegistryServer|unsafeHttpWhitelist)\s*:/m },
    { tools: ["uv"], path: path.join(config, "uv", "uv.toml"), lines: ["[[index]]", `url = "${simple}"`, "default = true"], conflict: /^\s*(?:index-url|default-index)\s*=|^\s*default\s*=\s*true/m },
    { tools: ["pip", "pip3"], path: path.join(config, "pip", platform === "win32" ? "pip.ini" : "pip.conf"), section: "[global]", lines: [`index-url = ${simple}`], conflict: /^\s*index[-_]url\s*[=:]/m },
    { tools: ["cargo"], path: path.join(env.CARGO_HOME || path.join(h, ".cargo"), "config.toml"), lines: cargoConfig(port), conflict: /^\s*\[source[.\]]/m },
  ];
}

/** The file with mon's block added, or null when a setting already there contradicts it. */
export function withBlock(content: string, { lines, section, conflict }: Setting): string | null {
  if (conflict.test(content)) return null;
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const all = content.split(eol);
  const header = section ? new RegExp(`^\\s*\\[\\s*${section.slice(1, -1)}\\s*\\](?:\\s*[#;].*)?$`, "i") : undefined;
  const at = header ? all.findIndex((l) => header.test(l)) : -1;
  if (at >= 0) return [...all.slice(0, at + 1), BEGIN, ...lines, END, ...all.slice(at + 1)].join(eol);
  const before = content === "" || content.endsWith(eol) ? content : content + eol;
  return `${before}${[BEGIN, ...(section ? [section] : []), ...lines, END].join(eol)}${eol}`;
}

export const withoutBlock = (content: string) => content.replace(/# mon:begin[^\n]*\n[\s\S]*?# mon:end\r?\n?/g, "");

const xml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
/** systemd: quoted, with its % specifiers, $ variables, quotes and backslashes taken literally. */
const unit = (s: string) => `"${s.replace(/[\\"]/g, "\\$&").replaceAll("%", "%%").replaceAll("$", "$$$$")}"`;

/** The user-level service definition of each system: no administrator right, started at login. */
export function service(platform: NodeJS.Platform, bun: string, root: string, env: Env, uid: number): Service {
  const path = platform === "win32" ? win32 : posix;
  const command = [bun, `--config=${path.join(root, "bunfig.toml")}`, "--no-env-file", path.join(root, "src", "index.ts"), "serve"];
  const kept = ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"].flatMap((n) => (env[n] ? [[n, env[n]!] as const] : []));
  if (platform === "darwin") {
    const file = path.join(home(env), "Library", "LaunchAgents", `${LABEL}.plist`);
    const variables = kept.length ? `\n  <key>EnvironmentVariables</key><dict>${kept.map(([n, v]) => `<key>${n}</key><string>${xml(v)}</string>`).join("")}</dict>` : "";
    return {
      path: file,
      content: `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>${LABEL}</string>
  <key>ProgramArguments</key><array>${command.map((c) => `<string>${xml(c)}</string>`).join("")}</array>
  <key>WorkingDirectory</key><string>${xml(root)}</string>${variables}
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
</dict></plist>
`,
      start: [["launchctl", "bootstrap", `gui/${uid}`, file]],
      stop: [["launchctl", "bootout", `gui/${uid}/${LABEL}`]],
    };
  }
  if (platform === "win32") {
    const quoted = command.slice(1).map((c) => `"${c}"`).join(" ");
    const file = path.join(home(env), ".local", "state", "mon", "task.xml");
    return {
      path: file,
      utf16: true,
      content: `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>${xml(`${env.USERDOMAIN ?? "."}\\${env.USERNAME ?? ""}`)}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <Hidden>true</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author"><Exec><Command>${xml(bun)}</Command><Arguments>${xml(quoted)}</Arguments><WorkingDirectory>${xml(root)}</WorkingDirectory></Exec></Actions>
</Task>
`,
      start: [["schtasks", "/Create", "/TN", "mon", "/XML", file], ["schtasks", "/Run", "/TN", "mon"]],
      stop: [["schtasks", "/End", "/TN", "mon"], ["schtasks", "/Delete", "/TN", "mon", "/F"]],
    };
  }
  return {
    path: path.join(env.XDG_CONFIG_HOME || path.join(home(env), ".config"), "systemd", "user", "mon.service"),
    content: `[Unit]
Description=mon, the package gate on ${HOST}

[Service]
ExecStart=${command.map(unit).join(" ")}
WorkingDirectory=${root.replaceAll("%", "%%")}
${kept.map(([n, v]) => `Environment=${unit(`${n}=${v}`).replaceAll("$$", "$")}\n`).join("")}Restart=on-failure
RestartSec=2
UMask=0077
NoNewPrivileges=yes

[Install]
WantedBy=default.target
`,
    start: [["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", "mon.service"]],
    stop: [["systemctl", "--user", "disable", "--now", "mon.service"]],
  };
}

interface Manifest {
  /** Files changed, in order: what they were (backup, or null when they did not exist), what mon wrote. */
  files: { path: string; backup: string | null; mode: number; written: string }[];
  stop: string[][];
}

const manifestPath = () => join(stateDir(), "install.json");
const saveManifest = (m: Manifest) => writeAtomic(manifestPath(), Buffer.from(JSON.stringify(m, null, 2)), 0o600);

function change(manifest: Manifest, path: string, data: Buffer): void {
  const exists = existsSync(path);
  const mode = exists ? statSync(path).mode & 0o777 : 0o600;
  const backup = exists ? join(stateDir(), "backup", randomUUID()) : null;
  // A dotfile may hold a token: its copy is private whatever the mode of the original.
  if (backup) writeAtomic(backup, readFileSync(path), 0o600);
  manifest.files.push({ path, backup, mode, written: digest(data) });
  // Written down before the change, so that an interrupted install can be undone.
  saveManifest(manifest);
  writeAtomic(path, data, mode);
}

function runAll(commands: string[][], strict: boolean): boolean {
  for (const command of commands) {
    let code: number;
    try {
      code = Bun.spawnSync(command, { stdout: "ignore", stderr: "inherit" }).exitCode;
    } catch (error) {
      console.log(`✗ ${command.join(" ")}: ${(error as Error).message}`);
      code = 1;
    }
    if (code !== 0 && strict) return false;
  }
  return true;
}

/** An SQLite lock, as in log.ts: the system frees it if mon is killed, where a lock file would block uninstall for good. */
async function withInstallLock(work: () => Promise<number>): Promise<number> {
  mkdirSync(stateDir(), { recursive: true, mode: 0o700 });
  const lock = new Database(join(stateDir(), "install.lock"), { create: true });
  try {
    lock.run("BEGIN IMMEDIATE");
    return await work();
  } catch (error) {
    if ((error as { code?: string }).code !== "SQLITE_BUSY") throw error;
    console.log("✗ another mon install or uninstall is running: wait for it to end");
    return 1;
  } finally {
    lock.close();
  }
}

export async function install(port: number, dryRun: boolean): Promise<number> {
  if (dryRun) return installInner(port, true);
  return withInstallLock(() => installInner(port, false));
}

async function installInner(port: number, dryRun: boolean): Promise<number> {
  if (existsSync(manifestPath())) {
    console.log(`✗ already installed (${manifestPath()}): run mon uninstall first`);
    return 1;
  }
  const root = resolve(import.meta.dir, "..");
  const definition = service(process.platform, process.execPath, root, process.env, process.getuid?.() ?? 0);
  const wanted = settings(process.platform, port, process.env).flatMap((setting) => {
    const tools = setting.tools.filter((t) => Bun.which(t));
    if (tools.length === 0) return [];
    const dangling = lstatSync(setting.path, { throwIfNoEntry: false })?.isSymbolicLink() && !existsSync(setting.path);
    if (dangling) return [{ ...setting, tools, path: setting.path, next: null, reason: "broken link" }];
    // A dotfile that is a link stays one: the file it points to is changed.
    const path = existsSync(setting.path) ? realpathSync(setting.path) : setting.path;
    const next = withBlock(existsSync(path) ? readFileSync(path, "utf8") : "", setting);
    return [{ ...setting, tools, path, next }];
  });
  const skipped = wanted.filter((s) => s.next === null);

  console.log(`${dryRun ? "Would write" : "Writes"} ${definition.path}:\n${definition.content.replace(/^/gm, "    ")}`);
  console.log(`${dryRun ? "Would run" : "Runs"}:\n${definition.start.map((c) => `    ${c.join(" ")}`).join("\n")}`);
  for (const s of wanted) {
    const verb = s.next === null ? "LEFT ALONE (it already sets a registry; change it by hand to)" : existsSync(s.path) ? "add to" : "create";
    console.log(`\n${s.tools.join(", ")}: ${verb} ${s.path}\n${[...(s.section ? [s.section] : []), ...s.lines].map((l) => `    ${l}`).join("\n")}`);
  }
  if (dryRun) {
    console.log("\nNothing was changed.");
    return 0;
  }

  if (await gateAnswers(port)) {
    console.log(`\n✗ a gate already runs on port ${port}: stop it first, the service could not start`);
    return 1;
  }
  const manifest: Manifest = { files: [], stop: definition.stop };
  try {
    change(manifest, definition.path, definition.utf16 ? Buffer.from(`\ufeff${definition.content.replaceAll("\n", "\r\n")}`, "utf16le") : Buffer.from(definition.content));
    let up = runAll(definition.start, true);
    for (let i = 0; up && !(await gateAnswers(port)); i++) {
      await Bun.sleep(200);
      if (i >= 50) up = false;
    }
    // Settings come last: pointing the tools at a gate that does not start would block every install.
    if (!up) throw new Error("the service did not start");
    for (const s of wanted) if (s.next !== null) change(manifest, s.path, Buffer.from(s.next));
  } catch (error) {
    console.log(`\n✗ ${(error as Error).message}: undoing`);
    await uninstallInner(false);
    return 1;
  }
  console.log(`\n✓ installed. Check with mon doctor; undo with mon uninstall.${skipped.length ? `\n✗ ${skipped.length} file(s) left alone: these tools may not ask the gate yet.` : ""}`);
  return skipped.length ? 1 : 0;
}

export async function uninstall(dryRun: boolean): Promise<number> {
  if (dryRun) return uninstallInner(true);
  return withInstallLock(() => uninstallInner(false));
}

async function uninstallInner(dryRun: boolean): Promise<number> {
  if (!existsSync(manifestPath())) {
    console.log("nothing to undo: mon install was not run");
    return 0;
  }
  const manifest = JSON.parse(readFileSync(manifestPath(), "utf8")) as Manifest;
  const say = dryRun ? "would" : "";
  if (dryRun) for (const command of manifest.stop) console.log(`would run ${command.join(" ")}`);
  // The settings first: the tools leave the gate before it stops.
  for (const { path, backup, mode, written } of [...manifest.files].reverse()) {
    const now = existsSync(path) ? readFileSync(path) : null;
    const isService = path === manifest.files[0]!.path;
    if (isService && !dryRun) runAll(manifest.stop, false);
    const untouched = now === null || digest(now) === written;
    // Not written yet (install interrupted), or already put back: nothing of mon in it.
    const ours = now !== null && (untouched || isService || now.includes("# mon:begin"));
    if (!ours) console.log(`${path}: nothing of mon in it, left as is`);
    else if (untouched || isService) {
      console.log(`${path}: ${say} ${backup ? "restored" : "removed"}`.replace("  ", " "));
      if (!dryRun) backup ? writeAtomic(path, readFileSync(backup), mode) : rmSync(path);
    } else {
      console.log(`${path}: changed since the install, ${say} only lose mon's block`.replace("  ", " "));
      if (!dryRun) writeAtomic(path, Buffer.from(withoutBlock(now.toString("utf8"))), mode);
    }
  }
  if (dryRun) return 0;
  if (process.platform === "linux") runAll([["systemctl", "--user", "daemon-reload"]], false);
  for (const { backup } of manifest.files) if (backup) rmSync(backup, { force: true });
  rmSync(manifestPath());
  console.log("✓ uninstalled (policy, decision log and cache are kept)");
  return 0;
}

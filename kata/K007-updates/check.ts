// K007 updates. Whether security updates install by themselves, which ones wait, whether a reboot is
// due and when the system last looked for updates. Local state only: niwa never refreshes anything, so
// what is pending is what the system knew at its last check (hence STALE).
import { statSync } from "node:fs";
import { join } from "node:path";
import { kataParams } from "../../src/catalog";
import { type Env, NO_POWERSHELL, type Outcome, asObject, finding, list, listOf, lostCounts, lstat, main, powershell, read, run } from "../../src/kit";
import { readPlist } from "../../src/plist";
import type { Finding } from "../../src/run";

export interface Params {
  maxCheckAgeDays: number;
  maxUpdateAgeDays: number;
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const DAY = 86_400_000;
const day = (d: Date) => d.toISOString().split("T")[0]!;
const olderThan = (d: Date, days: number, now: Date) => now.getTime() - d.getTime() > days * DAY;

const autoUpdates = (problems: string[], fix: string) =>
  problems.length > 0 ? [finding("AUTO-UPDATES", "medium", `security updates do not install by themselves: ${problems.join("; ")}. ${fix}`)] : [];

const stale = (what: "check" | "update", last: Date | undefined, params: Params, now: Date, fix: string) => {
  const max = what === "check" ? params.maxCheckAgeDays : params.maxUpdateAgeDays;
  const label = what === "check" ? "successful look for updates" : "installed update";
  if (!last) return [finding("STALE", "medium", `no trace of ${what === "check" ? "a" : "an"} ${label} on this machine: what it says about pending updates proves nothing. ${fix}`, undefined, what)];
  return olderThan(last, max, now) ? [finding("STALE", "medium", `the last ${label} dates from ${day(last)}, more than ${max} days ago. ${fix}`, undefined, what)] : [];
};

const reboot = (why: string, since?: Date) =>
  finding("REBOOT", "medium", `a restart is required${since ? ` since ${day(since)}` : ""}: ${why}. Until then, the old version keeps running. Restart the machine.`);

const mtime = (p: string) => {
  try {
    return statSync(p).mtime;
  } catch {
    return undefined;
  }
};
const newest = (dates: (Date | undefined)[]) => dates.reduce((a, b) => (!a || (b && b > a) ? b : a), undefined);

// --- Linux ---

/** `apt-config dump` as key to values: `Key "v";`, and `Key:: "v";` for each element of a list. */
export function parseAptConfig(dump: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const [, key, value] of dump.matchAll(/^(\S+?)(?:::)? "(.*)";$/gm)) out.set(key!, [...(out.get(key!) ?? []), value!]);
  return out;
}

/** Why unattended upgrades do not install security updates; none when they do. */
export function aptProblems(config: Map<string, string[]>, installed: boolean, timersOff: string[]): string[] {
  const periodic = (name: string) => config.get(`APT::Periodic::${name}`)?.at(-1);
  const off = (name: string) => ["0", "", undefined].includes(periodic(name));
  const origins = ["Allowed-Origins", "Origins-Pattern"].flatMap((k) => config.get(`Unattended-Upgrade::${k}`) ?? []);
  return [
    ...(installed ? [] : ["the unattended-upgrades package is not installed"]),
    ...(periodic("Enable") === "0" ? ["APT::Periodic::Enable is 0"] : []),
    ...(off("Update-Package-Lists") ? ["the package lists are not refreshed (APT::Periodic::Update-Package-Lists)"] : []),
    ...(off("Unattended-Upgrade") ? ["APT::Periodic::Unattended-Upgrade is off"] : []),
    ...(installed && !origins.some((o) => /security/i.test(o)) ? ["no security origin is allowed (Unattended-Upgrade::Allowed-Origins)"] : []),
    ...timersOff.map((t) => `${t} is not enabled`),
  ];
}

/** Packages `apt-get -s dist-upgrade` would install, those from a security archive apart. */
export function parseAptSimulation(out: string): { security: string[]; other: string[] } {
  const all = [...out.matchAll(/^Inst (\S+) (?:\[[^\]]*\] )?\(\S+ (.*)\)/gm)].map(([, name, origins]) => [name!, /security/i.test(origins!)] as const);
  return { security: all.filter(([, s]) => s).map(([n]) => n), other: all.filter(([, s]) => !s).map(([n]) => n) };
}

/** `systemctl list-unit-files`: the state of each unit it knows. */
const parseUnitFiles = (out: string) => new Map([...out.matchAll(/^(\S+)\s+(\S+)/gm)].map((m) => [m[1]!, m[2]!]));

/**
 * A kernel newer than the running one and of the same flavour (same name, numbers aside), or the running
 * one's modules gone after an upgrade (Arch). Undefined when the running kernel is the last installed.
 */
export function pendingKernel(running: string, installed: string[]): string | undefined {
  const shape = (v: string) => v.replace(/\d+/g, "#");
  const parts = (v: string) => v.match(/\d+/g)!.map(Number);
  const newer = (a: string, b: string) => {
    const [x, y] = [parts(a), parts(b)];
    const i = x.findIndex((n, k) => n !== y[k]);
    return i >= 0 && x[i]! > y[i]!;
  };
  const best = installed.filter((v) => shape(v) === shape(running)).reduce((a, b) => (newer(b, a) ? b : a), running);
  if (best !== running) return best;
  return installed.length > 0 && !installed.includes(running) ? installed.at(-1) : undefined;
}

function linuxReboot(env: Env, root: string): Finding[] {
  const flag = ["run/reboot-required", "var/run/reboot-required"].map((f) => join(root, f)).find((f) => lstat(f));
  if (flag) {
    const packages = [...new Set((read(`${flag}.pkgs`) ?? "").split("\n").filter(Boolean))];
    return [reboot(packages.length > 0 ? `updated ${packages.join(", ")}` : "an update asks for it", mtime(flag))];
  }
  // A container runs the kernel of its host.
  if (run("systemd-detect-virt", ["--container"], env)?.code === 0) return [];
  const running = read(join(root, "proc/sys/kernel/osrelease"))?.trim();
  const modules = join(root, "lib/modules");
  // A removed kernel may leave a folder without its modules.
  const installed = (list(modules) ?? []).map((e) => e.name).filter((v) => /\d/.test(v) && lstat(join(modules, v, "modules.dep")));
  const next = running && /\d/.test(running) ? pendingKernel(running, installed) : undefined;
  return next ? [reboot(`kernel ${next} is installed, ${running} is running`, mtime(join(modules, next)))] : [];
}

function apt(params: Params, env: Env, root: string, now: Date): Finding[] {
  const states = run("systemctl", ["list-unit-files", "--no-legend", "--no-pager", "apt-daily.timer", "apt-daily-upgrade.timer"], env);
  const units = states?.code === 0 ? parseUnitFiles(states.out) : undefined;
  const timersOff = units ? ["apt-daily.timer", "apt-daily-upgrade.timer"].filter((t) => units.get(t) !== "enabled") : [];
  const dump = run("apt-config", ["dump"], env);
  const problems = dump?.code === 0 ? aptProblems(parseAptConfig(dump.out), lstat(join(root, "usr/bin/unattended-upgrade")) !== undefined, timersOff) : ["their state is unknown (apt-config failed)"];
  if (!units && dump?.code === 0) problems.push("the apt-daily timers state is unknown (systemctl failed)");
  const out = autoUpdates(problems, "sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades.");

  // -s simulates: nothing is locked, downloaded or written.
  const sim = run("apt-get", ["-s", "-o", "Debug::NoLocking=true", "dist-upgrade"], env, { timeout: 40_000 });
  if (sim?.code !== 0) out.push(finding("UNREAD", "low", "pending updates unknown: apt-get -s dist-upgrade failed. Run it to see why (interrupted dpkg, broken dependency).", undefined, "pending"));
  else {
    const { security, other } = parseAptSimulation(sim.out);
    if (security.length > 0) {
      const names = `${security.filter((_, i) => i < 10).join(", ")}${security.length > 10 ? "…" : ""}`;
      const last = mtime(join(root, "var/lib/dpkg/status"));
      out.push(finding("PENDING", problems.length > 0 ? "medium" : "low",
        `security updates waiting: ${security.length} (${names})${other.length > 0 ? `, and ${other.length} other updates` : ""}${last ? `; last package change on ${day(last)}` : ""}. sudo apt update && sudo apt upgrade${problems.length > 0 ? "" : ", or let the next automatic run install them"}.`, undefined, "security"));
    }
  }
  const checked = newest(["var/lib/apt/periodic/update-success-stamp", "var/lib/apt/periodic/update-stamp", "var/lib/apt/lists/partial"].map((f) => mtime(join(root, f))));
  return [...out, ...stale("check", checked, params, now, "sudo apt update.")];
}

function dnf(params: Params, env: Env, root: string, now: Date): Finding[] {
  const timers = ["dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"];
  const res = run("systemctl", ["list-unit-files", "--no-legend", "--no-pager", ...timers], env);
  const states = res?.code === 0 ? parseUnitFiles(res.out) : undefined;
  const on = states ? timers.filter((t) => states.get(t) === "enabled") : [];
  const applies = ["etc/dnf/automatic.conf", "etc/dnf/dnf5-plugins/automatic.conf"].some((f) => /^\s*apply_updates\s*=\s*(?:yes|true|1|on)\s*$/im.test(read(join(root, f)) ?? ""));
  const problems = !states ? ["the dnf-automatic timer state is unknown (systemctl failed)"] : on.length === 0 ? ["no dnf-automatic timer is enabled"] : applies || on.includes("dnf-automatic-install.timer") ? [] : ["dnf-automatic only reports them (apply_updates is not yes)"];
  const last = newest(["var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite", "var/lib/rpm/Packages"].map((f) => mtime(join(root, f))));
  return [
    // dnf writes a cache of its own even to answer an ordinary user: niwa does not call it.
    ...autoUpdates(problems, "sudo dnf install dnf-automatic, set apply_updates = yes in /etc/dnf/automatic.conf, sudo systemctl enable --now dnf-automatic.timer. niwa does not read what is pending here: dnf updateinfo list --security."),
    ...stale("update", last, params, now, "sudo dnf upgrade."),
  ];
}

function pacman(params: Params, root: string, now: Date): Finding[] {
  // Arch has no automatic nor security-only updates: a recent full upgrade is the whole practice.
  const last = [...(read(join(root, "var/log/pacman.log")) ?? "").matchAll(/^\[(\d{4}-\d{2}-\d{2})[^\]]*\] \[PACMAN\] starting full system upgrade/gm)].at(-1)?.[1];
  return stale("update", last ? new Date(last) : undefined, params, now, "sudo pacman -Syu.");
}

function linux(params: Params, given: Env, root: string, now: Date): Outcome {
  const { APT_CONFIG, ...rest } = given;
  const env: Env = { ...rest, LC_ALL: "C" };
  const has = (p: string) => lstat(join(root, p)) !== undefined;
  if (has(".dockerenv") || has("run/.containerenv")) return { skip: "application container: updated by rebuilding its image" };
  if (has("run/ostree-booted")) return { skip: "image-based system (ostree): not supported" };
  const found = has("etc/apt") && has("var/lib/dpkg/status") ? apt(params, env, root, now) : has("etc/dnf") ? dnf(params, env, root, now) : has("var/lib/pacman/local") ? pacman(params, root, now) : undefined;
  return found ? [...found, ...linuxReboot(env, root)] : { skip: "neither apt, dnf nor pacman: nothing niwa knows how to read" };
}

// --- macOS ---

/** Findings of com.apple.SoftwareUpdate.plist, settings pushed by a management profile (managed) winning. */
export function macFindings(settings: Record<string, unknown>, params: Params, now: Date): Finding[] {
  const off = (key: string) => settings[key] === false || settings[key] === 0;
  const on = (key: string) => settings[key] === true || settings[key] === 1;
  const fix = "System Settings > General > Software Update > Automatic Updates (i): turn everything on.";
  const out = autoUpdates(
    [
      // Unset means on, macOS's default.
      ...(off("AutomaticCheckEnabled") ? ["the Mac does not check for updates (AutomaticCheckEnabled)"] : []),
      ...(off("AutomaticDownload") ? ["updates are not downloaded (AutomaticDownload)"] : []),
      ...(off("CriticalUpdateInstall") ? ["security responses are not installed (CriticalUpdateInstall)"] : []),
      ...(off("ConfigDataInstall") ? ["system data files, XProtect included, are not installed (ConfigDataInstall)"] : []),
      // Its default changed between versions: unset, it is not known to be on.
      ...(on("AutomaticallyInstallMacOSUpdates") ? [] : ["macOS updates wait for you (AutomaticallyInstallMacOSUpdates off or never set)"]),
    ],
    fix,
  );
  for (const u of listOf<unknown>(settings.RecommendedUpdates) ?? []) {
    const { "Display Name": name, "Display Version": version, Identifier: id } = asObject(u);
    const called = typeof (name ?? id) === "string" ? String(name ?? id) : "";
    // Apple's own name for a system update already ends with the version.
    const label = (typeof version === "string" && !called.endsWith(version) ? `${called} ${version}`.trim() : called) || "unnamed update";
    out.push(finding("PENDING", "medium", `update waiting: ${label}. System Settings > General > Software Update.`, undefined, label));
  }
  const dates = [settings.LastSuccessfulDate, settings.LastFullSuccessfulDate].map((d) => new Date(String(d))).filter((d) => !Number.isNaN(d.getTime()));
  return [...out, ...stale("check", newest(dates), params, now, "System Settings > General > Software Update.")];
}

function macos(params: Params, env: Env, root: string, now: Date): Finding[] {
  const file = "com.apple.SoftwareUpdate.plist";
  const settings = readPlist(join(root, "Library/Preferences", file), env);
  if (settings === undefined) return [finding("UNREAD", "medium", `state of the updates unknown: /Library/Preferences/${file} is missing or unreadable. Check System Settings > General > Software Update.`, undefined, "settings")];
  return macFindings({ ...asObject(settings), ...asObject(readPlist(join(root, "Library/Managed Preferences", file), env)) }, params, now);
}

// --- Windows ---

export interface WinUpdate {
  title: string;
  kb: string | null;
  security: boolean;
  /** When Microsoft last published it. */
  since: string | null;
}

/** What the script prints; null where a part failed (unknown state). */
export interface WinStatus {
  service: string | null;
  noAutoUpdate: number | null;
  auOptions: number | null;
  pausedUntil: string | null;
  pausedFeatureUntil?: string | null;
  pausedQualityUntil?: string | null;
  lastSearch: string | null;
  lastInstall: string | null;
  reboot: boolean | null;
  pending: WinUpdate[] | null;
  lost?: Record<string, number> | null;
}

/**
 * Read-only: policies and pause in the registry, the service's start type, the Windows Update COM
 * objects. Online = false searches what the machine already knows, without the network. Optional
 * updates (BrowseOnly) and Defender's daily definitions are left out.
 */
export const WIN_SCRIPT = `$o = [ordered]@{ service = $null; noAutoUpdate = $null; auOptions = $null; pausedUntil = $null; pausedFeatureUntil = $null; pausedQualityUntil = $null; lastSearch = $null; lastInstall = $null; reboot = $null; pending = $null; lost = [ordered]@{} }
function miss($k) { $o.lost[$k] = 1 + [int]$o.lost[$k] }
function utc($d, $k) { try { if ($d) { ([datetime]$d).ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' } } catch { miss $k; $null } }
try { $o.service = [string](Get-Service wuauserv).StartType } catch {}
try { $p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU'; $o.noAutoUpdate = $p.NoAutoUpdate; $o.auOptions = $p.AUOptions } catch [System.Management.Automation.ItemNotFoundException] {} catch { miss 'policy' }
try { $u = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings'; $o.pausedUntil = [string]$u.PauseUpdatesExpiryTime; $o.pausedFeatureUntil = [string]$u.PauseFeatureUpdatesEndTime; $o.pausedQualityUntil = [string]$u.PauseQualityUpdatesEndTime } catch [System.Management.Automation.ItemNotFoundException] {} catch { miss 'pause' }
try { $r = (New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $o.lastSearch = utc $r.LastSearchSuccessDate 'lastSearch'; $o.lastInstall = utc $r.LastInstallationSuccessDate 'lastInstall' } catch {}
try { $o.reboot = [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired } catch {}
try { if ($o.reboot -ne $true -and (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending')) { $o.reboot = $true } } catch { miss 'reboot' }
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $s.Online = $false
  $o.pending = @($s.Search('IsInstalled=0 and IsHidden=0').Updates | Where-Object { -not $_.BrowseOnly -and @($_.KBArticleIDs) -notcontains '2267602' } | ForEach-Object {
    try { [ordered]@{ title = [string]$_.Title; kb = [string](@($_.KBArticleIDs)[0]); security = [bool]$_.MsrcSeverity -or [bool](@($_.Categories) | Where-Object { $_.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441' }); since = utc $_.LastDeploymentChangeTime 'pending-dates' } } catch { miss 'pending' } })
} catch {}
$o | ConvertTo-Json -Depth 4 -Compress`;

export function windowsFindings(status: WinStatus, params: Params, now: Date): Finding[] {
  // Windows says "never" as the zero of its clock, in 1601.
  const date = (s: string | null | undefined) => (s && Date.parse(s) > Date.UTC(1990, 0) ? new Date(s) : undefined);
  const paused = [status.pausedUntil, status.pausedFeatureUntil, status.pausedQualityUntil].map(date).filter((d): d is Date => d !== undefined && d > now).sort((a, b) => b.getTime() - a.getTime())[0];
  const problems = [
    ...(status.service === "Disabled" ? ["the Windows Update service is disabled"] : []),
    ...(status.noAutoUpdate === 1 ? ["a policy turns them off (NoAutoUpdate)"] : []),
    ...(status.auOptions === 1 ? ["a policy disables automatic updates (AUOptions 1)"] : []),
    ...(status.auOptions === 2 || status.auOptions === 3 ? [`a policy leaves the installation to you (AUOptions ${status.auOptions})`] : []),
    ...(paused ? [`updates are paused until ${day(paused)}`] : []),
  ];
  const out = autoUpdates(problems, "Settings > Windows Update: resume updates; for a policy, gpedit.msc > Windows Components > Windows Update.");
  for (const u of listOf<WinUpdate>(status.pending) ?? []) {
    const since = date(u.since);
    // Windows installs a recent one by itself within days: nothing to decide yet.
    if (problems.length === 0 && since && !olderThan(since, params.maxCheckAgeDays, now)) continue;
    out.push(finding("PENDING", u.security ? "medium" : "low", `${u.security ? "security " : ""}update waiting${since ? ` since ${day(since)}` : ""}: ${u.title}. Settings > Windows Update > Install.`, undefined, u.kb ? `KB${u.kb}` : u.title));
  }
  const unread = [...(status.pending === null ? ["pending updates"] : []), ...(status.reboot === null ? ["reboot"] : []), ...(status.service === null ? ["service"] : [])];
  if (unread.length > 0) out.push(finding("UNREAD", "low", `not reported by Windows to this account: ${unread.join(", ")}. Check Settings > Windows Update.`, undefined, unread.join(", ")));
  for (const [area, count] of lostCounts(status.lost))
    out.push(finding("UNREAD", "low", `not fully reported by Windows: ${area} (${count} item(s) could not be read). Check Settings > Windows Update.`, undefined, `lost:${area}`));
  if (status.reboot) out.push(reboot("an installed update waits for it"));
  const fix = "Settings > Windows Update > Check for updates.";
  return [...out, ...stale("check", date(status.lastSearch), params, now, fix), ...stale("update", date(status.lastInstall), params, now, fix)];
}

export function check(params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform, root = "/", now = new Date()): Outcome {
  if (platform === "linux") return linux(params, env, root, now);
  if (platform === "darwin") return macos(params, env, root, now);
  if (platform !== "win32") return { skip: "neither Linux, macOS nor Windows: nothing to check on this system" };
  const raw = powershell(WIN_SCRIPT, env);
  return raw === undefined ? { skip: NO_POWERSHELL } : windowsFindings(asObject(raw) as unknown as WinStatus, params, now);
}

if (import.meta.main) main(() => check());

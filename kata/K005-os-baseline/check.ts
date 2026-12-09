// K005 os-baseline. macOS: FileVault, System Integrity Protection, Gatekeeper and the application
// firewall are on. Any OS with lsof: no TCP port of the user's processes listens on every interface.
// Native commands only, read-only, no root: lsof lists the processes of the user running niwa. None of
// them reads a configuration that could make it run something (fdesetup, csrutil, spctl and
// socketfilterfw only report a state; lsof reads the kernel tables). Off macOS, the four macOS
// checks do not apply (not a skip: the contract has no partial skip), see KATA.md.
import { kataParams } from "../../src/catalog";
import { type Env, type Outcome, finding, main, run } from "../../src/kit";
import type { Finding } from "../../src/run";

export interface Params {
  allowedListeners: string[];
}

export const DEFAULTS = kataParams<Params>(import.meta.dir);
const FIREWALL_DIR = "/usr/libexec/ApplicationFirewall";

/** [rule, command, args, expected output, severity, message]: a missing command or another output is a finding. */
const MAC: [string, string, string[], RegExp, "high" | "medium", string][] = [
  ["FILEVAULT", "fdesetup", ["status"], /FileVault is On/, "high",
    "FileVault is not on: the disk can be read without a password if the machine is lost or stolen. System Settings > Privacy & Security > FileVault > Turn On (or sudo fdesetup enable)."],
  ["SIP", "csrutil", ["status"], /status: enabled/, "high",
    "System Integrity Protection is not active: a root process can modify the system. Re-enable it from recovery mode: csrutil enable, then restart."],
  ["GATEKEEPER", "spctl", ["--status"], /assessments enabled/, "high",
    "Gatekeeper is off: an unsigned or unnotarized application launches without warning. sudo spctl --global-enable (or --master-enable depending on the macOS version)."],
  ["FIREWALL", "socketfilterfw", ["--getglobalstate"], /enabled|State = [12]/, "medium",
    "the application firewall is off: every listening service is reachable from the local network. System Settings > Network > Firewall, or sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on."],
];

function macos(env: Env): Finding[] {
  return MAC.flatMap(([rule, cmd, args, ok, severity, message]) => {
    const r = run(cmd, args, env, { extra: [FIREWALL_DIR] });
    return r && ok.test(r.out) ? [] : [finding(rule, severity, r ? message : `${cmd} not found: unknown state. ${message}`)];
  });
}

/** TCP listeners on every interface (*, 0.0.0.0, [::]) from `lsof -F cn`, as [command, port]. */
export function openListeners(lsofOutput: string): [string, string][] {
  const out: [string, string][] = [];
  let command = "";
  for (const line of lsofOutput.split("\n")) {
    if (line.startsWith("c")) command = line.slice(1).replaceAll("\\x20", " ");
    const any = /^n(?:\*|0\.0\.0\.0|\[::\]):(\d+)$/.exec(line);
    if (any) out.push([command, any[1]!]);
  }
  return [...new Map(out.map((l) => [l.join(":"), l])).values()];
}

function listeners(params: Params, env: Env): Finding[] | undefined {
  const r = run("lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "cn"], env);
  if (!r) return undefined;
  return openListeners(r.out)
    .filter(([cmd, port]) => !params.allowedListeners.includes(cmd) && !params.allowedListeners.includes(`${cmd}:${port}`))
    .map(([cmd, port]) =>
      finding("OPEN-PORT", "medium",
        `"${cmd}" listens on TCP port ${port} on all interfaces: reachable from the local network (cafe, coworking). Run it on 127.0.0.1 (--host option or HOST=127.0.0.1 depending on the tool) or stop it; if it must be reachable, add "${cmd}:${port}" to allowedListeners (kata.K005).`,
        undefined, `${cmd}:${port}`));
}

export function check(params: Params = DEFAULTS, env: Env = process.env, platform: string = process.platform): Outcome {
  if (!params.allowedListeners.every((l) => typeof l === "string")) throw new Error("allowedListeners: list of strings expected");
  const mac = platform === "darwin" ? macos(env) : [];
  const ports = listeners(params, env);
  if (platform !== "darwin" && !ports) return { skip: "neither macOS nor lsof: nothing to check on this system" };
  return [...mac, ...(ports ?? [])];
}

if (import.meta.main) main(() => check());

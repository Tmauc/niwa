// Full CLI dispatch, loaded lazily from index.ts so `mon hook <agent>` avoids importing the HTTP gate.
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { doctor } from "./doctor";
import { SHELLS, type Shell, defaultShell, formatEnv } from "./env";
import { openGate } from "./gate/gate";
import { PUBLIC } from "./gate/net";
import { openOsv } from "./gate/osv";
import { serve } from "./gate/server";
import { AGENTS } from "./guard/hook";
import { installAgents, uninstallAgents } from "./guard/install";
import { install, uninstall } from "./install";
import { openLog, recent, verifyLog } from "./log";
import { PolicyError, cacheDir, loadPolicy, policyPath, policyReader } from "./policy";

export const USAGE = `mon (門): refuses packages that are too fresh, withdrawn or known as malware, and guards coding agents.

  mon serve                      runs the gate on 127.0.0.1 (foreground)
  mon hook <agent>               PreToolUse guard for a coding agent (stdin JSON -> allow/deny)
                                 (agents: ${AGENTS.join(", ")})
  mon env [--shell <shell>]      prints the variables that point the package managers at the gate
                                 (shells: ${SHELLS.join(", ")})
  mon doctor [--repo <dir>]      checks that each package manager asks the gate, that each agent
                                 hook answers, and lists what goes around the gate in the repo
  mon install [--agents] [--dry-run]
                                 starts the gate at login and writes user settings (backups kept);
                                 with --agents, registers only the PreToolUse hooks for coding agents
  mon uninstall [--dry-run]      undoes mon install (and mon install --agents)
  mon run [--read <path>]... [--write <path>]... [--env <name>]... [--offline] -- <command> [args]
                                 runs a command, a coding agent for instance, where the secrets of the
                                 home folder cannot be read (Linux bubblewrap, macOS Seatbelt)
  mon log                        prints the last decisions: what was refused or hidden, and why
  mon log verify [--head <seq>:<hash>]
                                 checks the chain of the decision log, and that a head noted earlier
                                 is still in it

Policy: $XDG_CONFIG_HOME/mon/policy.json (~/.config by default), optional.
Exit codes: 0 fine, 1 problem found, 2 usage or policy error.`;

class UsageError extends Error {}
const usage = (message: string): never => {
  throw new UsageError(message);
};

function startGate(): void {
  // Read once here: an invalid policy stops the start instead of refusing every request.
  const { port } = loadPolicy();
  const policy = policyReader();
  const log = openLog();
  const osv = openOsv({ dir: join(cacheDir(), "osv"), maxStaleHours: () => policy().policy.osvMaxStaleHours });
  const gate = openGate({ policy, policyFile: policyPath(), osv, log, upstreams: PUBLIC });
  const server = serve({ gate, log, port, report: (line) => console.error(`${new Date().toISOString()} ${line}`) });
  console.error(`mon: gate on http://127.0.0.1:${server.port} (policy: ${policyPath()})`);
}

export async function runCli(): Promise<number | undefined> {
  try {
    const { values, positionals } = parseArgs({
      allowPositionals: true,
      options: {
        shell: { type: "string" },
        repo: { type: "string" },
        head: { type: "string" },
        agents: { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    });
    if (values.help) {
      console.log(USAGE);
      return 0;
    }
    const command = positionals.join(" ");
    const allowed: Record<string, string[]> = {
      serve: [],
      env: ["shell"],
      doctor: ["repo"],
      install: ["dry-run", "agents"],
      uninstall: ["dry-run"],
      log: [],
      "log verify": ["head"],
    };
    const options = allowed[command] ?? usage(command ? `unknown command: ${command}` : "missing command");
    for (const [name, value] of Object.entries(values)) if (value && !options.includes(name)) usage(`mon ${command}: --${name} does not apply`);

    switch (command) {
      case "serve":
        startGate();
        return undefined;
      case "env": {
        const shell = (values.shell ?? defaultShell(process.platform, process.env)) as Shell;
        if (!SHELLS.includes(shell)) usage(`unknown shell: ${shell} (expected: ${SHELLS.join(", ")})`);
        console.log(formatEnv(loadPolicy().port, shell));
        return 0;
      }
      case "doctor":
        return doctor(loadPolicy().port, resolve(process.env.MON_CWD || process.cwd(), values.repo ?? "."));
      case "install":
        if (values.agents) return installAgents(values["dry-run"]);
        return install(loadPolicy().port, values["dry-run"]);
      case "uninstall": {
        const gateCode = await uninstall(values["dry-run"]);
        const agentCode = uninstallAgents(values["dry-run"]);
        return gateCode || agentCode;
      }
      case "log":
        console.log(recent().join("\n") || "empty log");
        return 0;
      default: {
        const known = values.head === undefined ? undefined : /^(\d{1,15}):([0-9a-f]{64})$/.exec(values.head) ?? usage("--head: <seq>:<hash> expected");
        const result = verifyLog(undefined, known && { seq: Number(known[1]), hash: known[2]! });
        for (const problem of result.problems) console.log(`✗ ${problem}`);
        if (result.head) {
          console.log(`${result.ok ? "✓" : "✗"} ${result.lines} lines${result.first === 1 ? "" : `, starting at ${result.first} (older ones rotated out, or removed)`}`);
          console.log(`head ${result.head.seq}:${result.head.hash}`);
          console.log("Note this head somewhere this user cannot write: without it, a log cut at its end or rewritten whole still verifies.");
        } else console.log("empty log");
        return result.ok ? 0 : 1;
      }
    }
  } catch (error) {
    const parseError = String((error as { code?: unknown }).code).startsWith("ERR_PARSE_ARGS");
    if (error instanceof PolicyError) console.error(`mon: ${error.message}`);
    else if (error instanceof UsageError || parseError) console.error(`${(error as Error).message}\n\n${USAGE}`);
    else throw error;
    return 2;
  }
}

// Entry point. Run it through the ./mon launcher: a plain `bun src/index.ts` from a repository would
// load that repository's bunfig.toml, tsconfig.json or jsconfig.json and .env (see ../mon).
//
// True dynamic import keeps `mon hook <agent>` free from loading the HTTP gate, OSV, or install code.
if (process.argv[2] === "hook") {
  const { AGENTS, runHook } = await import("./guard/hook");
  const agent = process.argv[3];
  if (agent && (AGENTS as readonly string[]).includes(agent) && process.argv.length === 4) {
    process.exit(await runHook(agent as (typeof AGENTS)[number]));
  }
  console.error(`unknown hook agent: ${agent ?? "(missing)"} (expected: ${AGENTS.join(", ")})`);
  process.exit(2);
}

if (process.argv[2] === "run") {
  const { runSandboxed } = await import("./run/run");
  try {
    process.exit(await runSandboxed(process.argv.slice(3), process.env.MON_CWD || process.cwd(), process.env));
  } catch (error) {
    // Whatever stopped it, the command did not run: nothing here falls back to running it unprotected.
    console.error((error as Error).message);
    process.exit(2);
  }
}

const { runCli } = await import("./cli");
const code = await runCli();
if (code !== undefined) process.exit(code);

export {};

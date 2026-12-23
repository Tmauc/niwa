// Read-only git on repositories ido does not trust: the hardening of niwa's src/kit.ts.
const NO_HOOKS = process.platform === "win32" ? "NUL" : "/dev/null";
const GIT_SAFE = [
  "--no-pager",
  "--no-optional-locks",
  ...["core.fsmonitor=false", `core.hooksPath=${NO_HOOKS}`, "core.pager=cat", "diff.external=", "log.showSignature=false", "core.sshCommand=false", "protocol.allow=never", "credential.helper="].flatMap((c) => ["-c", c]),
];

/** Output of git, no inherited GIT_* variable, no hook, no prompt, no transport. A failure or a timeout throws. */
export function git(dir: string, args: string[]): string {
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.toUpperCase().startsWith("GIT_")));
  const proc = Bun.spawnSync(["git", ...GIT_SAFE, "-C", dir, ...args], {
    env: { ...env, GIT_TERMINAL_PROMPT: "0", GIT_NO_LAZY_FETCH: "1", GIT_ALLOW_PROTOCOL: "" },
    stdout: "pipe",
    stderr: "pipe",
    timeout: 20_000,
  });
  if (proc.exitCode !== 0) throw new Error(`git ${args[0]} failed (${proc.signalCode ? "timed out" : `exit ${proc.exitCode}`})`);
  return proc.stdout.toString().trimEnd();
}

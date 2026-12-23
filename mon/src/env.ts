// mon env: the variables that point the package managers at the gate, per shell.
import { HOST } from "./gate/server";

export const SHELLS = ["sh", "fish", "powershell", "cmd"] as const;
export type Shell = (typeof SHELLS)[number];

export const origin = (port: number) => `http://${HOST}:${port}`;

/** Lowercase npm_config_* is what npm, pnpm and yarn 1 export themselves; the other tools have their own names. */
export function variables(port: number): [string, string, string][] {
  const npm = `${origin(port)}/npm/`;
  const simple = `${origin(port)}/pypi/simple/`;
  return [
    ["npm_config_registry", npm, "npm, pnpm up to 10, yarn 1, bun"],
    ["npm_config_omit_lockfile_registry_resolved", "true", "npm: keeps the address of the gate out of package-lock.json"],
    ["pnpm_config_registry", npm, "pnpm 11 and later"],
    ["BUN_CONFIG_REGISTRY", npm, "bun"],
    ["COREPACK_NPM_REGISTRY", npm.replace(/\/$/, ""), "corepack (download of pnpm and yarn)"],
    ["YARN_NPM_REGISTRY_SERVER", npm.replace(/\/$/, ""), "yarn 2 and later"],
    ["YARN_UNSAFE_HTTP_WHITELIST", HOST, "yarn 2 and later: the gate is http, on this machine only"],
    ["UV_DEFAULT_INDEX", simple, "uv"],
    ["PIP_INDEX_URL", simple, "pip"],
  ];
}

export function defaultShell(platform: NodeJS.Platform, env: Record<string, string | undefined>): Shell {
  if (platform === "win32") return "powershell";
  return env.SHELL?.endsWith("/fish") ? "fish" : "sh";
}

export function formatEnv(port: number, shell: Shell): string {
  const line: Record<Shell, (name: string, value: string) => string> = {
    sh: (n, v) => `export ${n}='${v}'`,
    fish: (n, v) => `set -gx ${n} '${v}'`,
    powershell: (n, v) => `$env:${n} = '${v}'`,
    cmd: (n, v) => `set "${n}=${v}"`,
  };
  const comment = shell === "cmd" ? "rem" : "#";
  const out = variables(port).flatMap(([n, v, tools]) => [`${comment} ${tools}`, line[shell](n, v)]);
  out.push(`${comment} cargo reads no variable for this: in ~/.cargo/config.toml`);
  for (const l of cargoConfig(port)) out.push(`${comment}   ${l}`);
  return out.join("\n");
}

export const cargoConfig = (port: number) => ["[source.crates-io]", 'replace-with = "mon"', "[source.mon]", `registry = "sparse+${origin(port)}/crates/"`];

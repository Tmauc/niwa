// Reads ONLY scope/registry/index/mirror declarations from user config files (~/.npmrc, pip.conf,
// uv.toml, ~/.cargo/config.toml). Token, auth and password lines are skipped completely and never
// parsed, kept, printed or included in an error.
import { lstatSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { Env } from "./files";
import { hostOf } from "./lockfiles/common";

const MAX_CONFIG_BYTES = 1024 * 1024;
const NPM_PUBLIC = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
const PYPI_PUBLIC = new Set(["pypi.org", "pypi.python.org", "files.pythonhosted.org"]);
const CARGO_PUBLIC = new Set(["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"]);

export interface UserRegistries {
  npm: { defaultPrivate: boolean; scopes: Set<string> };
  pypi: { defaultPrivate: boolean };
  cargo: { defaultPrivate: boolean; cratesIoReplaced: boolean };
}

export const EMPTY_USER_REGISTRIES: UserRegistries = {
  npm: { defaultPrivate: false, scopes: new Set() },
  pypi: { defaultPrivate: false },
  cargo: { defaultPrivate: false, cratesIoReplaced: false },
};

const isPublicHost = (url: string, allowed: Set<string>) => allowed.has(hostOf(url) ?? "");

/**
 * The block mon writes only points a package manager at its gate on this machine, which serves the public registries: it
 * makes no package private. A block that names any other host is kept, and read like the rest of the file.
 */
export const withoutMonGate = (text: string) =>
  text.replace(/^# mon:begin[^\n]*\n([\s\S]*?)^# mon:end[^\n]*(?:\n|$)/gm, (all, body: string) => (/:\/\/(?!127\.0\.0\.1:\d+\/)/.test(body) ? all : ""));

/** Reads a small regular user config file; undefined when absent, throws on unreadable/oversized. */
function readConfigFile(path: string): string | undefined {
  let stat;
  try {
    stat = lstatSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return undefined;
    throw new Error("unreadable");
  }
  if (stat.isSymbolicLink()) {
    const target = statSync(path);
    if (!target.isFile() || target.size > MAX_CONFIG_BYTES) throw new Error("unreadable");
    return withoutMonGate(readFileSync(path, "utf8"));
  }
  if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) throw new Error("unreadable");
  return withoutMonGate(readFileSync(path, "utf8"));
}

/** Line-by-line parser for .npmrc: only `registry=` and `@scope:registry=` lines are inspected. */
export function parseNpmrcRegistries(text: string): { defaultUrl?: string; scopes: Map<string, string> } {
  let defaultUrl: string | undefined;
  const scopes = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const m = /^"?(?:(@[^:\s"=]+):)?registry"?\s*=\s*"?([^"\s;#]+)"?/i.exec(line);
    if (!m) continue;
    if (m[1]) scopes.set(m[1].toLowerCase(), m[2]!);
    else defaultUrl = m[2]!;
  }
  return { defaultUrl, scopes };
}

/** Line-by-line parser for pip.conf / pip.ini: only index-url, extra-index-url, find-links are inspected. */
export function parsePipConfig(text: string): boolean {
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const m = /^(?:index-url|extra-index-url|find-links)\s*[:=]\s*(.+)$/i.exec(line);
    if (!m) continue;
    for (const token of m[1]!.split(/\s+/).filter(Boolean)) {
      if (!isPublicHost(token, PYPI_PUBLIC)) return true;
    }
  }
  return false;
}

/** Line-by-line parser for uv.toml: only index-url, extra-index-url, default-index, find-links and [[index]].url. */
export function parseUvConfig(text: string): boolean {
  let section = "";
  let inUrlArray = false;
  const checkValue = (value: string) => value !== "" && !isPublicHost(value, PYPI_PUBLIC);
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    if (inUrlArray) {
      const cleaned = line.replace(/#.*$/, "");
      for (const q of cleaned.matchAll(/"([^"]*)"|'([^']*)'/g)) {
        if (checkValue((q[1] ?? q[2] ?? "").trim())) return true;
      }
      if (cleaned.includes("]")) inUrlArray = false;
      continue;
    }
    const sec = /^\[+([^\]]+)\]+/.exec(line);
    if (sec) {
      section = sec[1]!.trim().toLowerCase();
      continue;
    }
    const isIndexSection = section === "index" || section === "tool.uv.index";
    const keyRe = isIndexSection
      ? /^(?:index-url|extra-index-url|default-index|find-links|url)\s*=\s*(.+)$/i
      : /^(?:index-url|extra-index-url|default-index|find-links)\s*=\s*(.+)$/i;
    const m = keyRe.exec(line);
    if (!m) continue;
    const rhs = m[1]!.replace(/#.*$/, "").trim();
    if (rhs.startsWith("[")) {
      for (const q of rhs.matchAll(/"([^"]*)"|'([^']*)'/g)) {
        if (checkValue((q[1] ?? q[2] ?? "").trim())) return true;
      }
      if (!rhs.includes("]")) inUrlArray = true;
      continue;
    }
    const single = /^(?:"([^"]*)"|'([^']*)')/.exec(rhs);
    if (single && checkValue((single[1] ?? single[2] ?? "").trim())) return true;
    else if (!single && rhs !== "") return true;
  }
  return false;
}

/** Line-by-line parser for Cargo config.toml / config: only [registry].default and [source.crates-io].replace-with / [registries.crates-io].index. */
export function parseCargoConfig(text: string): { defaultPrivate: boolean; cratesIoReplaced: boolean } {
  let section = "";
  let defaultPrivate = false;
  let cratesIoReplaced = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const sec = /^\[+([^\]]+)\]+/.exec(line);
    if (sec) {
      section = sec[1]!.trim().toLowerCase();
      continue;
    }
    if (section === "source.crates-io") {
      const m = /^replace-with\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(line);
      if (m && (m[1] ?? m[2] ?? "").trim() !== "") cratesIoReplaced = true;
    } else if (section === "registries.crates-io") {
      const m = /^index\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(line);
      if (m && !CARGO_PUBLIC.has((m[1] ?? m[2] ?? "").trim())) cratesIoReplaced = true;
    } else if (section === "registry") {
      const m = /^default\s*=\s*(?:"([^"]*)"|'([^']*)')/.exec(line);
      const val = (m?.[1] ?? m?.[2] ?? "").trim();
      if (m && val !== "" && val !== "crates-io") defaultPrivate = true;
    }
  }
  return { defaultPrivate, cratesIoReplaced };
}

/** Reads only registry/scope declarations from the user's config files; never reads or leaks tokens. */
export function loadUserRegistries(env: Env): UserRegistries {
  const home = env.HOME || homedir();
  const xdg = env.XDG_CONFIG_HOME || join(home, ".config");
  const cargoHome = env.CARGO_HOME || join(home, ".cargo");
  const out: UserRegistries = {
    npm: { defaultPrivate: false, scopes: new Set() },
    pypi: { defaultPrivate: false },
    cargo: { defaultPrivate: false, cratesIoReplaced: false },
  };

  // npm: ~/.npmrc (or NPM_CONFIG_USERCONFIG)
  const npmrcPath = env.NPM_CONFIG_USERCONFIG || join(home, ".npmrc");
  try {
    const text = readConfigFile(npmrcPath);
    if (text !== undefined) {
      const parsed = parseNpmrcRegistries(text);
      if (parsed.defaultUrl !== undefined && !isPublicHost(parsed.defaultUrl, NPM_PUBLIC)) out.npm.defaultPrivate = true;
      for (const [scope, url] of parsed.scopes) {
        if (!isPublicHost(url, NPM_PUBLIC)) out.npm.scopes.add(scope);
      }
    }
  } catch {
    out.npm.defaultPrivate = true;
  }

  // PyPI: pip.conf / pip.ini / uv.toml
  const pipFiles = [
    ...(env.PIP_CONFIG_FILE && !/^(\/dev\/null|NUL)$/i.test(env.PIP_CONFIG_FILE) ? [env.PIP_CONFIG_FILE] : []),
    join(xdg, "pip", "pip.conf"),
    join(home, ".config", "pip", "pip.conf"),
    join(home, ".pip", "pip.conf"),
    ...(env.APPDATA ? [join(env.APPDATA, "pip", "pip.ini")] : []),
  ];
  for (const path of new Set(pipFiles)) {
    try {
      const text = readConfigFile(path);
      if (text !== undefined && parsePipConfig(text)) out.pypi.defaultPrivate = true;
    } catch {
      out.pypi.defaultPrivate = true;
    }
  }
  const uvFiles = [
    join(xdg, "uv", "uv.toml"),
    join(home, ".config", "uv", "uv.toml"),
    ...(env.APPDATA ? [join(env.APPDATA, "uv", "uv.toml")] : []),
  ];
  for (const path of new Set(uvFiles)) {
    try {
      const text = readConfigFile(path);
      if (text !== undefined && parseUvConfig(text)) out.pypi.defaultPrivate = true;
    } catch {
      out.pypi.defaultPrivate = true;
    }
  }

  // Cargo: ~/.cargo/config.toml and ~/.cargo/config
  for (const path of [join(cargoHome, "config.toml"), join(cargoHome, "config")]) {
    try {
      const text = readConfigFile(path);
      if (text === undefined) continue;
      const parsed = parseCargoConfig(text);
      out.cargo.defaultPrivate ||= parsed.defaultPrivate;
      out.cargo.cratesIoReplaced ||= parsed.cratesIoReplaced;
    } catch {
      out.cargo.defaultPrivate = true;
      out.cargo.cratesIoReplaced = true;
    }
  }

  return out;
}

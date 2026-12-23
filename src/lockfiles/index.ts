// Which files are lockfiles, who parses them, and the checks common to all of them.
import { clean } from "../types";
import type { Ecosystem } from "../types";
import type { Locked, Lockfile, Parsed, Parser } from "./common";
import { bun, npm, pnpm, yarn } from "./npm";
import { bundler, cargo, composer, goMod, goSum, nuget, pub } from "./others";
import { poetry, requirements, uv } from "./python";

const PARSERS: Record<string, Parser> = {
  "pnpm-lock.yaml": pnpm,
  "bun.lock": bun,
  "package-lock.json": npm,
  "npm-shrinkwrap.json": npm,
  "yarn.lock": yarn,
  "uv.lock": uv,
  "poetry.lock": poetry,
  "cargo.lock": cargo,
  "go.mod": goMod,
  "go.sum": goSum,
  "gemfile.lock": bundler,
  "gems.locked": bundler,
  "composer.lock": composer,
  "packages.lock.json": nuget,
  "pubspec.lock": pub,
};

/** Another format of an ecosystem ido covers: its packages could be looked up, so not reading them is an error of the facts. */
const UNREAD = /^(?:bun\.lockb|pipfile\.lock|pdm\.lock|pixi\.lock|deno\.lock|deno-lock\.json|pylock(?:\..+)?\.toml)$/;
/**
 * A lockfile of something ido has no source for (CocoaPods, Terraform, Nix, Swift, Gradle…). Not an error, which would
 * make the repository incomplete for ever and the alarm meaningless: the facts name it as unchecked instead.
 */
const FOREIGN = /^(?:[\w-]+\.)*[\w-]*\.lock(?:file)?$|^(?:\.terraform\.lock\.hcl|package\.resolved|cartfile\.resolved|cabal\.project\.freeze|conda-lock\.ya?ml)$/;

const baseName = (path: string) => path.slice(path.lastIndexOf("/") + 1).toLowerCase();

export function parserFor(path: string): Parser | undefined {
  const name = baseName(path);
  return Object.hasOwn(PARSERS, name) ? PARSERS[name] : /^requirements.*\.txt$/.test(name) ? requirements : undefined;
}

export const isForeign = (path: string) => !parserFor(path) && !UNREAD.test(baseName(path)) && FOREIGN.test(baseName(path));

/** The lockfiles among the files of a repository, sorted; installed dependencies (node_modules) are not the project's. */
export function lockfilesOf(files: string[]): string[] {
  const all = new Set(files);
  return files
    .filter((f) => !f.split("/").includes("node_modules") && (parserFor(f) || UNREAD.test(baseName(f)) || isForeign(f)))
    // go.mod speaks for the go.sum next to it.
    .filter((f) => baseName(f) !== "go.sum" || !all.has(`${f.slice(0, -"go.sum".length)}go.mod`))
    .sort();
}

/** Names as their registry accepts them. They go in a URL: no dot segment, no separator but the expected ones. */
const NAMES: Record<Ecosystem, RegExp> = {
  npm: /^(?:@[a-z0-9~_-][a-z0-9._~-]*\/)?[a-z0-9~_-][a-z0-9._~-]*$/i,
  PyPI: /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/,
  "crates.io": /^[a-z0-9_-]+$/i,
  Go: /^[a-z0-9_~-][a-z0-9._~+-]*(?:\/[a-z0-9_~-][a-z0-9._~+-]*)*$/i,
  RubyGems: /^[a-z0-9_-][a-z0-9._-]*$/i,
  Packagist: /^[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/,
  NuGet: /^[a-z0-9_][a-z0-9._-]*$/i,
  Pub: /^[a-z0-9_]+$/i,
};
const VERSION = /^[0-9a-z][0-9a-z.!+_~-]*$/i;

export const isValidName = (ecosystem: Ecosystem, name: string): boolean => name.length > 0 && name.length <= 214 && NAMES[ecosystem].test(name);

const valid = (ecosystem: Ecosystem, p: Locked) => isValidName(ecosystem, p.name) && p.version.length <= 128 && VERSION.test(p.version);

/** Above that, a lockfile is not a project's: looking it all up would flood the registries. */
const MAX_PACKAGES = 50_000;

export async function parseLockfile(path: string, file: Lockfile): Promise<Parsed> {
  const parser = parserFor(path);
  if (!parser) throw new Error("lockfile format not supported");
  const parsed = await parser({ ...file, path: file.path ?? path });
  if (parsed.packages.length > MAX_PACKAGES) throw new Error(`more than ${MAX_PACKAGES} packages`);
  const problems = [...(parsed.problems ?? [])];
  const packages = parsed.packages.filter((p) => valid(parsed.ecosystem, p) || (problems.push(`invalid package name or version: ${p.name}@${p.version}`), false));
  const unchecked = [...new Set((parsed.unchecked ?? []).map((u) => clean(u, 150)))].sort();
  return { ...parsed, packages, direct: parsed.direct?.filter((p) => valid(parsed.ecosystem, p)), unchecked, problems };
}

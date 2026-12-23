// A fork: most of its files belong to the original project, whose maintainers fix them. niwa runs the same check on the
// original, as it was where the owner started, and reports only what is not there. ido says which repositories are forks,
// and commits of the original project; the rest is read in the clone.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import type { Config } from "./config";
import { type Env, asObject, git, read, readOwn, stateHome } from "./kit";
import { clean } from "./redact";
import { type CheckResult, type Finding, fingerprint } from "./run";

const MAX_FACTS_BYTES = 32 * 1024 * 1024;
const MAX_BASES = 50;
const SHA = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

export interface Fork {
  parent: string;
  bases: string[];
}

/** identity -> fork, from ido's facts file. Whatever its age: where a branch started does not change. */
export function parseForks(raw: unknown): Map<string, Fork> {
  const forks = new Map<string, Fork>();
  const list = asObject(raw).forks;
  for (const entry of Array.isArray(list) ? list : []) {
    const { identity, parent, bases } = asObject(entry);
    if (typeof identity !== "string" || typeof parent !== "string" || !Array.isArray(bases)) continue;
    const commits = bases.filter((b): b is string => typeof b === "string" && SHA.test(b)).slice(0, MAX_BASES);
    if (commits.length > 0) forks.set(identity.toLowerCase(), { parent: clean(parent, 200), bases: commits });
  }
  return forks;
}

/** No facts, or unreadable ones: no fork is known and every finding is reported (K013 says what is wrong with the file). */
export function loadForks(config: Config, env: Env = process.env, home = homedir()): Map<string, Fork> {
  const set = config.kata.K013?.params.factsFile;
  const file = typeof set === "string" && set !== "" ? set.replace(/^~(?=[\\/])/, () => home) : join(stateHome(env, home), "ido", "facts.json");
  try {
    return isAbsolute(file) ? parseForks(JSON.parse(readOwn(file, MAX_FACTS_BYTES).replace(/^\uFEFF/, ""))) : new Map();
  } catch {
    return new Map();
  }
}

/**
 * Where the owner started: the nearest merge base to HEAD, so that after a merge or a rebase the head of the original
 * counts at once. Undefined when the clone holds none of the commits.
 */
export function startOf(dir: string, bases: string[], env: Env = process.env): string | undefined {
  let start: string | undefined;
  let nearest = Infinity;
  for (const commit of bases) {
    // 1: nothing in common; 128: not in this clone. --all checks every merge base in a criss-cross merge.
    const merge = git(dir, ["merge-base", "--all", "HEAD", commit], env, [0, 1, 128]);
    if (merge.code !== 0) continue;
    for (const candidate of merge.out.split("\n")) {
      if (!SHA.test(candidate)) continue;
      const ahead = Number(git(dir, ["rev-list", "--count", `${candidate}..HEAD`], env).out);
      if (ahead < nearest) [start, nearest] = [candidate, ahead];
    }
  }
  return start;
}

/**
 * The files of a commit in a new repository of a temporary folder, to be removed by the caller. It borrows the objects
 * of the clone (read only) but not its config: with none of the user either, no filter nor hook of anyone can run.
 */
export function checkout(dir: string, commit: string, env: Env = process.env): string {
  const objects = git(dir, ["rev-parse", "--path-format=absolute", "--git-path", "objects"], env).out;
  const format = git(dir, ["rev-parse", "--show-object-format"], env).out;
  const out = mkdtempSync(join(tmpdir(), "niwa-original-"));
  try {
    const own = (...args: string[]) => git(out, args, env, [0], { GIT_CONFIG_GLOBAL: process.platform === "win32" ? "NUL" : "/dev/null", GIT_CONFIG_NOSYSTEM: "1" });
    own("init", "-q", "--template=", `--object-format=${format}`);
    writeFileSync(join(out, ".git", "objects", "info", "alternates"), `${objects}\n`);
    own("update-ref", "HEAD", commit);
    own("read-tree", "HEAD");
    own("checkout-index", "-q", "-a");
    return out;
  } catch (error) {
    rmSync(out, { recursive: true, force: true });
    throw error;
  }
}

/**
 * The kata about a project's own files, which its maintainers fix. The others are about this machine or this clone,
 * whoever wrote the file: what an agent or an editor runs when the folder is opened (K012, K014), unpushed work (K004).
 */
const FOR_MAINTAINERS = new Set(["K001", "K003"]);

/**
 * The same thing in two versions of a repository: its line may have moved, and its rank among equal ones (", #2") too, but
 * the text of that line is the same. Many messages are the same for every line they are about.
 */
function identified(result: CheckResult): (f: Finding) => string {
  const files = new Map<string, string[] | undefined>();
  const textAt = (path: string, line: number) => {
    if (!files.has(path)) files.set(path, read(join(result.target ?? "", path))?.split(/\r?\n/));
    return files.get(path)?.[line - 1];
  };
  return (f) =>
    JSON.stringify([f.rule, f.path, f.id?.replace(/(?:, )?#\d+$/, "") || undefined, f.severity, f.fingerprint ?? f.message, f.fingerprint === undefined && f.path && f.line ? textAt(f.path, f.line) : undefined]);
}

/** The findings the original project does not have; the others are counted, never silently dropped. */
export function ofOwner(result: CheckResult, original: CheckResult, parent: string, start: string): CheckResult {
  // A secret without fingerprint (too many of them, a token of .npmrc) cannot be told from another: reported.
  const comparable = (f: Finding) => f.rule !== "SECRET" || f.fingerprint !== undefined;
  const [here, there] = [identified(result), identified(original)];
  const theirs = new Map<string, number>();
  for (const f of original.findings.filter(comparable)) theirs.set(there(f), (theirs.get(there(f)) ?? 0) + 1);
  const findings = result.findings.filter((f) => {
    const left = comparable(f) ? (theirs.get(here(f)) ?? 0) : 0;
    if (left > 0) theirs.set(here(f), left - 1);
    return left === 0;
  });
  const count = result.findings.length - findings.length;
  return {
    ...result,
    findings,
    status: result.status === "findings" && findings.length === 0 ? "ok" : result.status,
    // Another perimeter: what is no longer reported was not fixed.
    ...(result.perimeter ? { perimeter: fingerprint({ perimeter: result.perimeter, start }) } : {}),
    ...(count > 0 ? { original: { parent, count } } : {}),
  };
}

/** The originals of the forks of one run, each written once; `remove` once every check is done. */
export class Originals {
  private readonly folders = new Map<string, { start: string; dir: string } | undefined>();

  constructor(
    private readonly forks: Map<string, Fork>,
    private readonly env: Env = process.env,
  ) {}

  /** `check` runs the kata of this result on another folder. Whatever goes wrong, everything is reported, as for any repository. */
  async compare(result: CheckResult, check: (dir: string) => Promise<CheckResult>): Promise<CheckResult> {
    const fork = result.identity === null ? undefined : this.forks.get(result.identity);
    if (!fork || !result.target || result.scope !== "repo" || !FOR_MAINTAINERS.has(result.kata)) return result;
    const original = this.folder(result.target, fork);
    if (!original) return result;
    const theirs = await check(original.dir);
    return theirs.status === "ok" || theirs.status === "findings" ? ofOwner(result, theirs, fork.parent, original.start) : result;
  }

  private folder(dir: string, fork: Fork) {
    if (!this.folders.has(dir)) {
      this.folders.set(dir, undefined);
      try {
        const start = startOf(dir, fork.bases, this.env);
        if (start) this.folders.set(dir, { start, dir: checkout(dir, start, this.env) });
      } catch {
        // A clone without the files of that commit (partial, shallow).
      }
    }
    return this.folders.get(dir);
  }

  remove(): void {
    for (const f of this.folders.values()) if (f) rmSync(f.dir, { recursive: true, force: true });
  }
}

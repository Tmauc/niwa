// Files ido writes: the facts and its cache, private to the user, never half written.
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export type Env = Record<string, string | undefined>;

const base = (env: Env, name: string, fallback: string[]) => env[name] || join(env.HOME || homedir(), ...fallback);
export const cacheDir = (env: Env) => join(base(env, "XDG_CACHE_HOME", [".cache"]), "ido");
export const factsPath = (env: Env) => join(base(env, "XDG_STATE_HOME", [".local", "state"]), "ido", "facts.json");
export const configPath = (env: Env) => join(base(env, "XDG_CONFIG_HOME", [".config"]), "ido", "config.json");

/** Written next to its place then renamed: a reader sees the old file or the new one. */
export function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${process.pid}-${crypto.randomUUID().slice(0, 8)}.tmp`;
  try {
    writeFileSync(temporary, text, { mode: 0o600, flag: "wx" });
    chmodSync(temporary, 0o600);
    renameSync(temporary, path);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

/** Successful answers only, one file each. The file name is a hash: no package name builds a path. */
export class Cache {
  constructor(private readonly dir: string) {}

  private path(key: string) {
    return join(this.dir, `${new Bun.CryptoHasher("sha256").update(key).digest("hex")}.json`);
  }

  /** The value written less than maxAge ago (in ms), undefined otherwise or when the file is damaged. */
  get<T>(key: string, maxAge: number): T | undefined {
    try {
      const { at, value } = JSON.parse(readFileSync(this.path(key), "utf8")) as { at: unknown; value: T };
      if (typeof at !== "number" || !Number.isFinite(at)) return undefined;
      const age = Date.now() - at;
      return age >= 0 && age < maxAge ? value : undefined;
    } catch {
      return undefined;
    }
  }

  set(key: string, value: unknown): void {
    writePrivate(this.path(key), JSON.stringify({ at: Date.now(), value }));
  }
}

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type Scope = "repo" | "machine";
export type ApplyMode = "write" | "commands";

export interface Kata {
  id: string;
  title: string;
  /** Where the kata runs: the machine (home folder), each repository, or both (machine first). */
  scopes: Scope[];
  dir: string;
  check: string;
  apply?: string;
  /** "commands" for display-only apply scripts that refuse --write (K005). */
  applyMode?: ApplyMode;
  /** Parameters and their default values, from kata.json. */
  params: Record<string, unknown>;
  /** The check reads files under the `roots` (K011): they are then part of what it verifies. */
  readsRoots?: boolean;
}

interface KataManifest {
  id: string;
  title: string;
  scope: Scope | Scope[];
  check: string;
  apply?: string;
  applyMode?: ApplyMode;
  params?: Record<string, unknown>;
  readsRoots?: boolean;
}

export const KATA_DIR = join(import.meta.dir, "..", "kata");

export function loadCatalog(dir = KATA_DIR): Kata[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(dir, entry.name, "kata.json")))
    .map((entry) => {
      const kataDir = join(dir, entry.name);
      const manifest = JSON.parse(readFileSync(join(kataDir, "kata.json"), "utf8")) as KataManifest;
      const { scope, ...rest } = manifest;
      return {
        ...rest,
        scopes: [scope].flat(),
        params: manifest.params ?? {},
        dir: kataDir,
        check: join(kataDir, manifest.check),
        apply: manifest.apply ? join(kataDir, manifest.apply) : undefined,
      };
    })
    .sort((a, b) => a.id.localeCompare(b.id));
}

export function findKata(catalog: Kata[], id: string): Kata | undefined {
  const wanted = id.toUpperCase();
  return catalog.find((kata) => kata.id === wanted);
}

/**
 * For a kata script: its parameters, the kata.json defaults overridden by the NIWA_PARAMS
 * environment variable (a JSON object niwa sets from the user config, `roots` included).
 */
export function kataParams<T>(kataDir: string, env = process.env): T {
  const manifest = JSON.parse(readFileSync(join(kataDir, "kata.json"), "utf8")) as KataManifest;
  return { roots: [], ...manifest.params, ...(env.NIWA_PARAMS ? JSON.parse(env.NIWA_PARAMS) : {}) } as T;
}

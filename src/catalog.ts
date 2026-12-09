import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

export type Scope = "repo" | "claude" | "machine";

export interface Kata {
  id: string;
  title: string;
  scope: Scope;
  dir: string;
  check: string;
  apply?: string;
}

interface KataManifest {
  id: string;
  title: string;
  scope: Scope;
  check: string;
  apply?: string;
}

export const KATA_DIR = join(import.meta.dir, "..", "kata");

export function loadCatalog(dir = KATA_DIR): Kata[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(dir, entry.name, "kata.json")))
    .map((entry) => {
      const kataDir = join(dir, entry.name);
      const manifest = JSON.parse(readFileSync(join(kataDir, "kata.json"), "utf8")) as KataManifest;
      return {
        ...manifest,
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

// crates.io sparse index (cargo): one JSON line per version, with its publication date (pubtime).
import { type Item, type Registry, objectOf } from "./registry";
import { publicationDate } from "./verdict";

export const CRATE_NAME = /^[a-z][a-z0-9_-]{0,63}$/i;
const FILES = "https://static.crates.io/crates";

interface CrateItem extends Item {
  line: string;
}

/** Index path of a crate: 1/a, 2/ab, 3/a/abc, ab/cd/abcdef. */
export function indexPath(name: string): string {
  const n = name.toLowerCase();
  return n.length <= 2 ? `${n.length}/${n}` : n.length === 3 ? `3/${n[0]}/${n}` : `${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`;
}

/** `files` is a parameter for the tests: the public index and its files are on two hosts. */
export const cratesFrom = (files: string): Registry => ({
  ecosystem: "crates.io",
  url: (base, name) => `${base}/${indexPath(name)}`,
  accept: "text/plain",
  types: ["text/plain"],
  parse(text, name) {
    const items = text.split("\n").filter(Boolean).map((line): CrateItem => {
      const entry = objectOf(JSON.parse(line), "index line");
      const { name: crate, vers: version } = entry;
      if (typeof crate !== "string" || typeof version !== "string" || crate.toLowerCase() !== name.toLowerCase()) throw new Error("index line of another crate");
      if (!/^[0-9A-Za-z.+-]+$/.test(version)) throw new Error("not a version");
      return { version, publishedAt: publicationDate(entry.pubtime), withdrawn: entry.yanked !== false, files: [version], url: `${files}/${crate}/${encodeURIComponent(version)}/download`, line };
    });
    return { items, render: (kept) => `${(kept as CrateItem[]).map((i) => i.line).join("\n")}\n` };
  },
});

export const crates = cratesFrom(FILES);

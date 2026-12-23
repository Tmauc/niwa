// What the three registries have in common: a document listing releases, rendered without the refused ones.
import type { EcosystemName } from "../policy";
import type { Release } from "./verdict";

export interface Item extends Release {
  /** Names the file may be asked under, the first one being the name mon gives it. */
  files: string[];
  /** Where the registry says the file is. */
  url: string;
}

export interface Listing<T extends Item = Item> {
  items: T[];
  /** The registry document holding only `kept`, in one of the registry's `types`. */
  render(kept: T[], gate: string, type: string): string;
}

export interface Registry {
  ecosystem: EcosystemName;
  /** Document URL for a valid name. */
  url(base: string, name: string): string;
  accept: string;
  /** Content types it can be served as, the cheapest first. */
  types: string[];
  /** Throws on anything unexpected: a document mon cannot read is refused. */
  parse(text: string, name: string, now?: number): Listing;
}

export type Json = Record<string, unknown>;
export const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
export function objectOf(v: unknown, what: string): Json {
  if (!isObject(v)) throw new Error(`${what}: object expected`);
  return v;
}

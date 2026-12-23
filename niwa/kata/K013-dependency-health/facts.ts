// The facts file of ido (schema 1), read as hostile data: registries, advisories and repositories wrote
// parts of it. Every field used is validated and bounded; an unknown field is never read.
import { asObject } from "../../src/kit";
import { clean } from "../../src/redact";
import { SEVERITIES, type Severity } from "../../src/run";

export interface Advisory {
  id: string;
  malware: boolean;
  severity: Severity | null;
  fixed: string[];
}

export interface NewDependency {
  name: string;
  ageDays: number | null;
  related: boolean;
  direct: boolean;
}

export interface PackageChanges {
  since: string | null;
  installHooks: string[];
  provenanceLost: boolean;
  newDependencies: NewDependency[];
  dormantDays: number;
  newPublisher: boolean | null;
}

export interface Package {
  /** Milliseconds, null when unknown. */
  publishedAt: number | null;
  deprecated: string | null;
  withdrawn: boolean;
  newer: { version: string; publishedAt: number }[];
  advisories: Advisory[];
  private: boolean;
  unsupported: string[];
  /** Present on newer facts files for ecosystems with metadata diffs; null when unavailable. */
  changes?: PackageChanges | null;
}

export interface Lockfile {
  path: string;
  ecosystem: string;
  packages: string[];
  direct: Set<string>;
  /** Unchecked dependencies as `name (kind)`, or null when absent from the facts file ("not told"). */
  unchecked: string[] | null;
}

export interface FactsError {
  scope: string;
  text: string;
}

export interface RepoFacts {
  identity: string;
  complete: boolean;
  lockfiles: Lockfile[];
}

export interface Facts {
  generatedAt: number;
  complete: boolean;
  errors: FactsError[];
  repos: RepoFacts[];
  packages: Map<string, Package>;
}

const ISO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/;
/** Control, bidi, zero-width, tag and variation-selector-supplement characters (same set as src/redact.ts). */
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u;
/** An identity of src/identity.ts: host/path in lower case, local:<root commit> or path:<hash of the folder>. */
const IDENTITY = /^(?:[a-z0-9.-]+\/[^\s|@:]+|(?:local|path):[0-9a-f]{12})$/;
const validIdentity = (id: string): boolean => {
  if (!IDENTITY.test(id) || CONTROL.test(id)) return false;
  if (/^(?:local|path):/.test(id)) return true;
  const path = id.slice(id.indexOf("/") + 1);
  return path.split("/").every((seg) => seg !== "" && seg !== "." && seg !== "..");
};

const bad = (what: string): never => {
  throw new Error(`malformed (${clean(what, 200)})`);
};
const object = (v: unknown, what: string) => (typeof v === "object" && v !== null && !Array.isArray(v) ? asObject(v) : bad(what));
const array = (v: unknown, what: string): unknown[] => (Array.isArray(v) ? v : bad(what));
const boolean = (v: unknown, what: string): boolean => (typeof v === "boolean" ? v : bad(what));
const text = (v: unknown, what: string, max = 200): string => (typeof v === "string" && v !== "" && v.length <= max ? v : bad(what));
const texts = (v: unknown, what: string) => array(v, what).map((x) => text(x, what));
/** Prose of a registry: masked and cut, not refused, or one endless deprecation message would hide the whole report. */
const prose = (v: unknown, what: string): string => (typeof v === "string" ? clean(v, 200) : bad(what));
const date = (v: unknown, what: string): number => {
  const m = typeof v === "string" ? ISO.exec(v) : null;
  if (!m) bad(what);
  const [y, mo, d, h, mi, s] = m!.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const [oh, om] = [Number(m![7] ?? 0), Number(m![8] ?? 0)];
  if (oh > 23 || om > 59) bad(what);
  const check = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (check.getUTCFullYear() !== y || check.getUTCMonth() + 1 !== mo || check.getUTCDate() !== d || check.getUTCHours() !== h || check.getUTCMinutes() !== mi || check.getUTCSeconds() !== s) bad(what);
  const ms = Date.parse(v as string);
  return Number.isNaN(ms) ? bad(what) : ms;
};

/** `ecosystem|name|version` of a package key. */
export function splitKey(key: string): { ecosystem: string; name: string; version: string } {
  const [ecosystem = "", ...rest] = key.split("|");
  const version = rest.pop() ?? "";
  const name = rest.join("|");
  return ecosystem && name && version ? { ecosystem, name, version } : bad(`package key ${key}`);
}

const INSTALL_HOOKS = new Set(["preinstall", "install", "postinstall", "gypfile"]);
const nonNegNumber = (v: unknown, what: string): number => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : bad(what));

function parseChanges(v: unknown, key: string): PackageChanges | null | undefined {
  if (v === undefined) return undefined;
  if (v === null) return null;
  const at = (field: string) => `changes.${field} of ${key}`;
  const c = object(v, `changes of ${key}`);
  let since: string | null = null;
  if (c.since !== null) {
    since = prose(c.since, at("since"));
    if (since === "") bad(at("since"));
  }
  const installHooks = array(c.installHooks, at("installHooks")).map((h) => {
    const s = text(h, at("installHooks"), 32);
    if (!INSTALL_HOOKS.has(s)) bad(at("installHooks"));
    return s;
  });
  const newDependencies = array(c.newDependencies, at("newDependencies")).map((raw) => {
    const d = object(raw, at("newDependencies"));
    const name = prose(d.name, at("newDependencies.name"));
    if (name === "") bad(at("newDependencies.name"));
    return {
      name,
      ageDays: d.ageDays === null ? null : nonNegNumber(d.ageDays, at("newDependencies.ageDays")),
      related: boolean(d.related, at("newDependencies.related")),
      direct: boolean(d.direct, at("newDependencies.direct")),
    };
  });
  return {
    since,
    installHooks: [...new Set(installHooks)],
    provenanceLost: boolean(c.provenanceLost, at("provenanceLost")),
    newDependencies,
    dormantDays: nonNegNumber(c.dormantDays, at("dormantDays")),
    newPublisher: c.newPublisher === null ? null : boolean(c.newPublisher, at("newPublisher")),
  };
}

function parsePackage(v: unknown, key: string): Package {
  const p = object(v, `package ${key}`);
  const at = (field: string) => `${field} of ${key}`;
  const changes = parseChanges(p.changes, key);
  return {
    publishedAt: p.publishedAt === null ? null : date(p.publishedAt, at("publishedAt")),
    deprecated: p.deprecated === null ? null : prose(p.deprecated, at("deprecated")),
    withdrawn: boolean(p.withdrawn, at("withdrawn")),
    newer: array(p.newer, at("newer")).map((n) => {
      const o = object(n, at("newer"));
      return { version: text(o.version, at("newer.version")), publishedAt: date(o.publishedAt, at("newer.publishedAt")) };
    }),
    advisories: array(p.advisories, at("advisories")).map((a) => {
      const o = object(a, at("advisories"));
      if (o.severity !== null && !SEVERITIES.includes(o.severity as Severity)) bad(at("advisories.severity"));
      const id = text(o.id, at("advisories.id"));
      if (clean(id, 200) === "") bad(at("advisories.id"));
      return { id, malware: boolean(o.malware, at("advisories.malware")), severity: o.severity as Severity | null, fixed: texts(o.fixed, at("advisories.fixed")) };
    }),
    private: p.private === undefined ? false : boolean(p.private, at("private")),
    unsupported: p.unsupported === undefined ? [] : texts(p.unsupported, at("unsupported")),
    ...(changes !== undefined ? { changes } : {}),
  };
}

function parseLockfile(v: unknown, identity: string): Lockfile {
  const l = object(v, `lockfile of ${identity}`);
  const path = text(l.path, `lockfile path of ${identity}`, 1000);
  if (path.trim() === "" || CONTROL.test(path) || /^[\\/]|^[a-z]:/i.test(path) || path.split(/[\\/]/).includes("..")) bad(`lockfile path of ${identity}: ${path}`);
  const packages = [...new Set(array(l.packages, `packages of ${identity}/${path}`).map((k) => text(k, `package key of ${identity}/${path}`, 1000)))];
  for (const key of packages) splitKey(key);
  const known = new Set(packages);
  const direct = array(l.direct, `direct of ${identity}/${path}`).map((k) => (known.has(k as string) ? (k as string) : bad(`direct of ${identity}/${path}: not one of its packages`)));
  const unchecked = l.unchecked === undefined ? null : array(l.unchecked, `unchecked of ${identity}/${path}`).map((x) => {
    const cleaned = prose(x, `unchecked of ${identity}/${path}`);
    return cleaned !== "" ? cleaned : bad(`unchecked of ${identity}/${path}`);
  });
  return { path, ecosystem: text(l.ecosystem, `ecosystem of ${identity}/${path}`), packages, direct: new Set(boolean(l.directKnown, `directKnown of ${identity}/${path}`) ? direct : []), unchecked };
}

export function parseFacts(raw: unknown): Facts {
  const f = object(raw, "object expected");
  if (f.schema !== 1) throw new Error(`unknown schema ${clean(JSON.stringify(f.schema) ?? "(none)", 40)}: this niwa reads schema 1`);
  if (object(f.tool, "tool").name !== "ido") bad("tool.name");
  const identities = new Set<string>();
  return {
    generatedAt: date(f.generatedAt, "generatedAt"),
    complete: boolean(f.complete, "complete"),
    errors: array(f.errors, "errors").map((e) => {
      const o = object(e, "errors");
      const scope = typeof o.scope === "string" ? o.scope : bad("errors.scope");
      return { scope, text: `${prose(scope, "errors.scope")}: ${prose(o.message, "errors.message")}` };
    }),
    repos: array(f.repos, "repos").map((v) => {
      const r = object(v, "repos");
      const identity = text(r.identity, "repos.identity");
      if (!validIdentity(identity)) bad(`repository identity ${identity}`);
      if (identities.has(identity)) bad(`repository listed twice: ${identity}`);
      identities.add(identity);
      // Amendment 1: absent per-repo `complete` is read as false, never true.
      const complete = r.complete === undefined ? false : boolean(r.complete, "repos.complete");
      return { identity, complete, lockfiles: array(r.lockfiles, `lockfiles of ${identity}`).map((l) => parseLockfile(l, identity)) };
    }),
    packages: new Map(
      Object.entries(object(f.packages, "packages")).map(([key, p]) => {
        if (key.length > 1000) bad(`package key ${key}`);
        splitKey(key);
        return [key, parsePackage(p, key)];
      }),
    ),
  };
}

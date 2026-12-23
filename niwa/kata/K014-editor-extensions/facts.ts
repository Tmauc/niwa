// Parser and freshness loader for the `editorExtensions` section of ido's facts file
// (schema 1, Amendment 5). Hostile input is assumed: every field read is validated and bounded,
// text is masked and cut, and a missing, old or incomplete list is never read as "nothing found".
import { isAbsolute, join } from "node:path";
import { asObject, type Env, readOwn, stateHome } from "../../src/kit";
import { clean } from "../../src/redact";
import { plural } from "../../src/run";

export interface MaliciousExtension {
  id: string;
  /** null means every version is malicious. */
  versions: string[] | null;
  advisory: string | null;
}

export interface DeprecatedExtension {
  id: string;
  message: string;
}

export interface EditorExtensionsFacts {
  checkedAt: number;
  complete: boolean;
  sources: string[];
  malicious: MaliciousExtension[];
  deprecated: DeprecatedExtension[];
}

export type LoadResult =
  | { status: "ok"; file: string; data: EditorExtensionsFacts }
  | { status: "partial"; file: string; data: EditorExtensionsFacts; error: string }
  | { status: "unchecked"; file: string; id: "missing" | "absent"; reason: string }
  | { status: "error"; file: string; error: string };

/** Same limit as K013. */
const MAX_FACTS_BYTES = 32 * 1024 * 1024;
const HOUR = 3_600_000;
const CLOCK_SKEW = 60_000;

const LISTED_ERRORS = 3;
const listed = (all: string[], max = LISTED_ERRORS) =>
  `${all.slice(0, max).join("; ")}${all.length > max ? ` and ${all.length - max} more` : ""}`;
const ISO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|[+-](\d{2}):(\d{2}))$/;
const EXT_ID = /^[a-z0-9][a-z0-9._-]*\.[a-z0-9][a-z0-9._-]*$/i;

const bad = (what: string): never => {
  throw new Error(`malformed (${clean(what, 200)})`);
};
const object = (v: unknown, what: string) => (typeof v === "object" && v !== null && !Array.isArray(v) ? asObject(v) : bad(what));
const array = (v: unknown, what: string): unknown[] => (Array.isArray(v) ? v : bad(what));
const boolean = (v: unknown, what: string): boolean => (typeof v === "boolean" ? v : bad(what));
const text = (v: unknown, what: string, max = 200): string => (typeof v === "string" && v !== "" && v.length <= max ? v : bad(what));
const prose = (v: unknown, what: string): string => (typeof v === "string" ? clean(v, 200) : bad(what));

function parseDate(v: unknown, what: string): number {
  const m = typeof v === "string" ? ISO.exec(v) : null;
  if (!m) bad(what);
  const [y, mo, d, h, mi, s] = m!.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const [oh, om] = [Number(m![7] ?? 0), Number(m![8] ?? 0)];
  if (oh > 23 || om > 59) bad(what);
  const check = new Date(Date.UTC(y, mo - 1, d, h, mi, s));
  if (
    check.getUTCFullYear() !== y ||
    check.getUTCMonth() + 1 !== mo ||
    check.getUTCDate() !== d ||
    check.getUTCHours() !== h ||
    check.getUTCMinutes() !== mi ||
    check.getUTCSeconds() !== s
  ) {
    bad(what);
  }
  const ms = Date.parse(v as string);
  return Number.isNaN(ms) ? bad(what) : ms;
}

const extId = (v: unknown, what: string): string => {
  const s = text(v, what, 200).toLowerCase();
  return EXT_ID.test(s) ? s : bad(what);
};

export function parseEditorFacts(raw: unknown): {
  generatedAt: number;
  editorErrors: string[];
  editorExtensions: EditorExtensionsFacts | undefined;
} {
  const f = object(raw, "object expected");
  if (f.schema !== 1) throw new Error(`unknown schema ${clean(JSON.stringify(f.schema) ?? "(none)", 40)}: this niwa reads schema 1`);
  if (object(f.tool, "tool").name !== "ido") bad("tool.name");
  const generatedAt = parseDate(f.generatedAt, "generatedAt");
  const editorErrors = array(f.errors, "errors")
    .map((e) => object(e, "errors"))
    .filter((o) => {
      const scope = typeof o.scope === "string" ? o.scope : bad("errors.scope");
      return scope === "editor-extensions";
    })
    .map((o) => prose(o.message, "errors.message"));

  if (f.editorExtensions === undefined) return { generatedAt, editorErrors, editorExtensions: undefined };
  const ee = object(f.editorExtensions, "editorExtensions");
  const checkedAt = parseDate(ee.checkedAt, "editorExtensions.checkedAt");
  const complete = boolean(ee.complete, "editorExtensions.complete");
  const sources = array(ee.sources, "editorExtensions.sources").map((s) => prose(s, "editorExtensions.sources"));
  const malicious = array(ee.malicious, "editorExtensions.malicious").map((rawItem) => {
    const item = object(rawItem, "editorExtensions.malicious");
    const id = extId(item.id, "editorExtensions.malicious.id");
    const versions =
      item.versions === null
        ? null
        : array(item.versions, "editorExtensions.malicious.versions").map((v) => text(v, "editorExtensions.malicious.versions", 100));
    const advisory = item.advisory === null ? null : prose(item.advisory, "editorExtensions.malicious.advisory");
    return { id, versions, advisory };
  });
  const deprecated = array(ee.deprecated, "editorExtensions.deprecated").map((rawItem) => {
    const item = object(rawItem, "editorExtensions.deprecated");
    return {
      id: extId(item.id, "editorExtensions.deprecated.id"),
      message: prose(item.message, "editorExtensions.deprecated.message"),
    };
  });
  return { generatedAt, editorErrors, editorExtensions: { checkedAt, complete, sources, malicious, deprecated } };
}

export function loadEditorExtensions(
  home: string,
  factsFile: string,
  maxAgeHours: number,
  env: Env,
  now = Date.now(),
): LoadResult {
  const configured = factsFile !== "";
  const file = configured ? factsFile.replace(/^~(?=[\\/])/, () => home) : join(stateHome(env, home), "ido", "facts.json");
  if (!isAbsolute(file)) {
    return { status: "error", file, error: `factsFile: absolute path or path starting with ~/ expected: ${file}` };
  }
  const err = (why: string): LoadResult => ({ status: "error", file, error: `facts file ${file}: ${why}` });

  let parsed: ReturnType<typeof parseEditorFacts>;
  try {
    parsed = parseEditorFacts(JSON.parse(readOwn(file, MAX_FACTS_BYTES).replace(/^\uFEFF/, "")));
  } catch (error) {
    if ((error as { code?: string }).code === "ENOENT") {
      if (!configured) {
        return {
          status: "unchecked",
          file,
          id: "missing",
          reason: `no facts file (${file}): run ido collect --editors, or set kata.K014.factsFile`,
        };
      }
      return err("missing (it is the factsFile of the config): run ido collect --editors");
    }
    return err(error instanceof SyntaxError ? "invalid JSON" : (error as Error).message);
  }

  if (parsed.generatedAt > now + CLOCK_SKEW) {
    return err(`dated in the future (${new Date(parsed.generatedAt).toISOString()}): check the clock, then run ido collect --editors again`);
  }
  if (!parsed.editorExtensions) {
    if (parsed.editorErrors.length > 0) {
      return err(`editorExtensions missing (${listed(parsed.editorErrors)}): run ido collect --editors again`);
    }
    return {
      status: "unchecked",
      file,
      id: "absent",
      reason: `facts file (${file}) has no editorExtensions section: run ido collect --editors`,
    };
  }

  const ee = parsed.editorExtensions;
  if (ee.checkedAt > now + CLOCK_SKEW) {
    return err(`editorExtensions dated in the future (${new Date(ee.checkedAt).toISOString()}): check the clock, then run ido collect --editors again`);
  }
  const age = now - ee.checkedAt;
  if (age > maxAgeHours * HOUR) {
    return err(`editorExtensions too old (${plural(Math.floor(age / HOUR), "hour")}, at most ${maxAgeHours}): run ido collect --editors again`);
  }
  if (!ee.complete || parsed.editorErrors.length > 0) {
    const detail = parsed.editorErrors.length > 0 ? `: ${listed(parsed.editorErrors)}` : "";
    return {
      status: "partial",
      file,
      data: ee,
      error: `facts file ${file}: editorExtensions incomplete${detail}; matches shown are real, others may be missing: run ido collect --editors again`,
    };
  }
  return { status: "ok", file, data: ee };
}

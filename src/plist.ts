// Apple property lists: XML parsed here, binary ones converted by plutil (built into macOS).
import { type Env, read, run } from "./kit";

const ENTITIES: Record<string, string> = { lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" };
const MAX_DEPTH = 128;

const text = (s: string) =>
  s.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(\w+));/gi, (all, hex?: string, dec?: string, name?: string) => {
    if (name) return ENTITIES[name] ?? all;
    const code = hex ? parseInt(hex, 16) : Number(dec);
    return code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });

/** Linear-time removal of XML comments and CDATA escaping (lazy regexes backtrack quadratically on unclosed markers). */
function stripCommentsAndCdata(xml: string): string | undefined {
  let out = "";
  let i = 0;
  while (i < xml.length) {
    const c = xml.indexOf("<!--", i);
    const d = xml.indexOf("<![CDATA[", i);
    const next = c === -1 ? d : d === -1 ? c : Math.min(c, d);
    if (next === -1) {
      out += xml.slice(i);
      break;
    }
    out += xml.slice(i, next);
    if (next === c) {
      const end = xml.indexOf("-->", next + 4);
      if (end === -1) return undefined;
      i = end + 3;
    } else {
      const end = xml.indexOf("]]>", next + 9);
      if (end === -1) return undefined;
      out += xml.slice(next + 9, end).replace(/&/g, "&amp;").replace(/</g, "&lt;");
      i = end + 3;
    }
  }
  return out;
}

/** The value of an XML property list (dates and data as text), undefined when it is not one. */
export function parsePlist(xml: string): unknown {
  const flat = stripCommentsAndCdata(xml);
  if (flat === undefined) return undefined;
  type Node = { kind: "root" | "dict" | "array"; entries?: [string, unknown][]; items?: unknown[]; key?: string };
  const root: Node = { kind: "root", items: [] };
  const stack = [root];
  const put = (value: unknown) => {
    const top = stack.at(-1)!;
    if (top.items) top.items.push(value);
    else if (top.key !== undefined) top.entries!.push([top.key, value]);
    top.key = undefined;
  };
  for (const [, close, tag, empty, body] of flat.matchAll(/<(\/?)(dict|array|key|string|integer|real|true|false|date|data)(?:\s[^>]*?)?(\/?)>([^<]*)/g)) {
    if (tag === "dict" || tag === "array") {
      if (!close) {
        if (stack.length > MAX_DEPTH) return undefined;
        stack.push({ kind: tag, ...(tag === "dict" ? { entries: [] } : { items: [] }) });
      }
      if (close || empty) {
        const top = stack.at(-1)!;
        if (stack.length === 1 || top.kind !== tag) return undefined;
        const done = stack.pop()!;
        put(done.items ?? Object.fromEntries(done.entries!));
      }
    } else if (close) continue;
    else if (tag === "key") stack.at(-1)!.key = text(body!);
    else if (tag === "true" || tag === "false") put(tag === "true");
    else put(tag === "integer" || tag === "real" ? Number(body) : empty ? "" : text(body!));
  }
  return stack.length === 1 && root.items!.length === 1 ? root.items![0] : undefined;
}

/** A property list file, undefined when it cannot be read. */
export function readPlist(file: string, env: Env, timeout?: number): unknown {
  const raw = read(file);
  if (raw === undefined) return undefined;
  if (!raw.startsWith("bplist")) return parsePlist(raw);
  const r = run("plutil", ["-convert", "xml1", "-o", "-", "--", file], env, { extra: ["/usr/bin"], timeout });
  return r?.code === 0 ? parsePlist(r.out) : undefined;
}

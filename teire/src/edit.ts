// Sets one key of a package.json or pnpm-workspace.yaml and leaves every other byte alone, comments included.
type Dict = Record<string, unknown>;
const isDict = (value: unknown): value is Dict => typeof value === "object" && value !== null && !Array.isArray(value);
const literal = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Every text obtained by applying `change` to one match of `pattern`. */
const each = (text: string, pattern: RegExp, change: (match: RegExpMatchArray) => string) =>
  [...text.matchAll(pattern)].map(m => text.slice(0, m.index) + change(m) + text.slice(m.index + m[0].length));

/** The same word may be a key in several places, so each place is tried and the parsed result decides. */
export function setKey(text: string, path: string[], value: unknown, format: "json" | "yaml"): string {
  const parse = (t: string) => (format === "json" ? JSON.parse(t) : Bun.YAML.parse(t)) ?? {};
  const wanted = parse(text) as Dict, key = path.at(-1)!;
  let holder = wanted;
  for (const name of path.slice(0, -1)) {
    if (holder[name] !== undefined && !isDict(holder[name])) throw new Error(`${name} is not a map`);
    if (!isDict(holder[name])) return setKey(text, path.slice(0, -1), { [key]: value }, format);
    holder = holder[name];
  }
  const old = holder[key], empty = Object.keys(holder).length === 0;
  holder[key] = value;

  const unit = /\n([ \t]+)\S/.exec(text)?.[1] ?? "  ";
  const quoted = JSON.stringify(key), parent = path.at(-2);
  const tries: string[] = [];
  if (format === "json") {
    const member = (indent: string) => `${quoted}: ${JSON.stringify(value, null, unit).replaceAll("\n", `\n${indent}`)}`;
    if (old !== undefined) tries.push(...each(text, new RegExp(`(${literal(quoted)}\\s*:\\s*)${literal(JSON.stringify(old))}`, "g"), m => m[1]! + JSON.stringify(value)));
    else if (parent === undefined) tries.push(text.replace(/\s*\}\s*$/, end => `${empty ? "" : ","}\n${unit}${member(unit)}\n}${/\s*$/.exec(end)![0]}`));
    else tries.push(...each(text, new RegExp(`([ \\t]*)(${literal(JSON.stringify(parent))}\\s*:\\s*\\{)`, "g"), m => {
      const indent = m[1] + unit;
      return `${m[0]}\n${indent}${member(indent)}${empty ? `\n${m[1]}` : ","}`;
    }));
  } else {
    const member = isDict(value) ? `${key}:\n${Object.entries(value).map(([k, v]) => `${unit}${JSON.stringify(k)}: ${v}`).join("\n")}` : `${quoted}: ${value}`;
    if (old !== undefined) tries.push(...each(text, new RegExp(`^([ \\t]*(["']?)${literal(key)}\\2[ \\t]*:[ \\t]*(["']?))${literal(String(old))}(?=\\3)`, "gm"), m => m[1]! + value));
    else if (parent === undefined) tries.push(`${text}${text === "" || text.endsWith("\n") ? "" : "\n"}${text ? "\n" : ""}${member}\n`);
    else tries.push(...each(text, new RegExp(`^${literal(parent)}:(?:[ \\t]*\\{\\})?([ \\t]+#.*)?[ \\t]*$`, "gm"), m => {
      const indent = empty ? unit : /^(?:\s*#.*\n|\s*\n)*([ \t]+)/.exec(text.slice(m.index! + m[0].length + 1))?.[1] ?? unit;
      return `${parent}:${m[1] ?? ""}\n${indent}${member}`;
    }));
  }
  for (const next of tries) {
    try { if (Bun.deepEquals(parse(next), wanted, true)) return next; } catch { /* Not that place. */ }
  }
  throw new Error(`cannot set ${path.join(".")} without rewriting the file`);
}

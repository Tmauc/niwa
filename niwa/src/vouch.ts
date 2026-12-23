// What an ignore vouches for: the content of a command a repository declares, not only its name.
import { createHash, scryptSync } from "node:crypto";
import { lstatSync, readFileSync, statSync } from "node:fs";
import { basename, join, posix } from "node:path";
import { asObject, read, realPath, rel, walk, within } from "./kit";
import { clean } from "./redact";
import { type Finding, fingerprint } from "./run";

// Past one of these, no fingerprint, so no ignore by id either (see matches in config.ts): a part would not be vouched for.
/** ~40 ms each, within the runner's 60 s. */
const MAX_FINGERPRINTS = 100;
const MAX_FILES = 200;
const MAX_TEXT = 200_000;
const MAX_PATHS = 2_000;
const MAX_BARE = 1_000;
const MAX_FOLDERS = 20;
const MAX_SCRIPT = 16 * 1024 * 1024;

const PACKAGE_MANAGERS = ["npm", "pnpm", "yarn", "bun"];
const SCRIPT = /\.(?:[cm]?[jt]s|sh|py|ps1|cmd|bat|rb|pl)$/i;

const EXTENSIONS = [".js", ".mjs", ".cjs", ".ts"];

/** Through links: what they lead to is judged by contentOf. A link to nothing is not there. */
const stat = (path: string) => {
  try {
    return statSync(path);
  } catch {
    return undefined;
  }
};

/** Every text of a declaration, in a stable order: the files it runs may be named in any field (args, env, options.cwd...). */
export const texts = (v: unknown): string[] =>
  typeof v === "string" ? [v] : typeof v === "object" && v !== null ? Object.keys(v).sort().flatMap((k) => texts((v as Record<string, unknown>)[k])) : [];

/** What a file of the repository holds, or why it cannot be said: a script that becomes unreadable has changed too. Undefined when too big, or outside: nobody can vouch for that. */
function contentOf(root: string, file: string): string | undefined {
  try {
    const real = realPath(file);
    const linked = lstatSync(file).isSymbolicLink();
    if (!within(real, root)) return undefined;
    const link = linked ? `link ${rel(root, real)} ` : "";
    const st = statSync(real);
    if (!st.isFile()) return `${link}not a file`;
    return st.size > MAX_SCRIPT ? undefined : `${link}${createHash("sha256").update(readFileSync(real)).digest("hex")}`;
  } catch {
    return "unreadable";
  }
}

/** The paths a text names, each with its ends ("$DIR/a/b.sh" also names "a/b.sh" and "b.sh"), and the names given without a folder. */
function pathsIn(text: string): { paths: Set<string>; bare: Set<string> } {
  const paths = new Set<string>(), bare = new Set<string>();
  // $DIR/run.sh: the folder is unknown, the name is given alone.
  for (const [token] of text.replace(/\$\{?(?:env:)?\w+\}?(?=\/)/g, " .").matchAll(/[\w./@+-]+/g)) {
    const parts = posix.normalize(token).replace(/\.+$/, "").split("/").filter((p) => p !== "" && p !== "." && p !== "..");
    if (parts.length === 1) bare.add(parts[0]!);
    for (let i = 0; i < parts.length; i++) paths.add(parts.slice(i).join("/"));
  }
  return { paths, bare };
}

/** A command without its quotes and escapes, as Windows reads \\ (a separator) then as a shell does (r\\un.sh is run.sh). */
const plainOf = (command: string) => {
  const text = command.normalize().replace(/\\(?= )|["'`^]/g, "");
  return text.includes("\\") ? `${text.replaceAll("\\", "/")}\n${text.replaceAll("\\", "")}` : text;
};

export type Voucher = (rule: string, path: string, id: string, declared: unknown, command: string) => string | undefined;

/**
 * Fingerprints of what a repository declares: the declaration, the repository files its command names, and the package.json
 * scripts it runs. "It is mine" is said of that content: an ignore gives the fingerprint, and the finding comes back when it changes.
 * The files are searched in the command, not the command cut into files: quotes, `cd`, \\ or a variable do not hide them.
 * Slow and salted as in K003: a command or a script may hold a weak secret, and the fingerprint is shown.
 */
export function voucher(kata: string, dir: string): Voucher {
  const root = realPath(dir);
  let files: string[] | undefined;
  let scripts: Record<string, unknown> | undefined;
  const contents = new Map<string, string | undefined>();
  const made = new Map<string, string>();

  /** The scripts of package.json a text runs, with the ones before and after, followed in turn. */
  const scriptsIn = (text: string): [string, string][] => {
    scripts ??= (() => {
      try {
        return asObject(asObject(JSON.parse((read(join(root, "package.json")) ?? "{}").replace(/^\uFEFF/, ""))).scripts);
      } catch {
        return {};
      }
    })();
    const found = new Map<string, string>();
    for (let todo = [text]; todo.length > 0; ) {
      const now = plainOf(todo.join("\n")), { paths, bare: said } = pathsIn(now);
      todo = [];
      if (!PACKAGE_MANAGERS.some((p) => paths.has(p))) break;
      if (said.has("t") || said.has("tst")) said.add("test");
      for (const [name, value] of Object.entries(scripts))
        if (typeof value === "string" && !found.has(name) && [name, name.replace(/^(?:pre|post)/, "")].some((n) => said.has(n) || (!/^[\w.@+-]+$/.test(n) && now.includes(n)))) {
          found.set(name, value);
          todo.push(value);
        }
    }
    return [...found].sort(([a], [b]) => (a < b ? -1 : 1));
  };

  return (rule, path, id, declared, command) => {
    const run = scriptsIn(command);
    if (command.length + run.reduce((n, [, value]) => n + value.length, 0) > MAX_TEXT) return undefined;
    const text = plainOf([command, ...run.map(([, value]) => value)].join("\n"));
    files ??= walk(root).map((f) => rel(root, f));
    const { paths, bare } = pathsIn(text);
    if (paths.size > MAX_PATHS || bare.size > MAX_BARE) return undefined;
    const lower = (names: Set<string>) => new Set([...names].map((n) => n.toLowerCase()));
    const [said, alone, plain] = [lower(paths), lower(bare), text.toLowerCase()];
    // A name the tokens cannot hold (a space, an accent) is searched as it is.
    const has = (name: string) => said.has(name) || (!/^[\w./@+-]*$/.test(name) && plain.includes(name));
    const low = (f: string) => f.normalize().toLowerCase();
    const full = new Set(files.filter((f) => f.includes("/") && has(low(f))).map((f) => basename(low(f))));
    const named = new Set(files.filter((f) => {
      const whole = low(f), name = basename(whole), stem = whole.replace(/\.[^./]*$/, "");
      // A path in full tells one file from those of the same name elsewhere, unless the name is also given alone (cd b && ./run.sh).
      return has(whole) || (has(name) && (!full.has(name) || alone.has(name))) || (SCRIPT.test(whole) && (has(stem) || alone.has(basename(stem))));
    }));
    // walk() skips dist, build...: what is named there is followed all the same, also after `cd dist` or with a cwd.
    // `spaced`: "dist/my script.sh".
    const spaced = text.split(/[\n;&|<>()]+/).flatMap((part) => [...part.matchAll(/(?:^|\s)(\S*\/\S.*)$/g)].map(([, p]) => p!.trim().replace(/^\.\//, "")));
    const folders: string[] = [];
    const add = (p: string) => {
      const st = stat(join(root, p));
      if (st?.isDirectory()) folders.push(p);
      else if (st) named.add(p);
      else for (const ext of EXTENSIONS) if (stat(join(root, p + ext))?.isFile()) named.add(p + ext);
    };
    for (const p of [...paths, ...spaced]) add(p);
    const inside = [...folders];
    if (inside.length > MAX_FOLDERS) return undefined;
    for (const d of inside) for (const p of paths) if (p !== d) add(`${d}/${p}`);
    if (named.size > MAX_FILES) return undefined;

    const content: [string, string][] = run.map(([name, value]) => [`package.json ${name}`, value]);
    const list = [...named].sort();
    for (const f of list) {
      if (!contents.has(f)) contents.set(f, contentOf(root, join(root, f)));
      const held = contents.get(f);
      if (held === undefined) return undefined;
      content.push([f, held]);
    }
    const salt = `niwa ${kata}\0${rule}\0${path}\0${id}`, all = JSON.stringify([fingerprint({ declared }), command, list.length, content]);
    const key = `${salt}\0${all}`;
    if (!made.has(key)) {
      if (made.size >= MAX_FINGERPRINTS) return undefined;
      made.set(key, scryptSync(all, salt, 3).toString("hex"));
    }
    return made.get(key);
  };
}

/** The finding with its fingerprint, also at the end of its message: never the part cut when the rest is long. */
export function vouched(f: Finding, print: string | undefined): Finding {
  if (!print) return f;
  const how = ` If it is yours: a niwa ignore with its id and fingerprint ${print}, which stops applying when it changes.`;
  return { ...f, message: `${clean(f.message, 500 - how.length)}${how}`, fingerprint: print };
}

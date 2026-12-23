// What an ignore vouches for: the content of a command a repository declares, not only its name.
import { createHash, scryptSync } from "node:crypto";
import { lstatSync, readFileSync, readlinkSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { lstat, realPath, rel, walk, within } from "./kit";
import { clean } from "./redact";
import { type Finding, fingerprint } from "./run";

/** ~40 ms each, within the runner's 60 s. Beyond, no fingerprint, and no ignore by id either (see matches in config.ts). */
const MAX_FINGERPRINTS = 100;
const MAX_NAMED = 50;
/** Where file names are searched; the whole command counts all the same. */
const MAX_COMMAND = 5_000;
const MAX_SCRIPT = 16 * 1024 * 1024;

/** Whether `name` is in `text` as a name of its own: "stop.sh" in "hooks/stop.sh;", not in "nonstop.sh". */
function names(text: string, name: string): boolean {
  for (let i = text.indexOf(name); i >= 0; i = text.indexOf(name, i + 1))
    if (!/[\w.-]/.test(text[i - 1] ?? " ") && !/[\w-]/.test(text[i + name.length] ?? " ")) return true;
  return false;
}

/** What a file of the repository holds, or why it cannot be said: a script that becomes unreadable has changed too. */
function contentOf(root: string, file: string): string {
  try {
    const st = lstatSync(file);
    const link = st.isSymbolicLink() ? `link ${readlinkSync(file)} ` : "";
    const real = realPath(file);
    if (!within(real, root)) return `${link}outside`;
    const { size } = statSync(real);
    if (!statSync(real).isFile()) return `${link}not a file`;
    return `${link}${size > MAX_SCRIPT ? `${size} bytes` : createHash("sha256").update(readFileSync(real)).digest("hex")}`;
  } catch {
    return "unreadable";
  }
}

export type Voucher = (rule: string, path: string, id: string, declared: unknown, command: string) => string | undefined;

/**
 * Fingerprints of what a repository declares: the declaration, and the repository files its command names. "It is mine" is
 * said of that content: an ignore gives the fingerprint, and the finding comes back when the script changes.
 * The files are searched in the command, not the command cut into files: quotes, spaces, `cd`, \\ or a variable do not hide them.
 * Slow and salted as in K003: a command or a script may hold a weak secret, and the fingerprint is shown.
 */
export function voucher(kata: string, dir: string): Voucher {
  const root = realPath(dir);
  let files: string[] | undefined;
  let made = 0;
  return (rule, path, id, declared, command) => {
    if (++made > MAX_FINGERPRINTS) return undefined;
    files ??= walk(root).map((f) => rel(root, f));
    const plain = command.substring(0, MAX_COMMAND).replace(/\\(?= )|["'`]/g, "").replaceAll("\\", "/");
    const said = plain.toLowerCase();
    const found = files.filter((f) => names(said, basename(f).toLowerCase()) || (f.includes("/") && names(said, f.toLowerCase().replace(/\.[^./]*$/, ""))));
    // A path in full tells one file from those of the same name elsewhere.
    const exact = new Set(found.filter((f) => names(said, f.toLowerCase())).map((f) => basename(f)));
    const named = new Set(found.filter((f) => !exact.has(basename(f)) || names(said, f.toLowerCase())));
    // walk() skips dist, build...: a path in full is still followed there, whatever comes before it ($CLAUDE_PROJECT_DIR/dist/x.js).
    for (const word of plain.split(/[\s;&|()=]+/).filter((_, i) => i < 200)) {
      const parts = word.split("/").filter((p) => p !== "." && p !== "");
      for (let i = 0; i < Math.min(parts.length, 10); i++) {
        const file = parts.slice(i).join("/");
        if (!parts.includes("..") && lstat(join(root, file))?.isFile()) named.add(file);
      }
    }
    const list = [...named].sort();
    const content = list.filter((_, i) => i < MAX_NAMED).map((f) => [f, contentOf(root, join(root, f))]);
    return scryptSync(JSON.stringify([fingerprint({ declared }), command, list.length, content]), `niwa ${kata}\0${rule}\0${path}\0${id}`, 3).toString("hex");
  };
}
/** The finding with its fingerprint, also at the end of its message: never the part cut when the rest is long. */
export function vouched(f: Finding, print: string | undefined): Finding {
  if (!print) return f;
  const how = ` If it is yours: a niwa ignore with its id and fingerprint ${print}, which stops applying when it changes.`;
  return { ...f, message: `${clean(f.message, 500 - how.length)}${how}`, fingerprint: print };
}

// Text that leaves niwa (finding message, id, path, error) comes from files niwa does not trust:
// secrets are masked and the text is made inert for a terminal or a language model.

const NAMES = "token|secret|password|passwd|api[_-]?key";
/** A quote not closed properly (end of text, a final \ ...) masks up to the end: better too much than a leak. */
const TO_END = `[\\s\\S]*$`;
/**
 * A value, read as one shell word: a quoted start (", ', $'…' or $"…" of bash, or \" once serialized; a
 * \" inside "…" or $'…' does not end it; the quote possibly left open by a cut), then bare characters
 * glued to it (a \ escapes the next character, a space included; a \" may sit inside an outer "…" it
 * cannot see: the value runs to the next unescaped "). A quote after the start is not read: it may close
 * an outer quote (`-H "X-Key: SEC" /r`). Gluing makes the mask idempotent: what follows *** is never
 * read again as a value. Always applied to the raw text, before any serialization or cut.
 */
const QUOTED_START = `\\\\"[^"]*?(?:\\\\"|$)|\\$?"(?:[^"\\\\]|\\\\[\\s\\S])*(?:"|${TO_END})|\\$'(?:[^'\\\\]|\\\\[\\s\\S])*(?:'|${TO_END})|'[^']*(?:'|$)`;
const BARE = `[^\\s"'\\\\,;&)\\]}]|\\\\"(?:[^"\\\\]|\\\\[\\s\\S])*|\\\\[\\s\\S]`;
const VALUE = `((?:${QUOTED_START})(?:${BARE})*|(?:${BARE})+)`;
/** An Authorization scheme (Bearer, Basic…), followed by its value. */
const SCHEME = `([A-Za-z][\\w.-]*)[ \\t]+`;
/** In quotes, *** too: a masked scheme comes out as "*** ***", which a second pass must keep (idempotent). */
const QSCHEME = `([A-Za-z][\\w.-]*|\\*\\*\\*)[ \\t]+`;

const SCHEMES = /^(?:Bearer|Basic|Token|Digest)$/i;

/** Credentials masked: key=value and --flag value on secret-looking names, Authorization headers, URL user info, known token shapes. */
export const redact = (s: string) =>
  s
    // User info up to the last @ before the host: a password may hold an @.
    .replace(/\/\/[^/\s?#]*@/g, "//***@")
    // Any scheme: a known one is kept, an unknown one is masked with the value after it (it may be the secret).
    // A quote before the scheme ("Bearer x") holds the value up to its end; without a scheme, VALUE reads the quote.
    .replace(
      new RegExp(`(Authorization["']?\\s*[:=]\\s*)(?:"${QSCHEME}(?:[^"\\\\]|\\\\[\\s\\S])*(?:(?=")|${TO_END})|'${QSCHEME}[^']*|(?:${SCHEME})?${VALUE})`, "gi"),
      (_, head: string, inDouble?: string, inSingle?: string, bare?: string) => {
        const scheme = inDouble ?? inSingle ?? bare;
        const quote = inDouble ? '"' : inSingle ? "'" : "";
        return `${head}${quote}${scheme ? `${SCHEMES.test(scheme) ? scheme : "***"} ` : ""}***`;
      },
    )
    .replace(new RegExp(`\\b(Bearer)\\s+${VALUE}`, "gi"), "$1 ***")
    // Repeats are bounded, and a name is matched from where it starts (the GH_ of GH_TOKEN is left
    // as is): an unbounded [\w.-]* before it was replayed at every word boundary (quadratic).
    .replace(new RegExp(`(--?[\\w-]{0,64}?(?:${NAMES})[\\w-]{0,64})(=|\\s+)${VALUE}`, "gi"), "$1$2***")
    .replace(new RegExp(`((?:${NAMES}|[_-]key|credentials?)[\\w.-]{0,64}\\\\?["']?\\s{0,10}[=:]\\s{0,10})${VALUE}`, "gi"), "$1***")
    // curl -u name:password: the name is kept, it says whose secret it is. Only after curl: -u means something else to docker, git or sort.
    .replace(new RegExp(`(\\bcurl\\s(?:[^|;&\\n]{0,512}?\\s)?(?:-u|-U|--user|--proxy-user)(?:=|\\s{0,10}))(?:(["'])([^\\s:"']{1,128}):(?:(?!\\2)[\\s\\S])*(?:\\2|$)|([^\\s:"']{1,128}):${VALUE})`, "g"),
      (_, head: string, quote?: string, quoted?: string, bare?: string) => `${head}${quote ?? ""}${quoted ?? bare}:***${quote ?? ""}`)
    .replace(/([?&](?:key|sig|signature|auth|code|sas)=)[^&\s"'#]+/gi, "$1***")
    .replace(/\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|npm_|sk-|xox[abpr]-|AKIA|AIza)[\w-]+/g, "$1***")
    .replace(/\beyJ[\w-]+\.[\w-]+\.[\w-]+/g, "eyJ***");

/** ANSI sequences removed, then control, bidi, tag and variation-selector-supplement characters replaced by spaces (newlines and tabs too). */
export const inert = (s: string) =>
  s
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b./g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/gu, " ");

/**
 * ANSI sequences and control, bidi or tag and variation-selector-supplement characters removed (newlines become spaces), whitespace
 * collapsed (before redact: its bounded \s{0,10} then sees every value), redact, cut at max
 * characters. Idempotent, so the runner may clean again what a kata cleaned.
 */
export function clean(s: string, max = 500): string {
  const flat = redact(inert(s).replace(/\s+/g, " ")).trim();
  if (flat.length <= max) return flat;
  // A cut may open a value again (`token=**…`, `"Bear…`): masked once more (redact is idempotent, so the
  // result is stable), and cut shorter when that made it longer.
  for (let n = max - 1; ; ) {
    const cut = redact(`${flat.slice(0, n).trimEnd()}…`);
    if (cut.length <= max) return cut;
    n -= cut.length - max;
  }
}

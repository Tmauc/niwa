// Pure classification helpers for K003 local-secrets.
// Decides whether a gitleaks match is low-risk test noise based on RULE, CONTENT SHAPE, and LOCATION
// (fail-closed: anything unknown, provider-specific, plausible private key, or outside test code stays high).

export type TestGroup = "generic-api-key" | "private-key-stub";

export interface LineSpan {
  startLine: number;
  endLine: number;
}

/**
 * Only these generic gitleaks rules may ever be lowered and grouped in test code.
 * Every other rule (provider-specific, checksummed, JWT, pkcs12, curl-auth, custom, or unknown)
 * always stays an individual high-severity SECRET finding, even inside test files.
 */
const GENERIC_RULES = new Set(["generic-api-key", "private-key"]);

/**
 * Defense in depth for `generic-api-key`: prefixes/shapes issued only by real providers (or JWTs),
 * even when gitleaks matched them under the generic rule.
 */
const PROVIDER_SHAPES: RegExp[] = [
  /(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Za-z0-9])/, // AWS access key ID
  /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})/, // GitHub tokens
  /(?<![A-Za-z0-9_])glpat-[A-Za-z0-9_-]{20,}/, // GitLab PAT
  /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,}/, // Stripe live/restricted keys
  /(?<![A-Za-z0-9_])sk-(?:ant-|proj-|svcacct-)?[A-Za-z0-9_-]{20,}/, // OpenAI / Anthropic keys
  /(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{16,}/, // Slack tokens
  /(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/, // Google API key
  /(?<![A-Za-z0-9_])(?:npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{40,}|hf_[A-Za-z0-9]{30,})/, // npm / PyPI / HuggingFace
  /(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{32,}/, // SendGrid
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])/, // JWT
];

const PEM_BEGIN = /-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----/i;
const PEM_END = /-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----/i;
const ARMOR_HEADER = /^[A-Za-z][A-Za-z0-9-]*:\s.*$/;
const PGP_CHECKSUM = /^=[A-Za-z0-9+/]{4}$/;
const B64_LINE = /^[A-Za-z0-9+/]+={0,2}$/;
const B64_RUN = /[A-Za-z0-9+/]{48,}={0,2}/g;

/** Shortest real private key (PKCS#8 Ed25519) is 64 base64 chars; 48 catches truncated real keys too. */
const MIN_KEY_B64_CHARS = 48;
const MIN_KEY_DISTINCT_CHARS = 16;

function distinctChars(text: string): number {
  return new Set(text).size;
}

/** Whether a string looks like a provider-issued key/token or JWT (defense in depth for generic-api-key). */
export function looksLikeProviderSecret(secret: string): boolean {
  if (PROVIDER_SHAPES.some((re) => re.test(secret))) return true;
  if (PEM_BEGIN.test(secret) && hasPlausiblePrivateKeyBody(secret)) return true;
  return false;
}

/**
 * Whether a `private-key` match holds a plausible base64 key body rather than a header constant
 * (BEGIN..BEGIN spanning source code) or a tiny stub (`abc`). Fail-closed: if no BEGIN header is
 * recognized, returns true.
 */
export function hasPlausiblePrivateKeyBody(secret: string): boolean {
  const normalized = secret.replaceAll("\\r\\n", "\n").replaceAll("\\n", "\n").replaceAll("\\r", "\n").replaceAll("\r\n", "\n").replaceAll("\r", "\n");
  const beginMatch = PEM_BEGIN.exec(normalized);
  if (!beginMatch) return true;
  let body = normalized.slice(beginMatch.index + beginMatch[0].length);
  const endMatch = PEM_END.exec(body);
  if (endMatch) {
    body = body.slice(0, endMatch.index);
  } else {
    // Gitleaks' regex ends at any `KEY-----`, so a header literal can match up to the next BEGIN literal.
    const nextBegin = PEM_BEGIN.exec(body);
    if (nextBegin) body = body.slice(0, nextBegin.index);
  }

  let leadingB64 = "";
  let readingLeading = true;
  for (const rawLine of body.split("\n")) {
    const line = rawLine.trim();
    if (!line || ARMOR_HEADER.test(line) || PGP_CHECKSUM.test(line)) continue;
    const stripped = line.replace(/^["'`+,\s\\]+|["'`+,\s\\]+$/g, "");
    if (readingLeading && B64_LINE.test(stripped)) {
      leadingB64 += stripped;
      if (leadingB64.length >= MIN_KEY_B64_CHARS && distinctChars(leadingB64) >= MIN_KEY_DISTINCT_CHARS) return true;
    } else if (stripped) {
      readingLeading = false;
    }
  }

  for (const m of body.matchAll(B64_RUN)) {
    if (distinctChars(m[0]) >= MIN_KEY_DISTINCT_CHARS) return true;
  }
  return false;
}

const TEST_DIRS = new Set(["test", "tests", "__tests__", "spec", "__mocks__", "__fixtures__", "testdata"]);
const JS_TS_TEST = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const PY_TEST = /^(?:test_.*\.py|.*_test\.py|conftest\.py)$/;
const GO_TEST = /_test\.go$/;
const JAVA_TEST = /^(?:Test[A-Z].*|.+[a-z0-9_]Tests?)\.java$/;
const PHP_TEST = /^(?:Test[A-Z].*|.+[a-z0-9_]Test)\.php$/;
const RUBY_TEST = /^(?:.*_spec\.rb|.*_test\.rb|test_.*\.rb)$/;

/**
 * Common test-code path conventions across JS/TS, Python, Rust, Go, Java, PHP, and Ruby.
 * Deliberately excludes ambiguous directories like `scenarios/`, `fixtures/`, `examples/`, or `docs/`.
 */
export function isTestPath(filePath: string): boolean {
  const parts = filePath.replaceAll("\\", "/").replace(/^(\.\/)+/, "").split("/").filter(Boolean);
  if (parts.length === 0) return false;
  const dirs = parts.slice(0, -1);
  if (dirs.some((d) => TEST_DIRS.has(d.toLowerCase()))) return true;
  const base = parts[parts.length - 1]!;
  return (
    JS_TS_TEST.test(base) ||
    PY_TEST.test(base) ||
    GO_TEST.test(base) ||
    JAVA_TEST.test(base) ||
    PHP_TEST.test(base) ||
    RUBY_TEST.test(base)
  );
}

const isIdentStart = (ch: string) => (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_";
const isIdentChar = (ch: string) => isIdentStart(ch) || (ch >= "0" && ch <= "9");

/**
 * Finds line spans of inline `#[cfg(test)] mod <name> { ... }` items in a Rust source file.
 * Ignores comments (including nested block comments), strings, raw strings, and char literals so
 * decoy text cannot fake or break a module boundary. External `mod foo;` and non-module items
 * (`fn`, `const`, `use`, etc.) are not included. Unclosed modules are dropped (fail-closed).
 */
export function rustCfgTestSpans(source: string): LineSpan[] {
  const len = source.length;
  let pos = 0;
  let line = 1;

  const advanceTo = (target: number) => {
    while (pos < target) {
      if (source[pos] === "\n") line++;
      pos++;
    }
  };

  const skipLineComment = () => {
    pos += 2;
    while (pos < len && source[pos] !== "\n") pos++;
  };

  const skipBlockComment = () => {
    pos += 2;
    let depth = 1;
    while (pos < len && depth > 0) {
      const ch = source[pos];
      if (ch === "\n") {
        line++;
        pos++;
      } else if (ch === "/" && source[pos + 1] === "*") {
        depth++;
        pos += 2;
      } else if (ch === "*" && source[pos + 1] === "/") {
        depth--;
        pos += 2;
      } else {
        pos++;
      }
    }
  };

  const skipNormalString = () => {
    pos++; // opening "
    while (pos < len) {
      const ch = source[pos];
      if (ch === "\\") {
        pos++;
        if (pos < len) {
          if (source[pos] === "\n") line++;
          pos++;
        }
      } else if (ch === '"') {
        pos++;
        return;
      } else {
        if (ch === "\n") line++;
        pos++;
      }
    }
  };

  const skipRawString = (start: number): boolean => {
    let i = start + 1; // after 'r'
    while (i < len && source[i] === "#") i++;
    if (source[i] !== '"') return false;
    const hashes = i - start - 1;
    pos = i + 1;
    while (pos < len) {
      const ch = source[pos];
      if (ch === "\n") {
        line++;
        pos++;
      } else if (ch === '"') {
        let j = 0;
        while (j < hashes && source[pos + 1 + j] === "#") j++;
        if (j === hashes) {
          pos += 1 + hashes;
          return true;
        }
        pos++;
      } else {
        pos++;
      }
    }
    return true;
  };

  const skipCharOrLifetime = () => {
    const start = pos;
    pos++; // opening '
    if (pos >= len) return;
    if (source[pos] === "\\") {
      let i = pos + 1;
      if (source[i] === "u" && source[i + 1] === "{") {
        i += 2;
        while (i < len && source[i] !== "}" && source[i] !== "\n") i++;
        if (source[i] === "}") i++;
      } else if (source[i] === "x") {
        i += 3;
      } else {
        i++;
      }
      if (source[i] === "'") {
        advanceTo(i + 1);
        return;
      }
      pos = start + 1;
      return;
    }
    if (source[pos] !== "'" && source[pos] !== "\n" && source[pos + 1] === "'") {
      pos += 2;
    }
  };

  /** Consumes one non-code token (whitespace, comment, string, char literal). Returns true if consumed. */
  const skipTriviaOrLiteral = (): boolean => {
    if (pos >= len) return false;
    const ch = source[pos]!;
    if (ch === " " || ch === "\t" || ch === "\r") {
      pos++;
      return true;
    }
    if (ch === "\n") {
      line++;
      pos++;
      return true;
    }
    if (ch === "/" && source[pos + 1] === "/") {
      skipLineComment();
      return true;
    }
    if (ch === "/" && source[pos + 1] === "*") {
      skipBlockComment();
      return true;
    }
    if (ch === '"') {
      skipNormalString();
      return true;
    }
    if (ch === "r" && (source[pos + 1] === '"' || source[pos + 1] === "#")) {
      const prev = pos > 0 ? source[pos - 1]! : "";
      if (!isIdentChar(prev) && skipRawString(pos)) return true;
    }
    if ((ch === "b" || ch === "c") && source[pos + 1] === '"') {
      const prev = pos > 0 ? source[pos - 1]! : "";
      if (!isIdentChar(prev)) {
        pos++;
        skipNormalString();
        return true;
      }
    }
    if ((ch === "b" || ch === "c") && source[pos + 1] === "r" && (source[pos + 2] === '"' || source[pos + 2] === "#")) {
      const prev = pos > 0 ? source[pos - 1]! : "";
      if (!isIdentChar(prev) && skipRawString(pos + 1)) return true;
    }
    if (ch === "b" && source[pos + 1] === "'") {
      const prev = pos > 0 ? source[pos - 1]! : "";
      if (!isIdentChar(prev)) {
        pos++;
        skipCharOrLifetime();
        return true;
      }
    }
    if (ch === "'") {
      skipCharOrLifetime();
      return true;
    }
    return false;
  };

  const skipWhitespaceAndComments = () => {
    while (pos < len) {
      const ch = source[pos]!;
      if (ch === " " || ch === "\t" || ch === "\r") pos++;
      else if (ch === "\n") {
        line++;
        pos++;
      } else if (ch === "/" && source[pos + 1] === "/") skipLineComment();
      else if (ch === "/" && source[pos + 1] === "*") skipBlockComment();
      else break;
    }
  };

  /** Skips a balanced delimited block starting at openChar (e.g. `[`..`]`, `(`..`)`). Returns false if unclosed. */
  const skipBalanced = (openChar: string, closeChar: string): boolean => {
    if (source[pos] !== openChar) return false;
    pos++;
    let depth = 1;
    while (pos < len && depth > 0) {
      if (skipTriviaOrLiteral()) continue;
      if (source[pos] === openChar) depth++;
      else if (source[pos] === closeChar) depth--;
      pos++;
    }
    return depth === 0;
  };

  const readIdent = (): string | undefined => {
    if (pos >= len || !isIdentStart(source[pos]!)) return undefined;
    const start = pos;
    pos++;
    while (pos < len && isIdentChar(source[pos]!)) pos++;
    return source.slice(start, pos);
  };

  const spans: LineSpan[] = [];
  while (pos < len) {
    if (skipTriviaOrLiteral()) continue;
    if (source[pos] === "#" && source[pos + 1] === "[") {
      const attrLine = line;
      const attrStart = pos;
      pos++; // #
      if (!skipBalanced("[", "]")) break;
      const attrText = source.slice(attrStart, pos);
      if (!/^#\[\s*cfg\s*\(\s*test\s*\)\s*\]$/.test(attrText)) continue;

      // Skip comments, whitespace, and additional outer attributes between #[cfg(test)] and `mod`.
      let ok = true;
      for (;;) {
        skipWhitespaceAndComments();
        if (source[pos] === "#" && source[pos + 1] === "[") {
          pos++;
          if (!skipBalanced("[", "]")) {
            ok = false;
            break;
          }
          continue;
        }
        break;
      }
      if (!ok) break;

      const savedPos = pos;
      const savedLine = line;
      let word = readIdent();
      if (word === "pub") {
        skipWhitespaceAndComments();
        if (source[pos] === "(") {
          if (!skipBalanced("(", ")")) break;
          skipWhitespaceAndComments();
        }
        word = readIdent();
      }
      if (word !== "mod") {
        pos = savedPos;
        line = savedLine;
        continue;
      }
      skipWhitespaceAndComments();
      const modName = readIdent();
      if (modName === "r" && source[pos] === "#") {
        pos++;
        if (!readIdent()) {
          pos = savedPos;
          line = savedLine;
          continue;
        }
      } else if (!modName) {
        pos = savedPos;
        line = savedLine;
        continue;
      }
      skipWhitespaceAndComments();
      if (source[pos] !== "{") {
        // External `mod tests;` or malformed item: covers nothing in this file.
        continue;
      }
      if (skipBalanced("{", "}")) {
        spans.push({ startLine: attrLine, endLine: line });
      }
      continue;
    }
    pos++;
  }
  return spans;
}

/** Whether a match line range falls completely inside one of the `#[cfg(test)] mod` spans. */
export function inSpans(spans: LineSpan[], startLine: number | undefined, endLine: number | undefined): boolean {
  if (startLine === undefined || startLine < 1) return false;
  const end = endLine !== undefined && endLine >= startLine ? endLine : startLine;
  return spans.some((s) => startLine >= s.startLine && end <= s.endLine);
}

/**
 * Classifies a gitleaks match.
 * Returns the test group when it may be lowered to `SECRET-TEST` (low, grouped),
 * or `undefined` when it MUST stay an individual high-severity `SECRET` finding.
 */
export function classifyTestGroup(ruleId: string, secret: string | undefined, inTestCode: boolean): TestGroup | undefined {
  if (!inTestCode) return undefined;
  if (!GENERIC_RULES.has(ruleId)) return undefined;
  if (secret === undefined) return undefined; // fail-closed: cannot inspect content shape
  if (ruleId === "private-key") {
    return hasPlausiblePrivateKeyBody(secret) ? undefined : "private-key-stub";
  }
  // ruleId === "generic-api-key"
  return looksLikeProviderSecret(secret) ? undefined : "generic-api-key";
}

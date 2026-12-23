// Versions of every ecosystem compared by one function: numbers, then the pre-release part.
// shortcut: SemVer, PEP 440, RubyGems, NuGet and Composer agree on all but exotic forms (epochs, local
// versions, hyphenated semver identifiers); write one comparison per ecosystem if a wrong `fixed` or `newer` shows up.

interface Version {
  numbers: number[];
  /** Empty for a stable version. */
  pre: string[];
  post: number;
}

function parse(text: string): Version {
  const s = text.trim().toLowerCase().replace(/^v/, "").replace(/^\d+!/, "").replace(/\+.*$/, "");
  const numbers = /^\d+(?:\.\d+)*/.exec(s)?.[0] ?? "";
  const rest = s.slice(numbers.length);
  const post = /^[.-]?(?:post|patch|pl|p)[.-]?(\d*)$/.exec(rest);
  return { numbers: numbers === "" ? [] : numbers.split(".").map(Number), pre: post ? [] : (rest.match(/\d+|[a-z]+/g) ?? []), post: post ? Number(post[1] || 0) + 1 : 0 };
}

function comparePre(a: string[], b: string[]): number {
  if (a.length === 0 || b.length === 0) return b.length - a.length; // stable above any pre-release
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const [x, y] = [a[i], b[i]];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    if (x === y) continue;
    if (x === "dev" || y === "dev") return x === "dev" ? -1 : 1; // PEP 440: 1.0.dev1 < 1.0a1
    const [m, n] = [/^\d/.test(x), /^\d/.test(y)];
    if (m !== n) return m ? -1 : 1;
    const order = m ? Number(x) - Number(y) : x < y ? -1 : 1;
    if (order !== 0) return order;
  }
  return 0;
}

export function compareVersions(a: string, b: string): number {
  const [x, y] = [parse(a), parse(b)];
  for (let i = 0; i < Math.max(x.numbers.length, y.numbers.length); i++) {
    const order = (x.numbers[i] ?? 0) - (y.numbers[i] ?? 0);
    if (order !== 0) return order;
  }
  return comparePre(x.pre, y.pre) || x.post - y.post;
}

export const isStable = (version: string) => {
  const { numbers, pre } = parse(version);
  return numbers.length > 0 && pre.length === 0;
};

export const majorOf = (version: string) => parse(version).numbers[0] ?? 0;

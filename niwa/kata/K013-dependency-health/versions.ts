// Just enough version ordering for every ecosystem of the facts file: numbers, pre-releases,
// post-releases, and PyPI local identifiers. A version it cannot read is undefined, never guessed:
// the caller then says "not computable".

interface Version {
  numbers: number[];
  /** Lower-case pre-release text, "" for a stable version. */
  pre: string;
  /** Post-release number (.post1 -> 1), -1 when absent. */
  post: number;
  /** Dev suffix on a post-release (.post1.dev1 -> 1); Infinity for a plain post-release. */
  postDev: number;
  /** PyPI PEP 440 local identifier after `+`, "" elsewhere (build metadata does not order). */
  local: string;
}

/** Suffixes of versions that are stable all the same (Maven, Guava). */
const STABLE_SUFFIX = /^[.-]?(?:final|release|ga|jre\d*|android)$/;
const POST_SUFFIX = /^[.-]?post(\d*)(?:[.-]?dev(\d*))?$/;
const PRE_STAGE = /^(dev|a|alpha|b|beta|c|pre|preview|rc)(\d*)$/i;

const stageRank = (s: string): number => {
  const low = s.toLowerCase();
  if (low === "dev") return 0;
  if (low === "a" || low === "alpha") return 1;
  if (low === "b" || low === "beta") return 2;
  return 3; // c, pre, preview, rc
};

function comparePrePart(a: string, b: string): number {
  const aNum = /^\d+$/.test(a);
  const bNum = /^\d+$/.test(b);
  if (aNum && bNum) return Number(a) - Number(b);
  if (aNum !== bNum) return aNum ? -1 : 1; // SemVer §11.4: numeric < alphanumeric
  const ma = PRE_STAGE.exec(a);
  const mb = PRE_STAGE.exec(b);
  if (ma && mb) {
    const rd = stageRank(ma[1]!) - stageRank(mb[1]!);
    if (rd !== 0) return rd;
    const nd = Number(ma[2] || 0) - Number(mb[2] || 0);
    if (nd !== 0) return nd;
  } else if (ma && ma[1]!.toLowerCase() === "dev") return -1;
  else if (mb && mb[1]!.toLowerCase() === "dev") return 1;
  return a.localeCompare(b, "en", { numeric: true });
}

function comparePre(a: string, b: string): number {
  const pa = a.split(".");
  const pb = b.split(".");
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    const d = comparePrePart(pa[i]!, pb[i]!);
    if (d !== 0) return d;
  }
  return pa.length - pb.length;
}

export const isStable = (v: Version): boolean => !v.pre && v.postDev === Number.POSITIVE_INFINITY;

export function parseVersion(text: string, ecosystem?: string): Version | undefined {
  // Build metadata (+…) does not order except for PyPI PEP 440 local versions. Lengths are bounded: no backtracking.
  const m = /^v?(\d{1,15}(?:\.\d{1,15}){0,5})([.-]?[a-z][\w.-]{0,100}|-[\w.-]{1,100})?(?:\+([\w.-]{0,100}))?$/i.exec(text);
  if (!m) return undefined;
  const suffix = (m[2] ?? "").toLowerCase();
  const postMatch = POST_SUFFIX.exec(suffix);
  const local = ecosystem?.toLowerCase() === "pypi" ? (m[3] ?? "").toLowerCase() : "";
  return {
    numbers: m[1]!.split(".").map(Number),
    pre: postMatch || STABLE_SUFFIX.test(suffix) ? "" : suffix.replace(/^[.-]/, ""),
    post: postMatch ? Number(postMatch[1] || 0) : -1,
    postDev: postMatch?.[2] !== undefined ? Number(postMatch[2] || 0) : Number.POSITIVE_INFINITY,
    local,
  };
}

/** Below 0 when a comes before b. Pre-releases precede stable, post-releases follow it. */
export function compareVersions(a: Version, b: Version): number {
  for (let i = 0; i < Math.max(a.numbers.length, b.numbers.length); i++) {
    const d = (a.numbers[i] ?? 0) - (b.numbers[i] ?? 0);
    if (d !== 0) return d;
  }
  if (a.pre !== b.pre) {
    if (!a.pre || !b.pre) return a.pre ? -1 : 1;
    const d = comparePre(a.pre, b.pre);
    if (d !== 0) return d;
  }
  if (a.post !== b.post) return a.post - b.post;
  if (a.postDev !== b.postDev) return a.postDev - b.postDev;
  if (a.local === b.local) return 0;
  if (!a.local || !b.local) return a.local ? 1 : -1;
  return a.local.localeCompare(b.local, "en", { numeric: true });
}

/**
 * The lowest version known to fix every advisory, from the `fixed` versions of each (one per
 * maintained branch); undefined when it cannot be told. The facts do not say where a vulnerable
 * branch starts: a version between two fixes of one advisory may be vulnerable again (fixed in 1.5
 * and 2.3, 2.1 is not safe), so a candidate must be a fix of the advisory or above all its fixes.
 */
export function lowestFix(current: string, fixes: string[][], ecosystem?: string): string | undefined {
  const now = parseVersion(current, ecosystem);
  if (!now || fixes.length === 0) return undefined;
  const read = fixes.map((list) =>
    list.flatMap((text) => {
      const version = parseVersion(text, ecosystem);
      return version ? [{ text, version }] : [];
    }),
  );
  // All its fixes are at or below the installed version: that branch has none yet.
  if (read.some((list) => !list.some((f) => compareVersions(f.version, now) > 0))) return undefined;
  const maxOf = read.map((list) => list.reduce((m, f) => (compareVersions(f.version, m.version) > 0 ? f : m)).version);
  const events = read
    .flatMap((list, idx) => list.filter((f) => compareVersions(f.version, now) > 0).map((f) => ({ ...f, idx })))
    .sort((a, b) => compareVersions(a.version, b.version));
  // Every list has maxOf[idx] > now: scanning ascending, a candidate is safe iff every list either
  // contains it (hit) or has already ended below it (passed).
  let passed = 0;
  for (let i = 0; i < events.length; ) {
    const cur = events[i]!;
    const hit = new Set<number>();
    while (i < events.length && compareVersions(events[i]!.version, cur.version) === 0) {
      hit.add(events[i]!.idx);
      i++;
    }
    if (passed + hit.size === read.length) return cur.text;
    for (const idx of hit) if (compareVersions(maxOf[idx]!, cur.version) === 0) passed++;
  }
  return undefined;
}

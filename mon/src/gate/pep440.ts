// Python version spelling (PEP 440): "1.0", "v1.0.0" and "1.0-0" style variants must compare equal,
// or a malware verdict on one spelling would miss the file published under another.
const PATTERN =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:[+_]([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$/;
const PRE: Record<string, string> = { alpha: "a", beta: "b", c: "rc", pre: "rc", preview: "rc" };

const n = (s: string | undefined) => (s ?? "0").replace(/^0+(?=\d)/, "");

/** The canonical form without trailing zeros, null when it is not a PEP 440 version. */
export function canonicalVersion(version: string): string | null {
  const m = version.length > 200 ? null : PATTERN.exec(version.trim().toLowerCase());
  if (!m) return null;
  const release = m[2]!.split(".").map(n).join(".").replace(/(\.0)+$/, "");
  const pre = m[3] ? `${PRE[m[3]] ?? m[3]}${n(m[4])}` : "";
  const post = m[5] ? `.post${n(m[5])}` : m[6] ? `.post${n(m[7])}` : "";
  const local = m[10] ? `+${m[10].replace(/[-_]/g, ".").split(".").map((s) => (/^\d+$/.test(s) ? n(s) : s)).join(".")}` : "";
  return `${n(m[1])}!${release}${pre}${post}${m[8] ? `.dev${n(m[9])}` : ""}${local}`;
}

const PRE_ORDER: Record<string, number> = { a: 0, b: 1, rc: 2 };

function versionKey(version: string) {
  const m = version.length > 200 ? null : PATTERN.exec(version.trim().toLowerCase());
  if (!m) throw new Error(`not a PEP 440 version: ${version}`);
  const release = m[2]!.split(".").map(n).join(".").replace(/(\.0)+$/, "").split(".").map(Number);
  const preTag = m[3] ? PRE_ORDER[PRE[m[3]] ?? m[3]]! : undefined;
  const preNum = m[3] ? Number(n(m[4])) : 0;
  const post = m[5] ? Number(n(m[5])) : m[6] ? Number(n(m[7])) : undefined;
  const dev = m[8] ? Number(n(m[9])) : undefined;
  // Pure dev (-2) < pre (-1) < final (0) < post (1); within a phase, dev sorts before non-dev.
  const phase = preTag !== undefined ? -1 : post !== undefined ? 1 : dev !== undefined ? -2 : 0;
  return { epoch: Number(n(m[1])), release, rest: [phase, preTag ?? 0, preNum, post ?? 0, dev !== undefined ? -1 : 0, dev ?? 0] };
}

/** PEP 440 public version order (throws on unparseable versions so callers fail closed). */
export function comparePep440(a: string, b: string): number {
  const ka = versionKey(a);
  const kb = versionKey(b);
  if (ka.epoch !== kb.epoch) return ka.epoch - kb.epoch;
  for (let i = 0; i < Math.max(ka.release.length, kb.release.length); i++) {
    const d = (ka.release[i] ?? 0) - (kb.release[i] ?? 0);
    if (d !== 0) return d;
  }
  for (let i = 0; i < ka.rest.length; i++) {
    const d = ka.rest[i]! - kb.rest[i]!;
    if (d !== 0) return d;
  }
  return 0;
}

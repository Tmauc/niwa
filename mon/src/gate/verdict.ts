// The policy applied to one version: pure, no network, no clock of its own.
import { type EcosystemName, type Exception, type Policy, activeException } from "../policy";
import { type Malware, covers } from "./osv";

export type Rule = "malware" | "osv-unavailable" | "withdrawn" | "unknown-date" | "too-fresh" | "new-install-script" | "unknown-scripts";

export interface Release {
  version: string;
  /** Milliseconds; null when the registry gives no usable date. */
  publishedAt: number | null;
  withdrawn: boolean;
  /** Install scripts / gypfile newly added relative to prior semver versions (within 180 days). */
  newInstallScript?: { hooks: string[]; since: string };
  /** Malformed scripts or gypfile field: cannot tell whether an install script is present. */
  unknownScripts?: string;
}

export interface Verdict {
  allowed: boolean;
  /** The first rule broken: the reason of a refusal, or what an exception lifted. */
  rule?: Rule;
  detail: string;
  exception?: Exception;
}

const DAY = 86_400_000;

/** A full ISO date after 2000; anything else is not a publication date (never "old enough"). */
export function publicationDate(value: unknown): number | null {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)) return null;
  const at = Date.parse(value);
  return Number.isNaN(at) || at < Date.UTC(2000) ? null : at;
}

export interface Rules {
  policy: Policy;
  minAgeDays: number;
  /** null: OSV has no usable answer. undefined: not asked (private name). */
  malware: Malware[] | null | undefined;
  blockNewInstallScripts?: boolean;
  now: number;
}

export function judge(ecosystem: EcosystemName, name: string, release: Release, { policy, minAgeDays, malware, blockNewInstallScripts = policy.blockNewInstallScripts, now }: Rules): Verdict {
  const broken: [Rule, string][] = [];
  if (malware === null) broken.push(["osv-unavailable", "OSV does not answer and no recent verdict is cached: malware cannot be ruled out"]);
  const ids = [...new Set((malware ?? []).filter((m) => covers(m, ecosystem, release.version)).map((m) => m.id))];
  if (ids.length > 0) broken.push(["malware", `known as malware: ${ids.join(", ")}`]);
  if (release.withdrawn) broken.push(["withdrawn", "withdrawn by its publisher or the registry"]);
  if (blockNewInstallScripts) {
    if (release.unknownScripts !== undefined) {
      broken.push(["unknown-scripts", `cannot check install scripts: ${release.unknownScripts}`]);
    } else if (release.newInstallScript) {
      const { hooks, since } = release.newInstallScript;
      broken.push(["new-install-script", `adds ${hooks.join(", ")} (no such script up to ${since})`]);
    }
  }
  if (minAgeDays > 0) {
    if (release.publishedAt === null) broken.push(["unknown-date", "the registry gives no usable publication date"]);
    else if (release.publishedAt > now - minAgeDays * DAY) {
      const age = Math.max(0, (now - release.publishedAt) / DAY).toFixed(1);
      broken.push(["too-fresh", `published ${new Date(release.publishedAt).toISOString()}, ${age} days ago, minimum ${minAgeDays}`]);
    }
  }
  if (broken.length === 0) return { allowed: true, detail: "" };
  const exception = activeException(policy, ecosystem, name, release.version);
  const lifted = (rule: Rule) =>
    exception !== undefined &&
    (rule === "malware" || rule === "osv-unavailable"
      ? exception.malware
      : rule === "new-install-script" || rule === "unknown-scripts"
        ? exception.installScript
        : true);
  const left = broken.find(([rule]) => !lifted(rule));
  const [rule, detail] = left ?? broken[0]!;
  return left ? { allowed: false, rule, detail } : { allowed: true, rule, detail, exception };
}

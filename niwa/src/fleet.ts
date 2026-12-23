// Multi-machine fleet report (`niwa report --with <dir|file>`): loads other machines' saved runs
// strictly through history.ts's validated loader (no network, no transport, hostile input assumed)
// and merges their diffs with the local machine's diff.
import { lstatSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import type { Ignore } from "./config";
import { type Diff, type DiffFinding, type FleetMachine, HistoryError, type Run, diffRuns, listRuns, loadRun, rank, sorted } from "./history";
import type { IgnoredFinding } from "./html";
import { machineIdentity } from "./identity";
import { clean } from "./redact";
import { findingKey } from "./run";

/** Runs older than 7 days make a machine (and the fleet report) incomplete so a dead machine never looks healthy. */
export const STALE_DAYS = 7;
const DAY_MS = 86_400_000;
const STALE_MS = STALE_DAYS * DAY_MS;

export interface MachineSource {
  /** "local" for this machine's stateDir, or the resolved --with path. */
  source: string;
  /** True for the local machine's own history. */
  local?: boolean;
  /** Loaded diff and latest run when readable; error message when unreadable. */
  diff?: Diff;
  to?: Run;
  error?: string;
}

/** The runs before index `at` (none when -1), newest first, loaded one at a time; stops at an unreadable one. */
export function* olderRuns(dir: string, ids: string[], at: number): Generator<Run> {
  for (const id of ids.slice(0, Math.max(0, at)).reverse()) {
    try {
      yield loadRun(dir, id);
    } catch {
      return;
    }
  }
}

/** Human-readable run age ("<1h", "5h", "3d"), or undefined when date is invalid. */
export function runAgeText(iso: string, now = new Date()): string | undefined {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return undefined;
  const diff = Math.max(0, now.getTime() - t);
  const days = Math.floor(diff / DAY_MS);
  if (days >= 1) return `${days}d`;
  const hours = Math.floor(diff / 3_600_000);
  return hours >= 1 ? `${hours}h` : "<1h";
}

/**
 * A run of another machine, its keys proven: findings are merged by key, so a key that is not the one of
 * its finding could replace or hide a finding, here or on another machine. A machine is shown under its identity.
 */
function loadForeignRun(dir: string, id: string): Run {
  const run = loadRun(dir, id);
  for (const r of run.results) {
    for (const f of [...r.findings, ...(r.ignored ?? [])]) {
      if (r.identity === null || f.key !== findingKey(r.identity, r.kata, f)) throw new HistoryError(`run ${run.id} unreadable (${dir}): the key of a ${r.kata} finding is not its own`, 3);
    }
    if (r.identity?.startsWith("machine:")) r.label = r.identity;
  }
  return run;
}

/**
 * Loads one `--with` source (a runs folder, a state folder containing `runs/`, or a single run file)
 * exclusively via `listRuns` and `loadRun` from history.ts so ownership, link, size and schema checks
 * stay intact. Never throws: an unreadable source is returned with `error` so it is named in the report.
 */
export function loadFleetSource(path: string): MachineSource {
  const fail = (error: string): MachineSource => ({ source: path, error: clean(error, 300) });
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(path);
  } catch (error) {
    const code = (error as { code?: string }).code;
    return fail(code === "ENOENT" ? `path not found: ${path}` : (error as Error).message);
  }
  if (st.isSymbolicLink()) return fail(`${path}: symbolic link refused`);
  try {
    if (st.isFile()) {
      const to = loadForeignRun(dirname(path), basename(path));
      return { source: path, diff: diffRuns(null, to), to };
    }
    if (!st.isDirectory()) return fail(`${path}: not a regular file or folder`);
    let dir = path;
    let ids = listRuns(dir);
    if (ids.length === 0) {
      const sub = join(path, "runs");
      let hasSub = false;
      try {
        lstatSync(sub);
        hasSub = true;
      } catch {
        hasSub = false;
      }
      if (hasSub) {
        dir = sub;
        ids = listRuns(dir);
      }
    }
    if (ids.length === 0) return fail(`no saved run in ${path}`);
    const to = loadForeignRun(dir, ids.at(-1)!);
    const fromName = ids[ids.length - 2];
    const from = fromName ? loadForeignRun(dir, fromName) : null;
    const older = from ? olderRuns(dir, ids, ids.length - 2) : [];
    return { source: path, diff: diffRuns(from, to, older), to };
  } catch (error) {
    if (error instanceof HistoryError) return fail(error.message);
    return fail((error as Error).message);
  }
}

/** Distinct `machine:<name>` identities present in a run's results. */
function machineIdsOf(run: Run): string[] {
  return [...new Set(run.results.map((r) => r.identity).filter((id): id is string => typeof id === "string" && id.startsWith("machine:")))].sort();
}

/** Short display label for a source path when no machine identity is available. */
function sourceLabel(path: string): string {
  const base = basename(path);
  const parent = basename(dirname(path));
  const raw = base === "runs" && parent ? parent : base || path;
  return clean(raw, 80);
}

/** Active ignored findings of a run, tagged with the machine name. */
export function ignoredOfRun(run: Run, machine?: string): IgnoredFinding[] {
  return run.results.flatMap((r) =>
    (r.ignored ?? []).map((f) => ({
      ...f,
      kata: r.kata,
      target: r.target,
      identity: r.identity,
      ...(r.scope ? { scope: r.scope } : {}),
      ...(r.label ? { label: r.label } : {}),
      ...(machine ? { machines: [machine] } : {}),
    })),
  );
}

interface ResolvedMachine {
  entry: FleetMachine;
  diff?: Diff;
  to?: Run;
}

/**
 * Merges the local machine's diff with one or more `--with` sources into a single fleet Diff.
 * - Unreadable sources are named in `machines` and `errors` (`incomplete: true`, exit 3).
 * - Runs older than 7 days are marked `stale: true` and `incomplete: true` (exit 3).
 * - Duplicate machine identities are not silently merged: the second source is flagged as an error (exit 3).
 * - A `--with` source without any `machine:*` result keeps its repo findings under a fallback label and
 *   is marked `incomplete: true` (exit 3); the local machine falls back to `machineIdentity().id`.
 * - Findings with the same key across machines appear once, naming all machines reporting them;
 *   a finding is resolved only when no machine still reports it and none left it `notRechecked`.
 */
export function mergeFleet(sources: MachineSource[], now = new Date()): { diff: Diff; ignored: IgnoredFinding[] } {
  const seenIds = new Map<string, string>();
  const resolved: ResolvedMachine[] = [];
  const fleetErrors: Diff["errors"] = [];

  const pushFleetError = (id: string | null, name: string, source: string, error: string) => {
    fleetErrors.push({ kata: "FLEET", target: source, identity: id, label: name, error });
  };

  for (const src of sources) {
    if (src.error || !src.diff || !src.to) {
      const name = sourceLabel(src.source);
      const err = src.error ?? "unreadable source";
      resolved.push({
        entry: {
          id: null,
          name,
          source: src.source,
          run: null,
          from: null,
          ageDays: null,
          stale: false,
          incomplete: true,
          counts: { open: 0, new: 0, resolved: 0, errors: 1 },
          error: err,
        },
      });
      pushFleetError(null, name, src.source, err);
      continue;
    }

    const ids = machineIdsOf(src.to);
    if (ids.length > 1) {
      const name = sourceLabel(src.source);
      const err = `run mixes multiple machine identities (${ids.join(", ")})`;
      resolved.push({
        entry: {
          id: null,
          name,
          source: src.source,
          run: src.diff.to,
          from: src.diff.from,
          ageDays: null,
          stale: false,
          incomplete: true,
          counts: { open: 0, new: 0, resolved: 0, errors: 1 },
          error: err,
        },
      });
      pushFleetError(null, name, src.source, err);
      continue;
    }

    let id: string | null = ids[0] ?? null;
    let name: string;
    const notes: string[] = [];

    if (id === null) {
      if (src.local) {
        const localId = machineIdentity();
        id = "id" in localId ? localId.id : "machine:unknown";
        name = id;
      } else {
        name = `unknown (${sourceLabel(src.source)})`;
        notes.push("no machine identity (machine:<name>) in run");
      }
    } else {
      name = id;
    }

    if (id !== null && seenIds.has(id)) {
      const firstSource = seenIds.get(id)!;
      const err = `duplicate machine identity ${id} (already loaded from ${firstSource})`;
      resolved.push({
        entry: {
          id,
          name: `${id} (duplicate)`,
          source: src.source,
          run: src.diff.to,
          from: src.diff.from,
          ageDays: null,
          stale: false,
          incomplete: true,
          counts: { open: 0, new: 0, resolved: 0, errors: 1 },
          error: err,
        },
      });
      pushFleetError(id, `${id} (duplicate)`, src.source, err);
      continue;
    }
    if (id !== null) seenIds.set(id, src.source);

    const runTime = Date.parse(src.to.date);
    const ageMs = Number.isNaN(runTime) ? 0 : now.getTime() - runTime;
    const ageDays = Number.isNaN(runTime) ? null : Math.max(0, Math.floor(ageMs / DAY_MS));
    const stale = !Number.isNaN(runTime) && ageMs > STALE_MS;
    if (stale) {
      notes.push(`last run is ${runAgeText(src.to.date, now)} old (older than ${STALE_DAYS} days)`);
    }

    // Clocks differ a little; a run dated years ahead would look fresh for ever.
    if (ageMs < -DAY_MS) notes.push(`last run is dated in the future (${src.to.date})`);

    const noteError = notes.length > 0 ? notes.join("; ") : undefined;
    if (noteError) pushFleetError(id, name, src.source, noteError);

    const openCount = src.diff.new.length + src.diff.persisting.length;
    const errCount = src.diff.errors.length + notes.length;
    resolved.push({
      entry: {
        id,
        name,
        source: src.source,
        run: src.diff.to,
        from: src.diff.from,
        ageDays,
        stale,
        incomplete: src.diff.incomplete || stale || notes.length > 0,
        counts: {
          open: openCount,
          new: src.diff.new.length,
          resolved: src.diff.resolved.length,
          errors: errCount,
        },
        ...(noteError ? { error: noteError } : {}),
      },
      diff: src.diff,
      to: src.to,
    });
  }

  // Merge findings by key across all accepted machines.
  // Precedence per key:
  //   1. open & persisting on >= 1 machine -> persisting (earliest `since`), naming all reporting machines
  //   2. open & new on every reporting machine -> new, naming all reporting machines
  //   3. not open anywhere, notRechecked on >= 1 machine -> notRechecked
  //   4. not open anywhere, not notRechecked anywhere, resolved on >= 1 machine -> resolved
  type Bucket = {
    open: { finding: DiffFinding; machine: string; isNew: boolean; runDate: string }[];
    notRechecked: { finding: DiffFinding; machine: string; runDate: string }[];
    resolved: { finding: DiffFinding; machine: string; runDate: string }[];
  };
  const byKey = new Map<string, Bucket>();
  const bucketFor = (key: string): Bucket => {
    let b = byKey.get(key);
    if (!b) {
      b = { open: [], notRechecked: [], resolved: [] };
      byKey.set(key, b);
    }
    return b;
  };

  for (const m of resolved) {
    if (!m.diff) continue;
    const machine = m.entry.name;
    const runDate = m.diff.to.date;
    for (const f of m.diff.new) bucketFor(f.key).open.push({ finding: f, machine, isNew: true, runDate });
    for (const f of m.diff.persisting) bucketFor(f.key).open.push({ finding: f, machine, isNew: false, runDate });
    for (const f of m.diff.notRechecked) bucketFor(f.key).notRechecked.push({ finding: f, machine, runDate });
    for (const f of m.diff.resolved) bucketFor(f.key).resolved.push({ finding: f, machine, runDate });
  }

  const pickBest = (items: { finding: DiffFinding; machine: string; runDate: string }[]): DiffFinding => {
    const ordered = [...items].sort(
      (a, b) => rank(a.finding) - rank(b.finding) || b.runDate.localeCompare(a.runDate) || a.machine.localeCompare(b.machine),
    );
    return ordered[0]!.finding;
  };
  const uniqMachines = (items: { machine: string }[]) => [...new Set(items.map((x) => x.machine))].sort();

  const mergedNew: DiffFinding[] = [];
  const mergedPersisting: DiffFinding[] = [];
  const mergedNotRechecked: DiffFinding[] = [];
  const mergedResolved: DiffFinding[] = [];

  for (const bucket of byKey.values()) {
    if (bucket.open.length > 0) {
      const base = pickBest(bucket.open);
      const machines = uniqMachines(bucket.open);
      const persistingOnes = bucket.open.filter((x) => !x.isNew && x.finding.since !== undefined);
      if (persistingOnes.length > 0) {
        const earliest = persistingOnes.map((x) => x.finding.since!).sort()[0]!;
        mergedPersisting.push({ ...base, since: earliest, machines });
      } else {
        const { since: _, ...cleanNew } = base;
        mergedNew.push({ ...cleanNew, machines });
      }
    } else if (bucket.notRechecked.length > 0) {
      const base = pickBest(bucket.notRechecked);
      mergedNotRechecked.push({ ...base, machines: uniqMachines(bucket.notRechecked) });
    } else if (bucket.resolved.length > 0) {
      const base = pickBest(bucket.resolved);
      const machines = uniqMachines(bucket.resolved);
      const ignoreReasons = [...new Set(bucket.resolved.map((x) => x.finding.ignoredReason).filter((r): r is string => r !== undefined))];
      const allIgnored = bucket.resolved.every((x) => x.finding.ignoredReason !== undefined);
      const { ignoredReason: _, ...rest } = base;
      mergedResolved.push({ ...rest, ...(allIgnored && ignoreReasons.length > 0 ? { ignoredReason: ignoreReasons.join("; ") } : {}), machines });
    }
  }

  const statusChanges: Diff["statusChanges"] = [];
  const configChangeSet = new Set<string>();
  const expiredMap = new Map<string, Ignore>();
  const errors: Diff["errors"] = [...fleetErrors];
  const ignoredByKey = new Map<string, IgnoredFinding>();

  for (const m of resolved) {
    if (!m.diff || !m.to) continue;
    const machine = m.entry.name;
    for (const sc of m.diff.statusChanges) statusChanges.push({ ...sc, label: sc.scope === "machine" ? sc.label : `${sc.label ?? sc.identity ?? sc.target ?? ""} [${machine}]`.trim() });
    for (const cc of m.diff.configChanges) configChangeSet.add(cc.kata);
    for (const exp of m.diff.expiredIgnores) expiredMap.set(JSON.stringify(exp), exp);
    for (const err of m.diff.errors) {
      errors.push({
        ...err,
        label: err.scope === "machine" ? err.label : `${err.label ?? err.identity ?? err.target ?? ""} [${machine}]`.trim(),
      });
    }
    for (const ign of ignoredOfRun(m.to, machine)) {
      const prev = ignoredByKey.get(ign.key);
      if (prev) {
        prev.machines = [...new Set([...(prev.machines ?? []), machine])].sort();
      } else {
        ignoredByKey.set(ign.key, ign);
      }
    }
  }

  const validDiffs = resolved.map((m) => m.diff).filter((d): d is Diff => d !== undefined);
  const newestTo = [...validDiffs].sort((a, b) => b.to.date.localeCompare(a.to.date))[0]?.to ?? {
    id: now.toISOString().replaceAll(":", "-").replace(".", "-"),
    date: now.toISOString(),
  };
  const froms = validDiffs.map((d) => d.from).filter((f): f is { id: string; date: string } => f !== null);
  const newestFrom = froms.sort((a, b) => b.date.localeCompare(a.date))[0] ?? null;

  const machines = resolved.map((m) => m.entry);
  const diff: Diff = {
    schema: 1,
    from: newestFrom,
    to: newestTo,
    incomplete: machines.some((m) => m.incomplete) || errors.length > 0,
    machines,
    new: sorted(mergedNew),
    resolved: sorted(mergedResolved),
    persisting: sorted(mergedPersisting),
    notRechecked: sorted(mergedNotRechecked),
    statusChanges,
    configChanges: [...configChangeSet].sort().map((kata) => ({ kata })),
    expiredIgnores: [...expiredMap.values()],
    errors,
  };

  return { diff, ignored: [...ignoredByKey.values()] };
}

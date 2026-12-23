import { existsSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";

export interface UsesEntry {
  file: string;
  scope: string;
  value: string;
  kind: "remote" | "local" | "docker" | "other";
  action?: string;
  repo?: string;
  ref?: string;
  isSha40: boolean;
}

export interface PinCheck {
  path: string;
  repo: string;
  action: string;
  sha: string;
  tag: string;
}

export interface WorkflowAudit {
  pins: PinCheck[];
  errors: { code: string; message: string }[];
  flags: { code: string; path: string }[];
}

export const isWorkflow = (path: string) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(path);
export const isActionFile = (path: string) => /(?:^|\/)action\.ya?ml$/.test(path);

const REMOTE_USES = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/[A-Za-z0-9_./-]+)?@([^\s#]+)$/;
const SHA40 = /^[0-9a-f]{40}$/i;
const STRICT_PIN_LINE = /^[ \t]*-?[ \t]*uses:[ \t]*["']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/[A-Za-z0-9_./-]+)?@([0-9a-f]{40})["']?[ \t]+#[ \t]*([A-Za-z0-9][A-Za-z0-9._/+=-]*)[ \t]*$/i;
const PIN_WITHOUT_TAG = /^[ \t]*-?[ \t]*uses:[ \t]*["']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)(\/[A-Za-z0-9_./-]+)?@([0-9a-f]{40})["']?[ \t]*$/i;
const NON_STANDARD_USES = /^[ \t]*-?[ \t]*(?:\{[^#]*\buses\b[ \t]*:|["']uses["'][ \t]*:)/;

const inside = (parent: string, child: string) => {
  const p = relative(parent, child);
  return p === "" || (!p.startsWith(`..${sep}`) && p !== ".." && !p.startsWith(sep));
};

function safeTag(tag: string): boolean {
  return !tag.includes("..") && !tag.includes("//") && !tag.startsWith("/") && !tag.endsWith("/");
}

function classifyUses(raw: unknown, file: string, scope: string): UsesEntry {
  if (typeof raw !== "string") {
    return { file, scope, value: String(raw), kind: "other", isSha40: false };
  }
  const value = raw.trim();
  if (value !== raw || /\s/.test(value)) {
    return { file, scope, value, kind: "other", isSha40: false };
  }
  if (value.startsWith("./") || value.startsWith("../")) {
    return { file, scope, value, kind: "local", isSha40: false };
  }
  if (value.startsWith("docker://")) {
    return { file, scope, value, kind: "docker", isSha40: false };
  }
  const match = REMOTE_USES.exec(value);
  if (match) {
    const repo = match[1]!;
    const action = repo + (match[2] ?? "");
    const ref = match[3]!;
    return { file, scope, value, kind: "remote", repo, action, ref, isSha40: SHA40.test(ref) };
  }
  return { file, scope, value, kind: "other", isSha40: false };
}

export function extractUses(content: string, file: string, workflowFile: boolean): { entries: UsesEntry[]; error?: string } {
  let doc: unknown;
  try {
    doc = Bun.YAML.parse(content);
  } catch (error) {
    return { entries: [], error: String(error) };
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return { entries: [] };
  const record = doc as Record<string, unknown>;
  const entries: UsesEntry[] = [];
  if (workflowFile) {
    const jobs = record.jobs;
    if (jobs && typeof jobs === "object" && !Array.isArray(jobs)) {
      for (const [jobName, job] of Object.entries(jobs as Record<string, unknown>)) {
        if (!job || typeof job !== "object" || Array.isArray(job)) continue;
        const jobObj = job as Record<string, unknown>;
        const scope = `job:${jobName}`;
        if ("uses" in jobObj) entries.push(classifyUses(jobObj.uses, file, scope));
        if (Array.isArray(jobObj.steps)) {
          for (const step of jobObj.steps) {
            if (step && typeof step === "object" && !Array.isArray(step) && "uses" in step) {
              entries.push(classifyUses((step as Record<string, unknown>).uses, file, scope));
            }
          }
        }
      }
    }
  } else {
    const runs = record.runs;
    if (runs && typeof runs === "object" && !Array.isArray(runs)) {
      const steps = (runs as Record<string, unknown>).steps;
      if (Array.isArray(steps)) {
        for (const step of steps) {
          if (step && typeof step === "object" && !Array.isArray(step) && "uses" in step) {
            entries.push(classifyUses((step as Record<string, unknown>).uses, file, "composite"));
          }
        }
      }
    }
  }
  return { entries };
}

function multisetCounts(items: string[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(item, (counts.get(item) ?? 0) + 1);
  return counts;
}

export function auditWorkflows(params: {
  baseTree: string;
  candidateTree: string;
  changedPaths: { status: string; path: string }[];
  resolvedTargetedKeys: string[];
  addedLinesByPath: Map<string, string[]>;
}): WorkflowAudit {
  const { baseTree, candidateTree, changedPaths, resolvedTargetedKeys, addedLinesByPath } = params;
  const errors: { code: string; message: string }[] = [];
  const flags: { code: string; path: string }[] = [];
  const pins: PinCheck[] = [];

  const queue: string[] = [];
  const queued = new Set<string>();
  const enqueue = (path: string) => {
    const normalized = path.replace(/^\.\//, "");
    if (!queued.has(normalized)) {
      queued.add(normalized);
      queue.push(normalized);
    }
  };

  for (const { path } of changedPaths) {
    if (isWorkflow(path) || isActionFile(path)) enqueue(path);
  }
  for (const key of resolvedTargetedKeys) {
    const parts = key.split("|");
    if (parts[1] === "K001" && parts[2] === "CI-PIN" && parts[3]) enqueue(parts[3]);
  }

  for (let i = 0; i < queue.length; i++) {
    const path = queue[i]!;
    const workflowFile = isWorkflow(path);
    const baseFile = join(baseTree, path);
    const candFile = join(candidateTree, path);

    const baseParsed = existsSync(baseFile)
      ? extractUses(readFileSync(baseFile, "utf8"), path, workflowFile)
      : { entries: [] as UsesEntry[] };

    if (!existsSync(candFile)) {
      for (const entry of baseParsed.entries) {
        if (entry.kind === "remote" && entry.action) {
          errors.push({ code: "workflow-action-removed", message: `${path} (${entry.scope}): ${entry.action} was removed` });
        }
      }
      continue;
    }

    const candContent = readFileSync(candFile, "utf8");
    const candParsed = extractUses(candContent, path, workflowFile);
    if (candParsed.error) {
      errors.push({ code: "workflow-yaml-invalid", message: `${path}: invalid YAML (${candParsed.error})` });
      continue;
    }

    // 1. Every remote action in base must remain in the same job/composite with the same owner/repo/path.
    const baseRemoteCounts = multisetCounts(
      baseParsed.entries.filter(e => e.kind === "remote" && e.action).map(e => `${e.scope}\0${e.action}`)
    );
    const candRemoteCounts = multisetCounts(
      candParsed.entries.filter(e => e.kind === "remote" && e.action).map(e => `${e.scope}\0${e.action}`)
    );
    for (const [scopeAction, baseCount] of baseRemoteCounts) {
      const candCount = candRemoteCounts.get(scopeAction) ?? 0;
      if (candCount < baseCount) {
        const [scope, action] = scopeAction.split("\0");
        errors.push({ code: "workflow-action-removed", message: `${path} (${scope}): ${action} was removed or replaced` });
      }
    }

    // 2. Inspect added lines for non-standard uses: syntax and extract strict pins.
    const addedLines = addedLinesByPath.get(path) ?? [];
    const strictPinsByKey = new Map<string, { repo: string; action: string; sha: string; tag: string }[]>();
    const taglessPins = new Set<string>();
    for (const line of addedLines) {
      if (NON_STANDARD_USES.test(line)) {
        errors.push({ code: "action-pin-format", message: `${path}: non-standard uses syntax is not allowed` });
      }
      const strict = STRICT_PIN_LINE.exec(line);
      if (strict) {
        const repo = strict[1]!;
        const action = repo + (strict[2] ?? "");
        const sha = strict[3]!.toLowerCase();
        const tag = strict[4]!;
        if (safeTag(tag)) {
          const key = `${action}@${sha}`;
          const list = strictPinsByKey.get(key) ?? [];
          list.push({ repo, action, sha, tag });
          strictPinsByKey.set(key, list);
        }
        continue;
      }
      const tagless = PIN_WITHOUT_TAG.exec(line);
      if (tagless) {
        const action = tagless[1]! + (tagless[2] ?? "");
        const sha = tagless[3]!.toLowerCase();
        taglessPins.add(`${action}@${sha}`);
      }
    }

    // 3. Identify added/modified uses entries (multiset difference cand - base per scope+value).
    const baseExact = multisetCounts(baseParsed.entries.map(e => `${e.scope}\0${e.value}`));
    const addedEntries: UsesEntry[] = [];
    for (const entry of candParsed.entries) {
      const k = `${entry.scope}\0${entry.value}`;
      const remaining = baseExact.get(k) ?? 0;
      if (remaining > 0) baseExact.set(k, remaining - 1);
      else addedEntries.push(entry);
    }

    for (const entry of addedEntries) {
      if (entry.kind === "local") {
        flags.push({ code: "local-action-added", path });
        const targetDir = resolve(candidateTree, entry.value);
        if (inside(candidateTree, targetDir)) {
          for (const candidateAction of ["action.yml", "action.yaml"]) {
            const full = join(targetDir, candidateAction);
            if (existsSync(full)) enqueue(relative(candidateTree, full));
          }
        }
        continue;
      }
      if (entry.kind !== "remote" || !entry.isSha40 || !entry.action || !entry.repo || !entry.ref) {
        errors.push({ code: "action-ref-unpinned", message: `${path}: ${entry.value} must be pinned to a 40-hex commit SHA` });
        continue;
      }
      const sha = entry.ref.toLowerCase();
      const key = `${entry.action}@${sha}`;
      if (/^0{40}$/.test(sha)) {
        errors.push({ code: "action-sha-invalid", message: `${entry.repo}: the null SHA is not a commit` });
        continue;
      }
      const matchedList = strictPinsByKey.get(key);
      if (matchedList && matchedList.length > 0) {
        const pin = matchedList.shift()!;
        pins.push({ path, repo: pin.repo, action: pin.action, sha: pin.sha, tag: pin.tag });
      } else if (taglessPins.has(key)) {
        errors.push({ code: "action-tag-missing", message: `${path}: ${key} requires a mandatory '# <tag>' comment` });
      } else {
        errors.push({ code: "action-pin-format", message: `${path}: ${key} must be written as 'uses: owner/action@<40-hex> # <tag>'` });
      }
    }
  }

  // 4. Every resolved targeted CI-PIN key must correspond to a verified newly pinned line for the same file and action.
  const resolvedCiPins = multisetCounts(
    resolvedTargetedKeys
      .map(k => k.split("|"))
      .filter(p => p[1] === "K001" && p[2] === "CI-PIN" && p[3] && p[4])
      .map(p => {
        const action = p[4]!.replace(/#\d+$/, "").split("@")[0]!;
        return `${p[3]}\0${action}`;
      })
  );
  const verifiedCiPins = multisetCounts(pins.map(p => `${p.path}\0${p.action}`));
  for (const [pathAction, resolvedCount] of resolvedCiPins) {
    const pinnedCount = verifiedCiPins.get(pathAction) ?? 0;
    if (pinnedCount < resolvedCount) {
      const [path, action] = pathAction.split("\0");
      errors.push({
        code: "ci-pin-unmatched",
        message: `${path}: CI-PIN key for ${action} disappeared without a matching pinned 'uses: ${action}@<40-hex> # <tag>' line`,
      });
    }
  }

  return { pins, errors, flags };
}

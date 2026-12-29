// The daily run, whole: what used to be a page of instructions a language model had to follow. Reads, checks and
// writes only its own state; proposes, never fixes, pushes, merges or comments. A step that fails is named in
// `missing` and the run goes on: a partial result is said to be partial, never passed off as complete.
import { closeSync, mkdirSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { envValue, loadConfig, resolveTool, type Lang } from "./config";
import { prCheck, type PrReceipt } from "./pr";
import { execute, privateMode, redact, reducedEnv, replaceFileSync, type Env } from "./process";
import { PROPOSAL_TITLE } from "./propose";
import { stateDir } from "./ship";
import { formatCount, MESSAGES } from "./text";

interface Finding { key: string; kata: string; identity: string | null; rule: string; message: string; severity?: string; path?: string; label?: string }
interface Report { from: object | null; to?: { id: string; date: string }; incomplete: boolean; new: Finding[]; resolved: Finding[]; persisting: Finding[]; notRechecked: Finding[]; errors: { kata: string; label?: string; error: string }[] }

export interface PullRequest { repo: string; number: number; title: string; url: string; head: string; local: PrReceipt["verdict"]; github: "green" | "red" | "pending" | "none" | "unreadable"; advice: "merge" | "failing" | "wait" | "check by hand" }
export interface Daily {
  date: string;
  /** Empty: everything was read. Otherwise the summary starts with RELEVÉ INCOMPLET. */
  missing: string[];
  /** No earlier run to compare with: a starting point, not a list of news. */
  baseline: boolean;
  open: Record<string, number>; new: number; resolved: number;
  /** New critical and high findings, all of them on a baseline. */
  urgent: { target: string; kata: string; rule: string; severity: string; path?: string; message: string; key: string }[];
  /** What niwa may fix without an agent: `teire prepare --keys <keys>`, then `teire fix`. */
  lots: { repo: string; kata: string; findings: number; keys: string }[];
  pullRequests: PullRequest[];
  /** Pull requests left for the next runs, a few being tested each day: known work, not a hole in the reading. */
  waiting: number;
  /** The same ones by name, the oldest first; `days` since the pull request was opened. */
  waitingList?: { repo: string; number: number; url: string; days?: number }[];
  /** Drafts opened by `teire propose` and not merged yet. */
  proposals?: { repo: string; number: number; url: string }[];
  report: string | null;
  /** Ready to post. */
  summary: string;
}

export interface Options { github: boolean; maxPrs: number; prBudgetMs: number }
const REPO = /^[A-Za-z0-9._-]{1,100}$/;
const DENIED = /HTTP 403|not accessible by/;
const PENDING = new Set(["queued", "in_progress", "waiting", "requested", "pending"]);
const GOOD = new Set(["success", "neutral", "skipped"]);

export function advise(local: PullRequest["local"], github: PullRequest["github"]): PullRequest["advice"] {
  // Green on GitHub, failing here: the sandbox has no network but the registries, and the machine may be busy. Neither verdict is hidden.
  if (local === "fail" && github === "green") return "check by hand";
  if (local === "fail" || github === "red") return "failing";
  if (github === "pending") return "wait";
  if (github === "unreadable") return "check by hand";
  // A pass here with no check at all on GitHub proves less than "ready" says: someone looks first.
  return github === "green" && (local === "pass" || local === "no-check") ? "merge" : "check by hand";
}

interface NiwaResult { kata: string; scope?: string; status: string; reason?: string; identity?: string | null; target?: string | null }
/** What a machine without the thing to check is expected to say. A missing tool or missing facts are not in there. */
const EXPECTED_SKIP = /^(?:disabled in the config|no repository|application container|image-based system)|nothing (?:to check|niwa knows how to read)|not applicable|no (?:cloud context|kubectl)/;

/** Kata (or one of their scopes) niwa checked nowhere, for a reason that is not the machine's nature: exit 0 all the same, so nothing else would tell. */
export function skippedWhole(results: NiwaResult[], github: boolean): [kata: string, reason: string][] {
  // By scope: with a machine part that ran, gitleaks missing on every repository would go unsaid.
  return [...Map.groupBy(results, r => `${r.kata} ${r.scope ?? ""}`).values()].flatMap((list): [string, string][] => {
    const { kata } = list[0]!;
    // Facts of repositories: only the machine that follows GitHub collects them.
    if (!github && (kata === "K013" || kata === "K019")) return [];
    if (!list.every(r => r.status === "skipped")) return [];
    const why = list.map(r => r.reason ?? "").find(r => !EXPECTED_SKIP.test(r));
    return why === undefined ? [] : [[kata, why]];
  });
}

/** One run at a time: a second one would save a run in the middle of the first. Only a dead/empty lock over 3 hours old is recovered. */
function isAlive(pid: number): boolean {
  try { process.kill(pid, 0); return true; } catch (error) { return (error as NodeJS.ErrnoException).code === "EPERM"; }
}
function isStaleLock(file: string): boolean {
  const st = statSync(file, { throwIfNoEntry: false });
  if (!st || Date.now() - st.mtimeMs <= 3 * 3600_000) return false;
  try {
    const first = readFileSync(file, "utf8").split(/\r?\n/)[0]?.trim() ?? "";
    const pid = /^\d+$/.test(first) ? Number(first) : NaN;
    return !Number.isInteger(pid) || pid <= 0 || !isAlive(pid);
  } catch { return false; }
}
function lock(dir: string): () => void {
  const file = join(dir, "lock"), recover = join(dir, "lock.recover");
  const token = `${process.pid}\n${randomBytes(12).toString("hex")}\n`;
  if (isStaleLock(file)) {
    let recFd: number | undefined;
    try {
      recFd = openSync(recover, "wx", privateMode(false));
      if (isStaleLock(file)) rmSync(file, { force: true });
    } catch { /* Another run is recovering or holding the lock. */ } finally {
      if (recFd !== undefined) { closeSync(recFd); rmSync(recover, { force: true }); }
    }
  }
  let fd: number;
  try { fd = openSync(file, "wx", privateMode(false)); } catch { throw new Error(`another daily run is in progress (${file})`); }
  try { writeFileSync(fd, token); } finally { closeSync(fd); }
  let released = false;
  const unlock = () => {
    if (released) return;
    released = true;
    try { if (readFileSync(file, "utf8") === token) rmSync(file, { force: true }); } catch { /* Already removed. */ }
  };
  return unlock;
}

export async function daily(o: Options, env: Env, checkPr: typeof prCheck = prCheck): Promise<Daily> {
  const { config } = loadConfig(env);
  const owner = config.owner, lang = config.lang, m = MESSAGES[lang];
  const niwa = resolveTool("niwa", config.niwa, env), ido = resolveTool("ido", config.ido, env);
  const dir = join(stateDir(env), "daily"), lots = join(dir, "lots"), receipts = join(dir, "receipts");
  for (const d of [dir, lots, receipts]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const unlock = lock(dir);
  const onSigint = () => { unlock(); process.exit(130); };
  const onSigterm = () => { unlock(); process.exit(143); };
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);
  try {
    const ghToken = envValue(env, "GH_TOKEN");
    const missing: string[] = [], secrets = [ghToken ?? ""].filter(Boolean);
    const say = (text: string) => redact(text, secrets).trim().replace(/\s+/g, " ").slice(-300);
    const save = (name: string, content: string) => {
      const file = join(dir, name), tmp = `${file}.new`;
      writeFileSync(tmp, content, { mode: privateMode(false) });
      try { replaceFileSync(tmp, file); } finally { rmSync(tmp, { force: true }); }
      return file;
    };
    // niwa and ido find their config and state like in a terminal; only what talks to GitHub gets the token.
    const extraRe = process.platform === "win32" ? /^(?:XDG_|NIWA_CONFIG$)/i : /^(?:XDG_|NIWA_CONFIG$|USERPROFILE$|SystemRoot$)/;
    const local: Env = { ...reducedEnv(env), ...Object.fromEntries(Object.entries(env).filter(([k]) => extraRe.test(k))) };
    const online: Env = ghToken ? { ...local, GH_TOKEN: ghToken } : local;

    // Every machine has editors; only one follows GitHub.
    const facts = await execute([ido, "collect", ...(o.github ? ["--github", owner, "--settings"] : []), "--editors"], dir, o.github ? online : local, 900_000);
    if (facts.code !== 0) missing.push(m.missing.ido(facts.code === null ? m.missing.noCode : String(facts.code), say(facts.stderr || facts.stdout) || m.missing.stopped));

    const check = await execute([niwa, "check", "--save", "--json"], dir, local, 900_000, 64_000_000);
    if (![0, 1, 3].includes(check.code ?? -1) || check.timedOut || check.truncated) throw new Error(`niwa check failed (exit ${check.code}): ${say(check.stderr)}`);
    // A crash also exits 1, like findings, and a failed save exits 3 after printing JSON: refuse unless this exact run was saved.
    if (!check.stdout.trimStart().startsWith("[")) throw new Error(`niwa check gave no result: ${say(check.stderr)}`);
    const saved = /^niwa: run saved: .*[/\\](\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z(?:-\d{1,6})?)\.json\s*$/m.exec(check.stderr)?.[1];
    if (!saved) throw new Error(`niwa check did not save the run: ${say(check.stderr)}`);
    const json = await execute([niwa, "report", "--format", "json"], dir, local, 120_000, 64_000_000);
    if (![0, 1, 3].includes(json.code ?? -1) || json.truncated || !json.stdout) throw new Error(`niwa report failed (exit ${json.code}): ${say(json.stderr)}`);
    const report = JSON.parse(json.stdout) as Report;
    if (report.to?.id !== saved) throw new Error(`niwa report returned a different run (${report.to?.id ?? "unknown"}) than saved (${saved})`);
    for (const e of report.errors) missing.push(`${e.kata}${e.label ? ` (${e.label})` : ""}: ${say(e.error)}`);
    if (report.incomplete && !report.errors.length) missing.push(m.missing.incomplete);
    const rows = JSON.parse(check.stdout) as NiwaResult[];
    missing.push(...skippedWhole(rows, o.github).map(([kata, reason]) => m.missing.skipped(kata, say(reason))));
    if (report.notRechecked.length) missing.push(m.missing.notRechecked(report.notRechecked.length));
    const html = await execute([niwa, "report", "--format", "html"], dir, local, 120_000, 64_000_000);
    const page = [0, 1, 3].includes(html.code ?? -1) && !html.truncated && html.stdout.startsWith("<!DOCTYPE html>") ? save("report.html", html.stdout) : null;
    if (!page) missing.push(m.missing.htmlReport(html.truncated ? m.missing.truncated : say(html.stderr) || m.missing.code(html.code === null ? m.missing.noCode : String(html.code))));

    const all = [...report.new, ...report.persisting];
    const open: Record<string, number> = {};
    for (const f of all) open[f.severity ?? "none"] = (open[f.severity ?? "none"] ?? 0) + 1;
    const urgent = report.new.filter(f => f.severity === "critical" || f.severity === "high")
      // A machine kata may speak of a repository (K013): the path then says which one.
      .map(f => ({ target: /^(?:[\w-]+\.)+[a-z]+\//.test(f.path ?? "") ? f.path! : f.label ?? f.identity ?? "?", kata: f.kata, rule: f.rule, severity: f.severity!, ...(f.path ? { path: f.path } : {}), message: f.message, key: f.key }));

    // Rewritten whole: a lot fixed since must not linger.
    rmSync(lots, { recursive: true, force: true }); mkdirSync(lots, { mode: 0o700 });
    const list = await execute([niwa, "list"], dir, local, 60_000);
    if (list.code !== 0 || list.truncated) missing.push(m.missing.niwaList(list.truncated ? m.missing.truncated : say(list.stderr) || m.missing.code(list.code === null ? m.missing.noCode : String(list.code))));
    const fixable = list.code === 0 && !list.truncated ? list.stdout.split(/\r?\n/).filter(l => l.includes("(niwa apply:")).map(l => l.slice(0, 4)) : [];
    const ownerPrefix = `github.com/${owner.toLowerCase()}/`;
    const groups = Map.groupBy(all.filter(f => {
      if (!fixable.includes(f.kata) || !f.identity) return false;
      const parts = f.identity.toLowerCase().split("/");
      return parts.length === 3 && f.identity.toLowerCase().startsWith(ownerPrefix);
    }), f => `${f.identity!.split("/")[2]}\0${f.kata}`);
    const ready: Daily["lots"] = [];
    for (const [id, list] of groups) {
      const [repo, kata] = id.split("\0") as [string, string];
      if (!REPO.test(repo)) continue;
      // `niwa list` speaks of the kata as a whole. Only the preview, which writes nothing, tells how many of these findings it really fixes.
      const target = rows.find(r => r.kata === kata && r.identity === list[0]!.identity)?.target;
      const preview = target ? await execute([niwa, "apply", kata, "--repo", target], dir, local, 120_000, 16_000_000) : null;
      const count = /, (\d+) niwa can fix, \d+ by hand/.exec(preview?.stdout.split("\n", 1)[0] ?? "")?.[1];
      if (count === undefined) { missing.push(m.missing.applyPreview(`${repo} ${kata}`, say(preview?.stderr ?? "") || m.missing.stopped)); continue; }
      if (count === "0") continue;
      const keys = join(lots, `${repo}-${kata}.txt`);
      writeFileSync(keys, list.map(f => f.key).join("\n") + "\n", { mode: 0o600 });
      ready.push({ repo, kata, findings: Number(count), keys });
    }
    ready.sort((a, b) => b.findings - a.findings);

    const { pullRequests, waiting, waitingList, proposals } = o.github ? await dependabot(o, { owner, lang, dir, receipts, env, online, missing, say, save }, checkPr) : { pullRequests: [], waiting: 0, waitingList: [], proposals: [] };
    const result: Omit<Daily, "summary"> = { date: new Date().toISOString(), missing, baseline: report.from === null, open, new: report.new.length, resolved: report.resolved.length, urgent, lots: ready, pullRequests, waiting, waitingList, proposals, report: page };
    const done = { ...result, summary: summarize(result, lang) };
    save("last.json", JSON.stringify(done, null, 2) + "\n");
    return done;
  } finally {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    unlock();
  }
}

interface Run { owner: string; lang: Lang; dir: string; receipts: string; env: Env; online: Env; missing: string[]; say: (t: string) => string; save: (name: string, content: string) => string }

/** Open Dependabot pull requests, each head tested once in the sandbox, those never tried first, then the least recently tried. */
async function dependabot(o: Options, run: Run, checkPr: typeof prCheck): Promise<Required<Pick<Daily, "pullRequests" | "waiting" | "waitingList" | "proposals">>> {
  const m = MESSAGES[run.lang].missing, owner = run.owner;
  const gh = async (...args: string[]): Promise<unknown> => {
    const r = await execute(["gh", ...args], run.dir, run.online, 60_000, 16_000_000);
    if (r.code !== 0 || r.truncated) throw new Error(run.say(r.stderr) || `gh exit ${r.code}`);
    return JSON.parse(r.stdout);
  };
  /** What GitHub says of a commit. A token without the right to read it says nothing, which is not "no check". */
  const checksOf = async (repo: string, sha: string, mergeable: string | undefined): Promise<PullRequest["github"]> => {
    try {
      const runs: { status: string; conclusion: string | null }[] = [];
      let totalRuns = 0;
      // Fine-grained tokens have no permission for check runs. GitHub Actions and commit statuses are read instead, and
      // GitHub's own summary of the pull request speaks for the checks of other apps, which neither would show.
      let source = `commits/${sha}/check-runs?`;
      for (let page = 1; page <= 10; page++) {
        let res: { total_count?: number; check_runs?: typeof runs; workflow_runs?: typeof runs };
        try {
          res = await gh("api", `repos/${owner}/${repo}/${source}per_page=100&page=${page}`) as typeof res;
        } catch (error) {
          if (page > 1 || !source.startsWith("commits/") || !DENIED.test(String(error)) || mergeable !== "clean" && mergeable !== "unstable") throw error;
          source = `actions/runs?head_sha=${sha}&`;
          page--;
          continue;
        }
        const batch = res.check_runs ?? res.workflow_runs;
        if (!Array.isArray(batch)) throw new Error("unexpected check-runs response");
        runs.push(...batch);
        totalRuns = typeof res.total_count === "number" ? res.total_count : runs.length;
        if (runs.length >= totalRuns || batch.length < 100) break;
      }
      if (runs.length < totalRuns) throw new Error(`check-runs truncated (${runs.length}/${totalRuns})`);
      const status = await gh("api", `repos/${owner}/${repo}/commits/${sha}/status?per_page=100`) as { state?: string; total_count?: number };
      const statusCount = typeof status.total_count === "number" ? status.total_count : 0;
      const redRun = runs.some(c => !PENDING.has(c.status) && !GOOD.has(c.conclusion ?? ""));
      const pendingRun = runs.some(c => PENDING.has(c.status));
      const realGreenRun = runs.some(c => !PENDING.has(c.status) && c.conclusion === "success");
      const redStatus = status.state === "failure" || status.state === "error";
      const pendingStatus = statusCount > 0 && status.state === "pending";
      const realGreenStatus = statusCount > 0 && status.state === "success";
      // Something is not green for GitHub, and nothing read here says what.
      if (source.startsWith("actions/") && mergeable === "unstable" && !redRun && !redStatus && !pendingRun && !pendingStatus) return "unreadable";
      // Only a check that actually ran and passed counts as green; skipped-only workflows never do.
      return redRun || redStatus ? "red" : pendingRun || pendingStatus ? "pending" : realGreenRun || realGreenStatus ? "green" : "none";
    } catch (error) {
      if (DENIED.test(String(error))) return "unreadable";
      throw error;
    }
  };
  const LIMIT = 200;
  const proposals: { repo: string; number: number; url: string }[] = [];
  try {
    const mine = await gh("search", "prs", "--owner", owner, "--state", "open", "--author", owner, "--draft", "--archived=false", "--limit", String(LIMIT), "--json", "number,title,repository") as { number: number; title: string; repository: { name: string } }[];
    for (const { number, title, repository } of mine) {
      if (!PROPOSAL_TITLE.test(title) || !REPO.test(repository?.name ?? "") || !Number.isSafeInteger(number)) continue;
      proposals.push({ repo: repository.name, number, url: `https://github.com/${owner}/${repository.name}/pull/${number}` });
    }
    if (mine.length === LIMIT) run.missing.push(m.proposalLimit(LIMIT));
  } catch (error) { run.missing.push(m.dependabot(run.say(String(error)))); }
  let found: { number: number; title: string; url: string; repository: { name: string }; createdAt?: string }[];
  try {
    found = await gh("search", "prs", "--owner", owner, "--state", "open", "--author", "app/dependabot", "--archived=false", "--limit", String(LIMIT), "--json", "number,title,url,repository,createdAt") as typeof found;
  } catch (error) {
    const why = m.dependabot(run.say(String(error)));
    if (!run.missing.includes(why)) run.missing.push(why);
    return { pullRequests: [], waiting: 0, waitingList: [], proposals };
  }
  if (found.length === LIMIT) run.missing.push(m.dependabotLimit(LIMIT));
  // 2: a pull request whose checks proved nothing is no longer a "pass".
  const CACHE_VERSION = 2, CACHE_TTL_MS = 7 * 86_400_000, VALID_VERDICTS = new Set<PrReceipt["verdict"]>(["pass", "fail", "no-check"]);
  type CachedPr = { head: string; verdict: PrReceipt["verdict"]; version: number; at: string };
  let seen: Record<string, CachedPr> = {};
  try {
    const raw = JSON.parse(readFileSync(join(run.dir, "prs.json"), "utf8"));
    if (raw && typeof raw === "object" && !Array.isArray(raw)) seen = raw;
  } catch { /* First run, or an unreadable cache: test them again. */ }
  const fresh = (e: CachedPr | undefined): e is CachedPr => {
    const age = e && typeof e.at === "string" ? Date.now() - Date.parse(e.at) : NaN;
    return !!e && e.version === CACHE_VERSION && VALID_VERDICTS.has(e.verdict) && age >= 0 && age < CACHE_TTL_MS;
  };
  const kept: Record<string, CachedPr> = {}, out: PullRequest[] = [], waiting: typeof found = [], stop = Date.now() + o.prBudgetMs;
  const idOf = (pr: typeof found[number]) => `${pr.repository.name}#${pr.number}`;
  const created = (pr: typeof found[number]) => Date.parse(pr.createdAt ?? "") || 0;
  const valid = found.filter(pr => {
    const repo = pr.repository?.name;
    if (typeof repo === "string" && REPO.test(repo) && Number.isSafeInteger(pr.number) && pr.number > 0) return true;
    run.missing.push(m.invalidPr(run.say(`${repo ?? "?"}#${pr.number}`)));
    return false;
  });
  // Remembered for as long as the pull request is open, even expired: forgotten, it would pass for never tried.
  for (const id of valid.map(idOf)) if (seen[id]) kept[id] = seen[id];
  const tried = (pr: typeof found[number]) => {
    const at = Date.parse(seen[idOf(pr)]?.at ?? "");
    return at <= Date.now() ? at : 0;
  };
  const queue = valid.sort((a, b) => tried(a) - tried(b) || created(a) - created(b));
  // Cached verdicts cost no test: read first, so that the time budget does not drop them.
  const cached = new Set(queue.filter(pr => fresh(seen[idOf(pr)])));
  const list = [...cached, ...queue.filter(pr => !cached.has(pr))];
  let tested = 0;
  for (let i = 0; i < list.length; i++) {
    if (Date.now() > stop) { waiting.push(...list.slice(i)); break; }
    const pr = list[i]!;
    const repo = pr.repository.name, id = idOf(pr);
    try {
      const detail = await gh("api", `repos/${owner}/${repo}/pulls/${pr.number}`) as {
        state?: string; draft?: boolean; user?: { login?: string; type?: string }; head?: { sha?: string }; commits?: number; mergeable_state?: string;
      };
      if (detail.state !== "open" || detail.draft === true) continue;
      if (detail.user?.login !== "dependabot[bot]" || detail.user?.type !== "Bot") {
        run.missing.push(m.nonDependabotAuthor(id, run.say(detail.user?.login ?? m.unknownAuthor)));
        continue;
      }
      const sha = detail.head?.sha ?? "";
      if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error("unexpected head");
      const commits: { author?: { login?: string } | null; committer?: { login?: string } | null }[] = [];
      for (let page = 1; page <= 10; page++) {
        const batch = await gh("api", `repos/${owner}/${repo}/pulls/${pr.number}/commits?per_page=100&page=${page}`) as typeof commits;
        if (!Array.isArray(batch)) throw new Error("unexpected commits response");
        commits.push(...batch);
        if (batch.length < 100) break;
      }
      if (!commits.length || (typeof detail.commits === "number" && commits.length < detail.commits)) {
        run.missing.push(m.incompleteCommits(id));
        continue;
      }
      const foreign = commits.some(c => c.author?.login !== "dependabot[bot]" || (c.committer?.login !== "dependabot[bot]" && c.committer?.login !== "web-flow"));
      if (foreign) {
        // Known, not missing: someone else's code is neither run here nor called ready.
        out.push({ repo, number: pr.number, title: run.say(pr.title), url: `https://github.com/${owner}/${repo}/pull/${pr.number}`, head: sha, local: "no-check", github: "none", advice: "check by hand" });
        continue;
      }
      const github = await checksOf(repo, sha, detail.mergeable_state);
      const prev = seen[id];
      const cacheValid = fresh(prev) && prev.head === sha;
      let verdict: PrReceipt["verdict"] | undefined = cacheValid ? prev.verdict : undefined;
      const at = cacheValid ? prev.at : new Date().toISOString();
      if (!verdict) {
        // The head moved since the cached verdict: it waits for its turn like the others.
        if (cached.delete(pr)) {
          let next = i + 1;
          while (next < list.length && (cached.has(list[next]!) || queue.indexOf(list[next]!) < queue.indexOf(pr))) next++;
          list.splice(next, 0, pr);
          continue;
        }
        if (tested >= o.maxPrs || Date.now() > stop) { waiting.push(pr); continue; }
        tested++;
        // Written before the test: one that fails, or takes the run down with it, goes to the back of the queue too.
        kept[id] = { head: sha, verdict: "blocked", version: CACHE_VERSION, at };
        run.save("prs.json", JSON.stringify(kept, null, 2) + "\n");
        const receipt = await checkPr({ repo, pr: pr.number, commands: [], out: join(run.receipts, `${repo}-${pr.number}.json`), timeoutMs: 600_000 }, run.env);
        verdict = receipt.verdict;
        // The head may have moved between the two calls: what was tested is what counts, and only that.
        if (receipt.head !== sha) { waiting.push(pr); continue; }
      }
      // A blocked sandbox says nothing about the PR: "blocked" is never reused, only its date orders the queue.
      kept[id] = { head: sha, verdict, version: CACHE_VERSION, at };
      out.push({ repo, number: pr.number, title: run.say(pr.title), url: `https://github.com/${owner}/${repo}/pull/${pr.number}`, head: sha, local: verdict, github, advice: advise(verdict, github) });
    } catch (error) { run.missing.push(m.prError(id, run.say(String(error)))); }
  }
  run.save("prs.json", JSON.stringify(kept, null, 2) + "\n");
  const waitingList = waiting.sort((a, b) => created(a) - created(b)).map(pr => ({
    repo: pr.repository.name, number: pr.number, url: `https://github.com/${owner}/${pr.repository.name}/pull/${pr.number}`,
    ...(created(pr) ? { days: Math.max(0, Math.floor((Date.now() - created(pr)) / 86_400_000)) } : {}),
  }));
  return { pullRequests: out, waiting: waiting.length, waitingList, proposals };
}

/** Short text for the reader. Messages quote audited files: data for the reader, in code spans, never formatting. */
export function summarize(d: Omit<Daily, "summary">, lang: Lang = "en"): string {
  const m = MESSAGES[lang], t = m.daily, c = m.count;
  const code = (s: string, max = 300) => `\`${s
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069\u061c]/g, "")
    .replaceAll("`", "'")
    .replace(/\s+/g, " ")
    .slice(0, max)}\``;
  const sep = lang === "fr" ? " : " : ": ";
  const levels = Object.entries(m.severity).filter(([k]) => d.open[k]).map(([k, [one, many]]) => `${d.open[k]} ${d.open[k]! > 1 ? many : one}`).join(", ") || m.none;
  const out: string[] = [];
  if (d.missing.length) out.push(t.incompleteHeader(d.missing.slice(0, 5).map(x => code(x, 300)).join(" ; "), d.missing.length > 5 ? c.otherMissing(d.missing.length - 5) : ""), "");
  out.push(d.baseline ? t.baseline(levels) : d.new || d.resolved ? t.changes(formatCount(d.new, c.newFinding), formatCount(d.resolved, c.resolvedFinding), levels) : t.nothingNew(levels));
  if (d.urgent.length) {
    out.push("", d.baseline ? t.urgentBaseline : t.urgentNew);
    // One flaw in twelve repositories is one thing to do: said once, the widest first within a severity.
    const rank = (f: Daily["urgent"][number]) => (f.severity === "critical" ? 0 : 1);
    const groups = [...Map.groupBy(d.urgent, f => JSON.stringify([f.kata, f.rule, f.severity, f.message])).values()].sort((a, b) => rank(a[0]!) - rank(b[0]!) || b.length - a.length);
    for (const g of groups.slice(0, 5)) out.push(`- **${m.severity[g[0]!.severity]?.[0] ?? m.severity.none![0]}** · ${code(g[0]!.target, 200)}${g.length > 1 ? t.otherPlaces(g.length - 1) : ""}${sep}${code(g[0]!.message, 300)}`);
    if (groups.length > 5) out.push(c.otherTopics(groups.length - 5));
  }
  const pr = (a: PullRequest["advice"]) => d.pullRequests.filter(p => p.advice === a);
  const prList = (items: { repo: string; number: number; url: string; days?: number }[], max = 10) => `${items.slice(0, max).map(p => `[${p.repo}#${p.number}](${p.url})${p.days === undefined ? "" : ` (${c.age(p.days)})`}`).join(", ")}${items.length > max ? c.otherPrs(items.length - max) : ""}`;
  if (d.proposals?.length) out.push("", t.proposals(prList(d.proposals, 20)));
  if (pr("merge").length) out.push("", t.readyToMerge(prList(pr("merge"))));
  const blind = d.pullRequests.filter(p => p.github === "unreadable" && p.local === "pass");
  if (blind.length) out.push("", t.unreadableChecks(prList(blind)));
  const unchecked = d.pullRequests.filter(p => p.github === "none" && p.local === "pass");
  if (unchecked.length) out.push("", t.noChecks(prList(unchecked)));
  const split = d.pullRequests.filter(p => p.local === "fail" && p.github === "green");
  if (split.length) out.push("", t.greenOnGithubFailingHere(prList(split)));
  if (pr("failing").length) out.push("", t.failingPrs(prList(pr("failing"))));
  if (d.waiting) out.push("", t.waitingPrs(d.waiting, prList(d.waitingList ?? [])));
  if (d.lots.length) out.push("", t.fixableWithoutAgent(d.lots.slice(0, 5).map(l => `${l.repo} (${formatCount(l.findings, c.finding)} ${l.kata})`).join(", ")));
  if (d.report) out.push("", t.fullReport(code(d.report, 300)));
  return out.join("\n");
}

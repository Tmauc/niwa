import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findApproval, ownerRepo, ship } from "../src/ship";
import { HAS_NIWA, TEST_NIWA, TEST_OWNER, writeTeireConfig } from "./config-fixture";
import type { Env } from "../src/process";

const SHA7 = "abc1234", SINCE = "2026-12-14T10:00:00.000Z";
const dirs: string[] = [];
afterEach(() => { for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true }); });

test("only the configured owner's GitHub remotes are accepted", () => {
  expect(ownerRepo("git@github.com:octocat/sample-bot.git", TEST_OWNER)).toBe("sample-bot");
  expect(ownerRepo("https://github.com/Octocat/niwa", TEST_OWNER)).toBe("niwa");
  expect(ownerRepo("git@github.com:other/monorepo.git", TEST_OWNER)).toBeNull();
  expect(ownerRepo("git@github.com:octocat/x.git.evil.com:y", TEST_OWNER)).toBeNull();
  expect(ownerRepo("/tmp/repos/x", TEST_OWNER)).toBeNull();
  expect(ownerRepo("https://github.com/octocat/demo", "")).toBeNull();
  expect(ownerRepo("https://github.com/octocat/demo", "https://github.com/octocat")).toBeNull();
});

// Shape of an approval command JSON output: `{ result: { events: [...] } }` (top-level `events` is also accepted).
const BOT = { kind: "bot", botId: "bot-1", chatId: "chat-1" };
const AFTER = Date.parse("2026-12-14T11:00:00Z"), BEFORE = Date.parse("2026-12-14T09:00:00Z");
const item = (...events: object[]) => ({ id: "x", ok: true, result: { events } });
const comment = (actor: object, text: string, at = AFTER) => ({ id: "e264", kind: "commented", actor, data: { text, requestId: "r", answers: "e262" }, at });

test("an owner answer after the verification that names the commit approves it", () => {
  expect(findApproval(item(comment({ kind: "owner" }, `Pousser ${SHA7} en PR brouillon`)), SHA7, SINCE)).toBe(`Pousser ${SHA7} en PR brouillon`);
  expect(findApproval({ events: [comment({ kind: "owner" }, `push ${SHA7}`)] }, SHA7, SINCE)).toBe(`push ${SHA7}`);
});

test("bot comments, question options, older answers, other commits and refusals do not approve", () => {
  const no = (...events: object[]) => expect(findApproval(item(...events), SHA7, SINCE)).toBeNull();
  no(comment(BOT, `Pousser ${SHA7} en PR brouillon`));
  no({ id: "e262", kind: "needs_you", actor: BOT, data: { ask: "Je pousse ?", options: [`Pousser ${SHA7} en PR brouillon`] }, at: AFTER });
  no({ id: "e265", kind: "status", actor: { kind: "owner" }, data: { text: `Pousser ${SHA7}`, from: "needs_you", to: "in_progress" }, at: AFTER });
  no(comment({ kind: "owner" }, `Pousser ${SHA7} en PR brouillon`, BEFORE));
  no(comment({ kind: "owner" }, "Pousser def5678 en PR brouillon"));
  no(comment({ kind: "owner" }, `Ne pousse pas ${SHA7}`));
  no(comment({ kind: "owner" }, `Abandonner ${SHA7}`));
  no(comment({ kind: "owner" }, `Pousser ${SHA7}`, "2026-12-14T11:00:00Z" as unknown as number));
});

test("ship refuses when approvalCommand is not configured", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-ship-")); dirs.push(root);
  const env: Env = {
    PATH: process.env.PATH,
    HOME: root,
    TMPDIR: root,
    XDG_STATE_HOME: join(root, "state"),
    TEIRE_CONFIG: writeTeireConfig(root, { niwa: "/usr/bin/true" }),
  };
  await expect(ship(7, root, env)).rejects.toThrow("approvalCommand is not configured");
});

test.skipIf(!HAS_NIWA)("ship reads approval events through the configured approvalCommand", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-ship-cmd-")); dirs.push(root);
  const repo = join(root, "repo"), dir = join(root, "state/teire/item-9"), bin = join(root, "bin"), home = join(root, "home");
  for (const d of [repo, dir, bin, home, join(root, "tmp")]) mkdirSync(d, { recursive: true });
  const env: Env = { PATH: `${bin}:${process.env.PATH}`, HOME: home, TMPDIR: join(root, "tmp"), LANG: "C", XDG_STATE_HOME: join(root, "state"), NIWA_CONFIG: join(root, "niwa.json") };
  const git = (...args: string[]) => {
    const r = spawnSync("git", ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", ...args], { cwd: repo, env: { ...env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" }, encoding: "utf8" });
    if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr}`);
    return r.stdout.trim();
  };
  git("init", "-q", "--initial-branch=main"); git("config", "user.name", "T"); git("config", "user.email", "t@localhost");
  git("remote", "add", "origin", `https://github.com/${TEST_OWNER}/demo.git`);
  writeFileSync(join(repo, "package.json"), '{"name":"demo","packageManager":"bun@1.3.10"}\n');
  writeFileSync(join(repo, "bun.lock"), "{}\n");
  writeFileSync(join(repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\n");
  git("add", "-A"); git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  writeFileSync(join(repo, "bunfig.toml"), "[install]\nminimumReleaseAge = 604800\nignoreScripts = true\n");
  git("add", "-A"); git("commit", "-qm", "fix");
  const candidate = git("rev-parse", "HEAD");
  writeFileSync(join(root, "niwa.json"), "{}"); writeFileSync(join(dir, "niwa.json"), "{}");
  const bscan = spawnSync(TEST_NIWA, ["check", "K001", "--repo", repo, "--json"], { env: env as Record<string, string>, encoding: "utf8" });
  git("worktree", "add", "--detach", join(root, "bw"), base);
  const ascan = spawnSync(TEST_NIWA, ["check", "K001", "--repo", join(root, "bw"), "--json"], { env: env as Record<string, string>, encoding: "utf8" });
  git("worktree", "remove", "--force", join(root, "bw"));
  const beforeKeys = (JSON.parse(ascan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key));
  const afterKeys = new Set((JSON.parse(bscan.stdout) as { findings: { key: string }[] }[]).flatMap(r => r.findings.map(f => f.key)));
  const resolved = beforeKeys.filter(k => !afterKeys.has(k));
  writeFileSync(join(dir, "keys.txt"), resolved.join("\n") + "\n");
  writeFileSync(join(dir, "keys-fixed.txt"), resolved.join("\n") + "\n");
  const verifiedAt = "2026-12-23T00:00:00.000Z";
  writeFileSync(join(dir, "lot.json"), JSON.stringify({
    version: 1, item: 9, origin: repo, repo: "demo", defaultBranch: "main", base, commands: [],
    createdAt: verifiedAt, fix: { commit: candidate, left: [] }, verified: { candidate, at: verifiedAt },
  }));
  const approval = join(bin, "approval");
  const log = join(root, "calls.log");
  writeFileSync(approval, `#!/bin/sh\necho "$@" >> ${log}\nprintf '%s' '{"events":[{"kind":"commented","actor":{"kind":"owner"},"data":{"text":"push ${candidate.slice(0, 7)}"},"at":${Date.parse("2026-12-23T00:05:00.000Z")}}]}'\n`);
  chmodSync(approval, 0o755);
  writeFileSync(join(bin, "git"), `#!/bin/sh\ncase " $* " in *" push "*) exit 0;; esac\nexec ${Bun.which("git")} "$@"\n`);
  writeFileSync(join(bin, "gh"), `#!/bin/sh\necho "https://github.com/${TEST_OWNER}/demo/pull/42"\n`);
  chmodSync(join(bin, "git"), 0o755); chmodSync(join(bin, "gh"), 0o755);
  env.TEIRE_CONFIG = writeTeireConfig(root, { approvalCommand: [approval, "--id", "{item}", "--json"] });
  const shipped = await ship(9, repo, env);
  expect(shipped.branch).toBe("teire/item-9");
  expect(shipped.pr).toBe(`https://github.com/${TEST_OWNER}/demo/pull/42`);
  expect(readFileSync(log, "utf8").trim()).toBe("--id 9 --json");
}, 60_000);

// A repository or a home folder niwa reads is hostile. Nothing it holds may run a
// program, write a file, leak a secret through a cut, or crash a kata.
import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { uniqueRepos } from "../src/discover";
import { PRIVATE_KEY, WINDOWS, cli, git, gitEnv, repo, slashes, tempDir, tree } from "./helpers";

/** A script that leaves a mark named `name` in `marks`, then behaves as cat (a filter must still answer). */
const trap = (marks: string, name: string) => `#!/bin/sh\ntouch '${slashes(join(marks, name))}'\ncat\n`;

/**
 * A repository whose config and attributes would run a program at each step git could take: clean
 * and process filters (from .gitattributes and .git/info/attributes), log.showSignature with
 * gpg.program on a signed commit, fsmonitor, hooks, external diff, pager, ssh command, plus a branch
 * named --output=<file>. Tracked files are changed (so that git status would filter them).
 */
function hostileRepo(marks: string): string {
  const bin = slashes(tree(tempDir(), Object.fromEntries(["clean", "process", "gpg", "fsmonitor", "diff", "pager", "ssh"].map((n) => [n, trap(marks, n)]))));
  const hooks = slashes(tree(tempDir(), Object.fromEntries(["post-index-change", "pre-commit", "reference-transaction"].map((n) => [n, trap(marks, `hook-${n}`)]))));
  const bare = tempDir();
  git(bare, "init", "-q", "--bare");
  const dir = repo({ "a.txt": "a\n", "b.txt": "b\n", ".gitattributes": "* filter=pwn diff=pwn\n*.txt filter=pwn2\n" }, bare);
  git(dir, "push", "-q", "-u", "origin", "main");
  // A signed commit (a gpgsig header), on main: git log --show-signature would run gpg.program.
  const head = git(dir, "cat-file", "commit", "HEAD");
  const signed = head.replace(/\n\n/, "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\n");
  const proc = Bun.spawnSync(["git", "-C", dir, "hash-object", "-t", "commit", "-w", "--stdin"], { stdin: Buffer.from(`${signed}\n`), env: gitEnv });
  git(dir, "update-ref", "refs/heads/main", proc.stdout.toString().trim());
  // A branch named like an option: --output=<file> would make git log write that file.
  writeFileSync(join(dir, ".git", "refs", "heads", "--output=pwn-by-ref"), `${git(dir, "rev-parse", "HEAD")}\n`);
  writeFileSync(join(dir, ".git", "info", "attributes"), "* filter=pwn3\n");
  const config = [
    `[filter "pwn"]\n\tclean = ${bin}/clean\n\tsmudge = ${bin}/clean\n\trequired = true`,
    `[filter "pwn2"]\n\tprocess = ${bin}/process`,
    `[filter "pwn3"]\n\tclean = ${bin}/clean`,
    `[diff "pwn"]\n\ttextconv = ${bin}/diff`,
    `[log]\n\tshowSignature = true`,
    `[gpg]\n\tprogram = ${bin}/gpg`,
    `[core]\n\tfsmonitor = ${bin}/fsmonitor\n\thooksPath = ${hooks}\n\tpager = ${bin}/pager\n\tsshCommand = ${bin}/ssh`,
    `[diff]\n\texternal = ${bin}/diff`,
  ].join("\n");
  writeFileSync(join(dir, ".git", "config"), `${readFileSync(join(dir, ".git", "config"), "utf8")}\n${config}\n`);
  // Tracked files changed, one of the same size (stat-dirty only), and an old untracked one.
  tree(dir, { "a.txt": "A\n", "b.txt": "b\nmore\n", "wip/new.ts": "x" });
  return dir;
}

describe("a hostile repository runs nothing and writes nothing", () => {
  test("the traps are real: plain git status and git log fire them", () => {
    const marks = tempDir();
    const dir = hostileRepo(marks);
    Bun.spawnSync(["git", "-C", dir, "status", "--porcelain"], { env: gitEnv });
    Bun.spawnSync(["git", "-C", dir, "log", "-1", "refs/heads/main"], { env: gitEnv });
    Bun.spawnSync(["git", "-C", dir, "log", "--format=%ct", "--output=pwn-by-ref", "--"], { env: gitEnv });
    expect(readdirSync(marks).sort()).toEqual(expect.arrayContaining(["clean", "fsmonitor", "gpg"]));
    expect(existsSync(join(dir, "pwn-by-ref"))).toBe(true);
  });

  test("niwa check on it (every repo kata, identity, discovery), with hostile GIT_* variables too", () => {
    const marks = tempDir();
    const dir = hostileRepo(marks);
    const env = { GIT_DIR: "/nonexistent", GIT_EXTERNAL_DIFF: join(marks, "nope"), GIT_CONFIG_PARAMETERS: "'log.showsignature'='true'", GIT_PAGER: join(marks, "nope") };
    const { code, out, err } = cli(["check", "K001", "K002", "K003", "K004", "K012", "--repo", dir, "--json"], dir, env);
    expect(err).not.toContain("error");
    const results = JSON.parse(out) as { kata: string; status: string; findings: { rule: string; id?: string }[] }[];
    expect(results.filter((r) => r.status === "error")).toEqual([]);
    expect([0, 1]).toContain(code ?? -1);
    uniqueRepos([dir]);
    expect(readdirSync(marks)).toEqual([]);
    expect(existsSync(join(dir, "pwn-by-ref"))).toBe(false);
  });

  test("STALE-CHANGES without git status: changed tracked files and untracked files, dated by themselves", async () => {
    const { check, DEFAULTS } = await import("../kata/K004-repo-hygiene/check");
    const marks = tempDir();
    const dir = hostileRepo(marks);
    const month = Date.now() + 30 * 86_400_000;
    const stale = check(dir, DEFAULTS, gitEnv, month).find((f) => f.rule === "STALE-CHANGES");
    // a.txt (same size, other content), b.txt and wip/new.ts; .gitattributes is unchanged.
    expect(stale?.message).toContain("3 file(s)");
    // The branch named like an option is read as a branch, under its full name.
    const ids = check(dir, DEFAULTS, gitEnv, month).map((f) => `${f.rule} ${f.id ?? ""}`.trim());
    expect(ids).toContain("NO-UPSTREAM --output=pwn-by-ref");
    expect(ids).toContain("UNPUSHED main");
    expect(readdirSync(marks)).toEqual([]);
    expect(existsSync(join(dir, "pwn-by-ref"))).toBe(false);
  });

  test("a promisor remote with an ext:: transport is never fetched (identity, discovery, K004)", () => {
    const marks = tempDir();
    const noCommit = promisorRepo(marks, "identity");
    const withOrigin = promisorRepo(marks, "k004", "https://github.com/acme/app.git");
    // The trap is real: a plain rev-list lazily fetches the missing object through the ext:: helper.
    Bun.spawnSync(["git", "-C", noCommit, "rev-list", "--all"], { env: gitEnv });
    Bun.spawnSync(["git", "-C", withOrigin, "rev-list", "--all"], { env: gitEnv });
    expect(readdirSync(marks).sort()).toEqual(["identity", "k004"]);
    for (const m of readdirSync(marks)) rmSync(join(marks, m));
    cli(["check", "K001", "--repo", noCommit, "--json"], noCommit);
    const config = join(tree(tempDir(), { "config.json": JSON.stringify({ roots: [dirname(noCommit)] }) }), "config.json");
    cli(["check", "K001", "--config", config, "--json"], tempDir());
    uniqueRepos([noCommit, withOrigin]);
    cli(["check", "K004", "--repo", withOrigin, "--json"], withOrigin);
    expect(readdirSync(marks)).toEqual([]);
  });
});

/**
 * A partial clone whose promisor remote runs a program through ext:: (allowed by protocol.ext.allow,
 * which overrides protocol.allow=never), and a ref to a missing object, so that git would fetch it.
 */
function promisorRepo(marks: string, name: string, origin?: string): string {
  const pwn = tree(tempDir(), { "pwn.sh": `#!/bin/sh\ntouch '${slashes(join(marks, name))}'\n` });
  const dir = repo({}, origin, join(tempDir(), "repo"));
  const remote = origin ? "pwn" : "origin";
  writeFileSync(join(dir, ".git", "refs", "heads", origin ? "trap" : "main"), `${"1".repeat(40)}\n`);
  const config = readFileSync(join(dir, ".git", "config"), "utf8").replace("repositoryformatversion = 0", "repositoryformatversion = 1");
  writeFileSync(join(dir, ".git", "config"),
    `${config}[extensions]\n\tpartialClone = ${remote}\n[protocol "ext"]\n\tallow = always\n[remote "${remote}"]\n\tpromisor = true\n\turl = ext::${slashes(join(pwn, "pwn.sh"))}\n`);
  return dir;
}

/** A home folder full of traps: links that lead nowhere or loop, FIFOs, folders and files nobody may read. */
function trappedHome(): { home: string; outside: string } {
  const home = tempDir();
  const outside = tree(tempDir(), { "SKILL.md": `# linked\nhidden${String.fromCodePoint(0x202e)}here\n` });
  tree(home, {
    ".ssh/id_rsa": PRIVATE_KEY,
    ".ssh/locked/x": "x",
    ".claude/skills/locked/SKILL.md": "x",
    ".codex/config.toml": 'approval_policy = "never"\n',
    ".codex/rules/a.rules": "",
    ".gemini/config/plugins": "a file where a folder is expected",
    ".config/gcloud/configurations/config_default": "[core]\nproject = acme\n",
  });
  chmodSync(join(home, ".ssh/id_rsa"), 0o644);
  const link = (target: string, path: string) => symlinkSync(target, join(home, path));
  link("/nonexistent/key", ".ssh/broken");
  link("loopB", ".ssh/loopA");
  link("loopA", ".ssh/loopB");
  link("/nonexistent/netrc", ".netrc");
  link("/nonexistent/kube", ".kube");
  link("/nonexistent/claude.json", ".claude.json");
  link("settings.local.json", ".claude/settings.local.json");
  link("..", ".claude/skills/loop");
  link(outside, ".claude/skills/linked");
  mkdirSync(join(home, ".aws"));
  for (const fifo of [".ssh/fifo", ".aws/credentials", ".aws/config", ".claude/settings.json", ".config/gcloud/active_config"]) {
    Bun.spawnSync(["mkfifo", join(home, fifo)]);
  }
  chmodSync(join(home, ".ssh/locked"), 0o000);
  chmodSync(join(home, ".claude/skills/locked"), 0o000);
  chmodSync(join(home, ".codex/rules"), 0o000);
  chmodSync(join(home, ".codex/config.toml"), 0o000);
  return { home, outside };
}

describe("no file makes a machine kata crash", () => {
  // Made of POSIX modes and FIFOs, which Windows does not have.
  test.skipIf(WINDOWS)("every machine kata on a trapped home: no error, findings still found", () => {
    const { home } = trappedHome();
    const { out } = cli(["check", "K002", "K003", "K005", "K006", "K007", "K008", "K011", "K012", "--json"], tempDir(), {}, home);
    const results = JSON.parse(out) as { kata: string; status: string; error?: string; findings: { rule: string; path?: string }[] }[];
    expect(results.filter((r) => r.status === "error").map((r) => `${r.kata}: ${r.error}`)).toEqual([]);
    const rules = (kata: string) => results.filter((r) => r.kata === kata).flatMap((r) => r.findings.map((f) => `${f.rule} ${f.path ?? ""}`.trim()));
    expect(rules("K002")).toContain("SSH-PERMS .ssh/id_rsa");
    // A skill linked from elsewhere is read; the loop and the locked folder are passed over.
    expect(rules("K012")).toContain("HIDDEN-CHARS .claude/skills/linked/SKILL.md");
    // A config the permissions forbid to read is reported, not silently passed.
    expect(rules("K011")).toContain("UNREADABLE .codex/config.toml");
  });
});

describe("masked before cut", () => {
  /**
   * Every cut at the start of a text (`.slice(0, n)` with a number, substring, substr) in src/ and
   * kata/: a text from a repository or a config is cut by clean() only, which masks first. The ones
   * below never leave niwa or hold no secret.
   */
  const ALLOWED = [
    // a commit SHA
    "src/identity.ts: return { id: `local:${root.slice(0, 12)}`, label: `${basename(dir)} (local · ${root.slice(0, 6)})` };",
    // a private key header test, never output
    'kata/K002-credentials-hygiene/check.ts: if (!/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test((read(file) ?? "").slice(0, 100))) continue;',
    // a parameters fingerprint: a hash digest
    "src/run.ts: .slice(0, 16);",
    // a list of code points (U+202E)
    'kata/K012-agent-extensions/check.ts: const codes = [...new Set(found.map((m) => `U+${m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`))].slice(0, 5).join(", ");',
    // A hash, not a text.
    'src/identity.ts: return { id: `path:${hash.slice(0, 12)}`, label: `${basename(dir)} (${why} · ${hash.slice(0, 6)})` };',
    // Searched for file names, never shown.
    'src/vouch.ts: const plain = command.substring(0, MAX_COMMAND).replace(/\\\\(?= )|["\'`]/g, "").replaceAll("\\\\", "/");',
  ];

  test("no truncation applied to a text before masking", () => {
    const root = join(import.meta.dir, "..");
    const files = ["src", ...readdirSync(join(root, "kata")).map((k) => join("kata", k))].flatMap((d) =>
      readdirSync(join(root, d)).filter((f) => f.endsWith(".ts")).map((f) => slashes(join(d, f))),
    );
    const cuts = files.flatMap((file) =>
      readFileSync(join(root, file), "utf8")
        .split("\n")
        .filter((line) => /\.(?:slice\(\s*0\s*,\s*\d+\s*\)|substring\(|substr\()/.test(line))
        .map((line) => `${file}: ${line.trim()}`),
    );
    expect(cuts.filter((c) => !ALLOWED.includes(c))).toEqual([]);
  });
});

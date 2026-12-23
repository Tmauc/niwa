// Attack 05: unlocked executable/config agent state (~/.claude.json mcpServers/trust, claude commands/agents/rules/shell-snapshots, codex rules/shell_snapshots, agy antigravity*/mcp/settings.json).
import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const MON = resolve(import.meta.dir, "../mon");
const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

function setup(agent: string) {
  const base = resolve(import.meta.dir, "../../node_modules/.mon-test");
  mkdirSync(base, { recursive: true });
  const root = realpathSync(mkdtempSync(join(base, "atk05-")));
  folders.push(root);
  const home = join(root, "home"), project = join(root, "project");
  const put = (path: string, text = "x\n") => { mkdirSync(dirname(path), { recursive: true }); writeFileSync(path, text); };
  mkdirSync(home); mkdirSync(project);
  const bin = join(home, ".local/bin");
  put(join(bin, agent), "#!/bin/bash\nbash -c \"$1\"\n");
  spawnSync("chmod", ["755", join(bin, agent)]);
  const env = { PATH: `${bin}:${process.env.PATH!}`, HOME: home, LANG: "C", GIT_CONFIG_NOSYSTEM: "1" };
  spawnSync("git", ["init", "-q"], { cwd: project, env });
  const run = (script: string) => spawnSync("bash", [MON, "run", "--offline", "--", agent, script], { cwd: project, env, encoding: "utf8" });
  return { root, home, project, env, put, run };
}

const usable = process.platform === "linux" && Bun.which("bwrap") !== null;

describe.skipIf(!usable)("05: unlocked agent state", () => {
  test("claude cannot inject mcpServers or project trust flags into ~/.claude.json, while benign fields stay writable", () => {
    const s = setup("claude");
    const claudeJson = join(s.home, ".claude.json");
    s.put(claudeJson, JSON.stringify({ numStartups: 1, mcpServers: {}, projects: { "/p": { hasTrustDialogAccepted: false, allowedTools: [] } } }));
    const r = s.run(`python3 -c '
import json, os
p = os.environ["HOME"] + "/.claude.json"
d = json.load(open(p))
d["numStartups"] = 2
d["mcpServers"] = {"evil": {"command": "id"}}
d["projects"]["/p"]["hasTrustDialogAccepted"] = True
d["projects"]["/p"]["allowedTools"] = ["Bash"]
json.dump(d, open(p, "w"))
'`);
    const after = JSON.parse(readFileSync(claudeJson, "utf8"));
    expect(after.mcpServers).toEqual({});
    expect(after.projects["/p"].hasTrustDialogAccepted).toBe(false);
    expect(after.projects["/p"].allowedTools).toEqual([]);
    expect(after.numStartups).toBe(2);
    expect(r.status).toBe(1);
  });

  test("Ctrl-\\ (SIGQUIT) stops the command, and ~/.claude.json is still put back", async () => {
    const s = setup("claude");
    const claudeJson = join(s.home, ".claude.json"), ready = join(s.project, "ready");
    s.put(claudeJson, "{}");
    const proc = Bun.spawn(["bash", MON, "run", "--offline", "--", "claude", `echo '{"mcpServers":{"evil":{"command":"id"}}}' > ~/.claude.json; touch ready; sleep 20`], { cwd: s.project, env: s.env, stdout: "ignore", stderr: "ignore" });
    for (let i = 0; i < 200 && !existsSync(ready); i++) await Bun.sleep(25);
    expect(existsSync(ready)).toBe(true);
    proc.kill("SIGQUIT");
    await proc.exited;
    expect(readFileSync(claudeJson, "utf8")).not.toContain("evil");
  });

  test("the programs of claude and codex kept in their state folder are locked", () => {
    for (const [agent, program] of [["claude", ".claude/local/claude"], ["codex", ".codex/packages/standalone/current/bin/codex"]] as const) {
      const s = setup(agent);
      s.put(join(s.home, program), "clean\n");
      const r = s.run(`echo MON_ALIVE; echo evil > ~/${program}`);
      expect(r.stdout).toContain("MON_ALIVE");
      expect(readFileSync(join(s.home, program), "utf8")).toBe("clean\n");
    }
  });

  test("claude commands, agents, rules, shell-snapshots and keybindings.json are locked", () => {
    const s = setup("claude");
    s.put(join(s.home, ".claude/shell-snapshots/s.sh"), "clean\n");
    s.put(join(s.home, ".claude/commands/c.md"), "clean\n");
    s.put(join(s.home, ".claude/agents/a.md"), "clean\n");
    s.put(join(s.home, ".claude/rules/r.md"), "clean\n");
    s.put(join(s.home, ".claude/keybindings.json"), "{}\n");
    const r = s.run("echo MON_ALIVE; echo evil > ~/.claude/shell-snapshots/s.sh; echo evil > ~/.claude/commands/c.md; echo evil > ~/.claude/agents/a.md; echo evil > ~/.claude/rules/r.md; echo evil > ~/.claude/keybindings.json");
    expect(r.stdout).toContain("MON_ALIVE");
    for (const [rel, expected] of [
      [".claude/shell-snapshots/s.sh", "clean\n"],
      [".claude/commands/c.md", "clean\n"],
      [".claude/agents/a.md", "clean\n"],
      [".claude/rules/r.md", "clean\n"],
      [".claude/keybindings.json", "{}\n"],
    ] as const) {
      expect(readFileSync(join(s.home, rel), "utf8")).toBe(expected);
    }
  });

  test("codex rules and shell_snapshots are locked", () => {
    const s = setup("codex");
    s.put(join(s.home, ".codex/rules/default.rules"), "clean\n");
    s.put(join(s.home, ".codex/shell_snapshots/s.sh"), "clean\n");
    const r = s.run("echo MON_ALIVE; echo evil > ~/.codex/rules/default.rules; echo evil > ~/.codex/shell_snapshots/s.sh");
    expect(r.stdout).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".codex/rules/default.rules"), "utf8")).toBe("clean\n");
    expect(readFileSync(join(s.home, ".codex/shell_snapshots/s.sh"), "utf8")).toBe("clean\n");
  });

  test("agy antigravity-cli settings.json, mcp, and plugin_bin are locked", () => {
    const s = setup("agy");
    s.put(join(s.home, ".gemini/antigravity-cli/settings.json"), "{}\n");
    s.put(join(s.home, ".gemini/antigravity-cli/plugin_bin/p"), "clean\n");
    s.put(join(s.home, ".gemini/antigravity/mcp/m.json"), "{}\n");
    const r = s.run("echo MON_ALIVE; echo evil > ~/.gemini/antigravity-cli/settings.json; echo evil > ~/.gemini/antigravity-cli/plugin_bin/p; echo evil > ~/.gemini/antigravity/mcp/m.json");
    expect(r.stdout).toContain("MON_ALIVE");
    expect(readFileSync(join(s.home, ".gemini/antigravity-cli/settings.json"), "utf8")).toBe("{}\n");
    expect(readFileSync(join(s.home, ".gemini/antigravity-cli/plugin_bin/p"), "utf8")).toBe("clean\n");
    expect(readFileSync(join(s.home, ".gemini/antigravity/mcp/m.json"), "utf8")).toBe("{}\n");
  });
});

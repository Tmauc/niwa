import { describe, expect, test } from "bun:test";
import { cpSync, rmSync } from "node:fs";
import { join } from "node:path";
import { guard, simpleCommands } from "../plugin/hooks/push-guard";
import { PLUGIN_DIR, canaryK011, runHook } from "../src/plugin";
import { tempDir } from "./helpers";

describe("K011 push guard: asks", () => {
  test.each([
    "git push origin main",
    "git -C ../repo push",
    "git -c user.name=x push --force",
    "/usr/bin/git push",
    "cd repo && git push",
    "git status; git push",
    "false || git push",
    "(cd x && git push)",
    "echo $(git push)",
    "FOO=1 git push",
    "env GIT_SSH=x git push",
    "sh -c 'git push'",
    "bash -c \"cd x && git push\"",
    "eval git push",
    "glab mr create --fill",
    "glab -R group/repo mr merge 12",
    "glab mr close 3",
    "glab mr note 3 -m ok",
    "gh pr create --fill",
    "gh -R owner/repo pr merge 12",
    "gh pr merge 12 -R owner/repo",
    "gh pr close 4",
    "gh pr comment 4 -b hi",
    "gh pr review 4 --approve",
    "gh repo archive owner/repo",
    "gh repo delete owner/repo --yes",
    "gh release create v1.0.0",
    "gh issue comment 3 -b hi",
    "gh issue close 3",
    "gh api -X POST repos/o/r/issues",
    "gh api --method=DELETE repos/o/r",
    "gh api -XPATCH repos/o/r",
    "gh api repos/o/r/issues -f title=x",
    "gh api repos/o/r/issues -F n=1",
    "gh api graphql --raw-field query=x",
    "docker push img:1",
    "docker image push img:1",
    "vercel",
    "vercel --prod",
    "npx vercel deploy",
    "vc deploy",
    "npm publish",
    "pnpm publish --access public",
    "pnpm -r publish",
    "bun publish",
    "yarn publish",
    "yarn npm publish",
    "kubectl apply -f x.yaml",
    "kubectl -n prod delete pod x",
    "kubectl --context prod patch deploy x",
    "kubectl edit deploy x",
    "kubectl scale deploy x --replicas=0",
    "kubectl rollout restart deploy x",
    "helm install x chart",
    "helm -n prod upgrade x chart",
    "helm uninstall x",
    // Escaped quotes, shell keywords, wrapper options, shell flags, xargs, heredocs.
    'git commit -m "fix \\"bug\\"" && git push',
    'echo "a\\"" ; git push',
    "git \\\npush",
    "if true; then git push; fi",
    "for r in origin; do git push $r; done",
    "if false; then echo x; else git push; fi",
    "while true; do git push; done",
    "env -i git push",
    "env -u GIT_DIR git push",
    "command -p git push",
    "sudo -u alice git push",
    "sudo -Eu alice git push",
    "npx -y vercel --prod",
    "npx --yes vercel",
    "bunx --bun vercel",
    "bun x --bun vercel",
    "pnpm dlx --package=vercel vercel",
    "exec -a g git push",
    "time -p git push",
    'sh -lc "git push"',
    'bash -ec "git push"',
    'bash -e -c "git push"',
    'bash -o pipefail -c "git push"',
    'zsh -fc "git push"',
    "bash <<< 'git push'",
    "echo origin | xargs git push",
    "echo main | xargs -n1 git push origin",
    "echo main | xargs -I{} git push origin {}",
    "sh <<EOF\ngit push\nEOF",
    "bash -s <<'EOF'\ngit push\nEOF",
    "cat <<EOF | sh\ngit push\nEOF",
    "gh api -X GET -X POST repos/o/r/issues",
    "git --config-env user.name=FOO push",
    "git --super-prefix a/ push",
    "docker --tlscacert ca.pem push img:1",
    "kubectl --as admin apply -f x.yaml",
    "npm --registry https://registry.npmjs.org publish",
    // Wrappers by full path, npm/pnpm runners, timeout, glued here-strings, eval --, redirections, glab api.
    "/usr/bin/env git push",
    "/usr/bin/env -i git push",
    "/usr/bin/sudo git push",
    "/usr/bin/xargs git push",
    "/usr/local/bin/npx vercel --prod",
    "npm exec vercel -- --prod",
    "npm exec -- vercel",
    "pnpm -C apps/web dlx vercel",
    "pnpm -C apps/web exec vercel",
    "pnpm -w exec vercel",
    "timeout 30 git push",
    "gtimeout 60 git push",
    "timeout -s KILL 30 git push",
    'bash <<<"git push"',
    'bash<<<"git push"',
    "sh <<<'git push'",
    'eval -- "git push"',
    "bash -o pipefail <<EOF\ngit push\nEOF",
    "cat <<EOF | sh; echo done\ngit push\nEOF",
    "2>/dev/null git push",
    "</dev/null git push",
    "git push 2>&1 | tee log",
    "uv --project ./pkg publish",
    "helm --kube-apiserver https://k8s.local install app chart",
    "helm --kube-as-user admin upgrade app chart",
    "glab api -X POST projects/1/merge_requests",
  ])("%s", (command) => {
    expect(guard(command)).toBeDefined();
  });
});

describe("K011 push guard: lets pass", () => {
  test.each([
    'git commit -m "fix push"',
    "git commit -m 'git push later'",
    "git status && git log",
    "git log --grep push",
    "echo 'git push'",
    'echo "vercel --prod"',
    "cat vercel.json",
    "rg vercel",
    "grep -r 'gh pr merge' docs",
    "ls .vercel",
    "glab mr view 12",
    "gh pr list",
    "gh pr view 12 --comments",
    "gh api repos/o/r/pulls",
    "gh api -X GET repos/o/r/issues -f state=open",
    "gh release list",
    "docker build -t img .",
    "docker images",
    "npm run build",
    "pnpm install --frozen-lockfile",
    "bun test",
    "kubectl get pods -n prod",
    "kubectl -n prod logs x",
    "helm list -A",
    "cat <<'EOF' > notes.md\ngit push\nvercel --prod\nEOF",
    "# git push\ngit status",
    'git commit -m "fix \\"push\\""',
    "cat <<'END-OF-FILE' > notes.md\ngit push\nEND-OF-FILE",
    "cat <<-EOF > x.sh\n\tgit push\n\tEOF",
    "gh api -X POST -X GET repos/o/r/issues",
    "for f in *.ts; do echo $f; done",
    "echo main | xargs -n1 git log",
    'bash -c "git status"',
    // Command -v only looks the binary up; a read-only glab api; redirections keep the line whole.
    "command -v vercel",
    "command -v vc",
    "command -V vercel",
    "glab api projects/1/merge_requests",
    "git status 2>/dev/null",
    "echo push > out.txt",
    'bash <<<"git status"',
  ])("%s", (command) => {
    expect(guard(command)).toBeUndefined();
  });

  test("quotes keep a word whole and never split the line", () => {
    expect(simpleCommands('git commit -m "a; git push" && ls')).toEqual([["git", "commit", "-m", "a; git push"], ["ls"]]);
  });
});

describe("K011 hook as installed (hooks.json command)", () => {
  const input = (command: unknown) => ({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command } });

  test("asks for a push, stays silent otherwise", () => {
    expect(runHook(PLUGIN_DIR, "PreToolUse", input("git push")).stdout).toContain('"permissionDecision":"ask"');
    expect(runHook(PLUGIN_DIR, "PreToolUse", input("git status")).stdout).toBe("");
    expect(canaryK011(PLUGIN_DIR)).toBeUndefined();
  });

  test("fails closed: unreadable input or missing script still asks", () => {
    expect(runHook(PLUGIN_DIR, "PreToolUse", { tool_input: {} }).stdout).toContain('"permissionDecision":"ask"');
    const copy = tempDir();
    cpSync(PLUGIN_DIR, copy, { recursive: true });
    rmSync(join(copy, "hooks", "push-guard.ts"));
    const out = runHook(copy, "PreToolUse", input("git status")).stdout;
    expect(JSON.parse(out).hookSpecificOutput.permissionDecision).toBe("ask");
    expect(canaryK011(copy)).toContain("git status");
  });

  test("finds bun in ~/.bun/bin when the caller's PATH lacks it (bots, launchd)", () => {
    const env = { PATH: "/usr/bin:/bin", HOME: join(process.execPath, "..", "..", "..") };
    expect(runHook(PLUGIN_DIR, "PreToolUse", input("git status"), env).stdout).toBe("");
    expect(runHook(PLUGIN_DIR, "PreToolUse", input("git push"), env).stdout).toContain("git push, user go-ahead");
  });

  test("fails closed when bun cannot be found at all", () => {
    const out = runHook(PLUGIN_DIR, "PreToolUse", input("ls"), { PATH: "/usr/bin:/bin", HOME: tempDir() }).stdout;
    expect(JSON.parse(out).hookSpecificOutput.permissionDecision).toBe("ask");
  });
});

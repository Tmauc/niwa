import { describe, expect, test } from "bun:test";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Kata } from "../src/catalog";
import { CheckController, defaultPoolSize, pool, runCheck } from "../src/run";
import { repo, tempDir, tree } from "./helpers";

const kataWith = (script: string): Kata => {
  const dir = tree(tempDir(), { "check.ts": script });
  return { id: "K998", title: "scale test", scopes: ["machine"], dir, check: join(dir, "check.ts"), params: {} };
};

const pidAlive = (pid: number): boolean => {
  try {
    process.kill(pid, 0);
    // A dead process nobody has waited for keeps its number: usual in a container, whose first process collects none.
    return process.platform !== "linux" || !/^State:\s+Z/m.test(readFileSync(`/proc/${pid}/status`, "utf8"));
  } catch {
    return false;
  }
};

async function waitFor(fn: () => boolean, timeoutMs = 5_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (fn()) return true;
    await Bun.sleep(25);
  }
  return fn();
}

describe("pool and concurrency", () => {
  test("defaultPoolSize is bounded between 1 and 8", () => {
    expect(defaultPoolSize(0)).toBe(1);
    expect(defaultPoolSize(1)).toBe(1);
    expect(defaultPoolSize(4)).toBe(4);
    expect(defaultPoolSize(6)).toBe(6);
    expect(defaultPoolSize(64)).toBe(8);
  });

  test("pool(1) and pool(N) return identical results in task order despite out-of-order completion", async () => {
    const delays = [60, 10, 40, 5, 30, 15];
    const makeTasks = () =>
      delays.map((ms, i) => async () => {
        await Bun.sleep(ms);
        return { i, ms };
      });
    const seq = await pool(makeTasks(), 1);
    const par = await pool(makeTasks(), 4);
    expect(par).toEqual(seq);
    expect(par.map((r) => r.i)).toEqual([0, 1, 2, 3, 4, 5]);
    expect(await pool([], 4)).toEqual([]);
  });

  test("a crashing or timed-out check does not disturb the other checks in the pool", async () => {
    const ok1 = kataWith("console.log(JSON.stringify([{ rule: 'OK1', message: 'a' }]));");
    const crash = kataWith("throw new Error('boom');");
    const slow = kataWith("await Bun.sleep(5000); console.log('[]');");
    const ok2 = kataWith("console.log(JSON.stringify([{ rule: 'OK2', message: 'b' }]));");
    const target = tempDir();
    const run = (size: number) =>
      pool(
        [
          () => runCheck(ok1, target),
          () => runCheck(crash, target),
          () => runCheck(slow, target, {}, { timeoutMs: 200 }),
          () => runCheck(ok2, target),
        ],
        size,
      );
    const results = await run(4);
    expect(results.map((r) => r.status)).toEqual(["findings", "error", "error", "findings"]);
    expect(results[0]?.findings[0]?.rule).toBe("OK1");
    expect(results[1]?.error).toContain("boom");
    expect(results[2]?.error).toContain("timed out");
    expect(results[3]?.findings[0]?.rule).toBe("OK2");
  });

  test.skipIf(process.platform === "win32")("a timed-out check kills its grandchild process", async () => {
    const dir = tempDir();
    const pidFile = join(dir, "grandchild.pid");
    const script = kataWith(`
      import { writeFileSync } from "node:fs";
      const child = Bun.spawn(["sleep", "30"], { stdout: "ignore", stderr: "ignore" });
      writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
      await child.exited;
      console.log("[]");
    `);
    const result = await runCheck(script, dir, {}, { timeoutMs: 4_000 });
    expect(result.status).toBe("error");
    expect(result.error).toContain("timed out");
    expect(existsSync(pidFile)).toBe(true);
    const pid = Number(readFileSync(pidFile, "utf8").trim());
    expect(Number.isInteger(pid) && pid > 0).toBe(true);
    expect(await waitFor(() => !pidAlive(pid), 3_000)).toBe(true);
  });

  test.skipIf(process.platform === "win32")("a grandchild that ignores SIGTERM does not outlive a timed-out check", async () => {
    const dir = tempDir();
    const pidFile = join(dir, "stubborn.pid");
    const script = kataWith(`
      const child = Bun.spawn(["sh", "-c", ${JSON.stringify(`trap '' TERM; echo $$ > '${pidFile}'; while :; do sleep 0.1; done`)}], { stdout: "ignore", stderr: "ignore" });
      await child.exited;
    `);
    // Long enough for the script to have started its child on a loaded machine.
    expect((await runCheck(script, dir, {}, { timeoutMs: 4_000 })).error).toContain("timed out");
    const pid = Number(readFileSync(pidFile, "utf8").trim());
    const dead = await waitFor(() => !pidAlive(pid), 3_000);
    if (!dead) process.kill(pid, "SIGKILL");
    expect(dead).toBe(true);
  });

  test("a check that cannot start is an error of its own: the other results are kept", async () => {
    const target = tempDir();
    const ok = kataWith("console.log('[]');");
    const missing: Kata = { ...ok, check: join(ok.dir, "missing.exe") };
    const results = await pool([() => runCheck(ok, target), () => runCheck(missing, target)], 2);
    expect(results.map((r) => r.status)).toEqual(["ok", "error"]);
    expect(results[1]?.error).toContain("cannot start");
  });

  test.skipIf(process.platform === "win32")("CheckController.abort kills active child and grandchild processes", async () => {
    const dir = tempDir();
    const pidFile = join(dir, "child.pid");
    const script = kataWith(`
      import { writeFileSync } from "node:fs";
      const child = Bun.spawn(["sleep", "30"], { stdout: "ignore", stderr: "ignore" });
      writeFileSync(${JSON.stringify(pidFile)}, String(child.pid));
      await child.exited;
      console.log("[]");
    `);
    const controller = new CheckController();
    const pending = runCheck(script, dir, {}, { controller });
    expect(await waitFor(() => existsSync(pidFile), 3_000)).toBe(true);
    const pid = Number(readFileSync(pidFile, "utf8").trim());
    controller.abort("SIGTERM");
    const result = await pending;
    expect(result.status).toBe("error");
    expect(await waitFor(() => !pidAlive(pid), 3_000)).toBe(true);
  });

  test.skipIf(process.platform === "win32")("SIGTERM on niwa check kills gitleaks child and removes K003 temp folder", async () => {
    const work = tempDir();
    const tmp = mkdtempSync(join(tmpdir(), "niwa-sigterm-tmp-"));
    const gitRepo = repo({ "app.ts": "export const x = 1;\n" }, "https://github.com/acme/sigterm.git");
    const pidFile = join(work, "gitleaks.pid");
    const fakeBin = join(work, "bin");
    tree(fakeBin, {
      gitleaks: `#!/bin/sh\necho $$ > '${pidFile}'\nexec sleep 30\n`,
    });
    chmodSync(join(fakeBin, "gitleaks"), 0o755);
    const home = tempDir();
    const cliPath = join(import.meta.dir, "..", "src", "index.ts");
    const proc = Bun.spawn([process.execPath, cliPath, "check", "K003", "--repo", gitRepo, "--json"], {
      env: { ...process.env, HOME: home, TMPDIR: tmp, PATH: `${fakeBin}:/usr/bin:/bin` },
      stdout: "pipe",
      stderr: "pipe",
    });
    try {
      expect(await waitFor(() => existsSync(pidFile), 5_000)).toBe(true);
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      expect(pidAlive(pid)).toBe(true);
      proc.kill("SIGTERM");
      const code = await proc.exited;
      expect(code).toBe(143);
      expect(await waitFor(() => !pidAlive(pid), 3_000)).toBe(true);
      // K003 cleans up its niwa-gitleaks-* temp directory on SIGTERM.
      expect(readdirSync(tmp).filter((n) => n.startsWith("niwa-gitleaks-"))).toEqual([]);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

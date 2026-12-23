import { expect, test } from "bun:test";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tempDir } from "./helpers";

test.skipIf(process.platform !== "linux")("concurrent mon install runs never both succeed or orphan backups", async () => {
  for (let round = 0; round < 5; round++) {
    const home = tempDir();
    const bin = join(home, "bin");
    mkdirSync(bin);
    const tool = (name: string, script: string) => {
      writeFileSync(join(bin, name), `#!/bin/sh\n${script}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    tool("npm", "exit 0");
    tool("systemctl", `case "$2" in enable) sleep 0.3; eval "exec $(sed -n 's/^ExecStart=//p' "$HOME/.config/systemd/user/mon.service")" >/dev/null 2>&1 & echo $! > "$HOME/pid" ;; disable) [ -f "$HOME/pid" ] && kill "$(cat "$HOME/pid")" 2>/dev/null || true ;; esac`);
    const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("") });
    const port = probe.port!;
    await probe.stop(true);
    mkdirSync(join(home, ".config/mon"), { recursive: true });
    writeFileSync(join(home, ".config/mon/policy.json"), JSON.stringify({ port }));
    writeFileSync(join(home, ".npmrc"), "save-exact=true\n");
    const env = { HOME: home, PATH: `${bin}:/usr/bin:/bin` };
    const cmd = [process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), "install"];
    try {
      const codes = await Promise.all([
        Bun.spawn(cmd, { env, cwd: home, stdout: "pipe", stderr: "pipe" }).exited,
        Bun.spawn(cmd, { env, cwd: home, stdout: "pipe", stderr: "pipe" }).exited,
      ]);
      expect(codes.sort()).toEqual([0, 1]);
      expect(readdirSync(join(home, ".local/state/mon/backup"))).toHaveLength(1);
      expect(existsSync(join(home, ".local/state/mon/install.json"))).toBe(true);
    } finally {
      Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), "uninstall"], { env, cwd: home });
      try {
        process.kill(Number(readFileSync(join(home, "pid"), "utf8").trim()));
      } catch {}
    }
  }
}, 30_000);

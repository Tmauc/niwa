import { expect, test } from "bun:test";
import { chmodSync, lstatSync, mkdirSync, readlinkSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tempDir } from "./helpers";

test.skipIf(process.platform !== "linux")("mon install never overwrites a dangling symlink", async () => {
  const home = tempDir();
  const bin = join(home, "bin");
  mkdirSync(bin);
  const tool = (name: string, script: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${script}\n`);
    chmodSync(join(bin, name), 0o755);
  };
  tool("npm", "exit 0");
  tool("systemctl", `case "$2" in enable) eval "exec $(sed -n 's/^ExecStart=//p' "$HOME/.config/systemd/user/mon.service")" >/dev/null 2>&1 & echo $! > "$HOME/pid" ;; disable) [ -f "$HOME/pid" ] && kill "$(cat "$HOME/pid")" 2>/dev/null || true ;; esac`);
  const probe = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("") });
  const port = probe.port!;
  await probe.stop(true);
  mkdirSync(join(home, ".config/mon"), { recursive: true });
  writeFileSync(join(home, ".config/mon/policy.json"), JSON.stringify({ port }));
  const target = join(home, "missing-dotfiles", "npmrc");
  symlinkSync(target, join(home, ".npmrc"));
  const env = { HOME: home, PATH: `${bin}:/usr/bin:/bin` };
  try {
    const p = Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), "install"], { env, cwd: home });
    expect(p.exitCode).toBe(1);
    expect(lstatSync(join(home, ".npmrc")).isSymbolicLink()).toBe(true);
    expect(readlinkSync(join(home, ".npmrc"))).toBe(target);
  } finally {
    Bun.spawnSync([process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), "uninstall"], { env, cwd: home });
  }
}, 30_000);

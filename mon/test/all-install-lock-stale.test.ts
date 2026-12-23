// mon killed (or the machine stopped) in the middle of an install: uninstall, the only way out, must still run.
import { expect, test } from "bun:test";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tempDir } from "./helpers";

test.skipIf(process.platform !== "linux")("an install killed half way does not block mon uninstall", async () => {
  const home = tempDir(), bin = join(home, "bin"), port = 20_000 + Math.floor(Math.random() * 20_000);
  mkdirSync(bin);
  mkdirSync(join(home, ".config/mon"), { recursive: true });
  writeFileSync(join(home, ".config/mon/policy.json"), JSON.stringify({ port }));
  // The service manager answers and starts nothing: mon install waits for the gate.
  writeFileSync(join(bin, "systemctl"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const command = (name: string) => [process.execPath, "--no-env-file", join(import.meta.dir, "..", "src", "index.ts"), name];
  const env = { HOME: home, PATH: `${bin}:/usr/bin:/bin` };
  const unit = join(home, ".config/systemd/user/mon.service");
  const install = Bun.spawn(command("install"), { env, stdout: "ignore", stderr: "ignore" });
  while (!existsSync(unit)) await Bun.sleep(10);

  const during = Bun.spawnSync(command("uninstall"), { env });
  expect(during.exitCode).toBe(1);
  expect(during.stdout.toString()).toContain("another mon install or uninstall is running");
  expect(during.stderr.toString()).toBe("");

  install.kill("SIGKILL");
  await install.exited;
  const after = Bun.spawnSync(command("uninstall"), { env });
  expect(after.stdout.toString()).toContain("✓ uninstalled");
  expect(after.exitCode).toBe(0);
  expect(existsSync(unit)).toBe(false);
}, 20_000);

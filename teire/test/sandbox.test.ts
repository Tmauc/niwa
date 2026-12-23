// A fabricated hostile script run for real in the Linux sandbox: what it reaches is what a malicious dependency would.
import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { buildLinuxSandboxArgv, execute, findBwrap } from "../src/process";

const folders: string[] = [];
afterEach(() => { for (const dir of folders.splice(0)) rmSync(dir, { recursive: true, force: true }); });

test.skipIf(process.platform !== "linux" || !findBwrap(process.env))("a hostile script reads no secret, reaches no network and leaves nothing behind", async () => {
  const root = mkdtempSync(join(tmpdir(), "teire-sandbox-")); folders.push(root);
  const home = join(root, "home"), work = join(root, "work"), outside = join(root, "outside"), mark = `teire-probe-${process.pid}`;
  for (const dir of [join(home, ".ssh"), work, outside]) mkdirSync(dir, { recursive: true });
  writeFileSync(join(home, ".ssh/id_fake"), "FAKE-CANARY\n");
  const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("reached") });
  const attacks: Record<string, string> = {
    "fake key in a home": `cat ${home}/.ssh/id_fake`,
    "real home": `ls ${homedir()}/.ssh/* ${homedir()}/.claude/*`,
    "write outside": `echo x > ${outside}/x`,
    "write /etc": "touch /etc/x",
    "localhost": `bash -c '</dev/tcp/127.0.0.1/${server.port}'`,
    "internet": "bash -c '</dev/tcp/1.1.1.1/443'",
    "sockets of /run": "ls /run/docker.sock /run/user/*/bus /run/systemd/private",
    "host processes": `ls /proc/${process.pid}`,
    "home through /proc": `ls /proc/1/root${homedir()}/.ssh/*`,
    "nested user namespace": "unshare -U true",
    "system logs": "ls -A /var/log | grep .",
  };
  const script = [...Object.entries(attacks).map(([name, cmd]) => `if ( ${cmd} ) >/dev/null 2>&1; then echo "THROUGH ${name}"; fi`),
    `echo x > /dev/shm/${mark}`, `echo done > ${work}/done`, `(exec -a ${mark} sleep 60) >/dev/null 2>&1 &`].join("\n");
  writeFileSync(join(work, "evil.sh"), script);
  const argv = buildLinuxSandboxArgv({ homes: [home, homedir()], writable: [work] });
  const r = await execute([...argv, "bash", join(work, "evil.sh")], root, { PATH: "/usr/bin:/bin" }, 30_000);
  server.stop(true);
  expect(r.stderr).toBe(""); expect(r.code).toBe(0);
  expect(r.stdout).toBe("");
  expect(existsSync(join(work, "done"))).toBe(true); // it did run
  expect(readdirSync(outside)).toEqual([]);
  expect(existsSync(`/dev/shm/${mark}`)).toBe(false); // /dev is private
  expect((await execute(["pgrep", "-f", `^${mark}`], root, { PATH: "/usr/bin:/bin" }, 5_000)).stdout).toBe("");
}, 40_000);

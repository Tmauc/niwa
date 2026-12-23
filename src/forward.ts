// Runs inside the sandbox: exposes the host's registry proxy socket on the private loopback, then runs the command.
import { spawn } from "node:child_process";
import { connect, createServer } from "node:net";

const [socketPath, ...command] = process.argv.slice(2);
const server = createServer(client => {
  const upstream = connect(socketPath!);
  client.on("error", () => upstream.destroy());
  upstream.on("error", () => client.destroy());
  client.pipe(upstream).pipe(client);
});
server.listen(0, "127.0.0.1", () => {
  const proxy = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  const env = { ...process.env, HTTP_PROXY: proxy, HTTPS_PROXY: proxy, http_proxy: proxy, https_proxy: proxy, NO_PROXY: "localhost,127.0.0.1,::1", no_proxy: "localhost,127.0.0.1,::1" };
  spawn(command[0]!, command.slice(1), { stdio: "inherit", env })
    .on("error", error => { console.error(String(error)); process.exit(127); })
    .on("exit", code => process.exit(code ?? 1));
});

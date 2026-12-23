// The only way out of the pr-check sandbox (its network namespace is empty): a CONNECT proxy on a
// Unix socket, limited to the public package registries and the Node headers. No localhost, LAN, Tailscale or abstract socket.
import { connect, createServer, type Server } from "node:net";

export const REGISTRY_HOSTS = ["registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org"];
/** node-gyp reads the Node headers here to compile a native module. Never a source of packages. */
const HEADERS_HOST = "nodejs.org";

export interface ProxyOptions {
  /** Maps a test hostname:port inside the sandbox (not in NO_PROXY) to a host loopback address. */
  targetMap?: Record<string, { host: string; port: number }>;
  allowPlainHttp?: boolean;
}

export async function startRegistryProxy(socketPath: string, options: ProxyOptions = {}): Promise<Server> {
  const resolveTarget = (host: string, port: number): { host: string; port: number } | null => {
    const key = `${host}:${port}`;
    if (options.targetMap && Object.hasOwn(options.targetMap, key)) return options.targetMap[key]!;
    return port === 443 && (REGISTRY_HOSTS.includes(host) || host === HEADERS_HOST) ? { host, port } : null;
  };

  const server = createServer(client => {
    let head = Buffer.alloc(0);
    client.on("error", () => client.destroy());
    const read = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) { if (head.length > 16_384) client.destroy(); return; }
      client.off("data", read);
      const firstLine = head.subarray(0, end).toString("latin1").split("\r\n")[0] ?? "";
      const connectMatch = /^CONNECT ([a-z0-9.-]+):(\d+) HTTP\/1\.[01]$/i.exec(firstLine);
      if (connectMatch) {
        const dest = resolveTarget(connectMatch[1]!.toLowerCase(), Number(connectMatch[2]));
        if (!dest) return void client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        client.pause();
        const upstream = connect(dest.port, dest.host, () => {
          client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          upstream.write(head.subarray(end + 4));
          client.pipe(upstream).pipe(client);
        });
        upstream.on("error", () => client.destroy());
        client.on("close", () => upstream.destroy());
        return;
      }
      if (options.allowPlainHttp) {
        const httpMatch = /^([A-Z]+) (http:\/\/[^/\s]+)(\/[^\s]*)? HTTP\/1\.[01]$/i.exec(firstLine);
        if (httpMatch) {
          let parsed: URL;
          try { parsed = new URL(httpMatch[2]!); } catch { return void client.end("HTTP/1.1 400 Bad Request\r\n\r\n"); }
          const dest = resolveTarget(parsed.hostname.toLowerCase(), Number(parsed.port || 80));
          if (!dest) return void client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
          const rewritten = `${httpMatch[1]} ${httpMatch[3] || "/"} HTTP/1.1`;
          const rest = head.subarray(firstLine.length);
          client.pause();
          const upstream = connect(dest.port, dest.host, () => {
            upstream.write(rewritten);
            upstream.write(rest);
            client.pipe(upstream).pipe(client);
          });
          upstream.on("error", () => client.destroy());
          client.on("close", () => upstream.destroy());
          return;
        }
      }
      client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    };
    client.on("data", read);
  });
  await new Promise<void>((resolve, reject) => server.once("error", reject).listen(socketPath, resolve));
  return server;
}

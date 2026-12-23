// Every byte mon reads from the network goes through here: fixed origins, no cookie, no client
// header, bounded size and time, redirects only inside the allowed origins.
import { type EcosystemName } from "../policy";

const HEADERS_TIMEOUT = 30_000;
const IDLE_TIMEOUT = 30_000;
const MAX_REQUESTS = 64;
const ATTEMPTS = 3;
const METADATA_TIMEOUT = 120_000;
/** Decompressed. The largest npm documents (thousands of versions) are around 100 MB. */
export const MAX_METADATA = 160 * 1024 * 1024;
export const MAX_FILE = 4 * 1024 * 1024 * 1024;

export interface Upstream {
  /** Registry base URL, without a final /. */
  base: string;
  /** Origins its files may be on, besides its own. */
  fileOrigins: string[];
  /** Authorization header value, sent to `base`'s origin only. */
  authorization?: string;
}

/** The registry could not answer: not a verdict, the client may try again. */
export class UpstreamError extends Error {}
export class NotFound extends Error {}

export interface FetchOptions {
  accept?: string;
  method?: "GET" | "HEAD" | "POST";
  body?: string;
  /** Files are asked and passed on as stored: no compression, no decompression. */
  raw?: boolean;
  headersTimeout?: number;
}

let running = 0;
const waiting: (() => void)[] = [];
/** Registries close connections when hundreds are opened at once: requests wait here for their headers. */
async function slot<T>(work: () => Promise<T>): Promise<T> {
  if (running >= MAX_REQUESTS) await new Promise<void>((free) => waiting.push(free));
  else running++;
  try {
    return await work();
  } finally {
    // A waiting request takes this place over, so the count does not move.
    const next = waiting.shift();
    if (next) next();
    else running--;
  }
}

/** One request, tried again when the connection breaks before an answer (all of them only read). */
async function connect(target: URL, headers: Record<string, string>, options: FetchOptions): Promise<Response> {
  for (let attempt = 1; ; attempt++) {
    const controller = new AbortController();
    try {
      return await slot(async () => {
        const timer = setTimeout(() => controller.abort(), options.headersTimeout ?? HEADERS_TIMEOUT);
        try {
          return await fetch(target.href, {
            method: options.method ?? "GET",
            body: options.body,
            headers,
            redirect: "manual",
            signal: controller.signal,
            ...(options.raw ? { decompress: false } : {}),
          });
        } finally {
          clearTimeout(timer);
        }
      });
    } catch (error) {
      if (controller.signal.aborted) throw new UpstreamError(`${target.origin} unreachable: no answer in time`);
      if (attempt === ATTEMPTS) throw new UpstreamError(`${target.origin} unreachable: ${(error as Error).message}`);
      await Bun.sleep(100 * attempt);
    }
  }
}

/** GETs a URL whose origin the upstream owns, following redirects only between those origins. */
export async function fetchFrom(upstream: Upstream, url: string, options: FetchOptions = {}): Promise<Response> {
  const own = new URL(upstream.base).origin;
  let target = new URL(url);
  for (let hop = 0; hop < 4; hop++) {
    if (target.origin !== own && !upstream.fileOrigins.includes(target.origin)) throw new UpstreamError(`${target.origin} is not an origin of ${own}: refused`);
    const headers: Record<string, string> = { "user-agent": "mon", accept: options.accept ?? "*/*" };
    if (options.raw) headers["accept-encoding"] = "identity";
    if (options.body) headers["content-type"] = "application/json";
    if (upstream.authorization && target.origin === own) headers.authorization = upstream.authorization;
    const response = await connect(target, headers, options);
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      const next = URL.parse(response.headers.get("location") ?? "", target.href);
      if (!next) throw new UpstreamError(`${target.origin}: redirect without a usable location`);
      target = next;
      continue;
    }
    if (response.status === 200) return response;
    await response.body?.cancel();
    if (response.status === 404 || response.status === 410) throw new NotFound(`not found on ${target.origin}`);
    throw new UpstreamError(`${target.origin} answered ${response.status}`);
  }
  throw new UpstreamError(`${own}: too many redirects`);
}

/** The body, cut with an error past `max` bytes or when nothing comes for a while. */
export function bounded(body: ReadableStream<Uint8Array>, max: number, idle = IDLE_TIMEOUT): ReadableStream<Uint8Array> {
  const reader = body.getReader();
  let total = 0;
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      let timer: Timer | undefined;
      const late = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new UpstreamError("registry too slow: nothing received for a while")), idle);
      });
      try {
        const { done, value } = await Promise.race([reader.read(), late]);
        if (done) return controller.close();
        total += value.byteLength;
        if (total > max) throw new UpstreamError(`answer larger than ${max} bytes`);
        controller.enqueue(value);
      } catch (error) {
        reader.cancel().catch(() => {});
        controller.error(error);
      } finally {
        clearTimeout(timer);
      }
    },
    cancel: (reason) => reader.cancel(reason),
  });
}

/** The whole answer as text, bounded in size and total time. */
export async function readText(response: Response, max = MAX_METADATA, idle = IDLE_TIMEOUT, total = METADATA_TIMEOUT): Promise<string> {
  if (!response.body) return "";
  const decoder = new TextDecoder();
  const deadline = Date.now() + total;
  let text = "";
  try {
    for await (const chunk of bounded(response.body, max, idle)) {
      if (Date.now() > deadline) throw new UpstreamError("registry too slow: answer not complete in time");
      text += decoder.decode(chunk, { stream: true });
    }
  } catch (error) {
    throw error instanceof UpstreamError ? error : new UpstreamError(`answer cut: ${(error as Error).message}`);
  }
  return text + decoder.decode();
}

export type Upstreams = Record<EcosystemName, Upstream>;

export const PUBLIC: Upstreams = {
  npm: { base: "https://registry.npmjs.org", fileOrigins: [] },
  PyPI: { base: "https://pypi.org/simple", fileOrigins: ["https://files.pythonhosted.org"] },
  "crates.io": { base: "https://index.crates.io", fileOrigins: ["https://static.crates.io"] },
};

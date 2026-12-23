// The only place ido opens a connection: bounded, retried, never redirected, no personal data.
const USER_AGENT = "ido";
/** Decompressed. The largest npm documents weigh tens of megabytes. */
const MAX_BODY = 200 * 1024 * 1024;

export interface HttpOptions {
  retries: number;
  /** First wait between two attempts, doubled each time. */
  backoffMs: number;
  /** For one attempt, body included. */
  timeoutMs: number;
}

export const HTTP: HttpOptions = { retries: 3, backoffMs: 1000, timeoutMs: 120_000 };

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly fatal = false,
  ) {
    super(message);
  }
}

async function readBytes(response: Response, maxBytes: number): Promise<Uint8Array> {
  const length = Number(response.headers.get("content-length") ?? Number.NaN);
  if (Number.isFinite(length) && length > maxBytes) {
    await response.body?.cancel();
    throw new HttpError(`response larger than ${maxBytes} bytes`, undefined, true);
  }
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      throw new HttpError(`response larger than ${maxBytes} bytes`, undefined, true);
    }
    chunks.push(value);
  }
  const merged = Buffer.concat(chunks, size);
  return new Uint8Array(merged.buffer, merged.byteOffset, merged.byteLength);
}

/** Seconds of a Retry-After header, at most one minute; undefined when absent or a date. */
const retryAfter = (response: Response) => {
  const seconds = Number(response.headers.get("retry-after") ?? Number.NaN);
  return Number.isFinite(seconds) && seconds >= 0 ? Math.min(seconds, 60) * 1000 : undefined;
};

async function fetchWithRetry<T>(url: string, read: (response: Response) => Promise<T>, { retries, backoffMs, timeoutMs }: HttpOptions, accept: string, body?: unknown): Promise<T> {
  // The path stays out of the messages: only the host is needed to understand a failure.
  const { host } = new URL(url);
  for (let attempt = 0; ; attempt++) {
    let failure: HttpError;
    let wait = backoffMs * 2 ** attempt * (0.5 + Math.random() / 2);
    try {
      const response = await fetch(url, {
        method: body === undefined ? "GET" : "POST",
        headers: { "user-agent": USER_AGENT, accept, ...(body === undefined ? {} : { "content-type": "application/json" }) },
        body: body === undefined ? undefined : JSON.stringify(body),
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (response.ok) return await read(response);
      await response.body?.cancel();
      failure = new HttpError(`${host}: HTTP ${response.status}`, response.status);
      if (response.status !== 429 && response.status < 500) throw failure;
      wait = retryAfter(response) ?? wait;
    } catch (error) {
      if (error === failure! || (error instanceof HttpError && error.fatal)) throw error;
      const raw = error instanceof SyntaxError ? "invalid JSON" : error instanceof Error ? error.message : String(error);
      const safe = raw.replace(/https?:\/\/[^\s"'<>]+/gi, (m) => {
        try {
          return new URL(m).host;
        } catch {
          return "[url]";
        }
      });
      failure = new HttpError(`${host}: ${safe}`);
    }
    if (attempt >= retries) throw failure;
    await Bun.sleep(wait);
  }
}

/**
 * GET, or POST with a body, then `parse`. A network failure, a timeout, a 429, a 5xx and a body
 * `parse` refuses (truncated JSON) are tried again; any other status is final. Throws HttpError.
 */
export async function request<T>(url: string, parse: (text: string) => T, http: HttpOptions, body?: unknown, maxBytes = MAX_BODY): Promise<T> {
  return fetchWithRetry(
    url,
    async (response) => {
      const bytes = await readBytes(response, maxBytes);
      return parse(Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("utf8"));
    },
    http,
    "application/json, text/plain",
    body,
  );
}

/** Binary GET with the same retry, timeout and size limits as `request`. */
export async function requestBytes(url: string, http: HttpOptions, maxBytes = MAX_BODY): Promise<Uint8Array> {
  return fetchWithRetry(url, (response) => readBytes(response, maxBytes), http, "application/zip, application/octet-stream");
}

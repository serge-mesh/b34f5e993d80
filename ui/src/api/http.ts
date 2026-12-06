import createClient, { type Middleware } from "openapi-fetch";
import type { paths } from "./schema";
import { currentPageDataset } from "./dataset";
import { ApiError, networkError, toApiError } from "./errors";

export const API_BASE = "/api/ui/v1";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export function isMutating(method: string): boolean {
  return !SAFE_METHODS.has(method.toUpperCase());
}

/**
 * The protections every mutating request needs (core.md §12): `X-Picket-UI: 1`, which forces a
 * CORS preflight that core never approves. A body says what it is: JSON
 * (`Content-Type: application/json`; POST and PUT without a body send `{}`), or a file as it is
 * (`text/plain` or `application/octet-stream`, the Blob's own type: `request`); each endpoint
 * takes its own, and core refuses another with `415`. The session cookie goes with every
 * same-origin request; core reads it, the page can't (HttpOnly: api/session.ts).
 */
export function protectRequest(request: Request): Request {
  request.headers.set("Accept", "application/json");
  if (!isMutating(request.method)) return request;
  if (request.method !== "DELETE" && request.body === null) {
    const headers = new Headers(request.headers);
    headers.set("X-Picket-UI", "1");
    const dataset = currentPageDataset();
    if (dataset !== null) headers.set("X-Picket-Dataset", dataset);
    headers.set("Content-Type", "application/json");
    return new Request(request.url, {
      method: request.method,
      headers,
      body: "{}",
      signal: request.signal,
      credentials: "same-origin",
    });
  }
  request.headers.set("X-Picket-UI", "1");
  const dataset = currentPageDataset();
  if (dataset !== null) request.headers.set("X-Picket-Dataset", dataset);
  if (!request.headers.has("Content-Type")) request.headers.set("Content-Type", "application/json");
  return request;
}

const protectionMiddleware: Middleware = {
  onRequest({ request }) {
    return protectRequest(request);
  },
};

/** Only this client installs the middleware that supplies the mutation header. */
type CallerHeaders<H extends { "X-Picket-UI": "1" }> =
  Omit<H, "X-Picket-UI"> & Partial<Pick<H, "X-Picket-UI">>;

type ClientParameters<P> = P extends { header: infer H extends { "X-Picket-UI": "1" } }
  ? Omit<P, "header"> & (object extends CallerHeaders<H>
      ? { header?: CallerHeaders<H> }
      : { header: CallerHeaders<H> })
  : P;

type ClientOperation<O> = O extends { parameters: infer P }
  ? Omit<O, "parameters"> & { parameters: ClientParameters<P> }
  : O;

type ClientPaths = {
  [P in keyof paths]: { [M in keyof paths[P]]: ClientOperation<paths[P][M]> };
};

/** The typed client generated from core's OpenAPI document (api.md §7). */
export const client = createClient<ClientPaths>({
  baseUrl: "",
  credentials: "same-origin",
  // Resolve fetch at call time (tests stub it).
  fetch: (req: Request) => globalThis.fetch(req),
});
client.use(protectionMiddleware);

/**
 * Awaits an openapi-fetch call and returns its data, or throws an ApiError built from core's
 * error shape (or a network error).
 */
export async function unwrap<T>(
  call: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  let res: { data?: T; error?: unknown; response: Response };
  try {
    res = await call;
  } catch (e) {
    throw networkError(e);
  }
  if (!res.response.ok) throw toApiError(res.response, res.error ?? null);
  return res.data as T;
}

export type QueryValue = string | number | boolean | null | undefined;

export interface RequestOptions {
  query?: Record<string, QueryValue | QueryValue[]>;
  /**
   * A JSON value, or a Blob sent as it is with its own type: a file (`text/plain`,
   * `application/octet-stream`; api.md §7) or a JSON text (`application/json`, e.g. an export).
   */
  body?: unknown;
  signal?: AbortSignal;
  /** Return the raw Response (downloads); errors are still thrown. */
  raw?: boolean;
  headers?: Record<string, string>;
}

/** A request URL: `undefined` and `null` leave a parameter out; `""` sends it empty (e.g. `safety_check_against=`: none). */
export function buildUrl(path: string, query?: RequestOptions["query"]): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    const values = Array.isArray(v) ? v : [v];
    for (const x of values) {
      if (x === undefined || x === null) continue;
      qs.append(k, String(x));
    }
  }
  const s = qs.toString();
  return `${API_BASE}${path}${s ? `?${s}` : ""}`;
}

async function readBody(r: Response): Promise<unknown> {
  const type = r.headers.get("content-type") ?? "";
  if (r.status === 204) return undefined;
  if (type.includes("json")) {
    // A body that never arrived whole throws (a lost answer); one that isn't JSON reads as null.
    const text = await r.text();
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  }
  return await r.text();
}

/**
 * A plain request for paths the generated client doesn't know yet (endpoints a later core
 * wave adds), downloads, and anything needing the raw response. Same protections and errors.
 */
export async function request<T = unknown>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { ...opts.headers };
  const typed = Object.keys(headers).some((h) => h.toLowerCase() === "content-type");
  const init: RequestInit = { method, credentials: "same-origin", signal: opts.signal, headers };
  if (opts.body instanceof Blob) {
    init.body = opts.body;
    if (!typed) headers["Content-Type"] = opts.body.type || "application/octet-stream";
  } else if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    if (!typed) headers["Content-Type"] = "application/json";
  }
  let req = new Request(buildUrl(path, opts.query), init);
  req = protectRequest(req);
  let r: Response;
  try {
    r = await globalThis.fetch(req);
  } catch (e) {
    throw networkError(e);
  }
  if (!r.ok) {
    const body = await readBody(r).catch(() => null);
    throw toApiError(r, body, path.split("?")[0]);
  }
  if (opts.raw) return r as unknown as T;
  // An answer whose body never arrived whole is a lost answer, as a fetch that failed is: what
  // core did is unknown.
  try {
    return (await readBody(r)) as T;
  } catch (e) {
    throw networkError(e);
  }
}

export interface DownloadOptions {
  /** Cancels the download: the request, or the body while it arrives (which closes the connection). */
  signal?: AbortSignal;
  /** What has arrived of the body, and its Content-Length when the response gives one. */
  onProgress?: (received: number, total: number | null) => void;
}

/** Downloads a response as a file, named from Content-Disposition when core gives one. */
export async function download(path: string, query?: RequestOptions["query"], fallbackName = "download", opts: DownloadOptions = {}) {
  const r = await request<Response>("GET", path, { query, raw: true, signal: opts.signal });
  const blob = await readBlob(r, opts);
  const cd = r.headers.get("content-disposition") ?? "";
  const m = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(cd);
  const name = m?.[1] ? decodeURIComponent(m[1]) : fallbackName;
  saveBlob(blob, name);
}

/** Arrived body bytes gathered into one Blob part at a time (kept by the browser, off the script's heap). */
const GATHER_BYTES = 8 * 1024 * 1024;
/** Progress is reported at most once per this many bytes, and at the end. */
const PROGRESS_BYTES = 1024 * 1024;

const cancelled = () => new DOMException("The download was cancelled.", "AbortError");

/**
 * A response body as one Blob, read as it arrives so the page can show progress and stop it: a
 * cancel (`signal`) cancels the body, which closes the connection, so core ends its side (a
 * backup frees core's one backup slot when its stream ends, recovery/api.rs).
 */
async function readBlob(r: Response, { signal, onProgress }: DownloadOptions): Promise<Blob> {
  const type = r.headers.get("content-type") ?? "";
  if (!r.body) return r.blob();
  const length = Number(r.headers.get("content-length") ?? "");
  const total = r.headers.has("content-length") && Number.isSafeInteger(length) && length >= 0 ? length : null;
  const reader = r.body.getReader();
  const stop = () => void reader.cancel().catch(() => undefined);
  if (signal?.aborted) stop();
  signal?.addEventListener("abort", stop);
  const parts: Blob[] = [];
  let pending: Uint8Array<ArrayBuffer>[] = [];
  let pendingBytes = 0;
  let received = 0;
  let reported = 0;
  onProgress?.(0, total);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      // A cancelled body ends as if done: what arrived is incomplete.
      if (signal?.aborted) throw cancelled();
      if (done) break;
      pending.push(value);
      pendingBytes += value.byteLength;
      received += value.byteLength;
      if (pendingBytes >= GATHER_BYTES) {
        parts.push(new Blob(pending));
        pending = [];
        pendingBytes = 0;
      }
      if (received - reported >= PROGRESS_BYTES) {
        reported = received;
        onProgress?.(received, total);
      }
    }
  } finally {
    signal?.removeEventListener("abort", stop);
  }
  if (pending.length) parts.push(new Blob(pending));
  onProgress?.(received, total);
  return new Blob(parts, { type });
}

export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  // Only the file name part, so a name with slashes can't point anywhere else.
  a.download = name.split(/[\\/]/).pop() || "download";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export { ApiError };

// MIT License — Copyright (c) 2026 minpeter
//
// Read-only private R2 gateway served to Cloudflare Containers via `container.interceptOutboundHttp`
// (`http://runtime.r2/...`, keeping `enableInternet: false` inside burst microVMs).
//
// Designed with zero npm dependencies and erasable TypeScript syntax so it runs natively in both
// Cloudflare `workerd` (wrapped as `class R2Gateway extends WorkerEntrypoint` in `worker-entry.ts`)
// and Node 22+ unit tests (`node --test`).

export interface R2ObjectLike {
  readonly key: string;
  readonly size: number;
  readonly etag?: string;
  readonly httpEtag?: string;
  writeHttpMetadata?(headers: Headers): void;
}

export interface R2ObjectBodyLike extends R2ObjectLike {
  readonly body: ReadableStream<Uint8Array> | null;
}

export interface R2ListResultLike {
  readonly objects: ReadonlyArray<R2ObjectLike>;
  readonly truncated: boolean;
  readonly cursor?: string;
}

export interface R2BucketLike {
  get(key: string): Promise<R2ObjectBodyLike | null>;
  head(key: string): Promise<R2ObjectLike | null>;
  put?(
    key: string,
    value: ReadableStream<Uint8Array> | ArrayBuffer | ArrayBufferView | string | null,
    options?: Record<string, unknown>,
  ): Promise<R2ObjectLike | null>;
  delete?(keys: string | string[]): Promise<void>;
  list?(options?: {
    prefix?: string;
    limit?: number;
    cursor?: string;
  }): Promise<R2ListResultLike>;
}

export interface R2GatewayEnv {
  X86SIM_RUNTIME_R2?: R2BucketLike;
  /** Optional key prefix scoping all container & admin R2 reads/writes (e.g. `"ios-27.2"`). */
  X86SIM_RUNTIME_R2_PREFIX?: string;
}

const MAX_R2_KEY_LEN = 512;
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function validateSafeKeyPath(raw: string): string | null {
  const trimmed = raw.replace(/^\/+/, "");
  if (!trimmed || trimmed.length > MAX_R2_KEY_LEN) return null;
  if (
    trimmed.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(trimmed) ||
    /%2f|%5c|%2e|%00/i.test(trimmed)
  ) {
    return null;
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(trimmed);
  } catch {
    return null;
  }
  if (
    !decoded ||
    decoded.length > MAX_R2_KEY_LEN ||
    decoded.includes("\\") ||
    /[\x00-\x1f\x7f]/.test(decoded) ||
    decoded.includes("//")
  ) {
    return null;
  }

  const segments = decoded.split("/");
  if (segments.length === 0) return null;
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !SAFE_SEGMENT_RE.test(seg)) {
      return null;
    }
  }
  return segments.join("/");
}

/**
 * Validate and normalize an R2 object key from a URL pathname, optionally scoping it
 * beneath `prefix` (`X86SIM_RUNTIME_R2_PREFIX`). Rejects traversal, backslashes, NUL/control
 * bytes, percent-encoded separators, and empty/overlong keys.
 */
export function sanitizeR2ObjectKey(
  rawPath: string,
  prefix?: string,
): { ok: true; key: string } | { ok: false; code: string; message: string } {
  const normalizedKey = validateSafeKeyPath(rawPath);
  if (!normalizedKey) {
    return {
      ok: false,
      code: "INVALID_R2_KEY",
      message: "Invalid or unsafe R2 object key",
    };
  }

  const rawPrefix = prefix?.trim().replace(/^\/+|\/+$/g, "");
  if (!rawPrefix) {
    return { ok: true, key: normalizedKey };
  }

  const normalizedPrefix = validateSafeKeyPath(rawPrefix);
  if (!normalizedPrefix) {
    return {
      ok: false,
      code: "INVALID_R2_PREFIX",
      message: "Configured X86SIM_RUNTIME_R2_PREFIX is invalid",
    };
  }

  return { ok: true, key: `${normalizedPrefix}/${normalizedKey}` };
}

/**
 * Pure read-only handler for container outbound HTTP interception (`http://runtime.r2/...`).
 * Never exposes write/delete/list mutations to containers.
 */
export async function handleR2GatewayRequest(
  request: Request,
  env: Partial<R2GatewayEnv>,
): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return jsonResp(
      {
        ok: false,
        code: "METHOD_NOT_ALLOWED",
        message: "R2Gateway only allows read-only GET and HEAD requests",
      },
      405,
    );
  }

  const bucket = env.X86SIM_RUNTIME_R2;
  if (!bucket) {
    return jsonResp(
      {
        ok: false,
        code: "R2_BUCKET_UNBOUND",
        message: "X86SIM_RUNTIME_R2 binding is not configured",
      },
      503,
    );
  }

  let url: URL;
  try {
    url = new URL(request.url);
  } catch {
    return jsonResp(
      { ok: false, code: "INVALID_REQUEST", message: "Malformed request URL" },
      400,
    );
  }

  const keyCheck = sanitizeR2ObjectKey(url.pathname, env.X86SIM_RUNTIME_R2_PREFIX);
  if (!keyCheck.ok) {
    return jsonResp(
      { ok: false, code: keyCheck.code, message: keyCheck.message },
      400,
    );
  }

  if (method === "HEAD") {
    const headObj = await bucket.head(keyCheck.key);
    if (!headObj) {
      return jsonResp(
        { ok: false, code: "NOT_FOUND", message: `Object not found: ${keyCheck.key}` },
        404,
      );
    }
    const headers = new Headers();
    headObj.writeHttpMetadata?.(headers);
    if (headObj.httpEtag ?? headObj.etag) {
      headers.set("etag", headObj.httpEtag ?? headObj.etag ?? "");
    }
    headers.set("content-length", String(headObj.size));
    headers.set("cache-control", "private, no-store");
    return new Response(null, { status: 200, headers });
  }

  const obj = await bucket.get(keyCheck.key);
  if (!obj) {
    return jsonResp(
      { ok: false, code: "NOT_FOUND", message: `Object not found: ${keyCheck.key}` },
      404,
    );
  }

  const headers = new Headers();
  obj.writeHttpMetadata?.(headers);
  if (obj.httpEtag ?? obj.etag) {
    headers.set("etag", obj.httpEtag ?? obj.etag ?? "");
  }
  headers.set("content-length", String(obj.size));
  headers.set("cache-control", "private, no-store");
  if (!headers.has("content-type")) {
    headers.set(
      "content-type",
      keyCheck.key.endsWith(".json")
        ? "application/json; charset=utf-8"
        : "application/octet-stream",
    );
  }
  return new Response(obj.body, { status: 200, headers });
}

/**
 * Node-compatible `R2Gateway` class for local tests and direct invocation.
 * For Cloudflare `workerd`, `worker/src/worker-entry.ts` wraps `handleR2GatewayRequest`
 * inside `class R2Gateway extends WorkerEntrypoint<FleetWorkerEnv>` so `ctx.exports.R2Gateway`
 * binds cleanly to `container.interceptOutboundHttp("runtime.r2", ...)`.
 */
export class R2Gateway {
  protected readonly ctx: unknown;
  protected readonly env: Partial<R2GatewayEnv>;

  constructor(ctx: unknown, env: Partial<R2GatewayEnv> = {}) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    return handleR2GatewayRequest(request, this.env);
  }
}

// MIT License — Copyright (c) 2026 minpeter
//
// Bearer auth, constant-time token comparison, hardened IPv4/IPv6 SSRF validation,
// HTTP body/header helpers, and `/proxy/:leaseId/*` path canonicalization & allowlist.

export const DEFAULT_FLEET_ID = "global-fleet";
export const MAX_CONTROL_BODY_BYTES = 1_048_576; // 1 MiB

export const HOP_BY_HOP_HEADERS = new Set([
  "authorization",
  "cookie",
  "connection",
  "content-length",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
]);

export interface AuthEnv {
  FLEET_API_TOKEN?: string;
  FLEET_AGENT_TOKEN?: string;
  ALLOW_INSECURE_NO_AUTH?: string;
}

export function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function parseCsvList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i += 1) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get("authorization");
  if (!auth) return null;
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return match ? match[1].trim() : null;
}

export function safeDecodeUriComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export function makeStreamingRequestInit(
  method: string,
  headers: Headers,
  body: BodyInit | null | undefined,
): RequestInit {
  const init: RequestInit & { duplex?: "half" } = {
    method,
    headers,
    redirect: "manual",
  };
  if (body !== undefined && body !== null) {
    init.body = body;
    init.duplex = "half";
  }
  return init;
}

export function isAgentAuthRoute(pathname: string): boolean {
  return (
    pathname === "/nodes/heartbeat" ||
    pathname.startsWith("/admin/r2/") ||
    pathname.startsWith("/admin/burst/") ||
    /^\/nodes\/[^/]+\/slots\/[^/]+\/boot-complete$/.test(pathname)
  );
}

export function authenticateRequest(
  request: Request,
  env: AuthEnv,
  scope: "api" | "agent",
): Response | null {
  const tokenName = scope === "agent" ? "FLEET_AGENT_TOKEN" : "FLEET_API_TOKEN";
  const requiredToken =
    scope === "agent"
      ? env.FLEET_AGENT_TOKEN?.trim()
      : env.FLEET_API_TOKEN?.trim();

  if (!requiredToken) {
    if (env.ALLOW_INSECURE_NO_AUTH === "true") {
      return null;
    }
    return jsonResponse(
      {
        ok: false,
        code: "AUTH_NOT_CONFIGURED",
        message: `${tokenName} is not configured; set worker secret or ALLOW_INSECURE_NO_AUTH="true" for local-only dev`,
      },
      503,
    );
  }

  const provided = extractBearerToken(request);
  if (!provided || !constantTimeEqual(provided, requiredToken)) {
    return jsonResponse(
      {
        ok: false,
        code: "UNAUTHORIZED",
        message: `Invalid or missing ${tokenName} bearer token`,
      },
      401,
    );
  }
  return null;
}

export type JsonBodyReadResult<T> =
  | { ok: true; data: T }
  | { ok: false; status: 400 | 413; message: string };

export async function readJsonBody<T>(
  request: Request,
): Promise<JsonBodyReadResult<T>> {
  const contentLength = request.headers.get("content-length");
  if (contentLength) {
    const parsedLen = Number.parseInt(contentLength, 10);
    if (Number.isFinite(parsedLen) && parsedLen > MAX_CONTROL_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        message: `Request body exceeds ${MAX_CONTROL_BODY_BYTES} byte limit`,
      };
    }
  }

  let text = "";
  if (request.body) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder();
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > MAX_CONTROL_BODY_BYTES) {
            await reader.cancel().catch(() => {});
            return {
              ok: false,
              status: 413,
              message: `Request body exceeds ${MAX_CONTROL_BODY_BYTES} byte limit`,
            };
          }
          text += decoder.decode(value, { stream: true });
        }
      }
      text += decoder.decode();
    } finally {
      reader.releaseLock();
    }
  } else {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > MAX_CONTROL_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        message: `Request body exceeds ${MAX_CONTROL_BODY_BYTES} byte limit`,
      };
    }
    text = new TextDecoder().decode(buf);
  }
  if (!text.trim()) return { ok: true, data: {} as T };
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        status: 400,
        message: "JSON body must be an object",
      };
    }
    return { ok: true, data: parsed as T };
  } catch {
    return { ok: false, status: 400, message: "Malformed JSON body" };
  }
}

const BLOCKED_METADATA_HOSTS = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
]);

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIpv6Groups(rawHost: string): number[] | null {
  let host = rawHost;
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (!host.includes(":")) return null;

  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }

  const lastColon = host.lastIndexOf(":");
  const tail = host.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4Octets(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    host = `${host.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = host.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const groups: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(token)) return null;
      groups.push(Number.parseInt(token, 16));
    }
    return groups;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1]);
  if (!right) return null;

  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function checkIpv4Policy(
  octets: [number, number, number, number],
  requirePublic: boolean,
): string | null {
  const [a, b, c] = octets;
  if (a === 0) return "unspecified IPv4 range (0.0.0.0/8)";
  if (a === 169 && b === 254) {
    return "link-local / cloud metadata IPv4 range (169.254.0.0/16)";
  }
  if (!requirePublic) return null;

  if (a === 127) return "loopback IPv4 range (127.0.0.0/8)";
  if (a === 10) return "private RFC1918 IPv4 range (10.0.0.0/8)";
  if (a === 172 && b >= 16 && b <= 31) {
    return "private RFC1918 IPv4 range (172.16.0.0/12)";
  }
  if (a === 192 && b === 168) {
    return "private RFC1918 IPv4 range (192.168.0.0/16)";
  }
  if (a === 192 && b === 0 && c === 0) {
    return "IETF protocol assignment IPv4 range (192.0.0.0/24)";
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return "benchmarking IPv4 range (198.18.0.0/15)";
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return "shared CGNAT IPv4 range (100.64.0.0/10)";
  }
  if (a >= 224) return "multicast/reserved IPv4 range (224.0.0.0/4+)";
  return null;
}

function extractTrailingIpv4(groups: number[]): [number, number, number, number] {
  return [
    (groups[6] >> 8) & 0xff,
    groups[6] & 0xff,
    (groups[7] >> 8) & 0xff,
    groups[7] & 0xff,
  ];
}

function checkIpv6Policy(groups: number[], requirePublic: boolean): string | null {
  const isAllZero = groups.every((g) => g === 0);
  if (isAllZero) return "unspecified IPv6 address (::)";

  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const v4Reason = checkIpv4Policy(extractTrailingIpv4(groups), requirePublic);
    return v4Reason ? `IPv4-mapped IPv6 (${v4Reason})` : null;
  }

  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0xffff &&
    groups[5] === 0
  ) {
    const v4Reason = checkIpv4Policy(extractTrailingIpv4(groups), requirePublic);
    return v4Reason ? `IPv4-translated IPv6 (${v4Reason})` : null;
  }

  if (
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    const v4Reason = checkIpv4Policy(extractTrailingIpv4(groups), requirePublic);
    return v4Reason ? `NAT64 embedded IPv4 (${v4Reason})` : null;
  }

  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    (groups[6] !== 0 || groups[7] > 1)
  ) {
    const v4Reason = checkIpv4Policy(extractTrailingIpv4(groups), requirePublic);
    return v4Reason ? `IPv4-compatible IPv6 (${v4Reason})` : null;
  }

  if (groups[0] === 0x2002) {
    const v4: [number, number, number, number] = [
      (groups[1] >> 8) & 0xff,
      groups[1] & 0xff,
      (groups[2] >> 8) & 0xff,
      groups[2] & 0xff,
    ];
    const v4Reason = checkIpv4Policy(v4, requirePublic);
    if (v4Reason) return `6to4 embedded IPv4 (${v4Reason})`;
  }

  if ((groups[0] & 0xffc0) === 0xfe80) {
    return "link-local IPv6 range (fe80::/10)";
  }
  if ((groups[0] & 0xffc0) === 0xfec0) {
    return "deprecated site-local IPv6 range (fec0::/10)";
  }
  if (
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  ) {
    return "cloud metadata IPv6 address (fd00:ec2::254)";
  }

  if (!requirePublic) return null;

  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  ) {
    return "loopback IPv6 address (::1)";
  }
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return "NAT64 local-use IPv6 range (64:ff9b:1::/48)";
  }
  if (
    groups[0] === 0x0100 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0
  ) {
    return "discard-only IPv6 range (100::/64)";
  }
  if (groups[0] === 0x2001 && groups[1] === 0x0000) {
    return "Teredo tunneling IPv6 range (2001::/32)";
  }
  if ((groups[0] & 0xfe00) === 0xfc00) {
    return "unique-local IPv6 range (fc00::/7)";
  }
  if ((groups[0] & 0xff00) === 0xff00) {
    return "multicast IPv6 range (ff00::/8)";
  }
  if (groups[0] === 0x2001 && groups[1] === 0x0db8) {
    return "documentation IPv6 range (2001:db8::/32)";
  }
  return null;
}

export interface ValidateEndpointOptions {
  requireHttps: boolean;
  allowedHostSuffixes?: string[];
}

/**
 * Validate heartbeat `endpointUrl` against SSRF hazards.
 */
export function validateEndpointUrl(
  rawUrl: string,
  requireHttpsOrOpts: boolean | ValidateEndpointOptions,
): { ok: true; normalized: string } | { ok: false; message: string } {
  const opts: ValidateEndpointOptions =
    typeof requireHttpsOrOpts === "boolean"
      ? { requireHttps: requireHttpsOrOpts }
      : requireHttpsOrOpts;

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, message: "endpointUrl must be a valid absolute URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      ok: false,
      message: `Unsupported endpointUrl protocol '${parsed.protocol}' (only http/https allowed)`,
    };
  }
  if (opts.requireHttps && parsed.protocol !== "https:") {
    return {
      ok: false,
      message:
        "REQUIRE_HTTPS_ENDPOINTS is enabled; endpointUrl must use https:// (e.g. Cloudflare Tunnel)",
    };
  }
  if (parsed.username || parsed.password) {
    return {
      ok: false,
      message: "endpointUrl must not embed basic-auth credentials",
    };
  }
  if (parsed.search || parsed.hash) {
    return {
      ok: false,
      message: "endpointUrl must not include query parameters or fragments",
    };
  }

  const rawHost = parsed.hostname.toLowerCase();
  const isBracketedV6 = rawHost.startsWith("[") && rawHost.endsWith("]");
  const unbracketed = isBracketedV6 ? rawHost.slice(1, -1) : rawHost;
  const hostNormalized = unbracketed.replace(/\.+$/, "");

  if (!hostNormalized || hostNormalized.includes("..")) {
    return { ok: false, message: "endpointUrl has an invalid hostname" };
  }

  if (BLOCKED_METADATA_HOSTS.has(hostNormalized)) {
    return {
      ok: false,
      message: `endpointUrl host '${hostNormalized}' is blocked (cloud metadata SSRF guard)`,
    };
  }

  const ipv4 = parseIpv4Octets(hostNormalized);
  if (ipv4) {
    const reason = checkIpv4Policy(ipv4, opts.requireHttps);
    if (reason) {
      return {
        ok: false,
        message: `endpointUrl host '${hostNormalized}' is blocked (${reason})`,
      };
    }
  } else {
    const ipv6 = parseIpv6Groups(rawHost);
    if (ipv6) {
      const reason = checkIpv6Policy(ipv6, opts.requireHttps);
      if (reason) {
        return {
          ok: false,
          message: `endpointUrl host '${rawHost}' is blocked (${reason})`,
        };
      }
    } else if (opts.requireHttps) {
      if (
        hostNormalized === "localhost" ||
        hostNormalized.endsWith(".localhost") ||
        hostNormalized.endsWith(".local") ||
        hostNormalized.endsWith(".internal")
      ) {
        return {
          ok: false,
          message: `endpointUrl host '${hostNormalized}' is blocked in REQUIRE_HTTPS_ENDPOINTS mode`,
        };
      }
    }
  }

  const suffixes = (opts.allowedHostSuffixes ?? [])
    .map((s) => s.trim().toLowerCase().replace(/\.+$/, ""))
    .filter(Boolean);
  if (suffixes.length > 0) {
    const matched = suffixes.some((suffix) => {
      if (suffix.startsWith(".")) {
        return (
          hostNormalized.endsWith(suffix) &&
          hostNormalized.length > suffix.length
        );
      }
      return hostNormalized === suffix || hostNormalized.endsWith(`.${suffix}`);
    });
    if (!matched) {
      return {
        ok: false,
        message: `endpointUrl host '${hostNormalized}' is not in ALLOWED_ENDPOINT_HOST_SUFFIXES`,
      };
    }
  }

  return {
    ok: true,
    normalized: `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, ""),
  };
}

/**
 * Strictly canonicalize and authorize `/proxy/:leaseId/<restPath>` so a lease holder
 * can ONLY access data-plane routes bound to `leasedSlotId`.
 */
export function canonicalizeAndAuthorizeProxyPath(
  rawRestPath: string,
  leasedSlotId: string,
):
  | { ok: true; canonicalPath: string }
  | { ok: false; status: 400 | 403; code: string; message: string } {
  if (!rawRestPath || !rawRestPath.startsWith("/")) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_PROXY_PATH",
      message: "Proxy path must start with '/'",
    };
  }

  if (
    rawRestPath.includes("\\") ||
    rawRestPath.includes("//") ||
    /[\x00-\x1f\x7f]/.test(rawRestPath) ||
    /%2e|%2f|%5c|%00/i.test(rawRestPath)
  ) {
    return {
      ok: false,
      status: 400,
      code: "INVALID_PROXY_PATH",
      message: "Proxy path contains forbidden traversal or control characters",
    };
  }

  const rawSegments = rawRestPath.slice(1).split("/");
  const decodedSegments: string[] = [];
  for (const seg of rawSegments) {
    if (!seg) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_PROXY_PATH",
        message: "Proxy path contains empty segment",
      };
    }
    const decoded = safeDecodeUriComponent(seg);
    if (decoded === null) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_PROXY_PATH",
        message: "Malformed percent-encoding in proxy path",
      };
    }
    if (
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      /%2e|%2f|%5c|%00/i.test(decoded) ||
      /[\x00-\x1f\x7f]/.test(decoded)
    ) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_PROXY_PATH",
        message: "Path traversal or invalid segment in proxy path",
      };
    }
    decodedSegments.push(decoded);
  }

  // 1. `/ws/slot/<leasedSlotId>` (exact WebSocket stream for this leased slot)
  if (
    decodedSegments.length === 3 &&
    decodedSegments[0] === "ws" &&
    decodedSegments[1] === "slot" &&
    decodedSegments[2] === leasedSlotId
  ) {
    return {
      ok: true,
      canonicalPath: `/ws/slot/${encodeURIComponent(leasedSlotId)}`,
    };
  }

  // 2. `/slot/<leasedSlotId>` or `/slot/<leasedSlotId>/<subpath...>` (slot-scoped data plane)
  if (
    decodedSegments.length >= 2 &&
    decodedSegments[0] === "slot" &&
    decodedSegments[1] === leasedSlotId
  ) {
    const restEncoded = decodedSegments
      .slice(2)
      .map((s) => encodeURIComponent(s))
      .join("/");
    return {
      ok: true,
      canonicalPath: restEncoded
        ? `/slot/${encodeURIComponent(leasedSlotId)}/${restEncoded}`
        : `/slot/${encodeURIComponent(leasedSlotId)}`,
    };
  }

  return {
    ok: false,
    status: 403,
    code: "PROXY_PATH_FORBIDDEN",
    message: `Proxy path '${rawRestPath}' is not allowed for lease bound to slot '${leasedSlotId}' (permitted: /slot/${leasedSlotId}/* and /ws/slot/${leasedSlotId})`,
  };
}

export function isWebSocketUpgradeRequest(request: Request): boolean {
  const upgrade = request.headers.get("upgrade");
  return upgrade !== null && upgrade.toLowerCase() === "websocket";
}

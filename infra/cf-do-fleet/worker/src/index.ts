// MIT License — Copyright (c) 2026 minpeter
//
// Cloudflare Worker + SQLite Durable Object (`FleetCoordinatorDO`) for the
// Hybrid 300-slot iOS Simulator Fleet (Bare-Metal Linux x86sim + CF Containers Burst).
//
// Production-hardened control plane:
// - Fail-closed bearer auth BEFORE DO routing or SQLite hydration + `ALLOWED_FLEET_IDS` allowlist
// - Strict token separation (`FLEET_AGENT_TOKEN` vs `FLEET_API_TOKEN`, zero fallback)
// - Incremental O(1) row-level SQLite persistence (`drainMutations()`)
// - DO interleaving safety: alarm synced BEFORE external fetch, in-flight Idempotency-Key
//   coalescing, two-phase `provisioning` leases, and post-await compensation parking
// - Zero dropped `reapExpired()` transitions across `acquire`/`renew`/`status`/`alarm`/`proxy`
// - Transactional acquire rollback, circuit breaker & automatic cross-tier failover
// - Separate cold-boot/container-wake timeout (default 180s) vs warm dispatch timeout (15s)
// - Strict slot-scoped `/proxy/:leaseId/*` path canonicalization & allowlist + streaming body
// - Hardened IPv4/IPv6/IPv4-mapped/trailing-dot SSRF validation + host-suffix allowlist

import { BurstSimulatorContainer } from "./burst-container.ts";
import {
  handleR2GatewayRequest,
  R2Gateway,
  sanitizeR2ObjectKey,
  type R2BucketLike,
} from "./r2-gateway.ts";
import {
  FleetScheduler,
  isSafeIdentifier,
  MAX_IDEMPOTENCY_KEY_LEN,
  slotKey,
  type AcquireLeaseRequest,
  type FleetLease,
  type FleetNode,
  type FleetSlot,
  type HeartbeatDriftSlot,
  type NodeHeartbeatInput,
  type ReapResult,
  type ReleaseTransition,
  type SchedulerConfig,
} from "./scheduler.ts";

export {
  BurstSimulatorContainer,
  handleR2GatewayRequest,
  R2Gateway,
  sanitizeR2ObjectKey,
};

// Minimal structural Cloudflare Workers / Durable Objects runtime interfaces
// so this module runs cleanly in both Cloudflare `workerd` and Node 22+ tests
// without requiring npm installs.

export interface SqlStorageCursor<T = Record<string, unknown>> {
  toArray(): T[];
}

export interface SqlStorage {
  exec<T = Record<string, unknown>>(
    query: string,
    ...bindings: unknown[]
  ): SqlStorageCursor<T>;
}

export interface DurableObjectStorage {
  sql: SqlStorage;
  getAlarm(): Promise<number | null>;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  deleteAlarm(): Promise<void>;
  transactionSync?<T>(closure: () => T): T;
}

export interface DurableObjectState {
  storage: DurableObjectStorage;
  blockConcurrencyWhile?<T>(callback: () => Promise<T>): Promise<T>;
  waitUntil?(promise: Promise<unknown>): void;
}

export interface DurableObjectStub {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStub;
}

export interface WorkerExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
}

export interface FleetWorkerEnv {
  FLEET_COORDINATOR: DurableObjectNamespace;
  /** Optional Cloudflare Containers DO namespace binding for Priority-2 burst overflow. */
  BURST_CONTAINER?: DurableObjectNamespace;
  /** Optional private R2 bucket serving SquashFS/AOT runtime assets over `R2Gateway` (`enableInternet: false`). */
  X86SIM_RUNTIME_R2?: R2BucketLike;
  /** Optional key prefix scoping R2 runtime reads/writes (e.g. `"ios-27.2"`). */
  X86SIM_RUNTIME_R2_PREFIX?: string;
  /** Internal outbound intercept hostname for `R2Gateway` (default `"runtime.r2"`). */
  X86SIM_RUNTIME_R2_HOST?: string;
  /** Optional Cloudflare Container Snapshot ID (Warm Snapshot v2 or Base Snapshot) for fast restores. */
  X86SIM_SNAPSHOT_ID?: string;
  /** Optional explicit iOS runtime directory ID (e.g. `"ios-27.2-24B8117-arm64"`). */
  X86SIM_RUNTIME_ID?: string;
  /** Optional R2 manifest path (default `"manifest.json"`). */
  X86SIM_RUNTIME_MANIFEST_PATH?: string;
  /** Optional pinned SHA-256 hex digest of `manifest.json`. */
  X86SIM_RUNTIME_MANIFEST_SHA256?: string;
  /** Optional single-slot warm device alias inside Warm Snapshot v2 (default `"cf-warm"`). */
  X86SIM_BURST_DEVICE_NAME?: string;
  /** Explicit opt-in (`"true"`) to enable `/admin/r2/*` and `/admin/burst/*` snapshot-build routes (agent-token protected). */
  ALLOW_BURST_ADMIN?: string;
  /** Bearer token protecting control-plane API calls (`/leases/*`, `/fleet/status`, `/proxy/*`). */
  FLEET_API_TOKEN?: string;
  /** Bearer token authenticating node heartbeats, boot-complete, and outbound node-agent calls. */
  FLEET_AGENT_TOKEN?: string;
  /** Explicit local-only opt-in (`"true"`) to disable auth when tokens are unset. Defaults to fail-closed. */
  ALLOW_INSECURE_NO_AUTH?: string;
  /** Comma-separated allowlist of fleet DO names (defaults to `"global-fleet"`). */
  ALLOWED_FLEET_IDS?: string;
  /** Optional comma-separated allowlist of permitted heartbeat endpoint hostnames or `.suffix`es. */
  ALLOWED_ENDPOINT_HOST_SUFFIXES?: string;
  /** Non-secret scheduler defaults from `wrangler.jsonc`. */
  DEFAULT_MIN_FREE_RAM_PCT?: string;
  DEFAULT_LEASE_TTL_MS?: string;
  MAX_LEASE_TTL_MS?: string;
  HEARTBEAT_STALE_MS?: string;
  CIRCUIT_BREAKER_THRESHOLD?: string;
  CIRCUIT_BREAKER_COOLDOWN_MS?: string;
  /** Outbound warm node/container dispatch timeout in milliseconds (default 15000). */
  DISPATCH_TIMEOUT_MS?: string;
  /** Outbound bare-metal cold-boot dispatch timeout in milliseconds (default 180000). */
  COLD_BOOT_DISPATCH_TIMEOUT_MS?: string;
  /** Optional explicit cold-boot semaphore timeout in milliseconds (defaults to >= COLD_BOOT_DISPATCH_TIMEOUT_MS). */
  COLD_BOOT_TIMEOUT_MS?: string;
  /** Optional explicit combined burst-container wake timeout in milliseconds (auto-scales to 300000 when R2 hydration is configured). */
  BURST_WAKE_DISPATCH_TIMEOUT_MS?: string;
  /** Optional burst container readiness/boot timeouts mirrored for aligned coordinator budgets. */
  BURST_READY_TIMEOUT_MS?: string;
  BURST_BOOT_TIMEOUT_MS?: string;
  X86SIM_RUNTIME_BUCKET_URL?: string;
  X86SIM_RUNTIME_ARCHIVE_URL?: string;
  /** Max placement + dispatch attempts before failing acquire (default 3). */
  MAX_ACQUIRE_ATTEMPTS?: string;
  /** When "true", DO actively dispatches thaw/boot/freeze/stop/wake/sleep to backing nodes. */
  DISPATCH_NODE_ACTIONS?: string;
  /** When "true", require `https://` public node endpoint URLs (recommended in prod with Cloudflare Tunnel). */
  REQUIRE_HTTPS_ENDPOINTS?: string;
  /** Optional custom fetch override for unit/integration tests. */
  fetchImpl?: typeof fetch;
  /** Optional clock override for deterministic tests. */
  nowMs?: () => number;
}

export interface DispatchAttemptOutcome {
  dispatched: boolean;
  ok: boolean;
  target: "bare-metal" | "cf-container-binding" | "cf-container-http" | "none";
  action?: string;
  status?: number;
  error?: string;
  evictionDispatches?: Array<{
    slotId: string;
    ok: boolean;
    status?: number;
    error?: string;
  }>;
}

export interface FailoverRecord {
  attempt: number;
  nodeId: string;
  slotId: string;
  tier: string;
  action: string;
  status?: number;
  error: string;
  circuitOpened: boolean;
}

interface InflightAcquireOutcome {
  ok: boolean;
  status: number;
  payload: Record<string, unknown>;
  leaseId?: string;
}

const MAX_CONTROL_BODY_BYTES = 1_048_576; // 1 MiB

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function parseCsvList(value: string | undefined): string[] {
  if (!value) return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function constantTimeEqual(a: string, b: string): boolean {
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

function extractBearerToken(request: Request): string | null {
  const auth = request.headers.get("authorization");
  if (!auth) return null;
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return match ? match[1].trim() : null;
}

function safeDecodeUriComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function makeStreamingRequestInit(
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

function isAgentAuthRoute(pathname: string): boolean {
  return (
    pathname === "/nodes/heartbeat" ||
    pathname.startsWith("/admin/r2/") ||
    pathname.startsWith("/admin/burst/") ||
    /^\/nodes\/[^/]+\/slots\/[^/]+\/boot-complete$/.test(pathname)
  );
}

function authenticateRequest(
  request: Request,
  env: Partial<FleetWorkerEnv>,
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

type JsonBodyReadResult<T> =
  | { ok: true; data: T }
  | { ok: false; status: 400 | 413; message: string };

async function readJsonBody<T>(request: Request): Promise<JsonBodyReadResult<T>> {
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

  // Strip optional zone index if ever present.
  const zoneIdx = host.indexOf("%");
  if (zoneIdx !== -1) {
    host = host.slice(0, zoneIdx);
  }

  // Handle dotted-quad IPv4 suffix (e.g. `::ffff:169.254.169.254`).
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
  // Always block unspecified (0.0.0.0/8) and link-local / cloud metadata (169.254.0.0/16).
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

  // IPv4-mapped IPv6 `::ffff:0:0/96`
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

  // IPv4-translated IPv6 `::ffff:0:0:0/96` (RFC 2765)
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

  // NAT64 well-known prefix `64:ff9b::/96` (RFC 6052)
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

  // Deprecated IPv4-compatible IPv6 `::/96` (excluding `::` and `::1`)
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

  // 6to4 `2002::/16` embedded IPv4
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

  // Always block IPv6 link-local `fe80::/10`, deprecated site-local `fec0::/10`,
  // and AWS IMDSv2 IPv6 `fd00:ec2::254`.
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

  // Loopback `::1`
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
  // NAT64 local-use `64:ff9b:1::/48` (RFC 8215)
  if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0x0001) {
    return "NAT64 local-use IPv6 range (64:ff9b:1::/48)";
  }
  // Discard-only `100::/64` (RFC 6666)
  if (
    groups[0] === 0x0100 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0
  ) {
    return "discard-only IPv6 range (100::/64)";
  }
  // Teredo `2001::/32` (RFC 4380)
  if (groups[0] === 0x2001 && groups[1] === 0x0000) {
    return "Teredo tunneling IPv6 range (2001::/32)";
  }
  // ULA `fc00::/7` (includes `fd00::/8`)
  if ((groups[0] & 0xfe00) === 0xfc00) {
    return "unique-local IPv6 range (fc00::/7)";
  }
  // Multicast `ff00::/8`
  if ((groups[0] & 0xff00) === 0xff00) {
    return "multicast IPv6 range (ff00::/8)";
  }
  // Documentation `2001:db8::/32`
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
 * Validate heartbeat `endpointUrl` against SSRF hazards:
 * - Only `http:` / `https:` (and `https:` only when `requireHttps` is enabled)
 * - No embedded basic-auth credentials, queries, or fragments
 * - Normalizes trailing dots (`metadata.google.internal.`) and parses IPv4/IPv6 numerically
 *   (including `::ffff:0:0/96` IPv4-mapped IPv6 and `2002::/16` 6to4)
 * - Blocks metadata/link-local/unspecified always; blocks loopback/RFC1918/ULA/CGNAT/internal
 *   hosts when `requireHttps` is true
 * - Optional `allowedHostSuffixes` allowlist to block arbitrary domain token exfiltration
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

  // Normalize hostname: lowercase, strip IPv6 brackets and trailing FQDN dots.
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
      // Production hostname hygiene: block local/internal pseudo-TLDs.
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
        return hostNormalized.endsWith(suffix) && hostNormalized.length > suffix.length;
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
 * can ONLY access data-plane routes bound to `leasedSlotId` and NEVER escalate to:
 * - another tenant's slot (`/ws/slot/<other>`, `/slot/<other>/*`)
 * - host lifecycle controls (`/slots/:id/stop`, `freeze`, `rotate`, `boot`, `sleep`, `wake`)
 * - container DO internal routes (`/_container/*`) or host-wide enumeration (`/health`, `/slots`)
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

  // Reject backslashes, control characters, NUL bytes, double slashes, and encoded traversal/separators.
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

  // Strict allowlist:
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

const HOP_BY_HOP_HEADERS = new Set([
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

function isWebSocketUpgradeRequest(request: Request): boolean {
  const upgrade = request.headers.get("upgrade");
  return upgrade !== null && upgrade.toLowerCase() === "websocket";
}

/**
 * Single-writer SQLite Durable Object coordinating heterogeneous simulator leases,
 * admission control, warm bundle affinity, transactional failover, alarm-driven reaping,
 * Cloudflare Containers burst execution, and slot-scoped HTTP/WebSocket reverse proxying.
 */
export class FleetCoordinatorDO {
  private readonly ctx: DurableObjectState;
  private readonly env: Partial<FleetWorkerEnv>;
  private readonly scheduler: FleetScheduler;
  private hydrated = false;
  private readonly inflightIdempotency = new Map<
    string,
    {
      owner: string;
      bundleId: string | null;
      promise: Promise<InflightAcquireOutcome>;
    }
  >();
  /** Ref-counted `nodeId::slotId` keys currently awaiting park dispatch (excluded from acquire). */
  private readonly parkingSlotKeys = new Map<string, number>();
  /** Lease IDs currently mid-dispatch in this live isolate (protected across SQLite rollback rehydration). */
  private readonly activeProvisioningLeaseIds = new Set<string>();
  /** Orphaned `provisioning` leases recovered during cold hydration awaiting compensation park. */
  private pendingOrphanParks: ReleaseTransition[] = [];

  constructor(ctx: DurableObjectState, env: Partial<FleetWorkerEnv> = {}) {
    this.ctx = ctx;
    this.env = env;
    const coldBootDispatchTimeoutMs = parseIntEnv(
      env.COLD_BOOT_DISPATCH_TIMEOUT_MS,
      180_000,
    );
    const burstWakeDispatchTimeoutMs = this.computeBurstWakeDispatchTimeoutMs(
      coldBootDispatchTimeoutMs,
    );
    const coldBootTimeoutMs = Math.max(
      coldBootDispatchTimeoutMs,
      parseIntEnv(env.COLD_BOOT_TIMEOUT_MS, coldBootDispatchTimeoutMs),
    );
    const cfg: Partial<SchedulerConfig> = {
      defaultMinFreeRamPct: parseIntEnv(env.DEFAULT_MIN_FREE_RAM_PCT, 15),
      defaultLeaseTtlMs: parseIntEnv(env.DEFAULT_LEASE_TTL_MS, 300_000),
      maxLeaseTtlMs: parseIntEnv(env.MAX_LEASE_TTL_MS, 3_600_000),
      heartbeatStaleMs: parseIntEnv(env.HEARTBEAT_STALE_MS, 90_000),
      coldBootTimeoutMs,
      provisioningTimeoutMs:
        Math.max(coldBootDispatchTimeoutMs, burstWakeDispatchTimeoutMs) +
        15_000,
      circuitBreakerThreshold: parseIntEnv(env.CIRCUIT_BREAKER_THRESHOLD, 2),
      circuitBreakerCooldownMs: parseIntEnv(
        env.CIRCUIT_BREAKER_COOLDOWN_MS,
        30_000,
      ),
    };
    this.scheduler = new FleetScheduler(cfg);
  }

  private computeBurstWakeDispatchTimeoutMs(
    coldBootDispatchTimeoutMs: number,
  ): number {
    if (this.env.BURST_WAKE_DISPATCH_TIMEOUT_MS?.trim()) {
      return parseIntEnv(this.env.BURST_WAKE_DISPATCH_TIMEOUT_MS, 300_000);
    }
    const hasSnapshot = Boolean(this.env.X86SIM_SNAPSHOT_ID?.trim());
    const hasInternalR2 = Boolean(this.env.X86SIM_RUNTIME_R2);
    const hasLegacyRuntimeHydration = Boolean(
      this.env.X86SIM_RUNTIME_BUCKET_URL?.trim() ||
        this.env.X86SIM_RUNTIME_ARCHIVE_URL?.trim(),
    );
    const defaultReadyMs = hasSnapshot
      ? 60_000
      : hasInternalR2
        ? 180_000
        : hasLegacyRuntimeHydration
          ? 120_000
          : 15_000;
    const readyMs = parseIntEnv(
      this.env.BURST_READY_TIMEOUT_MS,
      defaultReadyMs,
    );
    const bootMs = parseIntEnv(
      this.env.BURST_BOOT_TIMEOUT_MS,
      coldBootDispatchTimeoutMs,
    );
    return readyMs + bootMs;
  }

  private burstWakeDispatchTimeoutMs(): number {
    return this.computeBurstWakeDispatchTimeoutMs(
      this.coldBootDispatchTimeoutMs(),
    );
  }

  private ensureHydratedBeforeAccess(): void {
    if (!this.hydrated) {
      this.ensureSchemaAndHydrate();
    }
  }

  private addParkingKeys(keys: Iterable<string>): void {
    for (const key of keys) {
      this.parkingSlotKeys.set(key, (this.parkingSlotKeys.get(key) ?? 0) + 1);
    }
  }

  private removeParkingKeys(keys: Iterable<string>): void {
    for (const key of keys) {
      const next = (this.parkingSlotKeys.get(key) ?? 0) - 1;
      if (next <= 0) {
        this.parkingSlotKeys.delete(key);
      } else {
        this.parkingSlotKeys.set(key, next);
      }
    }
  }

  private async withParkingSlotKeys<T>(
    keys: string[],
    fn: () => Promise<T>,
  ): Promise<T> {
    if (keys.length === 0) return fn();
    this.addParkingKeys(keys);
    try {
      return await fn();
    } finally {
      this.removeParkingKeys(keys);
    }
  }

  private now(): number {
    return this.env.nowMs ? this.env.nowMs() : Date.now();
  }

  private getFetch(): typeof fetch {
    return this.env.fetchImpl ?? fetch;
  }

  private shouldDispatchNodeActions(): boolean {
    return this.env.DISPATCH_NODE_ACTIONS === "true";
  }

  private dispatchTimeoutMs(): number {
    return parseIntEnv(this.env.DISPATCH_TIMEOUT_MS, 15_000);
  }

  private coldBootDispatchTimeoutMs(): number {
    return parseIntEnv(this.env.COLD_BOOT_DISPATCH_TIMEOUT_MS, 180_000);
  }

  private maxAcquireAttempts(): number {
    return Math.min(10, parseIntEnv(this.env.MAX_ACQUIRE_ATTEMPTS, 3));
  }

  private requireHttpsEndpoints(): boolean {
    return this.env.REQUIRE_HTTPS_ENDPOINTS === "true";
  }

  private allowedEndpointHostSuffixes(): string[] {
    return parseCsvList(this.env.ALLOWED_ENDPOINT_HOST_SUFFIXES);
  }

  private ensureSchemaAndHydrate(): void {
    if (this.hydrated) return;
    const sql = this.ctx.storage.sql;

    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleet_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleet_nodes (
        node_id TEXT PRIMARY KEY,
        payload TEXT NOT NULL
      );
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleet_slots (
        node_id TEXT NOT NULL,
        slot_id TEXT NOT NULL,
        payload TEXT NOT NULL,
        PRIMARY KEY (node_id, slot_id)
      );
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS fleet_leases (
        lease_id TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL,
        payload TEXT NOT NULL
      );
    `);
    sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_fleet_leases_expires
      ON fleet_leases (expires_at_ms);
    `);

    const metaRows = sql
      .exec<{ key: string; value: string }>(
        "SELECT key, value FROM fleet_meta WHERE key = ?",
        "lease_seq",
      )
      .toArray();
    const leaseSeq =
      metaRows.length > 0 ? Number.parseInt(metaRows[0].value, 10) || 0 : 0;

    const nodes: FleetNode[] = sql
      .exec<{ payload: string }>("SELECT payload FROM fleet_nodes")
      .toArray()
      .map((r) => JSON.parse(r.payload) as FleetNode);

    const slots: FleetSlot[] = sql
      .exec<{ payload: string }>("SELECT payload FROM fleet_slots")
      .toArray()
      .map((r) => JSON.parse(r.payload) as FleetSlot);

    const leases: FleetLease[] = sql
      .exec<{ payload: string }>("SELECT payload FROM fleet_leases")
      .toArray()
      .map((r) => JSON.parse(r.payload) as FleetLease);

    this.scheduler.importState({
      version: 1,
      leaseSeq,
      nodes,
      slots,
      leases,
    });
    this.hydrated = true;

    // Any `status === "provisioning"` lease surviving a cold DO restart belonged to a dead
    // isolate that can never resume to activate or roll it back. Exclude leases actively
    // mid-dispatch in this live isolate (e.g. rehydration after a transient SQLite rollback).
    const orphanParks = this.scheduler.recoverOrphanedProvisioningLeases(
      this.now(),
      this.activeProvisioningLeaseIds,
    );
    if (orphanParks.length > 0) {
      this.persistMutations();
      for (const park of orphanParks) {
        this.addParkingKeys(this.collectTransitionSlotKeys(park));
      }
      this.pendingOrphanParks.push(...orphanParks);
    }
  }

  private collectTransitionSlotKeys(t: ReleaseTransition): string[] {
    const keys = [slotKey(t.nodeId, t.slotId)];
    const evicted =
      t.evictedSlotIds && t.evictedSlotIds.length > 0
        ? t.evictedSlotIds
        : t.evictedSlotId
          ? [t.evictedSlotId]
          : [];
    for (const evictedId of evicted) {
      keys.push(slotKey(t.nodeId, evictedId));
    }
    return keys;
  }

  private collectTransitionsSlotKeys(transitions: ReleaseTransition[]): string[] {
    const keys: string[] = [];
    for (const t of transitions) {
      keys.push(...this.collectTransitionSlotKeys(t));
    }
    return keys;
  }

  private async flushPendingOrphanParks(): Promise<void> {
    if (this.pendingOrphanParks.length === 0) return;
    const batch = this.pendingOrphanParks;
    this.pendingOrphanParks = [];
    try {
      await this.syncAlarm();
      await Promise.all(
        batch.map((park) => this.dispatchReleaseTransition(park)),
      );
    } catch {
      // Best-effort compensation park; individual calls already catch network errors.
    } finally {
      for (const park of batch) {
        this.removeParkingKeys(this.collectTransitionSlotKeys(park));
      }
    }
  }

  /**
   * Persist ONLY changed/deleted rows inside a single SQLite transaction.
   * Keeps acquire/renew/release O(1) (~2–4 row writes) even at 300+ active slots.
   * Only clears dirty trackers AFTER SQLite commits; marks DO unhydrated on failure
   * so in-memory state can never diverge from SQLite.
   */
  private persistMutations(): void {
    if (!this.hydrated) {
      throw new Error(
        "Cannot persist mutations while Durable Object state is unhydrated",
      );
    }
    const delta = this.scheduler.peekMutations();
    if (!delta.hasChanges) return;

    const sql = this.ctx.storage.sql;
    const applyDelta = () => {
      if (delta.leaseSeq !== null) {
        sql.exec(
          "INSERT OR REPLACE INTO fleet_meta (key, value) VALUES (?, ?)",
          "lease_seq",
          String(delta.leaseSeq),
        );
      }

      for (const nodeId of delta.deleteNodeIds) {
        sql.exec("DELETE FROM fleet_nodes WHERE node_id = ?", nodeId);
      }
      for (const node of delta.upsertNodes) {
        sql.exec(
          "INSERT OR REPLACE INTO fleet_nodes (node_id, payload) VALUES (?, ?)",
          node.nodeId,
          JSON.stringify(node),
        );
      }

      for (const slotRef of delta.deleteSlots) {
        sql.exec(
          "DELETE FROM fleet_slots WHERE node_id = ? AND slot_id = ?",
          slotRef.nodeId,
          slotRef.slotId,
        );
      }
      for (const slot of delta.upsertSlots) {
        sql.exec(
          "INSERT OR REPLACE INTO fleet_slots (node_id, slot_id, payload) VALUES (?, ?, ?)",
          slot.nodeId,
          slot.slotId,
          JSON.stringify(slot),
        );
      }

      for (const leaseId of delta.deleteLeaseIds) {
        sql.exec("DELETE FROM fleet_leases WHERE lease_id = ?", leaseId);
      }
      for (const lease of delta.upsertLeases) {
        sql.exec(
          "INSERT OR REPLACE INTO fleet_leases (lease_id, expires_at_ms, payload) VALUES (?, ?, ?)",
          lease.leaseId,
          lease.expiresAtMs,
          JSON.stringify(lease),
        );
      }
    };

    try {
      if (typeof this.ctx.storage.transactionSync === "function") {
        this.ctx.storage.transactionSync(applyDelta);
      } else {
        applyDelta();
      }
      this.scheduler.commitMutations();
    } catch (err) {
      // SQLite rolled back — force clean rehydration from durable storage on next entry.
      this.hydrated = false;
      throw err;
    }
  }

  private async syncAlarm(): Promise<number | null> {
    this.ensureHydratedBeforeAccess();
    const next = this.scheduler.nextAlarmMs();
    if (next !== null) {
      await this.ctx.storage.setAlarm(next);
    } else {
      await this.ctx.storage.deleteAlarm();
    }
    return next;
  }

  private getBurstStub(nodeId: string, slotId: string): DurableObjectStub | null {
    if (!this.env.BURST_CONTAINER) return null;
    const id = this.env.BURST_CONTAINER.idFromName(slotKey(nodeId, slotId));
    return this.env.BURST_CONTAINER.get(id);
  }

  private async fetchWithTimeout(
    url: string,
    init: RequestInit,
    timeoutMs: number,
  ): Promise<Response> {
    const signal =
      typeof AbortSignal !== "undefined" &&
      typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeoutMs)
        : undefined;
    return this.getFetch()(url, {
      ...init,
      redirect: "manual",
      ...(signal ? { signal } : {}),
    });
  }

  private async dispatchBareMetalAction(
    endpointUrl: string,
    slotId: string,
    action: "thaw" | "boot" | "freeze" | "stop",
    body?: Record<string, unknown>,
  ): Promise<DispatchAttemptOutcome> {
    if (!this.shouldDispatchNodeActions()) {
      return { dispatched: false, ok: true, target: "none" };
    }
    if (!endpointUrl) {
      return {
        dispatched: true,
        ok: false,
        target: "bare-metal",
        action,
        error: "Missing bare-metal endpointUrl",
      };
    }

    const timeoutMs =
      action === "boot"
        ? this.coldBootDispatchTimeoutMs()
        : this.dispatchTimeoutMs();

    try {
      const headers: Record<string, string> = {
        "content-type": "application/json",
      };
      if (this.env.FLEET_AGENT_TOKEN) {
        headers["authorization"] = `Bearer ${this.env.FLEET_AGENT_TOKEN}`;
      }
      const res = await this.fetchWithTimeout(
        `${endpointUrl.replace(/\/+$/, "")}/slots/${encodeURIComponent(slotId)}/${action}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(body ?? {}),
        },
        timeoutMs,
      );
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        return {
          dispatched: true,
          ok: false,
          target: "bare-metal",
          action,
          status: res.status,
          error: `HTTP ${res.status}${text ? `: ${text.slice(0, 200)}` : ""}`,
        };
      }
      return {
        dispatched: true,
        ok: true,
        target: "bare-metal",
        action,
        status: res.status,
      };
    } catch (err) {
      return {
        dispatched: true,
        ok: false,
        target: "bare-metal",
        action,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async dispatchBurstContainerAction(
    nodeId: string,
    endpointUrl: string,
    slotId: string,
    action: "wake" | "sleep" | "keepalive",
    body?: Record<string, unknown>,
  ): Promise<DispatchAttemptOutcome> {
    if (!this.shouldDispatchNodeActions()) {
      return { dispatched: false, ok: true, target: "none" };
    }

    const headers: Record<string, string> = {
      "content-type": "application/json",
    };
    if (this.env.FLEET_AGENT_TOKEN) {
      headers["authorization"] = `Bearer ${this.env.FLEET_AGENT_TOKEN}`;
    }

    const timeoutMs =
      action === "wake"
        ? this.burstWakeDispatchTimeoutMs()
        : this.dispatchTimeoutMs();
    const outboundBody: Record<string, unknown> =
      action === "wake" && body?.wakeTimeoutMs === undefined
        ? { ...(body ?? {}), wakeTimeoutMs: timeoutMs }
        : { ...(body ?? {}) };

    // Prefer first-class Cloudflare Containers DO binding when present.
    const burstStub = this.getBurstStub(nodeId, slotId);
    if (burstStub) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        const signal =
          typeof AbortSignal !== "undefined" &&
          typeof AbortSignal.timeout === "function"
            ? AbortSignal.timeout(timeoutMs)
            : undefined;
        const stubPromise = burstStub.fetch(
          new Request(
            `https://burst-container.internal/slots/${encodeURIComponent(slotId)}/${action}`,
            {
              method: "POST",
              headers,
              body: JSON.stringify(outboundBody),
              redirect: "manual",
              ...(signal ? { signal } : {}),
            },
          ),
        );
        // Prevent unhandledRejection if `timeoutPromise` wins `Promise.race` before
        // `AbortSignal.timeout` or an upstream DO error rejects `stubPromise`.
        void stubPromise.catch(() => {});
        const timeoutPromise = new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            reject(
              new Error(
                `Burst container ${action} timed out after ${timeoutMs}ms`,
              ),
            );
          }, timeoutMs);
          const maybeUnref = (timer as unknown as { unref?: () => void }).unref;
          if (typeof maybeUnref === "function") {
            maybeUnref.call(timer);
          }
        });
        const res = await Promise.race([stubPromise, timeoutPromise]);
        if (!res.ok) {
          const text = await res.text().catch(() => "");
          return {
            dispatched: true,
            ok: false,
            target: "cf-container-binding",
            action,
            status: res.status,
            error: `Burst container HTTP ${res.status}${text ? `: ${text.slice(0, 200)}` : ""}`,
          };
        }
        return {
          dispatched: true,
          ok: true,
          target: "cf-container-binding",
          action,
          status: res.status,
        };
      } catch (err) {
        return {
          dispatched: true,
          ok: false,
          target: "cf-container-binding",
          action,
          error: err instanceof Error ? err.message : String(err),
        };
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    }

    if (!endpointUrl) {
      return { dispatched: false, ok: true, target: "none" };
    }

    try {
      const res = await this.fetchWithTimeout(
        `${endpointUrl.replace(/\/+$/, "")}/slots/${encodeURIComponent(slotId)}/${action}`,
        {
          method: "POST",
          headers,
          body: JSON.stringify(outboundBody),
        },
        timeoutMs,
      );
      if (!res.ok) {
        const text = await res.text().catch(() => "");
        return {
          dispatched: true,
          ok: false,
          target: "cf-container-http",
          action,
          status: res.status,
          error: `HTTP ${res.status}${text ? `: ${text.slice(0, 200)}` : ""}`,
        };
      }
      return {
        dispatched: true,
        ok: true,
        target: "cf-container-http",
        action,
        status: res.status,
      };
    } catch (err) {
      return {
        dispatched: true,
        ok: false,
        target: "cf-container-http",
        action,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private async dispatchReleaseTransition(
    t: ReleaseTransition,
  ): Promise<DispatchAttemptOutcome> {
    if (!this.shouldDispatchNodeActions()) {
      return { dispatched: false, ok: true, target: "none" };
    }

    const keys = this.collectTransitionSlotKeys(t);
    return this.withParkingSlotKeys(keys, async () => {
      if (t.tier === "cf-container") {
        return this.dispatchBurstContainerAction(
          t.nodeId,
          t.endpointUrl,
          t.slotId,
          "sleep",
          { reason: t.reason, leaseId: t.leaseId, fenceToken: t.fenceToken },
        );
      }

      const action = t.parkAction === "stop" ? "stop" : "freeze";
      const primary = await this.dispatchBareMetalAction(
        t.endpointUrl,
        t.slotId,
        action,
        { reason: t.reason, leaseId: t.leaseId, fenceToken: t.fenceToken },
      );

      const evictedList =
        t.evictedSlotIds && t.evictedSlotIds.length > 0
          ? t.evictedSlotIds
          : t.evictedSlotId
            ? [t.evictedSlotId]
            : [];

      if (evictedList.length === 0) {
        return primary;
      }

      const evictionDispatches = await Promise.all(
        evictedList.map(async (evictedId) => {
          const evictedFence = t.evictedSlotFences?.[evictedId];
          const out = await this.dispatchBareMetalAction(
            t.endpointUrl,
            evictedId,
            "stop",
            {
              reason: "lru_evicted",
              triggerLeaseId: t.leaseId,
              ...(evictedFence !== undefined ? { fenceToken: evictedFence } : {}),
            },
          );
          return {
            slotId: evictedId,
            ok: out.ok,
            status: out.status,
            error: out.error,
          };
        }),
      );

      const failedEviction = evictionDispatches.find((e) => !e.ok);
      return {
        ...primary,
        ok: primary.ok && !failedEviction,
        error:
          primary.error ??
          (failedEviction
            ? `LRU eviction stop failed for slot ${failedEviction.slotId}: ${failedEviction.error ?? "unknown error"}`
            : undefined),
        evictionDispatches,
      };
    });
  }

  private async dispatchDriftParks(
    driftSlots: HeartbeatDriftSlot[],
  ): Promise<void> {
    if (!this.shouldDispatchNodeActions() || driftSlots.length === 0) return;
    const keys = driftSlots.map((d) => slotKey(d.nodeId, d.slotId));
    await this.withParkingSlotKeys(keys, async () => {
      await Promise.all(
        driftSlots.map((d) => {
          if (d.tier === "cf-container") {
            return this.dispatchBurstContainerAction(
              d.nodeId,
              d.endpointUrl,
              d.slotId,
              "sleep",
              {
                reason: "heartbeat_drift_reconcile",
                fenceToken: d.fenceToken,
              },
            );
          }
          return this.dispatchBareMetalAction(
            d.endpointUrl,
            d.slotId,
            d.parkAction === "stop" ? "stop" : "freeze",
            {
              reason: "heartbeat_drift_reconcile",
              fenceToken: d.fenceToken,
            },
          );
        }),
      );
    });
  }

  private async dispatchReapedTransitions(
    transitions: ReleaseTransition[],
  ): Promise<void> {
    if (!this.shouldDispatchNodeActions() || transitions.length === 0) return;
    await Promise.all(transitions.map((t) => this.dispatchReleaseTransition(t)));
  }

  /**
   * Reap expired leases & cold-boot permits, persist + sync alarm BEFORE awaiting external
   * park fetches so expired bare-metal slots & `$0.220/hr` burst containers are NEVER orphaned.
   * Populates `parkingSlotKeys` synchronously BEFORE `await syncAlarm()` so no concurrent
   * coroutine resuming during `syncAlarm()` can acquire a slot awaiting park.
   */
  private async reapAndDispatchExpired(nowMs: number): Promise<ReapResult> {
    this.ensureHydratedBeforeAccess();
    const result = this.scheduler.reapExpired(nowMs);
    if (
      result.reaped.length > 0 ||
      result.expiredColdBootPermits.length > 0
    ) {
      this.persistMutations();
      const parkKeys = this.shouldDispatchNodeActions()
        ? this.collectTransitionsSlotKeys(result.reaped)
        : [];
      await this.withParkingSlotKeys(parkKeys, async () => {
        await this.syncAlarm();
        if (result.reaped.length > 0) {
          await this.dispatchReapedTransitions(result.reaped);
        }
      });
    }
    return result;
  }

  /**
   * Compensate-park a slot whose provisioning dispatch succeeded AFTER the lease was already
   * released or expired mid-flight (only if no newer lease has acquired the slot).
   */
  private async compensateParkOrphanedSlot(
    node: FleetNode,
    slotId: string,
    leaseId: string,
    fenceToken: number,
  ): Promise<void> {
    if (!this.shouldDispatchNodeActions()) return;
    this.ensureHydratedBeforeAccess();
    const latestSlot = this.scheduler.getSlot(node.nodeId, slotId);
    if (latestSlot && latestSlot.activeLeaseId !== null) {
      // A newer lease now owns this slot; do NOT park it out from under the new tenant.
      return;
    }
    await this.withParkingSlotKeys([slotKey(node.nodeId, slotId)], async () => {
      if (node.tier === "cf-container") {
        await this.dispatchBurstContainerAction(
          node.nodeId,
          node.endpointUrl,
          slotId,
          "sleep",
          { reason: "provisioning_cancelled_compensate", leaseId, fenceToken },
        );
        return;
      }
      const parkAction = node.maxWarmSlots > 0 ? "freeze" : "stop";
      await this.dispatchBareMetalAction(node.endpointUrl, slotId, parkAction, {
        reason: "provisioning_cancelled_compensate",
        leaseId,
        fenceToken,
      });
    });
  }

  /**
   * Cloudflare Durable Object Alarm handler: automatically reaps expired leases and
   * stale cold-boot permits, parks bare-metal slots to `frozen` and burst containers
   * to `sleeping` ($0), persists incremental SQLite changes, and schedules the next alarm.
   */
  async alarm(): Promise<void> {
    this.ensureSchemaAndHydrate();
    await this.flushPendingOrphanParks();
    this.ensureHydratedBeforeAccess();
    await this.reapAndDispatchExpired(this.now());
    this.ensureHydratedBeforeAccess();
    await this.syncAlarm();
  }

  private async executeAcquireFlow(
    baseReq: AcquireLeaseRequest,
  ): Promise<InflightAcquireOutcome> {
    const dispatchEnabled = this.shouldDispatchNodeActions();
    const maxAttempts = dispatchEnabled ? this.maxAcquireAttempts() : 1;
    const excludeNodeIds = new Set<string>(baseReq.excludeNodeIds ?? []);
    const excludeSlotKeys = new Set<string>(baseReq.excludeSlotKeys ?? []);
    const failoverHistory: FailoverRecord[] = [];

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      // Ensure clean hydration & reap expired leases BEFORE each placement attempt.
      this.ensureHydratedBeforeAccess();
      await this.flushPendingOrphanParks();
      await this.reapAndDispatchExpired(this.now());
      this.ensureHydratedBeforeAccess();
      await this.flushPendingOrphanParks();
      this.ensureHydratedBeforeAccess();

      const nowMs = this.now();
      // Exclude any slot currently mid-park so a new acquire cannot race with an in-flight freeze/stop/sleep.
      const effectiveExcludeSlots = new Set<string>(excludeSlotKeys);
      for (const parkingKey of this.parkingSlotKeys.keys()) {
        effectiveExcludeSlots.add(parkingKey);
      }

      const res = this.scheduler.acquire(
        {
          ...baseReq,
          provisioning: dispatchEnabled,
          excludeNodeIds: Array.from(excludeNodeIds),
          excludeSlotKeys: Array.from(effectiveExcludeSlots),
        },
        nowMs,
      );

      if (!res.ok) {
        this.persistMutations();
        const reaped = res.reapedTransitions ?? [];
        const parkKeys = this.shouldDispatchNodeActions()
          ? this.collectTransitionsSlotKeys(reaped)
          : [];
        await this.withParkingSlotKeys(parkKeys, async () => {
          await this.syncAlarm();
          if (reaped.length > 0) {
            await this.dispatchReapedTransitions(reaped);
          }
        });
        if (failoverHistory.length > 0) {
          return {
            ok: false,
            status: 502,
            payload: {
              ok: false,
              code: "DISPATCH_FAILOVER_EXHAUSTED",
              message: `Acquire failed after ${failoverHistory.length} dispatch failure(s) and no remaining healthy fallback (${res.code})`,
              lastSchedulerError: res,
              failoverHistory,
            },
          };
        }
        const status =
          res.code === "INVALID_REQUEST"
            ? 400
            : res.code === "LEASE_PROVISIONING" ||
                res.code === "IDEMPOTENCY_KEY_CONFLICT"
              ? 409
              : res.code === "COLD_BOOT_SERIALIZED"
                ? 429
                : 503;
        return {
          ok: false,
          status,
          payload: res as unknown as Record<string, unknown>,
        };
      }

      // Persist IMMEDIATELY BEFORE any external await!
      this.persistMutations();
      const isLiveProvisioning = dispatchEnabled && !res.idempotentReplay;
      if (isLiveProvisioning) {
        this.activeProvisioningLeaseIds.add(res.lease.leaseId);
      }

      let preDispatchAlarmMs: number | null = null;
      let nodeDispatch: DispatchAttemptOutcome = {
        dispatched: false,
        ok: true,
        target: "none",
      };
      let postDispatchResult:
        | { kind: "return"; outcome: InflightAcquireOutcome }
        | {
            kind: "retry";
            isClientSlotError: boolean;
            circuitOpened: boolean;
            needsBurstRollbackSleep: boolean;
          }
        | null = null;

      try {
        try {
          const reapedParkKeys = this.shouldDispatchNodeActions()
            ? this.collectTransitionsSlotKeys(res.reapedTransitions)
            : [];
          preDispatchAlarmMs = await this.withParkingSlotKeys(
            reapedParkKeys,
            async () => {
              const alarmMs = await this.syncAlarm();
              if (res.reapedTransitions.length > 0) {
                await this.dispatchReapedTransitions(res.reapedTransitions);
              }
              return alarmMs;
            },
          );
        } catch (preErr) {
          // If pre-dispatch syncAlarm() fails, roll back the un-dispatched provisioning lease
          // so it is never stranded in SQLite.
          if (isLiveProvisioning) {
            try {
              this.ensureHydratedBeforeAccess();
              if (this.scheduler.getLease(res.lease.leaseId)) {
                this.scheduler.rollbackFailedAcquire(
                  res.lease.leaseId,
                  {
                    restoreSlotState: res.previousSlotState,
                    deleteCreatedSlot: res.createdSlot,
                    revertBundleId: res.addedBundleId,
                    recordNodeFailure: false,
                  },
                  this.now(),
                );
                this.persistMutations();
              }
            } catch {
              // Best-effort rollback before surfacing the storage error.
            }
          }
          throw preErr;
        }

        // Idempotent replay returns existing active lease immediately without re-dispatching.
        if (res.idempotentReplay) {
          return {
            ok: true,
            status: 200,
            leaseId: res.lease.leaseId,
            payload: {
              ...res,
              proxyUrl: `/proxy/${encodeURIComponent(res.lease.leaseId)}`,
              nextAlarmMs: preDispatchAlarmMs,
              nodeDispatch: { dispatched: false, ok: true, target: "none" },
              attempts: attempt,
              failoverHistory,
            },
          };
        }

        if (!dispatchEnabled) {
          return {
            ok: true,
            status: 201,
            leaseId: res.lease.leaseId,
            payload: {
              ...res,
              proxyUrl: `/proxy/${encodeURIComponent(res.lease.leaseId)}`,
              nextAlarmMs: preDispatchAlarmMs,
              nodeDispatch: { dispatched: false, ok: true, target: "none" },
              attempts: attempt,
              failoverHistory,
            },
          };
        }

        if (res.node.tier === "bare-metal") {
          const bmAction = res.wakeAction === "cold_boot" ? "boot" : "thaw";
          nodeDispatch = await this.dispatchBareMetalAction(
            res.node.endpointUrl,
            res.slot.slotId,
            bmAction,
            {
              leaseId: res.lease.leaseId,
              fenceToken: res.lease.fenceToken,
              bundleId: res.lease.bundleId,
              wakeAction: res.wakeAction,
            },
          );
        } else {
          nodeDispatch = await this.dispatchBurstContainerAction(
            res.node.nodeId,
            res.node.endpointUrl,
            res.slot.slotId,
            "wake",
            {
              leaseId: res.lease.leaseId,
              fenceToken: res.lease.fenceToken,
              leaseExpiresAtMs: res.lease.expiresAtMs,
              bundleId: res.lease.bundleId,
              wakeAction: res.wakeAction,
            },
          );
        }

        // CRITICAL: Rehydrate BEFORE mutating `this.scheduler` or persisting if a sibling
        // coroutine hit a SQLite rollback while we were awaiting network I/O. Keep
        // `res.lease.leaseId` in `activeProvisioningLeaseIds` through rehydration +
        // activation/rollback + `persistMutations()` so we never commit sibling dirty state
        // and never falsely recover our own live provisioning lease as an orphan!
        this.ensureHydratedBeforeAccess();

        if (nodeDispatch.ok) {
          // Post-await verification: ensure lease wasn't released or expired while fetch() ran!
          const activated = this.scheduler.activateProvisionedLease(
            res.lease.leaseId,
            {
              completeColdBoot:
                res.wakeAction === "cold_boot" && nodeDispatch.status !== 202,
            },
            this.now(),
          );
          this.persistMutations();

          if (!activated.ok) {
            const reaped = activated.reapedTransitions ?? [];
            const alreadyReapedAndParked = reaped.some(
              (t) => t.leaseId === res.lease.leaseId,
            );
            const parkKeys = this.shouldDispatchNodeActions()
              ? [
                  ...this.collectTransitionsSlotKeys(reaped),
                  ...(alreadyReapedAndParked
                    ? []
                    : [slotKey(res.node.nodeId, res.slot.slotId)]),
                ]
              : [];
            await this.withParkingSlotKeys(parkKeys, async () => {
              await this.syncAlarm();
              if (reaped.length > 0) {
                await this.dispatchReapedTransitions(reaped);
              }
              if (!alreadyReapedAndParked) {
                await this.compensateParkOrphanedSlot(
                  res.node,
                  res.slot.slotId,
                  res.lease.leaseId,
                  res.lease.fenceToken,
                );
              }
            });
            const isExpired = activated.code === "LEASE_EXPIRED";
            postDispatchResult = {
              kind: "return",
              outcome: {
                ok: false,
                status: isExpired ? 410 : 409,
                payload: {
                  ok: false,
                  code: isExpired
                    ? "LEASE_EXPIRED_DURING_PROVISIONING"
                    : "LEASE_CANCELLED_DURING_PROVISIONING",
                  message: activated.message,
                  leaseId: res.lease.leaseId,
                },
              },
            };
          } else {
            const nextAlarmMs = await this.syncAlarm();
            postDispatchResult = {
              kind: "return",
              outcome: {
                ok: true,
                status: 201,
                leaseId: activated.lease.leaseId,
                payload: {
                  ...res,
                  lease: activated.lease,
                  slot: activated.slot,
                  proxyUrl: `/proxy/${encodeURIComponent(activated.lease.leaseId)}`,
                  nextAlarmMs,
                  nodeDispatch,
                  attempts: attempt,
                  failoverHistory,
                },
              },
            };
          }
        } else {
          // Dispatch failed: only slot-scoped errors (404/409/410) skip node-level failure tracking;
          // 401/403/408/429/5xx/network timeouts are node-level failures and advance the circuit breaker.
          const isClientSlotError =
            nodeDispatch.status === 404 ||
            nodeDispatch.status === 409 ||
            nodeDispatch.status === 410;
          let circuitOpened = false;
          if (this.scheduler.getLease(res.lease.leaseId)) {
            const rollback = this.scheduler.rollbackFailedAcquire(
              res.lease.leaseId,
              {
                restoreSlotState: res.previousSlotState,
                deleteCreatedSlot: res.createdSlot,
                revertBundleId: res.addedBundleId,
                recordNodeFailure: !isClientSlotError,
              },
              this.now(),
            );
            circuitOpened = rollback.ok ? rollback.nodeCircuitOpened : false;
          } else if (!isClientSlotError) {
            const failInfo = this.scheduler.recordNodeDispatchFailure(
              res.node.nodeId,
              this.now(),
            );
            circuitOpened = failInfo.circuitOpened;
          }
          this.persistMutations();

          postDispatchResult = {
            kind: "retry",
            isClientSlotError,
            circuitOpened,
            needsBurstRollbackSleep:
              res.node.tier === "cf-container" &&
              nodeDispatch.status !== 409 &&
              this.shouldDispatchNodeActions(),
          };
        }
      } finally {
        if (isLiveProvisioning) {
          this.activeProvisioningLeaseIds.delete(res.lease.leaseId);
        }
      }

      if (this.pendingOrphanParks.length > 0) {
        await this.flushPendingOrphanParks();
      }

      if (postDispatchResult.kind === "return") {
        return postDispatchResult.outcome;
      }

      const { isClientSlotError, circuitOpened, needsBurstRollbackSleep } =
        postDispatchResult;

      // For ambiguous cf-container wake failures (timeout / network error / 5xx — anything other
      // than 409 stale fence), send a fenced best-effort compensation `sleep` so an already-started
      // $0.220/hr container cannot linger billed for up to 60.5 min.
      if (needsBurstRollbackSleep) {
        await this.withParkingSlotKeys(
          [slotKey(res.node.nodeId, res.slot.slotId)],
          async () => {
            await this.syncAlarm();
            await this.dispatchBurstContainerAction(
              res.node.nodeId,
              res.node.endpointUrl,
              res.slot.slotId,
              "sleep",
              {
                reason: "acquire_rollback_compensate",
                leaseId: res.lease.leaseId,
                fenceToken: res.lease.fenceToken,
              },
            );
          },
        );
      } else {
        await this.syncAlarm();
      }

      failoverHistory.push({
        attempt,
        nodeId: res.node.nodeId,
        slotId: res.slot.slotId,
        tier: res.node.tier,
        action: nodeDispatch.action ?? res.wakeAction,
        status: nodeDispatch.status,
        error: nodeDispatch.error ?? "Dispatch failed",
        circuitOpened,
      });

      if (isClientSlotError) {
        excludeSlotKeys.add(slotKey(res.node.nodeId, res.slot.slotId));
      } else {
        excludeNodeIds.add(res.node.nodeId);
      }
    }

    await this.syncAlarm();
    return {
      ok: false,
      status: 502,
      payload: {
        ok: false,
        code: "DISPATCH_FAILOVER_EXHAUSTED",
        message: `All ${maxAttempts} acquire dispatch attempt(s) failed; leases rolled back cleanly`,
        failoverHistory,
      },
    };
  }

  async fetch(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return jsonResponse(
        { ok: false, code: "INVALID_REQUEST", message: "Malformed request URL" },
        400,
      );
    }

    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    // Authenticate BEFORE hydrating SQLite schema so unauthenticated traffic cannot cause storage DoS.
    const authScope = isAgentAuthRoute(pathname) ? "agent" : "api";
    const authErr = authenticateRequest(request, this.env, authScope);
    if (authErr) return authErr;

    this.ensureSchemaAndHydrate();
    await this.flushPendingOrphanParks();
    this.ensureHydratedBeforeAccess();

    // 1. Reverse proxy route (HTTP + WebSocket Upgrade): ALL /proxy/:leaseId/*
    const proxyMatch = /^\/proxy\/([^/]+)(\/.*)?$/.exec(pathname);
    if (proxyMatch) {
      const leaseId = safeDecodeUriComponent(proxyMatch[1]);
      if (!leaseId) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_URI_ENCODING",
            message: "Malformed leaseId encoding in proxy path",
          },
          400,
        );
      }
      const restPath = proxyMatch[2] ?? "/";
      return this.handleProxy(request, leaseId, restPath, url.search);
    }

    // 2. POST /nodes/heartbeat (strictly FLEET_AGENT_TOKEN)
    if (method === "POST" && pathname === "/nodes/heartbeat") {
      const bodyRes = await readJsonBody<NodeHeartbeatInput>(request);
      if (!bodyRes.ok) {
        return jsonResponse(
          {
            ok: false,
            code: bodyRes.status === 413 ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST",
            message: bodyRes.message,
          },
          bodyRes.status,
        );
      }

      const body = bodyRes.data;
      const rawHb = body as unknown as Record<string, unknown>;
      if (
        !isSafeIdentifier(body.nodeId) ||
        (body.tier !== "bare-metal" && body.tier !== "cf-container") ||
        typeof body.endpointUrl !== "string" ||
        !body.endpointUrl ||
        typeof body.maxActiveSlots !== "number" ||
        !Number.isFinite(body.maxActiveSlots) ||
        body.maxActiveSlots < 0 ||
        typeof body.freeRamPct !== "number" ||
        !Number.isFinite(body.freeRamPct)
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message:
              "Heartbeat requires valid nodeId, tier ('bare-metal'|'cf-container'), endpointUrl, maxActiveSlots, and freeRamPct",
          },
          400,
        );
      }

      const checkOptionalFiniteNum = (
        field: string,
        min: number,
        max = Number.POSITIVE_INFINITY,
        allowNull = false,
      ): Response | null => {
        const val = rawHb[field];
        if (val === undefined || (allowNull && val === null)) return null;
        if (
          typeof val !== "number" ||
          !Number.isFinite(val) ||
          val < min ||
          val > max
        ) {
          return jsonResponse(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message: `Heartbeat \`${field}\` must be a finite number${min > Number.NEGATIVE_INFINITY ? ` >= ${min}` : ""}${Number.isFinite(max) ? ` and <= ${max}` : ""}`,
            },
            400,
          );
        }
        return null;
      };

      const numErr =
        checkOptionalFiniteNum("maxWarmSlots", 0) ??
        checkOptionalFiniteNum("maxConcurrentColdBoots", 1) ??
        checkOptionalFiniteNum("minFreeRamPct", 0, 100) ??
        checkOptionalFiniteNum("hourlyCostUsd", 0) ??
        checkOptionalFiniteNum("idleHourlyCostUsd", 0) ??
        checkOptionalFiniteNum("priority", Number.NEGATIVE_INFINITY) ??
        checkOptionalFiniteNum("totalRamMb", 0, Number.POSITIVE_INFINITY, true) ??
        checkOptionalFiniteNum(
          "availableRamMb",
          0,
          Number.POSITIVE_INFINITY,
          true,
        );
      if (numErr) return numErr;

      if (
        rawHb.region !== undefined &&
        typeof rawHb.region !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Heartbeat `region` must be a string when provided",
          },
          400,
        );
      }
      if (
        rawHb.cordoned !== undefined &&
        typeof rawHb.cordoned !== "boolean"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Heartbeat `cordoned` must be a boolean when provided",
          },
          400,
        );
      }
      if (
        rawHb.rawBinaryBypassed !== undefined &&
        typeof rawHb.rawBinaryBypassed !== "boolean"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message:
              "Heartbeat `rawBinaryBypassed` must be a boolean when provided",
          },
          400,
        );
      }
      if (
        rawHb.instanceType !== undefined &&
        rawHb.instanceType !== null &&
        typeof rawHb.instanceType !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Heartbeat `instanceType` must be a string or null",
          },
          400,
        );
      }
      if (rawHb.rotationRecommendedSlots !== undefined) {
        if (
          !Array.isArray(rawHb.rotationRecommendedSlots) ||
          !rawHb.rotationRecommendedSlots.every(
            (s) => typeof s === "string" && isSafeIdentifier(s),
          )
        ) {
          return jsonResponse(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message:
                "Heartbeat `rotationRecommendedSlots` must be an array of valid slot ID strings",
            },
            400,
          );
        }
      }

      if (body.slots !== undefined) {
        if (!Array.isArray(body.slots)) {
          return jsonResponse(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message: "Heartbeat `slots` must be an array",
            },
            400,
          );
        }
        const validSlotStates = new Set([
          "sleeping",
          "frozen",
          "active",
          "rotating",
        ]);
        for (const s of body.slots) {
          if (
            !s ||
            typeof s !== "object" ||
            Array.isArray(s) ||
            !isSafeIdentifier(s.slotId)
          ) {
            return jsonResponse(
              {
                ok: false,
                code: "INVALID_REQUEST",
                message: `Invalid slot entry or slotId '${String((s as { slotId?: unknown })?.slotId)}' in heartbeat`,
              },
              400,
            );
          }
          const rawSlot = s as unknown as Record<string, unknown>;
          if (
            rawSlot.state !== undefined &&
            (typeof rawSlot.state !== "string" ||
              !validSlotStates.has(rawSlot.state))
          ) {
            return jsonResponse(
              {
                ok: false,
                code: "INVALID_REQUEST",
                message: `Invalid slot state '${String(rawSlot.state)}' for slot '${s.slotId}'`,
              },
              400,
            );
          }
          if (rawSlot.installedBundleIds !== undefined) {
            if (
              !Array.isArray(rawSlot.installedBundleIds) ||
              !rawSlot.installedBundleIds.every((b) => typeof b === "string")
            ) {
              return jsonResponse(
                {
                  ok: false,
                  code: "INVALID_REQUEST",
                  message: `Heartbeat \`slots[].installedBundleIds\` for '${s.slotId}' must be an array of strings`,
                },
                400,
              );
            }
          }
          if (
            rawSlot.rotationRecommended !== undefined &&
            typeof rawSlot.rotationRecommended !== "boolean"
          ) {
            return jsonResponse(
              {
                ok: false,
                code: "INVALID_REQUEST",
                message: `Heartbeat \`slots[].rotationRecommended\` for '${s.slotId}' must be a boolean`,
              },
              400,
            );
          }
          for (const metric of [
            "uptimeSec",
            "darlingRssMb",
            "darlingPssMb",
            "darlingSwapPssMb",
          ] as const) {
            const mv = rawSlot[metric];
            if (
              mv !== undefined &&
              mv !== null &&
              (typeof mv !== "number" || !Number.isFinite(mv) || mv < 0)
            ) {
              return jsonResponse(
                {
                  ok: false,
                  code: "INVALID_REQUEST",
                  message: `Heartbeat \`slots[].${metric}\` for '${s.slotId}' must be a non-negative finite number`,
                },
                400,
              );
            }
          }
        }
      }

      const urlCheck = validateEndpointUrl(body.endpointUrl, {
        requireHttps: this.requireHttpsEndpoints(),
        allowedHostSuffixes: this.allowedEndpointHostSuffixes(),
      });
      if (!urlCheck.ok) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_ENDPOINT_URL",
            message: urlCheck.message,
          },
          400,
        );
      }

      // Rehydrate if a sibling coroutine hit a SQLite rollback while we awaited `readJsonBody()`.
      this.ensureHydratedBeforeAccess();
      const { node, driftSlotsToPark } =
        this.scheduler.upsertNodeHeartbeatWithDrift(
          { ...body, endpointUrl: urlCheck.normalized },
          this.now(),
        );
      this.persistMutations();
      if (this.pendingOrphanParks.length > 0) {
        await this.flushPendingOrphanParks();
      }
      if (driftSlotsToPark.length > 0) {
        await this.dispatchDriftParks(driftSlotsToPark);
      }
      return jsonResponse(
        {
          ok: true,
          node,
          reconciledDriftSlots: driftSlotsToPark.map((d) => d.slotId),
        },
        200,
      );
    }

    // 3. POST /nodes/:nodeId/slots/:slotId/boot-complete (strictly FLEET_AGENT_TOKEN)
    const bootDoneMatch =
      /^\/nodes\/([^/]+)\/slots\/([^/]+)\/boot-complete$/.exec(pathname);
    if (method === "POST" && bootDoneMatch) {
      const nodeId = safeDecodeUriComponent(bootDoneMatch[1]);
      const slotId = safeDecodeUriComponent(bootDoneMatch[2]);
      if (!nodeId || !slotId || !isSafeIdentifier(nodeId) || !isSafeIdentifier(slotId)) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Invalid or malformed nodeId/slotId",
          },
          400,
        );
      }
      this.ensureHydratedBeforeAccess();
      const res = this.scheduler.completeColdBoot(nodeId, slotId, this.now());
      if (!res.ok) return jsonResponse(res, 404);
      this.persistMutations();
      if (this.pendingOrphanParks.length > 0) {
        await this.flushPendingOrphanParks();
      }
      await this.syncAlarm();
      return jsonResponse(res, 200);
    }

    // 4. POST /leases/acquire (transactional with coalescing, rollback, circuit breaker & failover)
    if (method === "POST" && pathname === "/leases/acquire") {
      const bodyRes = await readJsonBody<AcquireLeaseRequest>(request);
      if (!bodyRes.ok) {
        return jsonResponse(
          {
            ok: false,
            code: bodyRes.status === 413 ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST",
            message: bodyRes.message,
          },
          bodyRes.status,
        );
      }

      // Strip internal/privileged fields on public HTTP and strictly validate field types
      // so malformed JSON primitives return 400 INVALID_REQUEST instead of 500 TypeError.
      const rawBody = bodyRes.data as unknown as Record<string, unknown>;
      if (typeof rawBody.owner !== "string" || !rawBody.owner.trim()) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Lease acquire requires a non-empty string `owner`",
          },
          400,
        );
      }
      if (
        rawBody.bundleId !== undefined &&
        rawBody.bundleId !== null &&
        typeof rawBody.bundleId !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`bundleId` must be a string when provided",
          },
          400,
        );
      }
      if (
        rawBody.idempotencyKey !== undefined &&
        typeof rawBody.idempotencyKey !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`idempotencyKey` must be a string when provided",
          },
          400,
        );
      }
      if (
        rawBody.ttlMs !== undefined &&
        (typeof rawBody.ttlMs !== "number" || !Number.isFinite(rawBody.ttlMs))
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`ttlMs` must be a finite number when provided",
          },
          400,
        );
      }
      if (
        rawBody.preferredTier !== undefined &&
        rawBody.preferredTier !== "bare-metal" &&
        rawBody.preferredTier !== "cf-container"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`preferredTier` must be 'bare-metal' or 'cf-container'",
          },
          400,
        );
      }
      if (
        rawBody.nodeId !== undefined &&
        typeof rawBody.nodeId !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`nodeId` must be a string when provided",
          },
          400,
        );
      }
      if (
        rawBody.slotId !== undefined &&
        typeof rawBody.slotId !== "string"
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`slotId` must be a string when provided",
          },
          400,
        );
      }

      const {
        leaseId: _ignoredLeaseId,
        provisioning: _ignoredProvisioning,
        excludeNodeIds: _ignoredExcludeNodeIds,
        excludeSlotKeys: _ignoredExcludeSlotKeys,
        ...sanitizedBody
      } = bodyRes.data;

      const headerIdemKey = request.headers.get("idempotency-key")?.trim();
      const bodyIdemKey =
        typeof sanitizedBody.idempotencyKey === "string"
          ? sanitizedBody.idempotencyKey.trim()
          : "";
      const idempotencyKey = bodyIdemKey || headerIdemKey || undefined;
      if (
        idempotencyKey &&
        (idempotencyKey.length > MAX_IDEMPOTENCY_KEY_LEN ||
          /[\x00-\x1f\x7f]/.test(idempotencyKey))
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: `Idempotency-Key must be <= ${MAX_IDEMPOTENCY_KEY_LEN} printable characters`,
          },
          400,
        );
      }

      const reqOwner = sanitizedBody.owner.trim();
      const reqBundleId =
        typeof sanitizedBody.bundleId === "string"
          ? sanitizedBody.bundleId.trim() || null
          : null;
      const baseReq: AcquireLeaseRequest = {
        ...sanitizedBody,
        owner: reqOwner,
        ...(reqBundleId !== null ? { bundleId: reqBundleId } : {}),
        idempotencyKey,
      };

      // Coalesce concurrent requests sharing the same Idempotency-Key (scoped to owner + bundleId).
      if (idempotencyKey) {
        const inflight = this.inflightIdempotency.get(idempotencyKey);
        if (inflight) {
          if (
            inflight.owner !== reqOwner ||
            inflight.bundleId !== reqBundleId
          ) {
            return jsonResponse(
              {
                ok: false,
                code: "IDEMPOTENCY_KEY_CONFLICT",
                message: `Idempotency-Key '${idempotencyKey}' is already in flight for a different owner or bundleId`,
              },
              409,
            );
          }
          const outcome = await inflight.promise;
          if (!outcome.ok) {
            return jsonResponse(outcome.payload, outcome.status);
          }
          if (outcome.leaseId) {
            this.ensureHydratedBeforeAccess();
            if (this.pendingOrphanParks.length > 0) {
              await this.flushPendingOrphanParks();
              this.ensureHydratedBeforeAccess();
            }
            const liveLease = this.scheduler.getLease(outcome.leaseId);
            if (!liveLease || liveLease.expiresAtMs <= this.now()) {
              return jsonResponse(
                {
                  ok: false,
                  code: "LEASE_EXPIRED",
                  message: `Lease ${outcome.leaseId} expired before idempotent replay could return`,
                },
                410,
              );
            }
          }
          return jsonResponse(
            {
              ...outcome.payload,
              idempotentReplay: true,
              nodeDispatch: { dispatched: false, ok: true, target: "none" },
            },
            200,
          );
        }

        const promise = this.executeAcquireFlow(baseReq);
        const entry = { owner: reqOwner, bundleId: reqBundleId, promise };
        this.inflightIdempotency.set(idempotencyKey, entry);
        try {
          const outcome = await promise;
          return jsonResponse(outcome.payload, outcome.status);
        } finally {
          if (this.inflightIdempotency.get(idempotencyKey) === entry) {
            this.inflightIdempotency.delete(idempotencyKey);
          }
        }
      }

      const outcome = await this.executeAcquireFlow(baseReq);
      return jsonResponse(outcome.payload, outcome.status);
    }

    // 5. POST /leases/:id/renew
    const renewMatch = /^\/leases\/([^/]+)\/renew$/.exec(pathname);
    if (method === "POST" && renewMatch) {
      const leaseId = safeDecodeUriComponent(renewMatch[1]);
      if (!leaseId) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_URI_ENCODING",
            message: "Malformed leaseId encoding",
          },
          400,
        );
      }
      const bodyRes = await readJsonBody<{ ttlMs?: number }>(request);
      if (!bodyRes.ok) {
        return jsonResponse(
          {
            ok: false,
            code: bodyRes.status === 413 ? "PAYLOAD_TOO_LARGE" : "INVALID_REQUEST",
            message: bodyRes.message,
          },
          bodyRes.status,
        );
      }

      const rawRenew = bodyRes.data as unknown as Record<string, unknown>;
      if (
        rawRenew.ttlMs !== undefined &&
        (typeof rawRenew.ttlMs !== "number" || !Number.isFinite(rawRenew.ttlMs))
      ) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`ttlMs` must be a finite number when provided",
          },
          400,
        );
      }

      // Rehydrate if a sibling coroutine rolled back SQLite while awaiting `readJsonBody()`.
      this.ensureHydratedBeforeAccess();
      const nowMs = this.now();
      const res = this.scheduler.renew(leaseId, bodyRes.data.ttlMs, nowMs);
      this.persistMutations();
      if (this.pendingOrphanParks.length > 0) {
        await this.flushPendingOrphanParks();
      }
      const reaped = res.reapedTransitions ?? [];
      const reapedKeys = this.shouldDispatchNodeActions()
        ? this.collectTransitionsSlotKeys(reaped)
        : [];
      const nextAlarmMs = await this.withParkingSlotKeys(
        reapedKeys,
        async () => {
          const alarmMs = await this.syncAlarm();
          if (reaped.length > 0) {
            await this.dispatchReapedTransitions(reaped);
          }
          return alarmMs;
        },
      );

      if (!res.ok) {
        const status =
          res.code === "LEASE_EXPIRED"
            ? 410
            : res.code === "LEASE_PROVISIONING"
              ? 409
              : 404;
        return jsonResponse(res, status);
      }

      // Extend BurstSimulatorContainer's lease-aware idle alarm so long leases (5–60 min)
      // are never destroyed prematurely by the 120s BURST_SLEEP_AFTER_MS safety window.
      let keepaliveDispatch: DispatchAttemptOutcome | undefined;
      if (res.lease.tier === "cf-container" && this.shouldDispatchNodeActions()) {
        this.ensureHydratedBeforeAccess();
        const node = this.scheduler.getNode(res.lease.nodeId);
        keepaliveDispatch = await this.dispatchBurstContainerAction(
          res.lease.nodeId,
          node?.endpointUrl ?? "",
          res.lease.slotId,
          "keepalive",
          {
            leaseId: res.lease.leaseId,
            fenceToken: res.lease.fenceToken,
            leaseExpiresAtMs: res.lease.expiresAtMs,
          },
        );
        if (!keepaliveDispatch.ok) {
          if (
            keepaliveDispatch.status === 404 ||
            keepaliveDispatch.status === 409
          ) {
            // Rehydrate if a sibling coroutine rolled back SQLite while keepalive ran.
            this.ensureHydratedBeforeAccess();
            // Backing container is gone (404) or superseded (409); fail fast & release dead lease.
            if (this.scheduler.getLease(leaseId)) {
              this.scheduler.release(leaseId, this.now());
              this.persistMutations();
              await this.syncAlarm();
            }
            if (this.pendingOrphanParks.length > 0) {
              await this.flushPendingOrphanParks();
            }
            return jsonResponse(
              {
                ok: false,
                code: "LEASE_BACKEND_LOST",
                message: `Burst container for lease ${leaseId} is no longer running or was superseded (${keepaliveDispatch.error ?? `HTTP ${keepaliveDispatch.status}`})`,
                leaseId,
                keepaliveDispatch,
              },
              410,
            );
          }
          return jsonResponse(
            {
              ok: false,
              code: "BURST_KEEPALIVE_FAILED",
              message: `Failed to extend BurstSimulatorContainer keepalive for lease ${leaseId}: ${keepaliveDispatch.error ?? "upstream error"}`,
              leaseId,
              lease: res.lease,
              nextAlarmMs,
              keepaliveDispatch,
            },
            502,
          );
        }
      }

      return jsonResponse(
        {
          ...res,
          nextAlarmMs,
          ...(keepaliveDispatch ? { keepaliveDispatch } : {}),
        },
        200,
      );
    }

    // 6. POST /leases/:id/release
    const releaseMatch = /^\/leases\/([^/]+)\/release$/.exec(pathname);
    if (method === "POST" && releaseMatch) {
      const leaseId = safeDecodeUriComponent(releaseMatch[1]);
      if (!leaseId) {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_URI_ENCODING",
            message: "Malformed leaseId encoding",
          },
          400,
        );
      }
      this.ensureHydratedBeforeAccess();
      const res = this.scheduler.release(leaseId, this.now());
      if (!res.ok) return jsonResponse(res, 404);
      this.persistMutations();
      if (this.pendingOrphanParks.length > 0) {
        await this.flushPendingOrphanParks();
      }
      const parkKeys = this.shouldDispatchNodeActions()
        ? this.collectTransitionSlotKeys(res.transition)
        : [];
      const { nextAlarmMs, nodeDispatch } = await this.withParkingSlotKeys(
        parkKeys,
        async () => {
          const alarmMs = await this.syncAlarm();
          const dispatch = await this.dispatchReleaseTransition(res.transition);
          return { nextAlarmMs: alarmMs, nodeDispatch: dispatch };
        },
      );
      return jsonResponse({ ...res, nextAlarmMs, nodeDispatch }, 200);
    }

    // 7. GET /fleet/status
    if (method === "GET" && pathname === "/fleet/status") {
      const nowMs = this.now();
      await this.reapAndDispatchExpired(nowMs);
      this.ensureHydratedBeforeAccess();
      const status = this.scheduler.getStatus(this.now());
      return jsonResponse(status, 200);
    }

    return jsonResponse(
      {
        ok: false,
        code: "NOT_FOUND",
        message: `Unknown route ${method} ${pathname}`,
      },
      404,
    );
  }

  private async handleProxy(
    request: Request,
    leaseId: string,
    restPath: string,
    search: string,
  ): Promise<Response> {
    this.ensureHydratedBeforeAccess();
    const nowMs = this.now();
    const lease = this.scheduler.getLease(leaseId);
    if (!lease) {
      return jsonResponse(
        {
          ok: false,
          code: "LEASE_NOT_FOUND",
          message: `Lease ${leaseId} not found`,
        },
        404,
      );
    }
    if (lease.expiresAtMs <= nowMs) {
      await this.reapAndDispatchExpired(nowMs);
      return jsonResponse(
        {
          ok: false,
          code: "LEASE_EXPIRED",
          message: `Lease ${leaseId} has expired`,
        },
        410,
      );
    }
    if (lease.status === "provisioning") {
      return jsonResponse(
        {
          ok: false,
          code: "LEASE_PROVISIONING",
          message: `Lease ${leaseId} is still provisioning`,
        },
        409,
      );
    }

    // Enforce strict slot-scoped path canonicalization & allowlist before touching upstream.
    const pathCheck = canonicalizeAndAuthorizeProxyPath(restPath, lease.slotId);
    if (!pathCheck.ok) {
      return jsonResponse(
        {
          ok: false,
          code: pathCheck.code,
          message: pathCheck.message,
        },
        pathCheck.status,
      );
    }

    const node = this.scheduler.getNode(lease.nodeId);
    if (!node) {
      return jsonResponse(
        {
          ok: false,
          code: "NODE_UNAVAILABLE",
          message: `Backing node ${lease.nodeId} not found`,
        },
        502,
      );
    }

    const method = request.method.toUpperCase();
    const isWsUpgrade =
      method === "GET" &&
      pathCheck.canonicalPath.startsWith("/ws/slot/") &&
      isWebSocketUpgradeRequest(request);
    const headers = new Headers();
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (!HOP_BY_HOP_HEADERS.has(lower)) {
        headers.set(key, value);
      }
    });
    if (isWsUpgrade) {
      headers.set("upgrade", "websocket");
      headers.set("connection", "Upgrade");
    }
    headers.set("x-fleet-lease-id", lease.leaseId);
    headers.set("x-fleet-fence-token", String(lease.fenceToken));
    headers.set("x-fleet-node-id", lease.nodeId);
    headers.set("x-fleet-slot-id", lease.slotId);
    headers.set("x-fleet-tier", lease.tier);
    if (this.env.FLEET_AGENT_TOKEN) {
      headers.set("authorization", `Bearer ${this.env.FLEET_AGENT_TOKEN}`);
    }

    const hasBody =
      !isWsUpgrade &&
      method !== "GET" &&
      method !== "HEAD" &&
      request.body !== null;

    // Route cf-container leases directly through the BURST_CONTAINER DO binding when available.
    if (lease.tier === "cf-container") {
      const burstStub = this.getBurstStub(lease.nodeId, lease.slotId);
      if (burstStub) {
        try {
          const upstream = await burstStub.fetch(
            new Request(
              `https://burst-container.internal${pathCheck.canonicalPath}${search}`,
              makeStreamingRequestInit(
                method,
                headers,
                hasBody ? request.body : undefined,
              ),
            ),
          );
          if (isWsUpgrade && upstream.status === 101) {
            return upstream;
          }
          const responseHeaders = new Headers(upstream.headers);
          responseHeaders.set("x-fleet-proxied-node", lease.nodeId);
          responseHeaders.set("x-fleet-proxied-slot", lease.slotId);
          responseHeaders.set("x-fleet-proxied-tier", lease.tier);
          return new Response(upstream.body, {
            status: upstream.status,
            statusText: upstream.statusText,
            headers: responseHeaders,
          });
        } catch (err) {
          return jsonResponse(
            {
              ok: false,
              code: "UPSTREAM_PROXY_ERROR",
              message: err instanceof Error ? err.message : String(err),
              nodeId: lease.nodeId,
              slotId: lease.slotId,
            },
            502,
          );
        }
      }
    }

    if (!node.endpointUrl) {
      return jsonResponse(
        {
          ok: false,
          code: "NODE_UNAVAILABLE",
          message: `Backing node ${lease.nodeId} has no reachable endpointUrl`,
        },
        502,
      );
    }

    const targetUrl = `${node.endpointUrl.replace(/\/+$/, "")}${pathCheck.canonicalPath}${search}`;
    try {
      // Stream request.body directly without buffering into an ArrayBuffer.
      const upstream = await this.getFetch()(
        targetUrl,
        makeStreamingRequestInit(
          method,
          headers,
          hasBody ? request.body : undefined,
        ),
      );
      // For Cloudflare Workers `101 Switching Protocols` WebSocket upgrades, return the
      // upstream response verbatim so its attached `.webSocket` handle stays intact.
      if (isWsUpgrade && upstream.status === 101) {
        return upstream;
      }
      const responseHeaders = new Headers(upstream.headers);
      responseHeaders.set("x-fleet-proxied-node", lease.nodeId);
      responseHeaders.set("x-fleet-proxied-slot", lease.slotId);
      responseHeaders.set("x-fleet-proxied-tier", lease.tier);
      return new Response(upstream.body, {
        status: upstream.status,
        statusText: upstream.statusText,
        headers: responseHeaders,
      });
    } catch (err) {
      return jsonResponse(
        {
          ok: false,
          code: "UPSTREAM_PROXY_ERROR",
          message: err instanceof Error ? err.message : String(err),
          nodeId: lease.nodeId,
          slotId: lease.slotId,
        },
        502,
      );
    }
  }
}

export default {
  async fetch(
    request: Request,
    env: FleetWorkerEnv,
    _ctx: WorkerExecutionContext,
  ): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return jsonResponse(
        { ok: false, code: "INVALID_REQUEST", message: "Malformed request URL" },
        400,
      );
    }

    if (request.method.toUpperCase() === "GET" && url.pathname === "/health") {
      return jsonResponse({
        ok: true,
        service: "iosmux-cf-do-fleet",
        mode: "hybrid-do-fleet",
      });
    }

    // 1. Authenticate at Worker edge BEFORE instantiating or routing to any Durable Object.
    const authScope = isAgentAuthRoute(url.pathname) ? "agent" : "api";
    const authErr = authenticateRequest(request, env, authScope);
    if (authErr) return authErr;

    // 1b. Opt-in operator snapshot & R2 runtime staging routes (strictly FLEET_AGENT_TOKEN + ALLOW_BURST_ADMIN="true").
    if (
      url.pathname.startsWith("/admin/r2/") ||
      url.pathname.startsWith("/admin/burst/")
    ) {
      if (env.ALLOW_BURST_ADMIN !== "true") {
        return jsonResponse(
          {
            ok: false,
            code: "BURST_ADMIN_DISABLED",
            message:
              "Admin R2/snapshot routes are disabled (set ALLOW_BURST_ADMIN='true' temporarily during image/snapshot builds)",
          },
          404,
        );
      }

      const method = request.method.toUpperCase();

      if (url.pathname.startsWith("/admin/r2/")) {
        const bucket = env.X86SIM_RUNTIME_R2;
        if (!bucket) {
          return jsonResponse(
            {
              ok: false,
              code: "R2_BUCKET_UNBOUND",
              message: "X86SIM_RUNTIME_R2 binding is not configured",
            },
            503,
          );
        }
        const rawKey = url.pathname.slice("/admin/r2/".length);
        if (method === "GET" && rawKey === "__list__") {
          if (!bucket.list) {
            return jsonResponse(
              { ok: false, code: "UNSUPPORTED", message: "R2 list() unavailable" },
              501,
            );
          }
          const prefixRaw = env.X86SIM_RUNTIME_R2_PREFIX?.trim().replace(
            /^\/+|\/+$/g,
            "",
          );
          const listPrefix = prefixRaw ? `${prefixRaw}/` : undefined;
          const cursor = url.searchParams.get("cursor") || undefined;
          const limitRaw = url.searchParams.get("limit");
          const limit = limitRaw
            ? Math.min(1000, Math.max(1, Number.parseInt(limitRaw, 10) || 1000))
            : 1000;
          const listed = await bucket.list({ prefix: listPrefix, cursor, limit });
          return jsonResponse({
            ok: true,
            truncated: listed.truncated,
            cursor: listed.cursor ?? null,
            keys: listed.objects.map((o) => ({
              key: o.key,
              size: o.size,
              etag: o.etag ?? o.httpEtag ?? null,
            })),
          });
        }

        const keyCheck = sanitizeR2ObjectKey(rawKey, env.X86SIM_RUNTIME_R2_PREFIX);
        if (!keyCheck.ok) {
          return jsonResponse(
            { ok: false, code: keyCheck.code, message: keyCheck.message },
            400,
          );
        }

        if (method === "HEAD") {
          const obj = await bucket.head(keyCheck.key);
          if (!obj) {
            return jsonResponse(
              { ok: false, code: "NOT_FOUND", message: `Not found: ${keyCheck.key}` },
              404,
            );
          }
          const headers = new Headers({ "content-length": String(obj.size) });
          if (obj.httpEtag ?? obj.etag) {
            headers.set("etag", obj.httpEtag ?? obj.etag ?? "");
          }
          return new Response(null, { status: 200, headers });
        }
        if (method === "PUT") {
          if (!bucket.put) {
            return jsonResponse(
              { ok: false, code: "UNSUPPORTED", message: "R2 put() unavailable" },
              501,
            );
          }
          if (!request.body) {
            return jsonResponse(
              { ok: false, code: "INVALID_REQUEST", message: "Missing PUT body" },
              400,
            );
          }
          const putObj = await bucket.put(keyCheck.key, request.body);
          return jsonResponse({
            ok: true,
            key: keyCheck.key,
            size: putObj?.size ?? 0,
            etag: putObj?.etag ?? putObj?.httpEtag ?? null,
          });
        }
        if (method === "DELETE") {
          if (!bucket.delete) {
            return jsonResponse(
              { ok: false, code: "UNSUPPORTED", message: "R2 delete() unavailable" },
              501,
            );
          }
          await bucket.delete(keyCheck.key);
          return jsonResponse({ ok: true, deleted: keyCheck.key });
        }
        return jsonResponse(
          { ok: false, code: "METHOD_NOT_ALLOWED", message: `Unsupported method ${method}` },
          405,
        );
      }

      // /admin/burst/:slotId/(bootstrap|wake|snapshot|sleep|health)
      const adminBurstMatch =
        /^\/admin\/burst\/([^/]+)\/(bootstrap|wake|snapshot|sleep|health)$/.exec(
          url.pathname,
        );
      if (!adminBurstMatch) {
        return jsonResponse(
          {
            ok: false,
            code: "NOT_FOUND",
            message: `Unknown admin burst route ${method} ${url.pathname}`,
          },
          404,
        );
      }
      const slotId = safeDecodeUriComponent(adminBurstMatch[1]);
      const action = adminBurstMatch[2];
      if (!slotId || !isSafeIdentifier(slotId)) {
        return jsonResponse(
          { ok: false, code: "INVALID_SLOT_ID", message: "Invalid admin burst slotId" },
          400,
        );
      }
      if (!env.BURST_CONTAINER) {
        return jsonResponse(
          {
            ok: false,
            code: "BURST_CONTAINER_UNBOUND",
            message: "BURST_CONTAINER DO binding is not configured",
          },
          503,
        );
      }

      let targetPath: string;
      let expectedMethod: string;
      if (action === "bootstrap") {
        targetPath = "/_container/bootstrap";
        expectedMethod = "POST";
      } else if (action === "snapshot") {
        targetPath = "/_container/snapshot";
        expectedMethod = "POST";
      } else if (action === "health") {
        targetPath = "/_container/health";
        expectedMethod = "GET";
      } else if (action === "wake") {
        targetPath = `/slots/${encodeURIComponent(slotId)}/wake`;
        expectedMethod = "POST";
      } else {
        targetPath = `/slots/${encodeURIComponent(slotId)}/sleep`;
        expectedMethod = "POST";
      }

      if (method !== expectedMethod) {
        return jsonResponse(
          {
            ok: false,
            code: "METHOD_NOT_ALLOWED",
            message: `Expected ${expectedMethod} for ${url.pathname}`,
          },
          405,
        );
      }

      const headers = new Headers();
      const ct = request.headers.get("content-type");
      if (ct) headers.set("content-type", ct);
      if (env.FLEET_AGENT_TOKEN) {
        headers.set("authorization", `Bearer ${env.FLEET_AGENT_TOKEN}`);
      }
      const hasBody = method !== "GET" && method !== "HEAD" && request.body !== null;
      const stub = env.BURST_CONTAINER.get(
        env.BURST_CONTAINER.idFromName(slotKey("cf-admin", slotId)),
      );
      return stub.fetch(
        new Request(
          `https://burst-container.internal${targetPath}`,
          makeStreamingRequestInit(method, headers, hasBody ? request.body : undefined),
        ),
      );
    }

    // 2. Enforce fleet ID allowlist (defaults to `["global-fleet"]`) to prevent unbounded DO creation.
    const allowedFleets = parseCsvList(env.ALLOWED_FLEET_IDS);
    const fleetAllowlist = new Set(
      allowedFleets.length > 0 ? allowedFleets : ["global-fleet"],
    );
    const fleetKey =
      request.headers.get("x-fleet-id")?.trim() ||
      url.searchParams.get("fleet")?.trim() ||
      "global-fleet";

    if (!fleetAllowlist.has(fleetKey)) {
      return jsonResponse(
        {
          ok: false,
          code: "INVALID_FLEET_ID",
          message: `Fleet ID '${fleetKey}' is not in ALLOWED_FLEET_IDS`,
        },
        403,
      );
    }

    const id = env.FLEET_COORDINATOR.idFromName(fleetKey);
    const stub = env.FLEET_COORDINATOR.get(id);
    return stub.fetch(request);
  },
};

// MIT License — Copyright (c) 2026 minpeter
//
// First-class Cloudflare Containers Durable Object (`BurstSimulatorContainer`)
// for Priority-2 overflow slots (`standard-3`: 2 vCPU / 8 GiB / 16 GB, ~$0.15/sim-hr active,
// $0.00/hr sleeping, or custom specs up to Cloudflare's 2026-12-21 doubled caps:
// 8 vCPU / 24576 MiB RAM / 40000 MB disk with disk-to-RAM ratio cap removed;
// `{ vcpu: 8, memoryMib: 24576, diskMb: 40000 }` default for EPYC snapshot/AOT builds;
// 20 GB max snapshot payload ceiling and 30-day inactivity TTL).
//
// Production-hardened features:
// - Fail-closed bearer auth (`FLEET_AGENT_TOKEN`, unless `ALLOW_INSECURE_NO_AUTH="true"`)
// - Durable SQLite state persistence across DO eviction/hibernation (slot, lease, fenceToken,
//   leaseExpiresAtMs, lastSnapshot)
// - Durable Object scheduling policy (`container.images.base` OR `containerSnapshot: { id }`,
//   `instance`, post-`start()` `interceptOutboundHttp("runtime.r2", ctx.exports.R2Gateway)` with
//   `enableInternet: false`, and `setInactivityTimeout` synced with lease renewals)
// - Snapshot lifecycle endpoints (`POST /_container/bootstrap`, `POST /_container/snapshot`)
//   for Base + incremental EPYC 9684X Warm Snapshot v2 builds
// - Monotonic per-slot fenceToken + leaseId validation rejecting stale out-of-order sleep/keepalive/wake
// - Lease-aware idle alarm (`POST /slots/:id/keepalive` + `leaseExpiresAtMs + 30s`) preventing premature mid-lease kills
// - Async lifecycle mutex serializing `wake`, `keepalive`, `sleep`, `bootstrap`, `snapshot`, and `alarm`
// - Bounded `/health` TCP readiness backoff polling after `ctx.container.start()` (auto-scales for R2 / snapshot)
// - Ephemeral containers dispatch `/slots/:id/boot` (cold boot) rather than `/thaw`
// - Fail-closed proxy (`503 CONTAINER_NOT_RUNNING`), streaming request bodies, and strict header sanitization

import type { DurableObjectState } from "./index.ts";
import type { R2BucketLike } from "./r2-gateway.ts";
import { isSafeIdentifier } from "./scheduler.ts";

export interface CloudflareContainerPort {
  fetch(request: Request): Promise<Response>;
}

export type ContainerInstanceSpec =
  | string
  | { vcpu: number; memoryMib: number; diskMb: number };

export interface CloudflareContainerExecProcess {
  output(): Promise<{
    exitCode: number;
    stdout: Uint8Array;
    stderr: Uint8Array;
  }>;
}

export interface CloudflareContainerSnapshotResult {
  id: string;
  size?: number;
  name?: string;
  parent_snapshot_id?: string;
}

export interface CloudflareContainerStartOptions {
  /** Named image from `ctx.container.images` (mutually exclusive with `containerSnapshot`). */
  image?: unknown;
  /** Snapshot handle to restore from (mutually exclusive with `image`). */
  containerSnapshot?: { id: string };
  /** Instance preset (`"standard-3"`, `"standard-4"`) or custom `{ vcpu, memoryMib, diskMb }`. */
  instance?: ContainerInstanceSpec;
  env?: Record<string, string>;
  entrypoint?: string[];
  enableInternet?: boolean;
}

export interface CloudflareContainerHandle {
  readonly running: boolean;
  readonly images?: Record<string, unknown>;
  start(options?: CloudflareContainerStartOptions): void | Promise<void>;
  destroy(error?: unknown): Promise<void>;
  getTcpPort(port: number): CloudflareContainerPort;
  interceptOutboundHttp?(host: string, handler: unknown): Promise<void>;
  setInactivityTimeout?(ms: number): Promise<void>;
  snapshotContainer?(options?: {
    name?: string;
  }): Promise<CloudflareContainerSnapshotResult>;
  exec?(
    cmd: string[],
    options?: { user?: string; cwd?: string; env?: Record<string, string> },
  ): Promise<CloudflareContainerExecProcess>;
  inspect?(): Promise<unknown>;
}

export interface ContainerDurableObjectState extends DurableObjectState {
  container?: CloudflareContainerHandle;
  exports?: Record<string, unknown>;
}

export interface BurstContainerEnv {
  FLEET_AGENT_TOKEN?: string;
  /** Explicit local-only opt-in to disable bearer auth when `FLEET_AGENT_TOKEN` is unset. */
  ALLOW_INSECURE_NO_AUTH?: string;
  BURST_CONTAINER_PORT?: string;
  BURST_SLEEP_AFTER_MS?: string;
  BURST_INSTANCE_TYPE?: string;
  /** Platform-level container inactivity timeout safety net in ms (default max(sleepAfterMs + 60s, 600s)). */
  BURST_INACTIVITY_TIMEOUT_MS?: string;
  /** Max time to poll container `/health` after `container.start()` (auto-scales: 15s local, 60s snapshot, 180s R2 hydration). */
  BURST_READY_TIMEOUT_MS?: string;
  /** Max time for the in-container `/slots/:id/boot` cold-boot dispatch (default 180000 ms). */
  BURST_BOOT_TIMEOUT_MS?: string;
  /** Initial readiness backoff delay in ms (default 100 ms; configurable in tests). */
  BURST_READY_INITIAL_DELAY_MS?: string;
  /** Optional Cloudflare Container Snapshot ID (Warm Snapshot v2 or Base Snapshot) for fast ~1-42s restores. */
  X86SIM_SNAPSHOT_ID?: string;
  /** Private R2 bucket binding served via internal `interceptOutboundHttp` (`R2Gateway`). */
  X86SIM_RUNTIME_R2?: R2BucketLike;
  /** Internal hostname intercepted by `R2Gateway` inside containers (default `"runtime.r2"`). */
  X86SIM_RUNTIME_R2_HOST?: string;
  /** Manifest key inside R2 (default `"manifest.json"`). */
  X86SIM_RUNTIME_MANIFEST_PATH?: string;
  /** Optional pinned SHA-256 hex digest of `manifest.json` for fail-closed R2 hydration. */
  X86SIM_RUNTIME_MANIFEST_SHA256?: string;
  /** Optional explicit runtime directory ID (e.g. `"ios-27.2-24B8117-arm64"`). */
  X86SIM_RUNTIME_ID?: string;
  /** Single-slot warm simulator device name inside Warm Snapshot v2 (default `"cf-warm"` when snapshot is active). */
  X86SIM_BURST_DEVICE_NAME?: string;
  /** Default iOS device model when auto-creating a simulator inside a fresh burst container (default `"iPhone 17 Pro"`). */
  X86SIM_DEVICE_MODEL?: string;
  /** Apply lean burst tuning (`preset lean`, `wallpaper off`, `widgets off`, `fidelity fast`; default `"1"`). */
  X86SIM_BURST_TUNING?: string;
  /** Optional legacy HTTPS R2 / object storage base URL for runtime tarball hydration. */
  X86SIM_RUNTIME_BUCKET_URL?: string;
  /** Optional legacy explicit HTTPS archive URL for runtime tarball hydration. */
  X86SIM_RUNTIME_ARCHIVE_URL?: string;
  /** Required SHA-256 hex digest when hydrating an external runtime tarball. */
  X86SIM_RUNTIME_SHA256?: string;
  /** Local-dev only opt-in forwarded to hydrator when testing unverified tarballs. */
  ALLOW_UNVERIFIED_RUNTIME_TARBALL?: string;
  /** Optional dry-run toggle forwarded to the in-container node-agent (dev/test only). */
  FLEET_DRY_RUN?: string;
  nowMs?: () => number;
  sleepImpl?: (ms: number) => Promise<void>;
}

export interface PersistedSnapshotInfo {
  id: string;
  name: string | null;
  size: number | null;
  createdAtMs: number;
}

interface PersistedContainerRow {
  active_slot_id: string | null;
  active_lease_id: string | null;
  fence_token: number | null;
  lease_expires_at_ms: number | null;
  started_at_ms: number | null;
  last_activity_at_ms: number | null;
  wake_count: number;
  last_snapshot_id: string | null;
  last_snapshot_name: string | null;
  last_snapshot_size: number | null;
  last_snapshot_at_ms: number | null;
}

const MAX_CONTROL_BODY_BYTES = 1024 * 1024; // 1 MiB
const LEASE_ALARM_GRACE_MS = 30_000;
const INACTIVITY_REFRESH_THROTTLE_MS = 30_000;
const SAFE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const SAFE_SNAPSHOT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;
const SAFE_INSTANCE_PRESET_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

interface ProxiedWebSocketLike {
  accept?(): void;
  send?(data: unknown): void;
  close?(code?: number, reason?: string): void;
  addEventListener?(
    type: string,
    listener: (event: { data?: unknown; code?: number; reason?: string }) => void,
  ): void;
}

interface WebSocketPairConstructor {
  new (): { 0: ProxiedWebSocketLike; 1: ProxiedWebSocketLike };
}

/**
 * Safely close a proxied WebSocket without throwing `RangeError` on reserved
 * RFC 6455 close codes (`1005`, `1006`, `1015`, etc.).
 *
 * Passes `(code, reason)` only when `code === 1000` or `3000 <= code <= 4999`;
 * otherwise invokes `ws.close()` with no arguments.
 */
export function safeCloseWs(
  ws: ProxiedWebSocketLike | null | undefined,
  code?: number,
  reason?: string,
): void {
  if (!ws || typeof ws.close !== "function") return;
  try {
    if (
      typeof code === "number" &&
      Number.isInteger(code) &&
      (code === 1000 || (code >= 3000 && code <= 4999))
    ) {
      if (typeof reason === "string") {
        ws.close(code, reason);
      } else {
        ws.close(code);
      }
    } else {
      ws.close();
    }
  } catch {
    // Best-effort close propagation.
  }
}

/**
 * Cloudflare Containers single-instance resource limits (updated 2026-12-21, 2x previous caps).
 * Note: Cloudflare removed the disk-to-RAM ratio cap on 2026-12-21, so disk-heavy custom profiles
 * such as `{ vcpu: 2, memoryMib: 8192, diskMb: 24000 }` are valid without inflating RAM.
 */
export const CF_CONTAINER_LIMITS = Object.freeze({
  MAX_VCPU: 8,
  MIN_MEMORY_MIB: 256,
  MAX_MEMORY_MIB: 24_576, // 24 GiB
  MIN_DISK_MB: 1_000,
  MAX_DISK_MB: 40_000, // 40 GB
  /** Cloudflare Containers max snapshot payload size (20 GB, 2026-12-21). */
  MAX_SNAPSHOT_BYTES: 20_000_000_000,
  /** Cloudflare Containers snapshot inactivity TTL in days (resets on restore). */
  SNAPSHOT_TTL_DAYS: 30,
});

/** Recommended doubled custom builder profile for Stage-1 / Stage-2 EPYC snapshot builds. */
export const CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE: Readonly<{
  vcpu: number;
  memoryMib: number;
  diskMb: number;
}> = Object.freeze({
  vcpu: CF_CONTAINER_LIMITS.MAX_VCPU,
  memoryMib: CF_CONTAINER_LIMITS.MAX_MEMORY_MIB,
  diskMb: CF_CONTAINER_LIMITS.MAX_DISK_MB,
});

export interface SnapshotSizeCheckResult {
  ok: boolean;
  sizeBytes: number | null;
  maxBytes: number;
  utilizationPct: number | null;
  warning: string | null;
}

/**
 * Validate a container instance preset (`"standard-3"`, `"standard-4"`, etc.) or custom
 * `{ vcpu, memoryMib, diskMb }` object against Cloudflare's 2026-12-21 doubled platform caps
 * (`<= 8` vCPU, `256..24576` MiB RAM, `1000..40000` MB disk; no disk-to-RAM ratio restriction).
 */
export function validateInstanceSpec(raw: unknown): ContainerInstanceSpec | null {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    return SAFE_INSTANCE_PRESET_RE.test(trimmed) ? trimmed : null;
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const obj = raw as Record<string, unknown>;
    const vcpu = obj.vcpu;
    const memoryMib = obj.memoryMib;
    const diskMb = obj.diskMb;
    if (
      typeof vcpu === "number" &&
      Number.isFinite(vcpu) &&
      vcpu > 0 &&
      vcpu <= CF_CONTAINER_LIMITS.MAX_VCPU &&
      typeof memoryMib === "number" &&
      Number.isFinite(memoryMib) &&
      memoryMib >= CF_CONTAINER_LIMITS.MIN_MEMORY_MIB &&
      memoryMib <= CF_CONTAINER_LIMITS.MAX_MEMORY_MIB &&
      typeof diskMb === "number" &&
      Number.isFinite(diskMb) &&
      diskMb >= CF_CONTAINER_LIMITS.MIN_DISK_MB &&
      diskMb <= CF_CONTAINER_LIMITS.MAX_DISK_MB
    ) {
      return {
        vcpu,
        memoryMib: Math.floor(memoryMib),
        diskMb: Math.floor(diskMb),
      };
    }
  }
  return null;
}

/**
 * Parse `BURST_INSTANCE_TYPE` from env (supports preset strings like `"standard-3"` and JSON
 * custom specs like `'{"vcpu":2,"memoryMib":8192,"diskMb":24000}'`), falling back safely.
 */
export function parseInstanceEnv(
  raw: string | undefined,
  fallback: ContainerInstanceSpec = "standard-3",
): ContainerInstanceSpec {
  const trimmed = raw?.trim();
  if (!trimmed) return fallback;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      return validateInstanceSpec(parsed) ?? fallback;
    } catch {
      return fallback;
    }
  }
  return validateInstanceSpec(trimmed) ?? fallback;
}

/** Check a snapshot payload size against Cloudflare's 20 GB max snapshot payload ceiling. */
export function checkSnapshotSizeLimit(
  sizeBytes: number | null | undefined,
  maxBytes: number = CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES,
): SnapshotSizeCheckResult {
  const effectiveMax = Math.min(
    CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES,
    Math.max(1, Math.floor(maxBytes)),
  );
  if (typeof sizeBytes !== "number" || !Number.isFinite(sizeBytes) || sizeBytes < 0) {
    return {
      ok: true,
      sizeBytes: null,
      maxBytes: effectiveMax,
      utilizationPct: null,
      warning: null,
    };
  }
  const utilizationPct = Math.round((sizeBytes / effectiveMax) * 10000) / 100;
  if (sizeBytes > effectiveMax) {
    return {
      ok: false,
      sizeBytes,
      maxBytes: effectiveMax,
      utilizationPct,
      warning: `Snapshot size (${sizeBytes} bytes) exceeds Cloudflare max snapshot payload (${effectiveMax} bytes)`,
    };
  }
  const warning =
    utilizationPct >= 85
      ? `Snapshot size (${sizeBytes} bytes, ${utilizationPct}% of ${effectiveMax} byte cap) is approaching the 20 GB Cloudflare Containers ceiling`
      : null;
  return {
    ok: true,
    sizeBytes,
    maxBytes: effectiveMax,
    utilizationPct,
    warning,
  };
}

function validateSnapshotId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return SAFE_SNAPSHOT_ID_RE.test(trimmed) ? trimmed : null;
}

const STRIP_FORWARD_HEADERS = new Set([
  "authorization",
  "cookie",
  "connection",
  "content-length",
  "host",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function parseOptionalNonNegInt(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) return null;
  return Math.floor(raw);
}

function parseOptionalPositiveInt(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) return null;
  return Math.floor(raw);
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

function safeDecodeUriComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

/**
 * Derive a deterministic `FLEET_NODE_ID` strictly <= 64 chars matching
 * `node-agent`'s `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$` identifier contract.
 */
export function buildBurstNodeId(slotId: string): string {
  const candidate = `cf-burst-${slotId}`;
  if (candidate.length <= 64 && isSafeIdentifier(candidate)) {
    return candidate;
  }
  // FNV-1a 32-bit hex suffix for collision-resistant truncation to 64 chars.
  let hash = 0x811c9dc5;
  for (let i = 0; i < slotId.length; i += 1) {
    hash ^= slotId.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  const suffix = hash.toString(16).padStart(8, "0");
  const safePrefix = slotId
    .replace(/[^a-zA-Z0-9._-]/g, "-")
    .slice(0, 46);
  return `cf-burst-${safePrefix}-${suffix}`;
}

async function readJsonBodyLimited(
  request: Request,
  maxBytes = MAX_CONTROL_BODY_BYTES,
): Promise<
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: 400 | 413; code: string; message: string }
> {
  const contentLenHeader = request.headers.get("content-length");
  if (contentLenHeader) {
    const declared = Number.parseInt(contentLenHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        message: `Request body exceeds maximum size of ${maxBytes} bytes`,
      };
    }
  }

  let rawText = "";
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
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            return {
              ok: false,
              status: 413,
              code: "PAYLOAD_TOO_LARGE",
              message: `Request body exceeds maximum size of ${maxBytes} bytes`,
            };
          }
          rawText += decoder.decode(value, { stream: true });
        }
      }
      rawText += decoder.decode();
    } finally {
      reader.releaseLock();
    }
  } else {
    rawText = await request.text();
    if (new TextEncoder().encode(rawText).byteLength > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "PAYLOAD_TOO_LARGE",
        message: `Request body exceeds maximum size of ${maxBytes} bytes`,
      };
    }
  }

  if (!rawText.trim()) {
    return { ok: true, data: {} };
  }

  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "Request body must be a JSON object",
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      status: 400,
      code: "INVALID_REQUEST",
      message: "Malformed JSON body",
    };
  }
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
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

function createTimeoutSignal(timeoutMs: number): AbortSignal | undefined {
  if (
    typeof AbortSignal !== "undefined" &&
    typeof AbortSignal.timeout === "function"
  ) {
    return AbortSignal.timeout(Math.max(1, timeoutMs));
  }
  return undefined;
}

/**
 * Cloudflare Containers Durable Object managing a single overflow simulator container.
 *
 * Lifecycle:
 * - `POST /slots/:id/wake` starts the container (`ctx.container.start`), polls TCP `/health`
 *   until the internal `node-agent` is accepting connections, sets a lease-aware persisted
 *   DO alarm, and dispatches `/slots/:id/boot` (ephemeral cold boot) or `/thaw` (warm).
 * - `POST /slots/:id/keepalive` extends `leaseExpiresAtMs` on lease renewal so active 5–60 min
 *   leases are never destroyed mid-flight by the 120s idle guard.
 * - `POST /slots/:id/sleep` validates `fenceToken`/`leaseId` (ignoring stale delayed parks) and
 *   immediately calls `ctx.container.destroy()` so billing drops to `$0.00/hr`.
 * - `alarm()` hydrates persisted SQLite state under the lifecycle lock and auto-destroys any
 *   forgotten container once both `lastActivityAtMs + sleepAfterMs` and `leaseExpiresAtMs + 30s`
 *   have elapsed ($0 safety guard).
 * - Proxy HTTP and WebSocket Upgrade requests fail closed (`503`) if the container is not running,
 *   and stream straight to `ctx.container.getTcpPort(port)` when running.
 */
export class BurstSimulatorContainer {
  private readonly ctx: ContainerDurableObjectState;
  private readonly env: Partial<BurstContainerEnv>;
  private readonly defaultPort: number;
  private readonly sleepAfterMs: number;
  private readonly baseInactivityTimeoutMs: number;
  private readonly readyTimeoutMs: number;
  private readonly bootTimeoutMs: number;
  private readonly readyInitialDelayMs: number;
  private readonly instanceType: ContainerInstanceSpec;
  private readonly configuredSnapshotId: string | null;
  private readonly r2InterceptHost: string;

  private hydrated = false;
  private activeSlotId: string | null = null;
  private activeLeaseId: string | null = null;
  private fenceToken = 0;
  private leaseExpiresAtMs: number | null = null;
  private startedAtMs: number | null = null;
  private lastActivityAtMs: number | null = null;
  private lastInactivityRefreshAtMs: number | null = null;
  private activeWsSessions = 0;
  private activeWsUpgrades = 0;
  private wakeCount = 0;
  private lastSnapshot: PersistedSnapshotInfo | null = null;
  private lifecycleLock: Promise<void> = Promise.resolve();

  constructor(
    ctx: ContainerDurableObjectState,
    env: Partial<BurstContainerEnv> = {},
  ) {
    this.ctx = ctx;
    this.env = env;
    this.defaultPort = parsePositiveInt(env.BURST_CONTAINER_PORT, 8788);
    this.sleepAfterMs = parsePositiveInt(env.BURST_SLEEP_AFTER_MS, 120_000);
    this.baseInactivityTimeoutMs = parsePositiveInt(
      env.BURST_INACTIVITY_TIMEOUT_MS,
      Math.max(this.sleepAfterMs + 60_000, 600_000),
    );
    this.configuredSnapshotId = validateSnapshotId(env.X86SIM_SNAPSHOT_ID);
    const rawR2Host = env.X86SIM_RUNTIME_R2_HOST?.trim() || "runtime.r2";
    this.r2InterceptHost = SAFE_HOSTNAME_RE.test(rawR2Host)
      ? rawR2Host
      : "runtime.r2";
    const hasInternalR2 = Boolean(env.X86SIM_RUNTIME_R2);
    const hasLegacyRuntimeHydration = Boolean(
      env.X86SIM_RUNTIME_BUCKET_URL?.trim() ||
        env.X86SIM_RUNTIME_ARCHIVE_URL?.trim(),
    );
    const defaultReadyMs = this.configuredSnapshotId
      ? 60_000
      : hasInternalR2
        ? 180_000
        : hasLegacyRuntimeHydration
          ? 120_000
          : 15_000;
    this.readyTimeoutMs = parsePositiveInt(
      env.BURST_READY_TIMEOUT_MS,
      defaultReadyMs,
    );
    this.bootTimeoutMs = parsePositiveInt(env.BURST_BOOT_TIMEOUT_MS, 180_000);
    this.readyInitialDelayMs = parsePositiveInt(
      env.BURST_READY_INITIAL_DELAY_MS,
      100,
    );
    this.instanceType = parseInstanceEnv(env.BURST_INSTANCE_TYPE, "standard-3");
  }

  private computeInactivityTimeoutMs(
    nowMs: number,
    leaseExpiresAtMs: number | null,
  ): number {
    const remainingLeaseMs =
      leaseExpiresAtMs !== null
        ? Math.max(0, leaseExpiresAtMs - nowMs) + LEASE_ALARM_GRACE_MS + 60_000
        : 0;
    return Math.max(this.baseInactivityTimeoutMs, remainingLeaseMs);
  }

  private async refreshContainerInactivityTimeout(
    nowMs: number,
    force = false,
  ): Promise<void> {
    if (
      !this.ctx.container?.running ||
      !this.ctx.container.setInactivityTimeout
    ) {
      return;
    }
    if (
      !force &&
      this.lastInactivityRefreshAtMs !== null &&
      nowMs - this.lastInactivityRefreshAtMs < INACTIVITY_REFRESH_THROTTLE_MS
    ) {
      return;
    }
    await this.ctx.container.setInactivityTimeout(
      this.computeInactivityTimeoutMs(nowMs, this.leaseExpiresAtMs),
    );
    this.lastInactivityRefreshAtMs = nowMs;
  }

  private now(): number {
    return this.env.nowMs ? this.env.nowMs() : Date.now();
  }

  private sleep(ms: number): Promise<void> {
    return this.env.sleepImpl ? this.env.sleepImpl(ms) : defaultSleep(ms);
  }

  private async withLifecycleLock<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.lifecycleLock;
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.lifecycleLock = prev.then(() => next);
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private effectiveIdleDeadlineMs(nowMs: number): number {
    const baseActivity = this.lastActivityAtMs ?? nowMs;
    const activityDeadline = baseActivity + this.sleepAfterMs;
    const leaseDeadline =
      this.leaseExpiresAtMs !== null
        ? this.leaseExpiresAtMs + LEASE_ALARM_GRACE_MS
        : 0;
    return Math.max(activityDeadline, leaseDeadline);
  }

  private checkAuth(request: Request): Response | null {
    const required = this.env.FLEET_AGENT_TOKEN?.trim();
    if (!required) {
      if (this.env.ALLOW_INSECURE_NO_AUTH === "true") return null;
      return jsonResp(
        {
          ok: false,
          code: "AUTH_NOT_CONFIGURED",
          message:
            "FLEET_AGENT_TOKEN is not configured on BurstSimulatorContainer (set secret or ALLOW_INSECURE_NO_AUTH=true for local dev)",
        },
        503,
      );
    }

    const auth = request.headers.get("authorization");
    const match = auth ? /^Bearer\s+(.+)$/i.exec(auth.trim()) : null;
    const provided = match ? match[1].trim() : null;
    if (!provided || !constantTimeEqual(provided, required)) {
      return jsonResp(
        {
          ok: false,
          code: "UNAUTHORIZED",
          message: "Invalid or missing bearer token",
        },
        401,
      );
    }
    return null;
  }

  private ensureHydrated(): void {
    if (this.hydrated) return;
    const sql = this.ctx.storage?.sql;
    if (sql) {
      sql.exec(`
        CREATE TABLE IF NOT EXISTS burst_container_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          active_slot_id TEXT,
          active_lease_id TEXT,
          fence_token INTEGER NOT NULL DEFAULT 0,
          lease_expires_at_ms INTEGER,
          started_at_ms INTEGER,
          last_activity_at_ms INTEGER,
          wake_count INTEGER NOT NULL DEFAULT 0,
          last_snapshot_id TEXT,
          last_snapshot_name TEXT,
          last_snapshot_size INTEGER,
          last_snapshot_at_ms INTEGER
        );
      `);
      const colRows = sql
        .exec<{ name: string }>(
          "SELECT name FROM pragma_table_info('burst_container_state')",
        )
        .toArray();
      const existingCols = new Set(colRows.map((c) => c.name));
      if (!existingCols.has("active_lease_id")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN active_lease_id TEXT",
        );
      }
      if (!existingCols.has("fence_token")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN fence_token INTEGER NOT NULL DEFAULT 0",
        );
      }
      if (!existingCols.has("lease_expires_at_ms")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN lease_expires_at_ms INTEGER",
        );
      }
      if (!existingCols.has("last_snapshot_id")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN last_snapshot_id TEXT",
        );
      }
      if (!existingCols.has("last_snapshot_name")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN last_snapshot_name TEXT",
        );
      }
      if (!existingCols.has("last_snapshot_size")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN last_snapshot_size INTEGER",
        );
      }
      if (!existingCols.has("last_snapshot_at_ms")) {
        sql.exec(
          "ALTER TABLE burst_container_state ADD COLUMN last_snapshot_at_ms INTEGER",
        );
      }

      const rows = sql
        .exec<PersistedContainerRow>(
          `SELECT active_slot_id, active_lease_id, fence_token, lease_expires_at_ms,
                  started_at_ms, last_activity_at_ms, wake_count,
                  last_snapshot_id, last_snapshot_name, last_snapshot_size, last_snapshot_at_ms
           FROM burst_container_state WHERE id = 1`,
        )
        .toArray();
      if (rows.length > 0) {
        const row = rows[0];
        this.activeSlotId = row.active_slot_id ?? null;
        this.activeLeaseId = row.active_lease_id ?? null;
        this.fenceToken =
          typeof row.fence_token === "number" && Number.isFinite(row.fence_token)
            ? row.fence_token
            : 0;
        this.leaseExpiresAtMs =
          typeof row.lease_expires_at_ms === "number"
            ? row.lease_expires_at_ms
            : null;
        this.startedAtMs =
          typeof row.started_at_ms === "number" ? row.started_at_ms : null;
        this.lastActivityAtMs =
          typeof row.last_activity_at_ms === "number"
            ? row.last_activity_at_ms
            : null;
        this.wakeCount =
          typeof row.wake_count === "number" ? row.wake_count : 0;
        this.lastSnapshot =
          typeof row.last_snapshot_id === "string" && row.last_snapshot_id
            ? {
                id: row.last_snapshot_id,
                name: row.last_snapshot_name ?? null,
                size:
                  typeof row.last_snapshot_size === "number"
                    ? row.last_snapshot_size
                    : null,
                createdAtMs:
                  typeof row.last_snapshot_at_ms === "number"
                    ? row.last_snapshot_at_ms
                    : 0,
              }
            : null;
      }
    }
    this.hydrated = true;
  }

  private persistState(): void {
    const sql = this.ctx.storage?.sql;
    if (!sql) return;
    sql.exec(
      `INSERT OR REPLACE INTO burst_container_state
        (id, active_slot_id, active_lease_id, fence_token, lease_expires_at_ms, started_at_ms, last_activity_at_ms, wake_count, last_snapshot_id, last_snapshot_name, last_snapshot_size, last_snapshot_at_ms)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      this.activeSlotId,
      this.activeLeaseId,
      this.fenceToken,
      this.leaseExpiresAtMs,
      this.startedAtMs,
      this.lastActivityAtMs,
      this.wakeCount,
      this.lastSnapshot?.id ?? null,
      this.lastSnapshot?.name ?? null,
      this.lastSnapshot?.size ?? null,
      this.lastSnapshot?.createdAtMs ?? null,
    );
  }

  private async waitForContainerReady(
    port: CloudflareContainerPort,
    overallDeadlineMs?: number | null,
    overrideTimeoutMs?: number | null,
  ): Promise<{ ready: boolean; attempts: number; lastError?: string }> {
    const baseReadyTimeoutMs =
      overrideTimeoutMs !== undefined && overrideTimeoutMs !== null
        ? Math.min(overrideTimeoutMs, 600_000)
        : this.readyTimeoutMs;
    const localDeadlineMs = this.now() + baseReadyTimeoutMs;
    const deadlineMs =
      overallDeadlineMs !== undefined && overallDeadlineMs !== null
        ? Math.min(localDeadlineMs, overallDeadlineMs)
        : localDeadlineMs;
    let delayMs = this.readyInitialDelayMs;
    let attempts = 0;
    let lastError = "Container port did not respond";

    while (this.now() < deadlineMs) {
      if (this.ctx.container && !this.ctx.container.running) {
        return {
          ready: false,
          attempts,
          lastError: "Container exited before becoming ready",
        };
      }
      attempts += 1;
      const attemptRemainingMs = Math.max(1, deadlineMs - this.now());
      const probeTimeoutMs = Math.min(5_000, attemptRemainingMs);
      try {
        const headers = new Headers();
        if (this.env.FLEET_AGENT_TOKEN) {
          headers.set("authorization", `Bearer ${this.env.FLEET_AGENT_TOKEN}`);
        }
        const signal = createTimeoutSignal(probeTimeoutMs);
        const res = await port.fetch(
          new Request(`http://container.internal:${this.defaultPort}/health`, {
            method: "GET",
            headers,
            redirect: "manual",
            ...(signal ? { signal } : {}),
          }),
        );
        if (res.ok) {
          return { ready: true, attempts };
        }
        lastError = `Container /health returned HTTP ${res.status}`;
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
      }

      const remaining = deadlineMs - this.now();
      if (remaining <= 0) break;
      await this.sleep(Math.min(delayMs, remaining));
      delayMs = Math.min(delayMs * 2, 500);
    }

    return { ready: false, attempts, lastError };
  }

  private async ensureContainerRunning(options: {
    slotId: string;
    leaseId: string | null;
    fenceToken: number | null;
    leaseExpiresAtMs: number | null;
    snapshotId?: string | null;
    instance?: ContainerInstanceSpec | null;
  }): Promise<{
    freshStart: boolean;
    snapshotId: string | null;
    instance: ContainerInstanceSpec;
    r2Intercepted: boolean;
  }> {
    const container = this.ctx.container;
    const nowMs = this.now();
    let freshStart = false;
    const effectiveSnapshotId =
      options.snapshotId !== undefined
        ? options.snapshotId
        : this.configuredSnapshotId;
    const effectiveInstance: ContainerInstanceSpec =
      options.instance ?? this.instanceType;
    let r2Intercepted = false;

    // Never reuse a dirty running container unless BOTH slotId and non-null leaseId match
    // the exact currently-active lease. Otherwise destroy cleanly via `destroyToSleep()` so
    // stale tenant state is never reused and SQLite metadata/alarm are wiped even if a
    // subsequent `container.start()` throws.
    if (container && container.running) {
      const sameActiveLease =
        this.activeSlotId !== null &&
        this.activeSlotId === options.slotId &&
        options.leaseId !== null &&
        this.activeLeaseId !== null &&
        this.activeLeaseId === options.leaseId;
      if (!sameActiveLease) {
        await this.destroyToSleep();
      }
    }

    if (container && !container.running) {
      const r2GatewayExport = this.ctx.exports?.R2Gateway;
      const wantsInternalR2 = Boolean(this.env.X86SIM_RUNTIME_R2);
      const useInternalR2Intercept = Boolean(
        !effectiveSnapshotId &&
          container.interceptOutboundHttp &&
          r2GatewayExport &&
          wantsInternalR2,
      );

      const containerEnv: Record<string, string> = {
        FLEET_AGENT_HOST: "0.0.0.0",
        FLEET_AGENT_PORT: String(this.defaultPort),
        FLEET_NODE_ID: buildBurstNodeId(options.slotId),
        FLEET_MAX_ACTIVE_SLOTS: "1",
        FLEET_MAX_WARM_SLOTS: "1",
        X86SIM_JETSAM: "0",
        X86SIM_AUTO_CREATE_DEVICE: "1",
        X86SIM_BURST_TUNING: this.env.X86SIM_BURST_TUNING?.trim() || "1",
        X86SIM_BOOT_RETRY_ONCE: "1",
      };
      if (this.env.FLEET_AGENT_TOKEN) {
        containerEnv.FLEET_AGENT_TOKEN = this.env.FLEET_AGENT_TOKEN;
      }
      const singleDeviceName =
        this.env.X86SIM_BURST_DEVICE_NAME?.trim() ||
        (effectiveSnapshotId ? "cf-warm" : "");
      if (singleDeviceName && isSafeIdentifier(singleDeviceName)) {
        containerEnv.X86SIM_SINGLE_DEVICE_NAME = singleDeviceName;
      }
      if (this.env.X86SIM_DEVICE_MODEL?.trim()) {
        containerEnv.X86SIM_DEVICE_MODEL = this.env.X86SIM_DEVICE_MODEL.trim();
      }
      if (this.env.X86SIM_RUNTIME_ID?.trim()) {
        containerEnv.X86SIM_RUNTIME_ID = this.env.X86SIM_RUNTIME_ID.trim();
      }
      if (useInternalR2Intercept && !effectiveSnapshotId) {
        containerEnv.X86SIM_RUNTIME_R2_URL = `http://${this.r2InterceptHost}`;
      }
      if (this.env.X86SIM_RUNTIME_MANIFEST_PATH?.trim()) {
        containerEnv.X86SIM_RUNTIME_MANIFEST_PATH =
          this.env.X86SIM_RUNTIME_MANIFEST_PATH.trim();
      }
      if (this.env.X86SIM_RUNTIME_MANIFEST_SHA256?.trim()) {
        containerEnv.X86SIM_RUNTIME_MANIFEST_SHA256 =
          this.env.X86SIM_RUNTIME_MANIFEST_SHA256.trim();
      }
      if (this.env.X86SIM_RUNTIME_BUCKET_URL) {
        containerEnv.X86SIM_RUNTIME_BUCKET_URL =
          this.env.X86SIM_RUNTIME_BUCKET_URL;
      }
      if (this.env.X86SIM_RUNTIME_ARCHIVE_URL) {
        containerEnv.X86SIM_RUNTIME_ARCHIVE_URL =
          this.env.X86SIM_RUNTIME_ARCHIVE_URL;
      }
      if (this.env.X86SIM_RUNTIME_SHA256) {
        containerEnv.X86SIM_RUNTIME_SHA256 = this.env.X86SIM_RUNTIME_SHA256;
      }
      if (this.env.ALLOW_UNVERIFIED_RUNTIME_TARBALL) {
        containerEnv.ALLOW_UNVERIFIED_RUNTIME_TARBALL =
          this.env.ALLOW_UNVERIFIED_RUNTIME_TARBALL;
      }
      if (this.env.FLEET_DRY_RUN) {
        containerEnv.FLEET_DRY_RUN = this.env.FLEET_DRY_RUN;
      }

      // Keep `enableInternet: false` whenever restoring from snapshot or hydrating over
      // Cloudflare's internal R2 outbound intercept; only enable egress for legacy external URLs.
      const needsExternalInternet =
        !effectiveSnapshotId &&
        !useInternalR2Intercept &&
        Boolean(
          this.env.X86SIM_RUNTIME_BUCKET_URL ||
            this.env.X86SIM_RUNTIME_ARCHIVE_URL,
        );

      const startOpts: CloudflareContainerStartOptions = {
        env: containerEnv,
        enableInternet: needsExternalInternet,
      };
      // `containerSnapshot` and `image` are mutually exclusive in CF Containers DO scheduling.
      if (effectiveSnapshotId) {
        startOpts.containerSnapshot = { id: effectiveSnapshotId };
      } else if (container.images?.base !== undefined) {
        startOpts.image = container.images.base;
      }
      if (
        container.images !== undefined ||
        effectiveSnapshotId !== null ||
        options.instance !== undefined
      ) {
        startOpts.instance = effectiveInstance;
      }

      // CRITICAL CF Containers ordering rule:
      // `container.start(...)` MUST be called BEFORE `interceptOutboundHttp(...)` and
      // `setInactivityTimeout(...)` — calling either before `start()` throws
      // `"The container has not been started"`.
      await container.start(startOpts);
      try {
        if (useInternalR2Intercept && container.interceptOutboundHttp) {
          await container.interceptOutboundHttp(
            this.r2InterceptHost,
            r2GatewayExport,
          );
          r2Intercepted = true;
        }
        if (container.setInactivityTimeout) {
          await container.setInactivityTimeout(
            this.computeInactivityTimeoutMs(
              this.now(),
              options.leaseExpiresAtMs,
            ),
          );
        }
      } catch (postStartErr) {
        await container.destroy(postStartErr).catch(() => {});
        throw postStartErr;
      }
      freshStart = true;
    } else if (!container && this.startedAtMs === null) {
      freshStart = true;
    }

    // Mutate state only AFTER container.start() and post-start hooks have succeeded.
    const postStartNow = this.now();
    this.activeSlotId = options.slotId;
    if (options.leaseId !== null) {
      this.activeLeaseId = options.leaseId;
    }
    if (options.fenceToken !== null && options.fenceToken > this.fenceToken) {
      this.fenceToken = options.fenceToken;
    }
    if (options.leaseExpiresAtMs !== null) {
      this.leaseExpiresAtMs = options.leaseExpiresAtMs;
    }
    this.lastActivityAtMs = postStartNow;
    if (freshStart) {
      this.startedAtMs = postStartNow;
      this.wakeCount += 1;
      if (container?.setInactivityTimeout) {
        this.lastInactivityRefreshAtMs = postStartNow;
      }
    } else if (this.startedAtMs === null) {
      this.startedAtMs = nowMs;
    }

    this.persistState();
    await this.ctx.storage.setAlarm(this.effectiveIdleDeadlineMs(postStartNow));
    return {
      freshStart,
      snapshotId: effectiveSnapshotId,
      instance: effectiveInstance,
      r2Intercepted,
    };
  }

  private async destroyToSleep(
    tombstoneFenceToken?: number | null,
  ): Promise<void> {
    if (this.ctx.container?.running) {
      await this.ctx.container.destroy();
    }
    // Permanently tombstone parked/cancelled fence tokens (advance `fenceToken` to
    // `tombstoneFenceToken + 1`) so an out-of-order delayed `wake`/`keepalive` carrying the
    // cancelled fenceToken can NEVER resurrect a `$0.220/hr` container after cancellation.
    if (
      tombstoneFenceToken !== undefined &&
      tombstoneFenceToken !== null &&
      tombstoneFenceToken + 1 > this.fenceToken
    ) {
      this.fenceToken = tombstoneFenceToken + 1;
    }
    this.startedAtMs = null;
    this.activeSlotId = null;
    this.activeLeaseId = null;
    this.leaseExpiresAtMs = null;
    this.lastActivityAtMs = null;
    this.lastInactivityRefreshAtMs = null;
    this.activeWsSessions = 0;
    // Preserve monotonic `this.fenceToken` across sleeps so delayed old requests stay rejected.
    this.persistState();
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.withLifecycleLock(async () => {
      this.ensureHydrated();
      const nowMs = this.now();
      const containerAlive = this.ctx.container
        ? this.ctx.container.running
        : this.startedAtMs !== null;
      if (
        containerAlive &&
        (this.activeWsSessions > 0 || this.activeWsUpgrades > 0)
      ) {
        this.lastActivityAtMs = nowMs;
        this.persistState();
        const nextDeadline = this.effectiveIdleDeadlineMs(nowMs);
        await this.ctx.storage.setAlarm(nextDeadline);
        await this.refreshContainerInactivityTimeout(nowMs);
        return;
      }
      if (!containerAlive) {
        this.activeWsSessions = 0;
      }
      const deadline = this.effectiveIdleDeadlineMs(nowMs);
      if (
        (this.lastActivityAtMs !== null || this.leaseExpiresAtMs !== null) &&
        nowMs < deadline
      ) {
        await this.ctx.storage.setAlarm(deadline);
        return;
      }
      const activeFence =
        this.activeLeaseId !== null && this.fenceToken > 0
          ? this.fenceToken
          : null;
      await this.destroyToSleep(activeFence);
    });
  }

  async fetch(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return jsonResp(
        { ok: false, code: "INVALID_REQUEST", message: "Malformed request URL" },
        400,
      );
    }

    const authErr = this.checkAuth(request);
    if (authErr) return authErr;

    this.ensureHydrated();
    const method = request.method.toUpperCase();
    const pathname = url.pathname;

    // 1. Control plane wake: POST /slots/:id/wake
    const wakeMatch = /^\/slots\/([^/]+)\/wake$/.exec(pathname);
    if (method === "POST" && wakeMatch) {
      const slotId = safeDecodeUriComponent(wakeMatch[1]);
      if (!slotId || !isSafeIdentifier(slotId)) {
        return jsonResp(
          {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: "Invalid or malformed slotId in wake request",
          },
          400,
        );
      }

      const parsedBody = await readJsonBodyLimited(request);
      if (!parsedBody.ok) {
        return jsonResp(
          {
            ok: false,
            code: parsedBody.code,
            message: parsedBody.message,
          },
          parsedBody.status,
        );
      }
      const payloadObj = parsedBody.data;
      const incomingLeaseId =
        typeof payloadObj.leaseId === "string" && payloadObj.leaseId.trim()
          ? payloadObj.leaseId.trim()
          : null;
      const incomingFence = parseOptionalNonNegInt(payloadObj.fenceToken);
      const incomingLeaseExpiresAtMs = parseOptionalPositiveInt(
        payloadObj.leaseExpiresAtMs,
      );
      let requestedSnapshotId: string | null | undefined;
      if (payloadObj.snapshotId !== undefined && payloadObj.snapshotId !== null) {
        const parsedSnap = validateSnapshotId(payloadObj.snapshotId);
        if (!parsedSnap) {
          return jsonResp(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message: "Invalid snapshotId in wake request",
            },
            400,
          );
        }
        requestedSnapshotId = parsedSnap;
      }
      let requestedInstance: ContainerInstanceSpec | undefined;
      if (payloadObj.instance !== undefined && payloadObj.instance !== null) {
        const parsedInst = validateInstanceSpec(payloadObj.instance);
        if (!parsedInst) {
          return jsonResp(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message: "Invalid instance specification in wake request",
            },
            400,
          );
        }
        requestedInstance = parsedInst;
      }

      return this.withLifecycleLock(async () => {
        if (incomingFence !== null && incomingFence < this.fenceToken) {
          return jsonResp(
            {
              ok: false,
              code: "STALE_FENCE_TOKEN",
              message: `Ignoring stale wake fenceToken ${incomingFence} (< current ${this.fenceToken})`,
              slotId,
              currentFenceToken: this.fenceToken,
            },
            409,
          );
        }

        const wakeStartMs = this.now();
        const wakeTimeoutMs = parseOptionalPositiveInt(payloadObj.wakeTimeoutMs);
        const wakeDeadlineMs =
          wakeTimeoutMs !== null ? wakeStartMs + wakeTimeoutMs : null;

        const { freshStart, snapshotId, instance, r2Intercepted } =
          await this.ensureContainerRunning({
            slotId,
            leaseId: incomingLeaseId,
            fenceToken: incomingFence,
            leaseExpiresAtMs: incomingLeaseExpiresAtMs,
            snapshotId: requestedSnapshotId,
            instance: requestedInstance,
          });
        let readinessAttempts = 0;
        let dispatchedAction: "boot" | "thaw" | "none" = "none";

        if (this.ctx.container) {
          const port = this.ctx.container.getTcpPort(this.defaultPort);

          // Poll internal /health with bounded backoff capped to the combined wake deadline.
          if (freshStart) {
            const ready = await this.waitForContainerReady(port, wakeDeadlineMs);
            readinessAttempts = ready.attempts;
            if (!ready.ready) {
              await this.destroyToSleep(incomingFence);
              return jsonResp(
                {
                  ok: false,
                  code: "BURST_CONTAINER_READY_TIMEOUT",
                  slotId,
                  readinessAttempts,
                  detail: ready.lastError,
                },
                502,
              );
            }
          }

          // Ephemeral fresh containers must cold-boot (`x86sim start`), not `resume` an unbooted sim!
          const wakeAction =
            typeof payloadObj.wakeAction === "string"
              ? payloadObj.wakeAction
              : "container_wake";
          dispatchedAction =
            freshStart ||
            wakeAction === "container_wake" ||
            wakeAction === "cold_boot"
              ? "boot"
              : "thaw";

          const forwardHeaders = new Headers();
          forwardHeaders.set("content-type", "application/json");
          if (this.env.FLEET_AGENT_TOKEN) {
            forwardHeaders.set(
              "authorization",
              `Bearer ${this.env.FLEET_AGENT_TOKEN}`,
            );
          }
          const forwardBody = JSON.stringify({
            ...payloadObj,
            wakeAction,
            ...(incomingLeaseId ? { leaseId: incomingLeaseId } : {}),
            ...(incomingFence !== null ? { fenceToken: incomingFence } : {}),
          });

          const requestedBootTimeoutMs = parseOptionalPositiveInt(
            payloadObj.bootTimeoutMs,
          );
          const effectiveBootTimeoutMs =
            requestedBootTimeoutMs !== null
              ? Math.min(requestedBootTimeoutMs, 600_000)
              : this.bootTimeoutMs;
          const baseActionTimeoutMs =
            dispatchedAction === "boot" ? effectiveBootTimeoutMs : 15_000;
          const remainingWakeMs =
            wakeDeadlineMs !== null ? wakeDeadlineMs - this.now() : null;
          if (remainingWakeMs !== null && remainingWakeMs <= 0) {
            await this.destroyToSleep(incomingFence);
            return jsonResp(
              {
                ok: false,
                code: "BURST_CONTAINER_WAKE_TIMEOUT",
                slotId,
                dispatchedAction,
                detail: "Combined wake timeout budget exhausted before simulator boot dispatch",
              },
              502,
            );
          }
          const actionTimeoutMs =
            remainingWakeMs !== null
              ? Math.min(baseActionTimeoutMs, remainingWakeMs)
              : baseActionTimeoutMs;

          let upstream: Response;
          try {
            const actionSignal = createTimeoutSignal(actionTimeoutMs);
            upstream = await port.fetch(
              new Request(
                `http://container.internal:${this.defaultPort}/slots/${encodeURIComponent(slotId)}/${dispatchedAction}`,
                {
                  method: "POST",
                  headers: forwardHeaders,
                  body: forwardBody,
                  redirect: "manual",
                  ...(actionSignal ? { signal: actionSignal } : {}),
                },
              ),
            );
          } catch (err) {
            await this.destroyToSleep(incomingFence);
            return jsonResp(
              {
                ok: false,
                code: "BURST_CONTAINER_WAKE_FAILED",
                slotId,
                dispatchedAction,
                detail: err instanceof Error ? err.message : String(err),
              },
              502,
            );
          }

          if (!upstream.ok) {
            const detail = await upstream.text().catch(() => "");
            await this.destroyToSleep(incomingFence);
            return jsonResp(
              {
                ok: false,
                code: "BURST_CONTAINER_WAKE_FAILED",
                slotId,
                dispatchedAction,
                upstreamStatus: upstream.status,
                detail,
              },
              502,
            );
          }
        }

        const nowMs = this.now();
        return jsonResp(
          {
            ok: true,
            action: "container_wake",
            dispatchedAction,
            readinessAttempts,
            tier: "cf-container",
            instanceType: instance,
            snapshotId,
            r2Intercepted,
            slotId,
            leaseId: this.activeLeaseId,
            fenceToken: this.fenceToken,
            leaseExpiresAtMs: this.leaseExpiresAtMs,
            idleDeadlineMs: this.effectiveIdleDeadlineMs(nowMs),
            running: this.ctx.container ? this.ctx.container.running : true,
            wakeCount: this.wakeCount,
            sleepAfterMs: this.sleepAfterMs,
          },
          200,
        );
      });
    }

    // 2. Control plane keepalive (lease renewal): POST /slots/:id/keepalive
    const keepaliveMatch = /^\/slots\/([^/]+)\/keepalive$/.exec(pathname);
    if (method === "POST" && keepaliveMatch) {
      const slotId = safeDecodeUriComponent(keepaliveMatch[1]);
      if (!slotId || !isSafeIdentifier(slotId)) {
        return jsonResp(
          {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: "Invalid or malformed slotId in keepalive request",
          },
          400,
        );
      }

      const parsedBody = await readJsonBodyLimited(request);
      if (!parsedBody.ok) {
        return jsonResp(
          { ok: false, code: parsedBody.code, message: parsedBody.message },
          parsedBody.status,
        );
      }
      const payloadObj = parsedBody.data;
      const incomingLeaseId =
        typeof payloadObj.leaseId === "string" && payloadObj.leaseId.trim()
          ? payloadObj.leaseId.trim()
          : null;
      const incomingFence = parseOptionalNonNegInt(payloadObj.fenceToken);
      const incomingLeaseExpiresAtMs = parseOptionalPositiveInt(
        payloadObj.leaseExpiresAtMs,
      );

      return this.withLifecycleLock(async () => {
        const running = this.ctx.container
          ? this.ctx.container.running
          : this.startedAtMs !== null;
        if (!running) {
          return jsonResp(
            {
              ok: false,
              code: "CONTAINER_NOT_RUNNING",
              message: "Burst container is not running",
              slotId,
            },
            404,
          );
        }
        if (incomingFence !== null && incomingFence < this.fenceToken) {
          return jsonResp(
            {
              ok: false,
              code: "STALE_FENCE_TOKEN",
              message: `Ignoring stale keepalive fenceToken ${incomingFence} (< current ${this.fenceToken})`,
              slotId,
              currentFenceToken: this.fenceToken,
            },
            409,
          );
        }
        if (
          incomingLeaseId &&
          this.activeLeaseId &&
          incomingLeaseId !== this.activeLeaseId
        ) {
          return jsonResp(
            {
              ok: false,
              code: "STALE_LEASE",
              message: `Keepalive leaseId '${incomingLeaseId}' does not match active lease '${this.activeLeaseId}'`,
              slotId,
            },
            409,
          );
        }

        const nowMs = this.now();
        this.lastActivityAtMs = nowMs;
        if (incomingLeaseExpiresAtMs !== null) {
          this.leaseExpiresAtMs = Math.max(
            this.leaseExpiresAtMs ?? 0,
            incomingLeaseExpiresAtMs,
          );
        }
        const deadline = this.effectiveIdleDeadlineMs(nowMs);
        this.persistState();
        await this.ctx.storage.setAlarm(deadline);
        await this.refreshContainerInactivityTimeout(nowMs, true);

        return jsonResp(
          {
            ok: true,
            action: "keepalive",
            slotId,
            leaseId: this.activeLeaseId,
            fenceToken: this.fenceToken,
            leaseExpiresAtMs: this.leaseExpiresAtMs,
            idleDeadlineMs: deadline,
          },
          200,
        );
      });
    }

    // 3. Control plane sleep ($0 idle): POST /slots/:id/sleep
    const sleepMatch = /^\/slots\/([^/]+)\/sleep$/.exec(pathname);
    if (method === "POST" && sleepMatch) {
      const slotId = safeDecodeUriComponent(sleepMatch[1]);
      if (!slotId || !isSafeIdentifier(slotId)) {
        return jsonResp(
          {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: "Invalid or malformed slotId in sleep request",
          },
          400,
        );
      }

      const parsedBody = await readJsonBodyLimited(request);
      if (!parsedBody.ok) {
        return jsonResp(
          { ok: false, code: parsedBody.code, message: parsedBody.message },
          parsedBody.status,
        );
      }
      const payloadObj = parsedBody.data;
      const incomingLeaseId =
        typeof payloadObj.leaseId === "string" && payloadObj.leaseId.trim()
          ? payloadObj.leaseId.trim()
          : null;
      const incomingFence = parseOptionalNonNegInt(payloadObj.fenceToken);
      const force = payloadObj.force === true;

      return this.withLifecycleLock(async () => {
        if (!force && incomingFence !== null && incomingFence < this.fenceToken) {
          return jsonResp(
            {
              ok: true,
              action: "sleep",
              ignored: true,
              reason: "stale_fence",
              tier: "cf-container",
              slotId,
              currentFenceToken: this.fenceToken,
              running: this.ctx.container
                ? this.ctx.container.running
                : this.startedAtMs !== null,
            },
            200,
          );
        }
        if (
          !force &&
          incomingLeaseId &&
          this.activeLeaseId &&
          incomingLeaseId !== this.activeLeaseId
        ) {
          return jsonResp(
            {
              ok: true,
              action: "sleep",
              ignored: true,
              reason: "lease_mismatch",
              tier: "cf-container",
              slotId,
              activeLeaseId: this.activeLeaseId,
              running: this.ctx.container
                ? this.ctx.container.running
                : this.startedAtMs !== null,
            },
            200,
          );
        }

        const tombstoneFence =
          incomingFence !== null
            ? incomingFence
            : force && this.activeLeaseId !== null && this.fenceToken > 0
              ? this.fenceToken
              : null;
        await this.destroyToSleep(tombstoneFence);
        return jsonResp(
          {
            ok: true,
            action: "sleep",
            ignored: false,
            tier: "cf-container",
            slotId,
            fenceToken: this.fenceToken,
            running: false,
            idleHourlyUsd: 0,
          },
          200,
        );
      });
    }

    // 4. Container DO health endpoint
    if (method === "GET" && pathname === "/_container/health") {
      const running = this.ctx.container
        ? this.ctx.container.running
        : this.startedAtMs !== null;
      return jsonResp({
        ok: true,
        tier: "cf-container",
        instanceType: this.instanceType,
        configuredSnapshotId: this.configuredSnapshotId,
        r2InterceptHost: this.r2InterceptHost,
        running,
        activeSlotId: this.activeSlotId,
        activeLeaseId: this.activeLeaseId,
        fenceToken: this.fenceToken,
        leaseExpiresAtMs: this.leaseExpiresAtMs,
        wakeCount: this.wakeCount,
        activeWsSessions: this.activeWsSessions,
        lastActivityAtMs: this.lastActivityAtMs,
        lastSnapshot: this.lastSnapshot,
        platformLimits: CF_CONTAINER_LIMITS,
        uptimeMs:
          running && this.startedAtMs !== null
            ? Math.max(0, this.now() - this.startedAtMs)
            : 0,
      });
    }

    // 4b. Admin container bootstrap (hydrate R2 / restore snapshot + wait for /health, without booting iOS yet)
    if (method === "POST" && pathname === "/_container/bootstrap") {
      const parsedBody = await readJsonBodyLimited(request);
      if (!parsedBody.ok) {
        return jsonResp(
          { ok: false, code: parsedBody.code, message: parsedBody.message },
          parsedBody.status,
        );
      }
      const payloadObj = parsedBody.data;
      const slotId =
        typeof payloadObj.slotId === "string" && payloadObj.slotId.trim()
          ? payloadObj.slotId.trim()
          : "snapshot-builder";
      if (!isSafeIdentifier(slotId)) {
        return jsonResp(
          { ok: false, code: "INVALID_SLOT_ID", message: "Invalid slotId" },
          400,
        );
      }
      let snapshotId: string | null = null;
      if (payloadObj.snapshotId !== undefined && payloadObj.snapshotId !== null) {
        const parsedSnap = validateSnapshotId(payloadObj.snapshotId);
        if (!parsedSnap) {
          return jsonResp(
            { ok: false, code: "INVALID_REQUEST", message: "Invalid snapshotId" },
            400,
          );
        }
        snapshotId = parsedSnap;
      }
      let instance: ContainerInstanceSpec | undefined;
      if (payloadObj.instance !== undefined && payloadObj.instance !== null) {
        const parsedInst = validateInstanceSpec(payloadObj.instance);
        if (!parsedInst) {
          return jsonResp(
            { ok: false, code: "INVALID_REQUEST", message: "Invalid instance spec" },
            400,
          );
        }
        instance = parsedInst;
      }
      const readyTimeoutOverrideMs = parseOptionalPositiveInt(
        payloadObj.readyTimeoutMs,
      );

      return this.withLifecycleLock(async () => {
        if (!this.ctx.container) {
          return jsonResp(
            {
              ok: false,
              code: "CONTAINER_RUNTIME_UNBOUND",
              message: "No bound ctx.container runtime in this environment",
            },
            503,
          );
        }
        const t0 = this.now();
        const bootstrapFence = this.fenceToken + 1;
        const started = await this.ensureContainerRunning({
          slotId,
          leaseId: `bootstrap-${t0}`,
          fenceToken: bootstrapFence,
          leaseExpiresAtMs: t0 + Math.max(this.baseInactivityTimeoutMs, 600_000),
          snapshotId,
          instance: instance ?? { ...CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE },
        });
        const port = this.ctx.container.getTcpPort(this.defaultPort);
        const bootstrapReadyTimeoutMs =
          readyTimeoutOverrideMs ??
          (started.r2Intercepted
            ? Math.max(this.readyTimeoutMs, 180_000)
            : this.readyTimeoutMs);
        const ready = await this.waitForContainerReady(
          port,
          null,
          bootstrapReadyTimeoutMs,
        );
        if (!ready.ready) {
          await this.destroyToSleep(bootstrapFence);
          return jsonResp(
            {
              ok: false,
              code: "BURST_CONTAINER_READY_TIMEOUT",
              slotId,
              readinessAttempts: ready.attempts,
              detail: ready.lastError,
            },
            502,
          );
        }
        return jsonResp(
          {
            ok: true,
            action: "bootstrap",
            slotId,
            instance: started.instance,
            snapshotId: started.snapshotId,
            r2Intercepted: started.r2Intercepted,
            readinessAttempts: ready.attempts,
            durationMs: Math.max(0, this.now() - t0),
          },
          200,
        );
      });
    }

    // 4c. Admin container snapshot capture (clean stop + unmount + sync -> container.snapshotContainer())
    if (method === "POST" && pathname === "/_container/snapshot") {
      const parsedBody = await readJsonBodyLimited(request);
      if (!parsedBody.ok) {
        return jsonResp(
          { ok: false, code: parsedBody.code, message: parsedBody.message },
          parsedBody.status,
        );
      }
      const payloadObj = parsedBody.data;
      const snapName =
        typeof payloadObj.name === "string" && payloadObj.name.trim()
          ? payloadObj.name.trim()
          : "x86sim-burst";
      if (!SAFE_SNAPSHOT_ID_RE.test(snapName)) {
        return jsonResp(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Invalid snapshot name (alphanumeric, '.', '_', '-' up to 128 chars)",
          },
          400,
        );
      }
      const stopSimulators = payloadObj.stopSimulators !== false;
      const unmountRuntime = payloadObj.unmountRuntime !== false;
      const pruneForeignAot = payloadObj.pruneForeignAot === true;
      const remountAfter = payloadObj.remountAfter === true;
      const foreignAotHash =
        typeof payloadObj.foreignAotHash === "string" &&
        /^[0-9a-fA-F]{8,16}$/.test(payloadObj.foreignAotHash.trim())
          ? payloadObj.foreignAotHash.trim()
          : "";
      const rawAotBudget = payloadObj.aotBudgetMb;
      const aotBudgetMb =
        typeof rawAotBudget === "number" &&
        Number.isFinite(rawAotBudget) &&
        rawAotBudget > 0
          ? Math.min(8192, Math.floor(rawAotBudget))
          : 0;
      let maxSnapshotBytes: number = CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES;
      if (
        payloadObj.maxSnapshotBytes !== undefined &&
        payloadObj.maxSnapshotBytes !== null
      ) {
        const rawMax = payloadObj.maxSnapshotBytes;
        if (
          typeof rawMax !== "number" ||
          !Number.isFinite(rawMax) ||
          rawMax <= 0 ||
          rawMax > CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES
        ) {
          return jsonResp(
            {
              ok: false,
              code: "INVALID_REQUEST",
              message: `maxSnapshotBytes must be a positive number <= ${CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES} (20 GB Cloudflare Containers snapshot ceiling)`,
            },
            400,
          );
        }
        maxSnapshotBytes = Math.floor(rawMax);
      }

      return this.withLifecycleLock(async () => {
        const container = this.ctx.container;
        if (!container) {
          return jsonResp(
            {
              ok: false,
              code: "CONTAINER_RUNTIME_UNBOUND",
              message: "No bound ctx.container runtime in this environment",
            },
            503,
          );
        }
        if (!container.running) {
          return jsonResp(
            {
              ok: false,
              code: "CONTAINER_NOT_RUNNING",
              message: "Container must be running before taking a snapshot",
            },
            409,
          );
        }
        if (!container.snapshotContainer) {
          return jsonResp(
            {
              ok: false,
              code: "SNAPSHOT_UNSUPPORTED",
              message:
                "ctx.container.snapshotContainer() requires scheduling_policy='durable_object'",
            },
            501,
          );
        }

        const t0 = this.now();
        let prepOutput: { exitCode: number; stdout: string; stderr: string } | null =
          null;
        if (
          container.exec &&
          (stopSimulators || unmountRuntime || pruneForeignAot || aotBudgetMb > 0)
        ) {
          const proc = await container.exec(
            ["/opt/iosmux-fleet/prepare-snapshot.sh"],
            {
              env: {
                STOP_SIMULATORS: stopSimulators ? "1" : "0",
                UNMOUNT_RUNTIME: unmountRuntime ? "1" : "0",
                PRUNE_FOREIGN_AOT: pruneForeignAot ? "1" : "0",
                MAX_SNAPSHOT_BYTES: String(maxSnapshotBytes),
                ENFORCE_SNAPSHOT_SIZE_CAP: "1",
                ...(foreignAotHash ? { FOREIGN_AOT_HASH: foreignAotHash } : {}),
                ...(aotBudgetMb > 0
                  ? { AOT_UPDATE_BUDGET_MB: String(aotBudgetMb) }
                  : {}),
              },
            },
          );
          const out = await proc.output();
          const dec = new TextDecoder();
          prepOutput = {
            exitCode: out.exitCode,
            stdout: dec.decode(out.stdout),
            stderr: dec.decode(out.stderr),
          };
          if (out.exitCode !== 0) {
            return jsonResp(
              {
                ok: false,
                code: "SNAPSHOT_PREP_FAILED",
                message: "Pre-snapshot cleanup/unmount script failed",
                prepOutput,
              },
              502,
            );
          }
        }

        const snapshot = await container.snapshotContainer({ name: snapName });
        const finishedAtMs = this.now();
        const sizeCheck = checkSnapshotSizeLimit(snapshot.size, maxSnapshotBytes);
        this.lastSnapshot = {
          id: snapshot.id,
          name: snapshot.name ?? snapName,
          size: typeof snapshot.size === "number" ? snapshot.size : null,
          createdAtMs: finishedAtMs,
        };
        this.lastActivityAtMs = finishedAtMs;
        this.persistState();

        if (remountAfter && container.exec && unmountRuntime) {
          const remountProc = await container.exec([
            "/opt/iosmux-fleet/mount-runtime.sh",
            "--mount",
          ]);
          await remountProc.output();
        }

        if (!sizeCheck.ok) {
          return jsonResp(
            {
              ok: false,
              code: "SNAPSHOT_SIZE_LIMIT_EXCEEDED",
              message:
                sizeCheck.warning ??
                `Snapshot payload exceeded ${maxSnapshotBytes} byte ceiling`,
              durationMs: Math.max(0, finishedAtMs - t0),
              snapshot,
              sizeCheck,
              ...(prepOutput ? { prepOutput } : {}),
            },
            422,
          );
        }

        return jsonResp(
          {
            ok: true,
            action: "snapshot",
            durationMs: Math.max(0, finishedAtMs - t0),
            snapshot,
            snapshotLimits: {
              maxBytes: sizeCheck.maxBytes,
              ttlDays: CF_CONTAINER_LIMITS.SNAPSHOT_TTL_DAYS,
              utilizationPct: sizeCheck.utilizationPct,
              ...(sizeCheck.warning ? { warning: sizeCheck.warning } : {}),
            },
            ...(prepOutput ? { prepOutput } : {}),
          },
          200,
        );
      });
    }

    // 5. Proxy all other HTTP & WebSocket upgrade traffic into the running container port.
    // Validate runtime, active slot, `x-fleet-lease-id`, and `x-fleet-fence-token`, and update
    // activity/alarm atomically INSIDE `withLifecycleLock` (releasing the lock before `port.fetch`
    // so long-lived streams/WebSockets never deadlock `sleep`/`alarm`, and preventing a racing
    // proxy request from overwriting `lastActivityAtMs` or re-arming an alarm after `destroyToSleep()`).
    const proxySlotMatch = /^\/(?:ws\/)?slot\/([^/]+)(?:\/|$)/.exec(pathname);
    const proxySlotId = proxySlotMatch
      ? safeDecodeUriComponent(proxySlotMatch[1])
      : null;
    if (proxySlotMatch && (!proxySlotId || !isSafeIdentifier(proxySlotId))) {
      return jsonResp(
        {
          ok: false,
          code: "INVALID_SLOT_ID",
          message: "Invalid or malformed slotId in proxy path",
        },
        400,
      );
    }

    const reqLeaseId = request.headers.get("x-fleet-lease-id")?.trim() || null;
    const rawFenceHeader = request.headers.get("x-fleet-fence-token")?.trim();
    let reqFenceToken: number | null = null;
    if (rawFenceHeader) {
      if (!/^\d+$/.test(rawFenceHeader)) {
        return jsonResp(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Invalid x-fleet-fence-token header",
          },
          400,
        );
      }
      reqFenceToken = Number.parseInt(rawFenceHeader, 10);
    }

    const proxyGate = await this.withLifecycleLock(async () => {
      if (!this.ctx.container) {
        return {
          ok: false as const,
          response: jsonResp(
            {
              ok: false,
              code: "CONTAINER_RUNTIME_UNBOUND",
              message:
                "BurstSimulatorContainer has no bound ctx.container runtime in this environment",
            },
            503,
          ),
        };
      }

      if (!this.ctx.container.running) {
        return {
          ok: false as const,
          response: jsonResp(
            {
              ok: false,
              code: "CONTAINER_NOT_RUNNING",
              message:
                "Burst container is not running; call POST /slots/:id/wake before proxying traffic",
            },
            503,
          ),
        };
      }

      if (proxySlotId !== null && this.activeSlotId !== proxySlotId) {
        return {
          ok: false as const,
          response: jsonResp(
            {
              ok: false,
              code: "SLOT_MISMATCH",
              message: `Proxy slot '${proxySlotId}' does not match active slot '${String(this.activeSlotId)}'`,
            },
            403,
          ),
        };
      }

      if (reqLeaseId !== null) {
        if (this.activeLeaseId === null || this.activeLeaseId !== reqLeaseId) {
          return {
            ok: false as const,
            response: jsonResp(
              {
                ok: false,
                code: "LEASE_MISMATCH",
                message: `Proxy lease '${reqLeaseId}' does not match active container lease`,
              },
              409,
            ),
          };
        }
      }

      if (reqFenceToken !== null && this.fenceToken !== reqFenceToken) {
        return {
          ok: false as const,
          response: jsonResp(
            {
              ok: false,
              code: "STALE_FENCE_TOKEN",
              message: `Proxy fenceToken ${reqFenceToken} does not match active container fenceToken ${this.fenceToken}`,
            },
            409,
          ),
        };
      }

      const nowMs = this.now();
      this.lastActivityAtMs = nowMs;
      this.persistState();
      await this.ctx.storage.setAlarm(this.effectiveIdleDeadlineMs(nowMs));
      await this.refreshContainerInactivityTimeout(nowMs);
      return {
        ok: true as const,
        port: this.ctx.container.getTcpPort(this.defaultPort),
      };
    });

    if (!proxyGate.ok) {
      return proxyGate.response;
    }

    const port = proxyGate.port;
    const targetUrl = `http://container.internal:${this.defaultPort}${pathname}${url.search}`;
    const isUpgrade =
      method === "GET" &&
      pathname.startsWith("/ws/slot/") &&
      (request.headers.get("upgrade") ?? "").trim().toLowerCase() ===
        "websocket";

    const headers = new Headers();
    request.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (!STRIP_FORWARD_HEADERS.has(lower)) {
        headers.set(key, value);
      }
    });
    if (isUpgrade) {
      headers.set("upgrade", "websocket");
      headers.set("connection", "Upgrade");
    }
    if (this.env.FLEET_AGENT_TOKEN) {
      headers.set("authorization", `Bearer ${this.env.FLEET_AGENT_TOKEN}`);
    }

    if (isUpgrade) {
      this.activeWsUpgrades += 1;
      let upstreamRes: Response;
      try {
        upstreamRes = await port.fetch(
          new Request(targetUrl, { method, headers, redirect: "manual" }),
        );
      } finally {
        this.activeWsUpgrades = Math.max(0, this.activeWsUpgrades - 1);
      }

      const upstreamWs = (
        upstreamRes as unknown as { webSocket?: ProxiedWebSocketLike | null }
      ).webSocket;
      if (upstreamWs && typeof upstreamWs.addEventListener === "function") {
        this.activeWsSessions += 1;
        let released = false;
        const releaseSession = () => {
          if (released) return;
          released = true;
          this.activeWsSessions = Math.max(0, this.activeWsSessions - 1);
          this.lastActivityAtMs = this.now();
        };

        const wsPairCtor = (
          globalThis as unknown as { WebSocketPair?: WebSocketPairConstructor }
        ).WebSocketPair;
        if (wsPairCtor && typeof upstreamWs.accept === "function") {
          const pair = new wsPairCtor();
          const clientWs = pair[0];
          const serverWs = pair[1];
          serverWs.accept?.();
          upstreamWs.accept();
          serverWs.addEventListener?.("message", (evt) => {
            this.lastActivityAtMs = this.now();
            try {
              upstreamWs.send?.(evt.data);
            } catch {
              releaseSession();
            }
          });
          upstreamWs.addEventListener("message", (evt) => {
            this.lastActivityAtMs = this.now();
            try {
              serverWs.send?.(evt.data);
            } catch {
              releaseSession();
            }
          });
          serverWs.addEventListener?.("close", (evt) => {
            releaseSession();
            safeCloseWs(upstreamWs, evt.code, evt.reason);
          });
          upstreamWs.addEventListener("close", (evt) => {
            releaseSession();
            safeCloseWs(serverWs, evt.code, evt.reason);
          });
          serverWs.addEventListener?.("error", () => {
            releaseSession();
            safeCloseWs(upstreamWs, 1011, "downstream error");
          });
          upstreamWs.addEventListener("error", () => {
            releaseSession();
            safeCloseWs(serverWs, 1011, "upstream error");
          });
          const upgradeHeaders = new Headers();
          for (const headerName of [
            "sec-websocket-protocol",
            "sec-websocket-extensions",
          ]) {
            const val = upstreamRes.headers?.get(headerName);
            if (val) {
              upgradeHeaders.set(headerName, val);
            }
          }
          return new Response(null, {
            status: 101,
            webSocket: clientWs,
            headers: upgradeHeaders,
          } as ResponseInit & { webSocket: ProxiedWebSocketLike });
        }

        upstreamWs.addEventListener("close", releaseSession);
        upstreamWs.addEventListener("error", releaseSession);
      }
      return upstreamRes;
    }

    // Stream request.body directly without buffering into an ArrayBuffer (prevents 128 MiB isolate OOM).
    const hasBody =
      method !== "GET" && method !== "HEAD" && request.body !== null;
    return port.fetch(
      new Request(
        targetUrl,
        makeStreamingRequestInit(
          method,
          headers,
          hasBody ? request.body : undefined,
        ),
      ),
    );
  }
}

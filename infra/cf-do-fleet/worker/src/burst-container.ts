// MIT License — Copyright (c) 2026 minpeter
//
// First-class Cloudflare Containers Durable Object (`BurstSimulatorContainer`)
// for Priority-2 overflow slots (`standard-3`, $0.220/sim-hr active, $0.00/hr sleeping).
//
// Production-hardened features:
// - Fail-closed bearer auth (`FLEET_AGENT_TOKEN`, unless `ALLOW_INSECURE_NO_AUTH="true"`)
// - Durable SQLite state persistence across DO eviction/hibernation (slot, lease, fenceToken, leaseExpiresAtMs)
// - Monotonic per-slot fenceToken + leaseId validation rejecting stale out-of-order sleep/keepalive/wake
// - Lease-aware idle alarm (`POST /slots/:id/keepalive` + `leaseExpiresAtMs + 30s`) preventing premature mid-lease kills
// - Async lifecycle mutex serializing `wake`, `keepalive`, `sleep`, and `alarm`
// - Bounded `/health` TCP readiness backoff polling after `ctx.container.start()` (auto-scales for R2 hydration)
// - Ephemeral containers dispatch `/slots/:id/boot` (cold boot) rather than `/thaw`
// - Fail-closed proxy (`503 CONTAINER_NOT_RUNNING`), streaming request bodies, and strict header sanitization

import type { DurableObjectState } from "./index.ts";
import { isSafeIdentifier } from "./scheduler.ts";

export interface CloudflareContainerPort {
  fetch(request: Request): Promise<Response>;
}

export interface CloudflareContainerHandle {
  readonly running: boolean;
  start(options?: {
    env?: Record<string, string>;
    entrypoint?: string[];
    enableInternet?: boolean;
  }): void | Promise<void>;
  destroy(error?: unknown): Promise<void>;
  getTcpPort(port: number): CloudflareContainerPort;
}

export interface ContainerDurableObjectState extends DurableObjectState {
  container?: CloudflareContainerHandle;
}

export interface BurstContainerEnv {
  FLEET_AGENT_TOKEN?: string;
  /** Explicit local-only opt-in to disable bearer auth when `FLEET_AGENT_TOKEN` is unset. */
  ALLOW_INSECURE_NO_AUTH?: string;
  BURST_CONTAINER_PORT?: string;
  BURST_SLEEP_AFTER_MS?: string;
  BURST_INSTANCE_TYPE?: string;
  /** Max time to poll container `/health` after `container.start()` (default 15000 ms, or 120000 ms when R2 hydration is configured). */
  BURST_READY_TIMEOUT_MS?: string;
  /** Max time for the in-container `/slots/:id/boot` cold-boot dispatch (default 180000 ms). */
  BURST_BOOT_TIMEOUT_MS?: string;
  /** Initial readiness backoff delay in ms (default 100 ms; configurable in tests). */
  BURST_READY_INITIAL_DELAY_MS?: string;
  /** Optional R2 / object storage base URL for runtime hydration inside the container. */
  X86SIM_RUNTIME_BUCKET_URL?: string;
  /** Optional explicit archive URL for runtime hydration inside the container. */
  X86SIM_RUNTIME_ARCHIVE_URL?: string;
  /** Required SHA-256 hex digest when hydrating an external runtime tarball. */
  X86SIM_RUNTIME_SHA256?: string;
  /** Optional dry-run toggle forwarded to the in-container node-agent (dev/test only). */
  FLEET_DRY_RUN?: string;
  nowMs?: () => number;
  sleepImpl?: (ms: number) => Promise<void>;
}

interface PersistedContainerRow {
  active_slot_id: string | null;
  active_lease_id: string | null;
  fence_token: number | null;
  lease_expires_at_ms: number | null;
  started_at_ms: number | null;
  last_activity_at_ms: number | null;
  wake_count: number;
}

const MAX_CONTROL_BODY_BYTES = 1024 * 1024; // 1 MiB
const LEASE_ALARM_GRACE_MS = 30_000;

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
    const timer = setTimeout(resolve, ms);
    if (typeof timer === "object" && timer !== null && "unref" in timer) {
      (timer as { unref?: () => void }).unref?.();
    }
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
  private readonly readyTimeoutMs: number;
  private readonly bootTimeoutMs: number;
  private readonly readyInitialDelayMs: number;
  private readonly instanceType: string;

  private hydrated = false;
  private activeSlotId: string | null = null;
  private activeLeaseId: string | null = null;
  private fenceToken = 0;
  private leaseExpiresAtMs: number | null = null;
  private startedAtMs: number | null = null;
  private lastActivityAtMs: number | null = null;
  private wakeCount = 0;
  private lifecycleLock: Promise<void> = Promise.resolve();

  constructor(
    ctx: ContainerDurableObjectState,
    env: Partial<BurstContainerEnv> = {},
  ) {
    this.ctx = ctx;
    this.env = env;
    this.defaultPort = parsePositiveInt(env.BURST_CONTAINER_PORT, 8788);
    this.sleepAfterMs = parsePositiveInt(env.BURST_SLEEP_AFTER_MS, 120_000);
    const hasRuntimeHydration = Boolean(
      env.X86SIM_RUNTIME_BUCKET_URL?.trim() ||
        env.X86SIM_RUNTIME_ARCHIVE_URL?.trim(),
    );
    this.readyTimeoutMs = parsePositiveInt(
      env.BURST_READY_TIMEOUT_MS,
      hasRuntimeHydration ? 120_000 : 15_000,
    );
    this.bootTimeoutMs = parsePositiveInt(env.BURST_BOOT_TIMEOUT_MS, 180_000);
    this.readyInitialDelayMs = parsePositiveInt(
      env.BURST_READY_INITIAL_DELAY_MS,
      100,
    );
    this.instanceType = env.BURST_INSTANCE_TYPE?.trim() || "standard-3";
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
          wake_count INTEGER NOT NULL DEFAULT 0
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

      const rows = sql
        .exec<PersistedContainerRow>(
          `SELECT active_slot_id, active_lease_id, fence_token, lease_expires_at_ms,
                  started_at_ms, last_activity_at_ms, wake_count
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
      }
    }
    this.hydrated = true;
  }

  private persistState(): void {
    const sql = this.ctx.storage?.sql;
    if (!sql) return;
    sql.exec(
      `INSERT OR REPLACE INTO burst_container_state
        (id, active_slot_id, active_lease_id, fence_token, lease_expires_at_ms, started_at_ms, last_activity_at_ms, wake_count)
       VALUES (1, ?, ?, ?, ?, ?, ?, ?)`,
      this.activeSlotId,
      this.activeLeaseId,
      this.fenceToken,
      this.leaseExpiresAtMs,
      this.startedAtMs,
      this.lastActivityAtMs,
      this.wakeCount,
    );
  }

  private async waitForContainerReady(
    port: CloudflareContainerPort,
    overallDeadlineMs?: number | null,
  ): Promise<{ ready: boolean; attempts: number; lastError?: string }> {
    const localDeadlineMs = this.now() + this.readyTimeoutMs;
    const deadlineMs =
      overallDeadlineMs !== undefined && overallDeadlineMs !== null
        ? Math.min(localDeadlineMs, overallDeadlineMs)
        : localDeadlineMs;
    let delayMs = this.readyInitialDelayMs;
    let attempts = 0;
    let lastError = "Container port did not respond";

    while (
      (attempts === 0 && this.now() < deadlineMs) ||
      this.now() < deadlineMs
    ) {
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
      delayMs = Math.min(delayMs * 2, 1_000);
    }

    return { ready: false, attempts, lastError };
  }

  private async ensureContainerRunning(options: {
    slotId: string;
    leaseId: string | null;
    fenceToken: number | null;
    leaseExpiresAtMs: number | null;
  }): Promise<{ freshStart: boolean }> {
    const container = this.ctx.container;
    const nowMs = this.now();
    let freshStart = false;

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
      const containerEnv: Record<string, string> = {
        FLEET_AGENT_HOST: "0.0.0.0",
        FLEET_AGENT_PORT: String(this.defaultPort),
        FLEET_NODE_ID: buildBurstNodeId(options.slotId),
        X86SIM_JETSAM: "0",
      };
      if (this.env.FLEET_AGENT_TOKEN) {
        containerEnv.FLEET_AGENT_TOKEN = this.env.FLEET_AGENT_TOKEN;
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
      if (this.env.FLEET_DRY_RUN) {
        containerEnv.FLEET_DRY_RUN = this.env.FLEET_DRY_RUN;
      }
      await container.start({
        env: containerEnv,
        enableInternet: Boolean(
          this.env.X86SIM_RUNTIME_BUCKET_URL ||
            this.env.X86SIM_RUNTIME_ARCHIVE_URL,
        ),
      });
      freshStart = true;
    } else if (!container && this.startedAtMs === null) {
      freshStart = true;
    }

    // Mutate state only AFTER container.start() has succeeded.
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
    } else if (this.startedAtMs === null) {
      this.startedAtMs = nowMs;
    }

    this.persistState();
    await this.ctx.storage.setAlarm(this.effectiveIdleDeadlineMs(postStartNow));
    return { freshStart };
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
    // Preserve monotonic `this.fenceToken` across sleeps so delayed old requests stay rejected.
    this.persistState();
    await this.ctx.storage.deleteAlarm();
  }

  async alarm(): Promise<void> {
    await this.withLifecycleLock(async () => {
      this.ensureHydrated();
      const nowMs = this.now();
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

        const { freshStart } = await this.ensureContainerRunning({
          slotId,
          leaseId: incomingLeaseId,
          fenceToken: incomingFence,
          leaseExpiresAtMs: incomingLeaseExpiresAtMs,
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
              await this.destroyToSleep();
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

          const baseActionTimeoutMs =
            dispatchedAction === "boot" ? this.bootTimeoutMs : 15_000;
          const remainingWakeMs =
            wakeDeadlineMs !== null ? wakeDeadlineMs - this.now() : null;
          if (remainingWakeMs !== null && remainingWakeMs <= 0) {
            await this.destroyToSleep();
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
            await this.destroyToSleep();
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
            await this.destroyToSleep();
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
            instanceType: this.instanceType,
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
        running,
        activeSlotId: this.activeSlotId,
        activeLeaseId: this.activeLeaseId,
        fenceToken: this.fenceToken,
        leaseExpiresAtMs: this.leaseExpiresAtMs,
        wakeCount: this.wakeCount,
        lastActivityAtMs: this.lastActivityAtMs,
        uptimeMs:
          running && this.startedAtMs !== null
            ? Math.max(0, this.now() - this.startedAtMs)
            : 0,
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
      return port.fetch(
        new Request(targetUrl, { method, headers, redirect: "manual" }),
      );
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

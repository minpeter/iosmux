// MIT License — Copyright (c) 2026 minpeter
//
// `FleetCoordinatorDO`: Single-writer SQLite Durable Object state machine handling
// heterogeneous simulator leases, admission control, warm bundle affinity, failover,
// alarm-driven reaping, Cloudflare Containers burst wake/sleep, and slot-scoped proxying.

import {
  authenticateRequest,
  canonicalizeAndAuthorizeProxyPath,
  HOP_BY_HOP_HEADERS,
  isAgentAuthRoute,
  isWebSocketUpgradeRequest,
  jsonResponse,
  makeStreamingRequestInit,
  parseCsvList,
  parseIntEnv,
  readJsonBody,
  safeDecodeUriComponent,
  validateEndpointUrl,
} from "./auth-ssrf.ts";
import type { R2BucketLike } from "./r2-gateway.ts";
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
  private readonly parkingSlotKeys = new Map<string, number>();
  private readonly activeProvisioningLeaseIds = new Set<string>();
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
      this.ensureHydratedBeforeAccess();
      await this.flushPendingOrphanParks();
      await this.reapAndDispatchExpired(this.now());
      this.ensureHydratedBeforeAccess();
      await this.flushPendingOrphanParks();
      this.ensureHydratedBeforeAccess();

      const nowMs = this.now();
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

        this.ensureHydratedBeforeAccess();

        if (nodeDispatch.ok) {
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

      if (rawHb.region !== undefined && typeof rawHb.region !== "string") {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "Heartbeat `region` must be a string when provided",
          },
          400,
        );
      }
      if (rawHb.cordoned !== undefined && typeof rawHb.cordoned !== "boolean") {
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
      if (
        !nodeId ||
        !slotId ||
        !isSafeIdentifier(nodeId) ||
        !isSafeIdentifier(slotId)
      ) {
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

    // 4. POST /leases/acquire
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
      if (rawBody.nodeId !== undefined && typeof rawBody.nodeId !== "string") {
        return jsonResponse(
          {
            ok: false,
            code: "INVALID_REQUEST",
            message: "`nodeId` must be a string when provided",
          },
          400,
        );
      }
      if (rawBody.slotId !== undefined && typeof rawBody.slotId !== "string") {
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
            this.ensureHydratedBeforeAccess();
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
      const upstream = await this.getFetch()(
        targetUrl,
        makeStreamingRequestInit(
          method,
          headers,
          hasBody ? request.body : undefined,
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

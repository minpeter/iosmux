// MIT License — Copyright (c) 2026 minpeter
//
// Pure, strongly-typed 300-slot heterogeneous fleet scheduling engine for
// Hybrid Cloudflare Durable Objects + Bare-Metal Linux x86sim + Cloudflare Containers Burst.
//
// Designed with zero external runtime dependencies and erasable TypeScript syntax
// so it executes directly inside Cloudflare Workers (workerd) and Node 22+ (`node --test`).
//
// Features:
// - Priority-tiered placement (`bare-metal` priority 1 -> `cf-container` priority 2)
// - `minFreeRamPct` admission guard & per-node circuit breaker (only cleared on dispatch success)
// - Warm `--app` (`bundleId`) affinity (`simflock` pattern) with rotation-aware ranking
// - Per-node serialized cold-boot semaphore with alarm-tracked auto-expiry
// - Two-phase provisioning leases, idempotency replay, transactional rollback/failover
// - Row-level dirty-set tracking (`drainMutations()`) for O(1) SQLite writes in DOs

export type NodeTier = "bare-metal" | "cf-container";

export type SlotState = "sleeping" | "frozen" | "active" | "rotating";

export type LeaseStatus = "provisioning" | "active";

export type WakeAction = "thaw" | "cold_boot" | "container_wake";

export type ParkAction = "freeze" | "sleep" | "stop";

/** Strict identifier pattern forbidding `::`, `/`, whitespace, and CRLF header injection. */
export const SAFE_IDENTIFIER_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function isSafeIdentifier(value: unknown): value is string {
  return typeof value === "string" && SAFE_IDENTIFIER_RE.test(value);
}

export interface SchedulerConfig {
  /** Default minimum free RAM percentage required on bare-metal nodes before admitting leases. */
  defaultMinFreeRamPct: number;
  /** Default lease TTL in milliseconds when caller omits `ttlMs`. */
  defaultLeaseTtlMs: number;
  /** Maximum allowed lease TTL in milliseconds. */
  maxLeaseTtlMs: number;
  /** Minimum allowed lease TTL in milliseconds. */
  minLeaseTtlMs: number;
  /** Heartbeat staleness window in milliseconds before a node is marked unhealthy. */
  heartbeatStaleMs: number;
  /** Maximum time a cold-boot permit may remain held before auto-expiring (ms). */
  coldBootTimeoutMs: number;
  /** Maximum time a two-phase `provisioning` lease may remain unactivated before auto-reaping (ms). */
  provisioningTimeoutMs: number;
  /** Consecutive dispatch failures required to open a node's circuit breaker. */
  circuitBreakerThreshold: number;
  /** Duration in milliseconds a node's circuit breaker stays open after tripping. */
  circuitBreakerCooldownMs: number;
  /** Per-slot `darlingserver` Pss+SwapPss bloat rotation threshold in MiB. */
  maxDarlingMemMb: number;
}

export const MAX_IDEMPOTENCY_KEY_LEN = 128;

export const DEFAULT_SCHEDULER_CONFIG: SchedulerConfig = {
  defaultMinFreeRamPct: 15,
  defaultLeaseTtlMs: 5 * 60 * 1000,
  maxLeaseTtlMs: 60 * 60 * 1000,
  minLeaseTtlMs: 1_000,
  heartbeatStaleMs: 90_000,
  coldBootTimeoutMs: 180_000,
  provisioningTimeoutMs: 195_000,
  circuitBreakerThreshold: 2,
  circuitBreakerCooldownMs: 30_000,
  maxDarlingMemMb: 256,
};

export const DEFAULT_TIER_PRIORITY: Record<NodeTier, number> = {
  "bare-metal": 1,
  "cf-container": 2,
};

export const DEFAULT_TIER_HOURLY_USD: Record<NodeTier, number> = {
  "bare-metal": 0.002,
  "cf-container": 0.22,
};

export interface HeartbeatSlotReport {
  slotId: string;
  state?: SlotState;
  installedBundleIds?: string[];
  uptimeSec?: number;
  darlingRssMb?: number;
  darlingPssMb?: number;
  darlingSwapPssMb?: number;
  rotationRecommended?: boolean;
}

export interface NodeHeartbeatInput {
  nodeId: string;
  tier: NodeTier;
  endpointUrl: string;
  region?: string;
  /** Priority rank (lower is preferred). Defaults to 1 for bare-metal, 2 for cf-container. */
  priority?: number;
  /** Effective per-active-slot hourly cost in USD. */
  hourlyCostUsd?: number;
  /** Per-slot hourly cost while sleeping/idle (defaults to 0). */
  idleHourlyCostUsd?: number;
  /** Maximum concurrently active leased slots on this node. */
  maxActiveSlots: number;
  /** Maximum warm (active + frozen) slots retained on this node. */
  maxWarmSlots?: number;
  /** Minimum free host RAM % required to admit new leases (default 15 for bare-metal, 0 for cf-container). */
  minFreeRamPct?: number;
  /** Current host free/available RAM percentage (0..100). */
  freeRamPct: number;
  /** Optional host RAM telemetry in MiB. */
  totalRamMb?: number;
  availableRamMb?: number;
  /** Maximum simultaneous cold boots allowed on this node (default 1 on bare-metal, maxActiveSlots on cf-container). */
  maxConcurrentColdBoots?: number;
  /** Mark true to cordon node from receiving new leases while keeping existing leases alive. */
  cordoned?: boolean;
  /** Optional raw binary bypass indicator from Linux node-agent. */
  rawBinaryBypassed?: boolean;
  /** Optional container instance class (e.g. "standard-3"). */
  instanceType?: string;
  /** Optional list of slot IDs recommended for rotation (uptime ceiling or darling bloat). */
  rotationRecommendedSlots?: string[];
  /** Optional pre-warmed or observed slots reported by the node agent. */
  slots?: HeartbeatSlotReport[];
}

export interface HeartbeatDriftSlot {
  nodeId: string;
  slotId: string;
  tier: NodeTier;
  endpointUrl: string;
  parkAction: ParkAction;
  /** Monotonic per-slot fence token at heartbeat time so newer acquires override stale drift parks. */
  fenceToken: number;
}

export interface HeartbeatUpsertResult {
  node: FleetNode;
  driftSlotsToPark: HeartbeatDriftSlot[];
}

export interface FleetNode {
  nodeId: string;
  tier: NodeTier;
  endpointUrl: string;
  region: string;
  priority: number;
  hourlyCostUsd: number;
  idleHourlyCostUsd: number;
  maxActiveSlots: number;
  maxWarmSlots: number;
  minFreeRamPct: number;
  freeRamPct: number;
  totalRamMb: number | null;
  availableRamMb: number | null;
  maxConcurrentColdBoots: number;
  cordoned: boolean;
  rawBinaryBypassed: boolean;
  instanceType: string | null;
  lastHeartbeatAtMs: number;
  registeredAtMs: number;
  consecutiveFailures: number;
  circuitOpenUntilMs: number | null;
}

export interface FleetSlot {
  nodeId: string;
  slotId: string;
  state: SlotState;
  installedBundleIds: string[];
  activeLeaseId: string | null;
  /** Monotonic per-slot fence token incremented on every acquire to reject out-of-order parks. */
  fenceToken: number;
  coldBootPending: boolean;
  coldBootStartedAtMs: number | null;
  lastUsedAtMs: number;
  uptimeSec: number;
  darlingRssMb: number | null;
  darlingPssMb: number | null;
  darlingSwapPssMb: number | null;
  rotationRecommended: boolean;
}

export interface FleetLease {
  leaseId: string;
  nodeId: string;
  slotId: string;
  tier: NodeTier;
  owner: string;
  bundleId: string | null;
  idempotencyKey: string | null;
  status: LeaseStatus;
  /** Monotonic slot fence token bound to this lease. */
  fenceToken: number;
  /** Deadline by which a `provisioning` lease must activate before auto-reaping (`null` once active). */
  provisioningDeadlineMs: number | null;
  acquiredAtMs: number;
  expiresAtMs: number;
  renewCount: number;
  wakeAction: WakeAction;
  affinityHit: boolean;
  estimatedWakeMs: number;
}

export interface AcquireLeaseRequest {
  owner: string;
  bundleId?: string;
  ttlMs?: number;
  preferredTier?: NodeTier;
  /** Optional strict pin to a specific node. */
  nodeId?: string;
  /** Optional strict pin to a specific slot on `nodeId`. */
  slotId?: string;
  /** Require an already-frozen warm slot (disallow cold boots). */
  requireWarm?: boolean;
  /** Optional deterministic lease ID override (internal/tests; stripped on public HTTP). */
  leaseId?: string;
  /** Optional idempotency key to prevent duplicate allocations on client retries. */
  idempotencyKey?: string;
  /** When true, marks the lease `provisioning` until `activateProvisionedLease()` is called. */
  provisioning?: boolean;
  /** Internal/failover filter: skip these node IDs during placement. */
  excludeNodeIds?: string[];
  /** Internal/failover filter: skip these `nodeId::slotId` keys during placement. */
  excludeSlotKeys?: string[];
}

export interface AcquireLeaseResult {
  ok: true;
  lease: FleetLease;
  node: FleetNode;
  slot: FleetSlot;
  wakeAction: WakeAction;
  affinityHit: boolean;
  estimatedWakeMs: number;
  reapedCount: number;
  reapedTransitions: ReleaseTransition[];
  idempotentReplay: boolean;
  /** True when the slot was freshly synthesized for this acquire (used by rollback). */
  createdSlot: boolean;
  /** Slot state prior to acquiring this lease (used for clean rollback). */
  previousSlotState: SlotState;
  /** Whether `bundleId` was newly appended to `slot.installedBundleIds` during this acquire. */
  addedBundleId: string | null;
}

export type SchedulerErrorCode =
  | "INVALID_REQUEST"
  | "IDEMPOTENCY_KEY_CONFLICT"
  | "LEASE_NOT_FOUND"
  | "LEASE_EXPIRED"
  | "LEASE_PROVISIONING"
  | "NODE_NOT_FOUND"
  | "SLOT_NOT_FOUND"
  | "FLEET_CAPACITY_EXHAUSTED"
  | "ADMISSION_BLOCKED_LOW_RAM"
  | "COLD_BOOT_SERIALIZED"
  | "CIRCUIT_BREAKER_OPEN";

export interface SchedulerErrorResult {
  ok: false;
  code: SchedulerErrorCode;
  message: string;
  details?: Record<string, unknown>;
  reapedTransitions?: ReleaseTransition[];
}

export interface RenewLeaseResult {
  ok: true;
  lease: FleetLease;
  reapedTransitions: ReleaseTransition[];
}

export interface ReleaseTransition {
  leaseId: string;
  nodeId: string;
  slotId: string;
  tier: NodeTier;
  endpointUrl: string;
  parkAction: ParkAction;
  newSlotState: SlotState;
  reason: "released" | "expired" | "rollback";
  /** Monotonic per-slot fence token bound to the released/expired lease. */
  fenceToken: number;
  /** First evicted LRU warm slot ID (for backwards-compatible consumers). */
  evictedSlotId: string | null;
  /** Complete list of evicted LRU warm slot IDs when `frozenSlots > maxWarmSlots`. */
  evictedSlotIds: string[];
  /** Fence token per evicted LRU warm slot ID so out-of-order stops cannot kill a newer acquire. */
  evictedSlotFences: Record<string, number>;
}

export interface ReleaseLeaseResult {
  ok: true;
  transition: ReleaseTransition;
}

export interface RollbackAcquireOptions {
  /** Restore slot to this state (defaults to `"frozen"` for bare-metal or `"sleeping"` for cf-container). */
  restoreSlotState?: SlotState;
  /** If true and slot was freshly created on this acquire, delete the slot record completely. */
  deleteCreatedSlot?: boolean;
  /** Remove this bundleId if it was only speculatively added during the failed acquire. */
  revertBundleId?: string | null;
  /** Record a dispatch failure against the backing node (advances circuit breaker). */
  recordNodeFailure?: boolean;
}

export interface RollbackAcquireResult {
  ok: true;
  leaseId: string;
  nodeId: string;
  slotId: string;
  nodeCircuitOpened: boolean;
  consecutiveFailures: number;
}

export interface ReapResult {
  reaped: ReleaseTransition[];
  expiredColdBootPermits: Array<{ nodeId: string; slotId: string }>;
  nextAlarmMs: number | null;
}

export interface TierSummary {
  nodes: number;
  healthyNodes: number;
  admittingNodes: number;
  capacitySlots: number;
  activeSlots: number;
  frozenSlots: number;
  rotatingSlots: number;
  sleepingSlots: number;
  utilizationPct: number;
  hourlyUsd: number;
}

export interface NodeStatusSummary {
  nodeId: string;
  tier: NodeTier;
  region: string;
  endpointUrl: string;
  priority: number;
  healthy: boolean;
  admissionAllowed: boolean;
  admissionBlockReason: string | null;
  cordoned: boolean;
  consecutiveFailures: number;
  circuitOpenUntilMs: number | null;
  freeRamPct: number;
  minFreeRamPct: number;
  totalRamMb: number | null;
  availableRamMb: number | null;
  maxActiveSlots: number;
  maxWarmSlots: number;
  activeSlots: number;
  frozenSlots: number;
  rotatingSlots: number;
  sleepingSlots: number;
  coldBootsInFlight: number;
  maxConcurrentColdBoots: number;
  hourlyCostUsd: number;
  activeHourlyUsd: number;
  rawBinaryBypassed: boolean;
  instanceType: string | null;
  warmBundleIds: string[];
  rotationRecommendedSlots: string[];
  lastHeartbeatAgeMs: number;
}

export interface FleetStatusSnapshot {
  timestampMs: number;
  totals: {
    totalNodes: number;
    healthyNodes: number;
    totalCapacitySlots: number;
    activeSlots: number;
    frozenSlots: number;
    rotatingSlots: number;
    sleepingSlots: number;
    activeLeases: number;
    coldBootsInFlight: number;
    utilizationPct: number;
    estimatedHourlyUsd: number;
    blendedCostPerActiveSlotHrUsd: number;
    projectedMonthlyAtCurrentUsd: number;
  };
  bareMetal: TierSummary;
  burstContainer: TierSummary;
  nextAlarmMs: number | null;
  nodes: NodeStatusSummary[];
}

export interface SerializedFleetState {
  version: 1;
  leaseSeq: number;
  nodes: FleetNode[];
  slots: FleetSlot[];
  leases: FleetLease[];
}

export interface StateMutationDelta {
  hasChanges: boolean;
  leaseSeq: number | null;
  upsertNodes: FleetNode[];
  deleteNodeIds: string[];
  upsertSlots: FleetSlot[];
  deleteSlots: Array<{ nodeId: string; slotId: string }>;
  upsertLeases: FleetLease[];
  deleteLeaseIds: string[];
}

function roundUsd(value: number): number {
  return Math.round(value * 1_000_000) / 1_000_000;
}

function roundPct(value: number): number {
  return Math.round(value * 100) / 100;
}

function clampPct(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, value));
}

export function slotKey(nodeId: string, slotId: string): string {
  return `${nodeId}::${slotId}`;
}

function parseSlotKey(key: string): { nodeId: string; slotId: string } {
  const idx = key.indexOf("::");
  return {
    nodeId: key.slice(0, idx),
    slotId: key.slice(idx + 2),
  };
}

/**
 * Pure, deterministic fleet scheduler used by `FleetCoordinatorDO` (and directly in unit tests).
 *
 * Scheduling invariants:
 * 1. Priority tier order: `bare-metal` (priority 1, ~$0.002/sim-hr) always fills before
 *    `cf-container` burst overflow (priority 2, $0.220/sim-hr active, $0 sleeping).
 * 2. Admission control: enforces `minFreeRamPct` (default 15% on bare-metal), heartbeat
 *    freshness, circuit breaker cooldown (reset ONLY by dispatch success), cordon flag,
 *    `maxActiveSlots`, and per-node serialized cold-boot semaphore.
 * 3. Warm `--app` affinity (`simflock` pattern): prefers clean frozen slots with `bundleId`
 *    installed (~140ms thaw, 0% idle CPU) over rotation-recommended or cold-boot slots.
 * 4. Atomic TTL leases + O(1) SQLite dirty-row tracking: every state mutation records the exact
 *    modified rows so `FleetCoordinatorDO` executes minimal row-level SQLite writes.
 */
export class FleetScheduler {
  readonly config: SchedulerConfig;
  private nodes: Map<string, FleetNode> = new Map();
  private slots: Map<string, FleetSlot> = new Map();
  private leases: Map<string, FleetLease> = new Map();
  private idempotencyIndex: Map<string, string> = new Map();
  private leaseSeq = 0;

  // Row-level dirty sets for incremental SQLite persistence.
  private dirtyLeaseSeq = false;
  private dirtyNodes: Set<string> = new Set();
  private deletedNodes: Set<string> = new Set();
  private dirtySlots: Set<string> = new Set();
  private deletedSlots: Set<string> = new Set();
  private dirtyLeases: Set<string> = new Set();
  private deletedLeases: Set<string> = new Set();

  constructor(config: Partial<SchedulerConfig> = {}) {
    this.config = {
      ...DEFAULT_SCHEDULER_CONFIG,
      ...config,
    };
  }

  private markNodeDirty(nodeId: string): void {
    this.deletedNodes.delete(nodeId);
    this.dirtyNodes.add(nodeId);
  }

  private markSlotDirty(key: string): void {
    this.deletedSlots.delete(key);
    this.dirtySlots.add(key);
  }

  private markSlotDeleted(key: string): void {
    this.dirtySlots.delete(key);
    this.deletedSlots.add(key);
  }

  private markLeaseDirty(leaseId: string): void {
    this.deletedLeases.delete(leaseId);
    this.dirtyLeases.add(leaseId);
  }

  private markLeaseDeleted(leaseId: string): void {
    this.dirtyLeases.delete(leaseId);
    this.deletedLeases.add(leaseId);
  }

  /**
   * Snapshot exact row-level mutations since the last commit/import WITHOUT clearing
   * dirty trackers yet. Call `commitMutations()` only after SQLite commits cleanly.
   */
  peekMutations(): StateMutationDelta {
    const upsertNodes: FleetNode[] = [];
    for (const nodeId of this.dirtyNodes) {
      const node = this.nodes.get(nodeId);
      if (node) upsertNodes.push({ ...node });
    }

    const upsertSlots: FleetSlot[] = [];
    for (const key of this.dirtySlots) {
      const slot = this.slots.get(key);
      if (slot) {
        upsertSlots.push({
          ...slot,
          installedBundleIds: [...slot.installedBundleIds],
        });
      }
    }

    const upsertLeases: FleetLease[] = [];
    for (const leaseId of this.dirtyLeases) {
      const lease = this.leases.get(leaseId);
      if (lease) upsertLeases.push({ ...lease });
    }

    const deleteNodeIds = Array.from(this.deletedNodes);
    const deleteSlots = Array.from(this.deletedSlots, parseSlotKey);
    const deleteLeaseIds = Array.from(this.deletedLeases);
    const leaseSeq = this.dirtyLeaseSeq ? this.leaseSeq : null;

    const hasChanges =
      leaseSeq !== null ||
      upsertNodes.length > 0 ||
      deleteNodeIds.length > 0 ||
      upsertSlots.length > 0 ||
      deleteSlots.length > 0 ||
      upsertLeases.length > 0 ||
      deleteLeaseIds.length > 0;

    return {
      hasChanges,
      leaseSeq,
      upsertNodes,
      deleteNodeIds,
      upsertSlots,
      deleteSlots,
      upsertLeases,
      deleteLeaseIds,
    };
  }

  /** Clear dirty mutation trackers after durable persistence succeeds. */
  commitMutations(): void {
    this.dirtyLeaseSeq = false;
    this.dirtyNodes.clear();
    this.deletedNodes.clear();
    this.dirtySlots.clear();
    this.deletedSlots.clear();
    this.dirtyLeases.clear();
    this.deletedLeases.clear();
  }

  /**
   * Drain exact row-level mutations since the last drain/import for O(1) SQLite persistence.
   */
  drainMutations(): StateMutationDelta {
    const delta = this.peekMutations();
    this.commitMutations();
    return delta;
  }

  /** Export a deep-cloned full snapshot (useful for backups/tests). */
  exportState(): SerializedFleetState {
    return {
      version: 1,
      leaseSeq: this.leaseSeq,
      nodes: Array.from(this.nodes.values(), (n) => ({ ...n })),
      slots: Array.from(this.slots.values(), (s) => ({
        ...s,
        installedBundleIds: [...s.installedBundleIds],
      })),
      leases: Array.from(this.leases.values(), (l) => ({ ...l })),
    };
  }

  /** Rehydrate scheduler state from SQLite rows and reset dirty trackers. */
  importState(snapshot: SerializedFleetState): void {
    this.nodes.clear();
    this.slots.clear();
    this.leases.clear();
    this.idempotencyIndex.clear();
    this.leaseSeq = snapshot.leaseSeq;

    for (const node of snapshot.nodes) {
      this.nodes.set(node.nodeId, {
        ...node,
        consecutiveFailures: node.consecutiveFailures ?? 0,
        circuitOpenUntilMs: node.circuitOpenUntilMs ?? null,
      });
    }
    for (const slot of snapshot.slots) {
      const normalizedFence =
        typeof slot.fenceToken === "number" && Number.isFinite(slot.fenceToken)
          ? slot.fenceToken
          : 0;
      if (normalizedFence > this.leaseSeq) {
        this.leaseSeq = normalizedFence;
      }
      this.slots.set(slotKey(slot.nodeId, slot.slotId), {
        ...slot,
        fenceToken: normalizedFence,
        darlingPssMb: slot.darlingPssMb ?? null,
        rotationRecommended: slot.rotationRecommended ?? false,
        installedBundleIds: [...slot.installedBundleIds],
      });
    }
    for (const lease of snapshot.leases) {
      const status = lease.status ?? "active";
      const normalized: FleetLease = {
        ...lease,
        idempotencyKey: lease.idempotencyKey ?? null,
        status,
        fenceToken:
          typeof lease.fenceToken === "number" && Number.isFinite(lease.fenceToken)
            ? lease.fenceToken
            : 0,
        provisioningDeadlineMs:
          status === "provisioning"
            ? (lease.provisioningDeadlineMs ??
              Math.min(
                lease.expiresAtMs,
                lease.acquiredAtMs + this.config.provisioningTimeoutMs,
              ))
            : null,
      };
      this.leases.set(normalized.leaseId, normalized);
      if (normalized.idempotencyKey) {
        this.idempotencyIndex.set(normalized.idempotencyKey, normalized.leaseId);
      }
    }

    this.dirtyLeaseSeq = false;
    this.dirtyNodes.clear();
    this.deletedNodes.clear();
    this.dirtySlots.clear();
    this.deletedSlots.clear();
    this.dirtyLeases.clear();
    this.deletedLeases.clear();
  }

  /**
   * Allocate the next strictly monotonic fenceToken across the entire fleet & slot.
   * Always exceeds both `currentSlotFence` and `this.leaseSeq` (persisted in `fleet_meta`),
   * guaranteeing that LRU evictions, drift reconciliations (even after `deleteCreatedSlot`),
   * and subsequent acquires always clear any prior `+1` park tombstone on agents/containers.
   */
  private allocateNextFenceToken(currentSlotFence = 0): number {
    this.leaseSeq = Math.max(this.leaseSeq + 1, currentSlotFence + 1);
    this.dirtyLeaseSeq = true;
    return this.leaseSeq;
  }

  /**
   * Register or refresh a node via heartbeat telemetry and detect any stale/drifted
   * unleased slots reporting `"active"` so the coordinator can reconcile-park them.
   *
   * IMPORTANT: Preserves circuit-breaker state (`consecutiveFailures` / `circuitOpenUntilMs`)
   * because outbound heartbeats do NOT prove inbound dispatch/tunnel health; only
   * `recordNodeDispatchSuccess()` resets the circuit breaker.
   */
  upsertNodeHeartbeatWithDrift(
    input: NodeHeartbeatInput,
    nowMs: number = Date.now(),
  ): HeartbeatUpsertResult {
    if (!isSafeIdentifier(input.nodeId)) {
      throw new RangeError(
        `Invalid nodeId '${String(input.nodeId)}' (must match ${SAFE_IDENTIFIER_RE.source})`,
      );
    }

    if (input.slots) {
      for (const report of input.slots) {
        if (!isSafeIdentifier(report.slotId)) {
          throw new RangeError(
            `Invalid slotId '${String(report.slotId)}' (must match ${SAFE_IDENTIFIER_RE.source})`,
          );
        }
      }
    }

    const existing = this.nodes.get(input.nodeId);
    const tier = input.tier;
    const maxActiveSlots = Math.max(1, Math.floor(input.maxActiveSlots));
    const defaultMinFreeRam =
      tier === "bare-metal" ? this.config.defaultMinFreeRamPct : 0;
    const defaultMaxWarmSlots = tier === "bare-metal" ? maxActiveSlots : 0;
    const defaultMaxColdBoots = tier === "bare-metal" ? 1 : maxActiveSlots;

    const finiteOr = (val: unknown, fallback: number): number =>
      typeof val === "number" && Number.isFinite(val) ? val : fallback;
    const finiteOrNull = (val: unknown, fallback: number | null): number | null =>
      val === null
        ? null
        : typeof val === "number" && Number.isFinite(val)
          ? val
          : fallback;

    const node: FleetNode = {
      nodeId: input.nodeId,
      tier,
      endpointUrl: input.endpointUrl.replace(/\/+$/, ""),
      region:
        typeof input.region === "string"
          ? input.region
          : (existing?.region ?? "local"),
      priority: finiteOr(
        input.priority,
        existing?.priority ?? DEFAULT_TIER_PRIORITY[tier],
      ),
      hourlyCostUsd: Math.max(
        0,
        finiteOr(
          input.hourlyCostUsd,
          existing?.hourlyCostUsd ?? DEFAULT_TIER_HOURLY_USD[tier],
        ),
      ),
      idleHourlyCostUsd: Math.max(
        0,
        finiteOr(input.idleHourlyCostUsd, existing?.idleHourlyCostUsd ?? 0),
      ),
      maxActiveSlots,
      maxWarmSlots:
        typeof input.maxWarmSlots === "number" &&
        Number.isFinite(input.maxWarmSlots)
          ? Math.max(0, Math.floor(input.maxWarmSlots))
          : (existing?.maxWarmSlots ?? defaultMaxWarmSlots),
      minFreeRamPct:
        typeof input.minFreeRamPct === "number" &&
        Number.isFinite(input.minFreeRamPct)
          ? clampPct(input.minFreeRamPct)
          : (existing?.minFreeRamPct ?? defaultMinFreeRam),
      freeRamPct: clampPct(finiteOr(input.freeRamPct, existing?.freeRamPct ?? 0)),
      totalRamMb: finiteOrNull(input.totalRamMb, existing?.totalRamMb ?? null),
      availableRamMb: finiteOrNull(
        input.availableRamMb,
        existing?.availableRamMb ?? null,
      ),
      maxConcurrentColdBoots:
        typeof input.maxConcurrentColdBoots === "number" &&
        Number.isFinite(input.maxConcurrentColdBoots)
          ? Math.max(1, Math.floor(input.maxConcurrentColdBoots))
          : (existing?.maxConcurrentColdBoots ?? defaultMaxColdBoots),
      cordoned:
        typeof input.cordoned === "boolean"
          ? input.cordoned
          : (existing?.cordoned ?? false),
      rawBinaryBypassed:
        typeof input.rawBinaryBypassed === "boolean"
          ? input.rawBinaryBypassed
          : (existing?.rawBinaryBypassed ?? false),
      instanceType:
        typeof input.instanceType === "string" || input.instanceType === null
          ? input.instanceType
          : (existing?.instanceType ??
            (tier === "cf-container" ? "standard-3" : null)),
      lastHeartbeatAtMs: nowMs,
      registeredAtMs: existing?.registeredAtMs ?? nowMs,
      // Preserve circuit breaker across heartbeats; only successful dispatches clear it.
      consecutiveFailures: existing?.consecutiveFailures ?? 0,
      circuitOpenUntilMs: existing?.circuitOpenUntilMs ?? null,
    };

    this.nodes.set(node.nodeId, node);
    this.markNodeDirty(node.nodeId);

    const driftSlotsToPark: HeartbeatDriftSlot[] = [];
    const nodeRotationRecommended = new Set<string>(
      Array.isArray(input.rotationRecommendedSlots)
        ? input.rotationRecommendedSlots.filter(
            (s): s is string => typeof s === "string",
          )
        : [],
    );

    if (Array.isArray(input.slots)) {
      for (const report of input.slots) {
        if (!report || typeof report !== "object" || !isSafeIdentifier(report.slotId)) {
          continue;
        }
        const key = slotKey(node.nodeId, report.slotId);
        const prev = this.slots.get(key);
        const mergedBundles = new Set<string>(prev?.installedBundleIds ?? []);
        if (Array.isArray(report.installedBundleIds)) {
          for (const bid of report.installedBundleIds) {
            if (typeof bid === "string" && bid.trim()) {
              mergedBundles.add(bid.trim());
            }
          }
        }

        // Preserve coordinator-authoritative active lease state if currently leased.
        const hasAuthoritativeLease =
          prev?.activeLeaseId !== null &&
          prev?.activeLeaseId !== undefined &&
          this.leases.has(prev.activeLeaseId);

        let nextState: SlotState;
        let nextFenceToken = prev?.fenceToken ?? 0;
        if (hasAuthoritativeLease) {
          nextState = "active";
        } else if (report.state === "active") {
          // NEVER allow a stale/out-of-band heartbeat to create a zombie unleased `"active"` slot.
          // Allocate a fresh monotonic fenceToken strictly above both `prev?.fenceToken` and
          // `this.leaseSeq` so drift parks clear any prior `+1` park tombstone AND work even
          // after `rollbackFailedAcquire({ deleteCreatedSlot: true })` wiped `prev`!
          nextFenceToken = this.allocateNextFenceToken(prev?.fenceToken ?? 0);
          const clampedState: SlotState =
            tier === "cf-container"
              ? "sleeping"
              : node.maxWarmSlots > 0
                ? "frozen"
                : "sleeping";
          nextState =
            prev?.state && prev.state !== "active" ? prev.state : clampedState;
          driftSlotsToPark.push({
            nodeId: node.nodeId,
            slotId: report.slotId,
            tier,
            endpointUrl: node.endpointUrl,
            parkAction:
              tier === "cf-container"
                ? "sleep"
                : nextState === "sleeping"
                  ? "stop"
                  : "freeze",
            fenceToken: nextFenceToken,
          });
        } else {
          nextState =
            report.state ??
            (prev?.state && prev.state !== "active" ? prev.state : undefined) ??
            (tier === "bare-metal" ? "frozen" : "sleeping");
        }

        const darlingPssMb = report.darlingPssMb ?? prev?.darlingPssMb ?? null;
        const darlingSwapPssMb =
          report.darlingSwapPssMb ?? prev?.darlingSwapPssMb ?? null;
        const darlingRssMb = report.darlingRssMb ?? prev?.darlingRssMb ?? null;
        const measuredMemMb =
          darlingPssMb !== null || darlingSwapPssMb !== null
            ? (darlingPssMb ?? 0) + (darlingSwapPssMb ?? 0)
            : null;
        const bloatRecommended =
          measuredMemMb !== null &&
          this.config.maxDarlingMemMb > 0 &&
          measuredMemMb > this.config.maxDarlingMemMb;
        const rotationRecommended =
          report.rotationRecommended ??
          (nodeRotationRecommended.has(report.slotId) || bloatRecommended);

        const nextSlot: FleetSlot = {
          nodeId: node.nodeId,
          slotId: report.slotId,
          state: nextState,
          installedBundleIds: Array.from(mergedBundles),
          activeLeaseId: hasAuthoritativeLease ? (prev?.activeLeaseId ?? null) : null,
          fenceToken: nextFenceToken,
          coldBootPending: prev?.coldBootPending ?? false,
          coldBootStartedAtMs: prev?.coldBootStartedAtMs ?? null,
          lastUsedAtMs: prev?.lastUsedAtMs ?? nowMs,
          uptimeSec: report.uptimeSec ?? prev?.uptimeSec ?? 0,
          darlingRssMb,
          darlingPssMb,
          darlingSwapPssMb,
          rotationRecommended,
        };

        this.slots.set(key, nextSlot);
        this.markSlotDirty(key);
      }
    }

    return {
      node: { ...node },
      driftSlotsToPark,
    };
  }

  /** Convenience wrapper returning only the updated node snapshot. */
  upsertNodeHeartbeat(input: NodeHeartbeatInput, nowMs: number = Date.now()): FleetNode {
    return this.upsertNodeHeartbeatWithDrift(input, nowMs).node;
  }

  /** Record a successful dispatch to a node (resets consecutive failure counter & closes circuit). */
  recordNodeDispatchSuccess(nodeId: string): void {
    const node = this.nodes.get(nodeId);
    if (!node) return;
    if (node.consecutiveFailures !== 0 || node.circuitOpenUntilMs !== null) {
      node.consecutiveFailures = 0;
      node.circuitOpenUntilMs = null;
      this.markNodeDirty(nodeId);
    }
  }

  /** Record a dispatch failure against a node and open its circuit breaker if threshold reached. */
  recordNodeDispatchFailure(
    nodeId: string,
    nowMs: number = Date.now(),
  ): { circuitOpened: boolean; consecutiveFailures: number } {
    const node = this.nodes.get(nodeId);
    if (!node) {
      return { circuitOpened: false, consecutiveFailures: 0 };
    }
    node.consecutiveFailures += 1;
    let circuitOpened = false;
    if (node.consecutiveFailures >= this.config.circuitBreakerThreshold) {
      node.circuitOpenUntilMs = nowMs + this.config.circuitBreakerCooldownMs;
      circuitOpened = true;
    }
    this.markNodeDirty(nodeId);
    return {
      circuitOpened,
      consecutiveFailures: node.consecutiveFailures,
    };
  }

  getNode(nodeId: string): FleetNode | null {
    const node = this.nodes.get(nodeId);
    return node ? { ...node } : null;
  }

  getSlot(nodeId: string, slotId: string): FleetSlot | null {
    const slot = this.slots.get(slotKey(nodeId, slotId));
    return slot
      ? { ...slot, installedBundleIds: [...slot.installedBundleIds] }
      : null;
  }

  getLease(leaseId: string): FleetLease | null {
    const lease = this.leases.get(leaseId);
    return lease ? { ...lease } : null;
  }

  getLeaseByIdempotencyKey(key: string): FleetLease | null {
    const leaseId = this.idempotencyIndex.get(key);
    if (!leaseId) return null;
    const lease = this.leases.get(leaseId);
    return lease ? { ...lease } : null;
  }

  listNodes(): FleetNode[] {
    return Array.from(this.nodes.values(), (n) => ({ ...n }));
  }

  listSlots(nodeId?: string): FleetSlot[] {
    const out: FleetSlot[] = [];
    for (const slot of this.slots.values()) {
      if (nodeId && slot.nodeId !== nodeId) continue;
      out.push({
        ...slot,
        installedBundleIds: [...slot.installedBundleIds],
      });
    }
    return out;
  }

  listLeases(): FleetLease[] {
    return Array.from(this.leases.values(), (l) => ({ ...l }));
  }

  /**
   * Finalize a `provisioning` lease once backing dispatch completes, verifying it was not
   * released or expired while external I/O was in flight.
   */
  activateProvisionedLease(
    leaseId: string,
    options: { completeColdBoot?: boolean } = {},
    nowMs: number = Date.now(),
  ): { ok: true; lease: FleetLease; slot: FleetSlot } | SchedulerErrorResult {
    const lease = this.leases.get(leaseId);
    if (!lease) {
      return {
        ok: false,
        code: "LEASE_NOT_FOUND",
        message: `Lease ${leaseId} was released or reaped during provisioning`,
      };
    }
    if (lease.expiresAtMs <= nowMs) {
      const reaped = this.reapExpired(nowMs);
      return {
        ok: false,
        code: "LEASE_EXPIRED",
        message: `Lease ${leaseId} expired while provisioning`,
        reapedTransitions: reaped.reaped,
      };
    }

    const key = slotKey(lease.nodeId, lease.slotId);
    const slot = this.slots.get(key);
    if (!slot || slot.activeLeaseId !== leaseId) {
      return {
        ok: false,
        code: "LEASE_NOT_FOUND",
        message: `Slot ${lease.slotId} is no longer owned by lease ${leaseId}`,
      };
    }

    if (lease.status !== "active" || lease.provisioningDeadlineMs !== null) {
      lease.status = "active";
      lease.provisioningDeadlineMs = null;
      this.markLeaseDirty(leaseId);
    }

    this.recordNodeDispatchSuccess(lease.nodeId);

    if (options.completeColdBoot && slot.coldBootPending) {
      slot.coldBootPending = false;
      slot.coldBootStartedAtMs = null;
      slot.lastUsedAtMs = nowMs;
      this.markSlotDirty(key);
    }

    return {
      ok: true,
      lease: { ...lease },
      slot: {
        ...slot,
        installedBundleIds: [...slot.installedBundleIds],
      },
    };
  }

  /**
   * Release the per-node cold-boot semaphore once a newly booted slot is ready.
   */
  completeColdBoot(
    nodeId: string,
    slotId: string,
    nowMs: number = Date.now(),
  ): { ok: true; slot: FleetSlot } | SchedulerErrorResult {
    if (!isSafeIdentifier(nodeId) || !isSafeIdentifier(slotId)) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "nodeId and slotId must be valid identifiers",
      };
    }
    const key = slotKey(nodeId, slotId);
    const slot = this.slots.get(key);
    if (!slot) {
      return {
        ok: false,
        code: "SLOT_NOT_FOUND",
        message: `Slot ${slotId} on node ${nodeId} was not found`,
      };
    }
    slot.coldBootPending = false;
    slot.coldBootStartedAtMs = null;
    slot.lastUsedAtMs = nowMs;
    this.markSlotDirty(key);
    return {
      ok: true,
      slot: {
        ...slot,
        installedBundleIds: [...slot.installedBundleIds],
      },
    };
  }

  /**
   * Atomically acquire a simulator slot lease across the heterogeneous fleet.
   * Supports idempotency keys, two-phase `provisioning` leases, and failover exclusions.
   */
  acquire(
    req: AcquireLeaseRequest,
    nowMs: number = Date.now(),
  ): AcquireLeaseResult | SchedulerErrorResult {
    const owner = typeof req.owner === "string" ? req.owner.trim() : "";
    if (!owner) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "Lease acquire requires a non-empty string `owner`",
      };
    }
    if (
      req.bundleId !== undefined &&
      req.bundleId !== null &&
      typeof req.bundleId !== "string"
    ) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "`bundleId` must be a string when provided",
      };
    }
    if (
      req.idempotencyKey !== undefined &&
      typeof req.idempotencyKey !== "string"
    ) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "`idempotencyKey` must be a string when provided",
      };
    }
    if (
      req.excludeNodeIds !== undefined &&
      (!Array.isArray(req.excludeNodeIds) ||
        !req.excludeNodeIds.every((v) => typeof v === "string"))
    ) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "`excludeNodeIds` must be an array of strings",
      };
    }
    if (
      req.excludeSlotKeys !== undefined &&
      (!Array.isArray(req.excludeSlotKeys) ||
        !req.excludeSlotKeys.every((v) => typeof v === "string"))
    ) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: "`excludeSlotKeys` must be an array of strings",
      };
    }
    if (req.nodeId !== undefined && !isSafeIdentifier(req.nodeId)) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: `Invalid nodeId '${String(req.nodeId)}'`,
      };
    }
    if (req.slotId !== undefined && !isSafeIdentifier(req.slotId)) {
      return {
        ok: false,
        code: "INVALID_REQUEST",
        message: `Invalid slotId '${String(req.slotId)}'`,
      };
    }
    if (req.leaseId !== undefined) {
      if (!isSafeIdentifier(req.leaseId)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `Invalid leaseId '${String(req.leaseId)}'`,
        };
      }
      if (this.leases.has(req.leaseId)) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `Lease ID '${req.leaseId}' already exists`,
        };
      }
    }

    const rawIdempotencyKey = req.idempotencyKey;
    const idempotencyKey = rawIdempotencyKey?.trim() || null;
    if (idempotencyKey !== null) {
      if (
        idempotencyKey.length > MAX_IDEMPOTENCY_KEY_LEN ||
        /[\x00-\x1f\x7f]/.test(idempotencyKey)
      ) {
        return {
          ok: false,
          code: "INVALID_REQUEST",
          message: `idempotencyKey must be <= ${MAX_IDEMPOTENCY_KEY_LEN} printable characters`,
        };
      }
    }

    const requestedBundle = req.bundleId?.trim() || null;
    const reaped = this.reapExpired(nowMs);

    if (idempotencyKey) {
      const existingLeaseId = this.idempotencyIndex.get(idempotencyKey);
      if (existingLeaseId) {
        const existingLease = this.leases.get(existingLeaseId);
        if (existingLease && existingLease.expiresAtMs > nowMs) {
          if (
            existingLease.owner !== owner ||
            existingLease.bundleId !== requestedBundle
          ) {
            return {
              ok: false,
              code: "IDEMPOTENCY_KEY_CONFLICT",
              message: `Idempotency key '${idempotencyKey}' is already bound to a different owner or bundleId`,
              details: { leaseId: existingLease.leaseId },
              reapedTransitions: reaped.reaped,
            };
          }
          if (existingLease.status === "provisioning") {
            return {
              ok: false,
              code: "LEASE_PROVISIONING",
              message: `Lease ${existingLease.leaseId} for idempotencyKey '${idempotencyKey}' is still provisioning`,
              details: { leaseId: existingLease.leaseId },
              reapedTransitions: reaped.reaped,
            };
          }
          const existingNode = this.nodes.get(existingLease.nodeId);
          const existingSlot = this.slots.get(
            slotKey(existingLease.nodeId, existingLease.slotId),
          );
          if (existingNode && existingSlot) {
            return {
              ok: true,
              lease: { ...existingLease },
              node: { ...existingNode },
              slot: {
                ...existingSlot,
                installedBundleIds: [...existingSlot.installedBundleIds],
              },
              wakeAction: existingLease.wakeAction,
              affinityHit: existingLease.affinityHit,
              estimatedWakeMs: existingLease.estimatedWakeMs,
              reapedCount: reaped.reaped.length,
              reapedTransitions: reaped.reaped,
              idempotentReplay: true,
              createdSlot: false,
              previousSlotState: existingSlot.state,
              addedBundleId: null,
            };
          }
        }
        // Stale index entry; prune.
        this.idempotencyIndex.delete(idempotencyKey);
      }
    }

    const ttlMs = this.clampTtl(req.ttlMs);
    const excludeNodes = new Set(req.excludeNodeIds ?? []);
    const excludeSlots = new Set(req.excludeSlotKeys ?? []);

    const eligibleNodes: FleetNode[] = [];
    let lowRamBlocks = 0;
    let circuitBlocks = 0;
    let coldBootBlocks = 0;
    let totalHealthyMatchingTier = 0;

    const sortedNodes = Array.from(this.nodes.values()).sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      if (a.hourlyCostUsd !== b.hourlyCostUsd) {
        return a.hourlyCostUsd - b.hourlyCostUsd;
      }
      return a.nodeId.localeCompare(b.nodeId);
    });

    for (const node of sortedNodes) {
      if (req.preferredTier && node.tier !== req.preferredTier) continue;
      if (req.nodeId && node.nodeId !== req.nodeId) continue;
      if (excludeNodes.has(node.nodeId)) continue;

      const health = this.evaluateNodeAdmission(node, nowMs);
      if (health.healthy) {
        totalHealthyMatchingTier += 1;
      }
      if (!health.admissionAllowed) {
        if (health.admissionBlockReason === "FREE_RAM_BELOW_THRESHOLD") {
          lowRamBlocks += 1;
        } else if (health.admissionBlockReason === "CIRCUIT_OPEN") {
          circuitBlocks += 1;
        }
        continue;
      }
      eligibleNodes.push(node);
    }

    if (eligibleNodes.length === 0) {
      if (lowRamBlocks > 0 && totalHealthyMatchingTier > 0) {
        return {
          ok: false,
          code: "ADMISSION_BLOCKED_LOW_RAM",
          message: `All ${lowRamBlocks} candidate node(s) failed minFreeRamPct admission control`,
          details: { lowRamBlocks },
          reapedTransitions: reaped.reaped,
        };
      }
      if (circuitBlocks > 0 && totalHealthyMatchingTier > 0) {
        return {
          ok: false,
          code: "CIRCUIT_BREAKER_OPEN",
          message: `All ${circuitBlocks} candidate node(s) are temporarily circuit-broken after dispatch failures`,
          details: { circuitBlocks },
          reapedTransitions: reaped.reaped,
        };
      }
      return {
        ok: false,
        code: "FLEET_CAPACITY_EXHAUSTED",
        message: "No healthy nodes with available admission capacity",
        details: {
          preferredTier: req.preferredTier ?? null,
          nodeId: req.nodeId ?? null,
        },
        reapedTransitions: reaped.reaped,
      };
    }

    // Group eligible nodes by priority tier (priority 1 bare-metal strictly before priority 2 burst).
    const priorities = Array.from(
      new Set(eligibleNodes.map((n) => n.priority)),
    ).sort((a, b) => a - b);

    interface Candidate {
      node: FleetNode;
      slot: FleetSlot | null;
      slotId: string;
      wakeAction: WakeAction;
      affinityHit: boolean;
      estimatedWakeMs: number;
      /**
       * Lower rank is better within a tier:
       * 0 = clean frozen + affinity
       * 1 = rotation-recommended frozen + affinity
       * 2 = clean frozen
       * 3 = rotation-recommended frozen
       * 4 = cold boot / container wake
       */
      warmRank: number;
      utilizationRatio: number;
    }

    let chosen: Candidate | null = null;

    for (const priority of priorities) {
      const tierNodes = eligibleNodes.filter((n) => n.priority === priority);
      const candidates: Candidate[] = [];

      for (const node of tierNodes) {
        const nodeSlots = this.getNodeSlotsInternal(node.nodeId);
        const activeCount = nodeSlots.filter((s) => s.state === "active").length;
        if (activeCount >= node.maxActiveSlots) {
          continue;
        }

        const utilizationRatio = activeCount / node.maxActiveSlots;

        // 1. Check frozen warm slots on this node first.
        const frozenSlots = nodeSlots.filter((s) => {
          if (s.state !== "frozen" || s.activeLeaseId !== null) return false;
          if (req.slotId && s.slotId !== req.slotId) return false;
          if (excludeSlots.has(slotKey(node.nodeId, s.slotId))) return false;
          return true;
        });

        for (const slot of frozenSlots) {
          const affinityHit =
            requestedBundle !== null &&
            slot.installedBundleIds.includes(requestedBundle);
          const rotPenalty = slot.rotationRecommended ? 1 : 0;
          candidates.push({
            node,
            slot,
            slotId: slot.slotId,
            wakeAction: "thaw",
            affinityHit,
            estimatedWakeMs: 140,
            warmRank: (affinityHit ? 0 : 2) + rotPenalty,
            utilizationRatio,
          });
        }

        if (req.requireWarm) {
          continue;
        }

        // 2. Check cold/sleeping slot or allocate a fresh slot ID up to maxActiveSlots.
        const coldBootsInFlight = nodeSlots.filter(
          (s) => s.coldBootPending,
        ).length;
        if (coldBootsInFlight >= node.maxConcurrentColdBoots) {
          coldBootBlocks += 1;
          continue;
        }

        const sleepingSlot = nodeSlots.find((s) => {
          if (s.state !== "sleeping" || s.activeLeaseId !== null) return false;
          if (req.slotId && s.slotId !== req.slotId) return false;
          if (excludeSlots.has(slotKey(node.nodeId, s.slotId))) return false;
          return true;
        });

        if (sleepingSlot) {
          const affinityHit =
            requestedBundle !== null &&
            sleepingSlot.installedBundleIds.includes(requestedBundle);
          candidates.push({
            node,
            slot: sleepingSlot,
            slotId: sleepingSlot.slotId,
            wakeAction:
              node.tier === "cf-container" ? "container_wake" : "cold_boot",
            affinityHit,
            estimatedWakeMs: node.tier === "cf-container" ? 2_500 : 46_700,
            warmRank: 4,
            utilizationRatio,
          });
        } else {
          // Synthesize a new slot ID if requested slot isn't active/frozen/rotating/excluded.
          const newSlotId =
            req.slotId ?? this.allocateNextSlotId(node.nodeId, excludeSlots);
          const candidateKey = slotKey(node.nodeId, newSlotId);
          const existingPinned = this.slots.get(candidateKey);
          if (!existingPinned && !excludeSlots.has(candidateKey)) {
            candidates.push({
              node,
              slot: null,
              slotId: newSlotId,
              wakeAction:
                node.tier === "cf-container" ? "container_wake" : "cold_boot",
              affinityHit: false,
              estimatedWakeMs: node.tier === "cf-container" ? 2_500 : 46_700,
              warmRank: 4,
              utilizationRatio,
            });
          }
        }
      }

      if (candidates.length > 0) {
        candidates.sort((a, b) => {
          // Prefer warm affinity hit -> generic warm frozen -> cold boot / container wake.
          if (a.warmRank !== b.warmRank) return a.warmRank - b.warmRank;
          // Prefer cheaper hourly slot cost within same tier.
          if (a.node.hourlyCostUsd !== b.node.hourlyCostUsd) {
            return a.node.hourlyCostUsd - b.node.hourlyCostUsd;
          }
          // Prefer higher free RAM headroom.
          if (a.node.freeRamPct !== b.node.freeRamPct) {
            return b.node.freeRamPct - a.node.freeRamPct;
          }
          // Prefer lower active utilization to spread load evenly.
          if (a.utilizationRatio !== b.utilizationRatio) {
            return a.utilizationRatio - b.utilizationRatio;
          }
          // Deterministic tie-breaker.
          const nodeCmp = a.node.nodeId.localeCompare(b.node.nodeId);
          if (nodeCmp !== 0) return nodeCmp;
          return a.slotId.localeCompare(b.slotId);
        });
        chosen = candidates[0] ?? null;
        break;
      }
    }

    if (!chosen) {
      if (coldBootBlocks > 0) {
        return {
          ok: false,
          code: "COLD_BOOT_SERIALIZED",
          message:
            "All eligible nodes with cold slots have reached their maxConcurrentColdBoots semaphore limit",
          details: { coldBootBlocks },
          reapedTransitions: reaped.reaped,
        };
      }
      if (lowRamBlocks > 0) {
        return {
          ok: false,
          code: "ADMISSION_BLOCKED_LOW_RAM",
          message:
            "Remaining nodes are either full or blocked by minFreeRamPct admission control",
          details: { lowRamBlocks },
          reapedTransitions: reaped.reaped,
        };
      }
      if (circuitBlocks > 0) {
        return {
          ok: false,
          code: "CIRCUIT_BREAKER_OPEN",
          message:
            "Remaining nodes are temporarily circuit-broken after dispatch failures",
          details: { circuitBlocks },
          reapedTransitions: reaped.reaped,
        };
      }
      return {
        ok: false,
        code: "FLEET_CAPACITY_EXHAUSTED",
        message: "All healthy fleet slots are currently leased",
        reapedTransitions: reaped.reaped,
      };
    }

    const nextFenceToken = this.allocateNextFenceToken(
      chosen.slot?.fenceToken ?? 0,
    );
    const leaseId = req.leaseId ?? `lease_${nowMs}_${this.leaseSeq}`;

    let slot = chosen.slot;
    const createdSlot = slot === null;
    const previousSlotState: SlotState = slot ? slot.state : "sleeping";

    const key = slotKey(chosen.node.nodeId, chosen.slotId);
    if (!slot) {
      slot = {
        nodeId: chosen.node.nodeId,
        slotId: chosen.slotId,
        state: "active",
        installedBundleIds: [],
        activeLeaseId: leaseId,
        fenceToken: 0,
        coldBootPending: false,
        coldBootStartedAtMs: null,
        lastUsedAtMs: nowMs,
        uptimeSec: 0,
        darlingRssMb: null,
        darlingPssMb: null,
        darlingSwapPssMb: null,
        rotationRecommended: false,
      };
      this.slots.set(key, slot);
    }

    slot.state = "active";
    slot.activeLeaseId = leaseId;
    slot.fenceToken = nextFenceToken;
    slot.lastUsedAtMs = nowMs;

    let addedBundleId: string | null = null;
    if (requestedBundle && !slot.installedBundleIds.includes(requestedBundle)) {
      slot.installedBundleIds.push(requestedBundle);
      addedBundleId = requestedBundle;
    }

    if (chosen.wakeAction === "cold_boot") {
      slot.coldBootPending = true;
      slot.coldBootStartedAtMs = nowMs;
    } else {
      slot.coldBootPending = false;
      slot.coldBootStartedAtMs = null;
    }
    this.markSlotDirty(key);

    const lease: FleetLease = {
      leaseId,
      nodeId: chosen.node.nodeId,
      slotId: slot.slotId,
      tier: chosen.node.tier,
      owner,
      bundleId: requestedBundle,
      idempotencyKey,
      status: req.provisioning ? "provisioning" : "active",
      fenceToken: nextFenceToken,
      provisioningDeadlineMs: req.provisioning
        ? Math.min(nowMs + ttlMs, nowMs + this.config.provisioningTimeoutMs)
        : null,
      acquiredAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
      renewCount: 0,
      wakeAction: chosen.wakeAction,
      affinityHit: chosen.affinityHit,
      estimatedWakeMs: chosen.estimatedWakeMs,
    };

    this.leases.set(leaseId, lease);
    if (idempotencyKey) {
      this.idempotencyIndex.set(idempotencyKey, leaseId);
    }
    this.markLeaseDirty(leaseId);

    return {
      ok: true,
      lease: { ...lease },
      node: { ...chosen.node },
      slot: {
        ...slot,
        installedBundleIds: [...slot.installedBundleIds],
      },
      wakeAction: chosen.wakeAction,
      affinityHit: chosen.affinityHit,
      estimatedWakeMs: chosen.estimatedWakeMs,
      reapedCount: reaped.reaped.length,
      reapedTransitions: reaped.reaped,
      idempotentReplay: false,
      createdSlot,
      previousSlotState,
      addedBundleId,
    };
  }

  /**
   * Roll back an acquired lease whose backing node/container dispatch failed.
   * Leaves zero zombie leases, reverts speculative slot mutations, and optionally
   * advances the failing node's circuit breaker.
   */
  rollbackFailedAcquire(
    leaseId: string,
    options: RollbackAcquireOptions = {},
    nowMs: number = Date.now(),
  ): RollbackAcquireResult | SchedulerErrorResult {
    const lease = this.leases.get(leaseId);
    if (!lease) {
      return {
        ok: false,
        code: "LEASE_NOT_FOUND",
        message: `Lease ${leaseId} not found for rollback`,
      };
    }

    this.leases.delete(leaseId);
    if (lease.idempotencyKey) {
      if (this.idempotencyIndex.get(lease.idempotencyKey) === leaseId) {
        this.idempotencyIndex.delete(lease.idempotencyKey);
      }
    }
    this.markLeaseDeleted(leaseId);

    const key = slotKey(lease.nodeId, lease.slotId);
    const slot = this.slots.get(key);
    if (slot && slot.activeLeaseId === leaseId) {
      if (options.deleteCreatedSlot) {
        this.slots.delete(key);
        this.markSlotDeleted(key);
      } else {
        slot.activeLeaseId = null;
        slot.coldBootPending = false;
        slot.coldBootStartedAtMs = null;
        slot.state =
          options.restoreSlotState ??
          (lease.tier === "cf-container" ? "sleeping" : "frozen");
        if (options.revertBundleId) {
          slot.installedBundleIds = slot.installedBundleIds.filter(
            (b) => b !== options.revertBundleId,
          );
        }
        this.markSlotDirty(key);
      }
    }

    let nodeCircuitOpened = false;
    let consecutiveFailures = 0;
    if (options.recordNodeFailure !== false) {
      const failInfo = this.recordNodeDispatchFailure(lease.nodeId, nowMs);
      nodeCircuitOpened = failInfo.circuitOpened;
      consecutiveFailures = failInfo.consecutiveFailures;
    }

    return {
      ok: true,
      leaseId,
      nodeId: lease.nodeId,
      slotId: lease.slotId,
      nodeCircuitOpened,
      consecutiveFailures,
    };
  }

  /**
   * Extend an active lease's TTL. Returns any expired transitions reaped at `nowMs`
   * so the coordinator NEVER drops expired burst/bare-metal park dispatches.
   */
  renew(
    leaseId: string,
    ttlMs?: number,
    nowMs: number = Date.now(),
  ): RenewLeaseResult | SchedulerErrorResult {
    const existing = this.leases.get(leaseId);
    const reaped = this.reapExpired(nowMs);
    const lease = this.leases.get(leaseId);

    if (!lease) {
      if (existing && existing.expiresAtMs <= nowMs) {
        return {
          ok: false,
          code: "LEASE_EXPIRED",
          message: `Lease ${leaseId} already expired`,
          reapedTransitions: reaped.reaped,
        };
      }
      return {
        ok: false,
        code: "LEASE_NOT_FOUND",
        message: `Lease ${leaseId} not found`,
        reapedTransitions: reaped.reaped,
      };
    }

    if (lease.status === "provisioning") {
      return {
        ok: false,
        code: "LEASE_PROVISIONING",
        message: `Lease ${leaseId} is still provisioning and cannot be renewed yet`,
        reapedTransitions: reaped.reaped,
      };
    }

    const clamped = this.clampTtl(ttlMs);
    lease.expiresAtMs = nowMs + clamped;
    lease.renewCount += 1;
    this.markLeaseDirty(leaseId);

    const key = slotKey(lease.nodeId, lease.slotId);
    const slot = this.slots.get(key);
    if (slot) {
      slot.lastUsedAtMs = nowMs;
      this.markSlotDirty(key);
    }

    return {
      ok: true,
      lease: { ...lease },
      reapedTransitions: reaped.reaped,
    };
  }

  /**
   * Atomically release an active lease and transition its slot:
   * - `bare-metal`: `active -> frozen` (140ms thaw, 0% CPU) up to `maxWarmSlots`.
   * - `cf-container`: `active -> sleeping` ($0/hr idle).
   */
  release(
    leaseId: string,
    nowMs: number = Date.now(),
  ): ReleaseLeaseResult | SchedulerErrorResult {
    const lease = this.leases.get(leaseId);
    if (!lease) {
      return {
        ok: false,
        code: "LEASE_NOT_FOUND",
        message: `Lease ${leaseId} not found`,
      };
    }
    const transition = this.releaseLeaseInternal(lease, "released", nowMs);
    return {
      ok: true,
      transition,
    };
  }

  /**
   * Recover any `status === "provisioning"` leases orphaned by a DO eviction/crash
   * during cold hydration (no in-flight isolate remains to activate or roll them back).
   * Skips any lease IDs in `excludeLeaseIds` that belong to live in-flight coroutines
   * inside the current isolate (e.g. rehydration after a transient SQLite rollback).
   */
  recoverOrphanedProvisioningLeases(
    nowMs: number = Date.now(),
    excludeLeaseIds?: ReadonlySet<string>,
  ): ReleaseTransition[] {
    const orphans: FleetLease[] = [];
    for (const lease of this.leases.values()) {
      if (
        lease.status === "provisioning" &&
        !excludeLeaseIds?.has(lease.leaseId)
      ) {
        orphans.push(lease);
      }
    }
    const transitions: ReleaseTransition[] = [];
    for (const lease of orphans) {
      transitions.push(this.releaseLeaseInternal(lease, "rollback", nowMs));
    }
    return transitions;
  }

  /**
   * Reap all expired leases (including overdue `provisioning` leases) and stale cold-boot permits
   * (driven by Durable Object `alarm()`).
   */
  reapExpired(nowMs: number = Date.now()): ReapResult {
    const reaped: ReleaseTransition[] = [];
    const expiredLeases: FleetLease[] = [];

    for (const lease of this.leases.values()) {
      const provisioningDeadline =
        lease.status === "provisioning"
          ? (lease.provisioningDeadlineMs ??
            lease.acquiredAtMs + this.config.provisioningTimeoutMs)
          : null;
      if (
        lease.expiresAtMs <= nowMs ||
        (provisioningDeadline !== null && provisioningDeadline <= nowMs)
      ) {
        expiredLeases.push(lease);
      }
    }

    for (const lease of expiredLeases) {
      reaped.push(this.releaseLeaseInternal(lease, "expired", nowMs));
    }

    const expiredColdBootPermits: Array<{ nodeId: string; slotId: string }> = [];
    for (const [key, slot] of this.slots.entries()) {
      if (
        slot.coldBootPending &&
        slot.coldBootStartedAtMs !== null &&
        slot.coldBootStartedAtMs + this.config.coldBootTimeoutMs <= nowMs
      ) {
        slot.coldBootPending = false;
        slot.coldBootStartedAtMs = null;
        this.markSlotDirty(key);
        expiredColdBootPermits.push({
          nodeId: slot.nodeId,
          slotId: slot.slotId,
        });
      }
    }

    return {
      reaped,
      expiredColdBootPermits,
      nextAlarmMs: this.nextAlarmMs(),
    };
  }

  /**
   * Earliest expiration timestamp among active leases, provisioning deadlines,
   * AND pending cold-boot permits (used to schedule DO `ctx.storage.setAlarm`).
   */
  nextAlarmMs(): number | null {
    let earliest: number | null = null;
    for (const lease of this.leases.values()) {
      const effectiveExpiry =
        lease.status === "provisioning" && lease.provisioningDeadlineMs !== null
          ? Math.min(lease.expiresAtMs, lease.provisioningDeadlineMs)
          : lease.expiresAtMs;
      if (earliest === null || effectiveExpiry < earliest) {
        earliest = effectiveExpiry;
      }
    }
    for (const slot of this.slots.values()) {
      if (slot.coldBootPending && slot.coldBootStartedAtMs !== null) {
        const permitExpiry =
          slot.coldBootStartedAtMs + this.config.coldBootTimeoutMs;
        if (earliest === null || permitExpiry < earliest) {
          earliest = permitExpiry;
        }
      }
    }
    return earliest;
  }

  /**
   * Real-time fleet telemetry and live cost estimator.
   */
  getStatus(nowMs: number = Date.now()): FleetStatusSnapshot {
    const bareMetal: TierSummary = {
      nodes: 0,
      healthyNodes: 0,
      admittingNodes: 0,
      capacitySlots: 0,
      activeSlots: 0,
      frozenSlots: 0,
      rotatingSlots: 0,
      sleepingSlots: 0,
      utilizationPct: 0,
      hourlyUsd: 0,
    };
    const burstContainer: TierSummary = {
      nodes: 0,
      healthyNodes: 0,
      admittingNodes: 0,
      capacitySlots: 0,
      activeSlots: 0,
      frozenSlots: 0,
      rotatingSlots: 0,
      sleepingSlots: 0,
      utilizationPct: 0,
      hourlyUsd: 0,
    };

    const nodeSummaries: NodeStatusSummary[] = [];
    let totalColdBootsInFlight = 0;

    const sortedNodes = Array.from(this.nodes.values()).sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      return a.nodeId.localeCompare(b.nodeId);
    });

    for (const node of sortedNodes) {
      const health = this.evaluateNodeAdmission(node, nowMs);
      const nodeSlots = this.getNodeSlotsInternal(node.nodeId);
      const activeSlots = nodeSlots.filter((s) => s.state === "active").length;
      const frozenSlots = nodeSlots.filter((s) => s.state === "frozen").length;
      const rotatingSlots = nodeSlots.filter(
        (s) => s.state === "rotating",
      ).length;
      const explicitSleeping = nodeSlots.filter(
        (s) => s.state === "sleeping",
      ).length;
      const sleepingSlots = Math.max(
        explicitSleeping,
        Math.max(0, node.maxActiveSlots - activeSlots - frozenSlots - rotatingSlots),
      );
      const coldBootsInFlight = nodeSlots.filter(
        (s) => s.coldBootPending,
      ).length;
      totalColdBootsInFlight += coldBootsInFlight;

      const activeHourlyUsd = roundUsd(
        activeSlots * node.hourlyCostUsd +
          (frozenSlots + rotatingSlots + sleepingSlots) * node.idleHourlyCostUsd,
      );

      const warmBundles = new Set<string>();
      const rotationRecommendedSlots: string[] = [];
      for (const s of nodeSlots) {
        if (s.state === "frozen" || s.state === "active") {
          for (const b of s.installedBundleIds) warmBundles.add(b);
        }
        if (s.rotationRecommended) {
          rotationRecommendedSlots.push(s.slotId);
        }
      }
      rotationRecommendedSlots.sort();

      const bucket = node.tier === "bare-metal" ? bareMetal : burstContainer;
      bucket.nodes += 1;
      if (health.healthy) {
        bucket.healthyNodes += 1;
        bucket.capacitySlots += node.maxActiveSlots;
      }
      if (health.admissionAllowed) {
        bucket.admittingNodes += 1;
      }
      bucket.activeSlots += activeSlots;
      bucket.frozenSlots += frozenSlots;
      bucket.rotatingSlots += rotatingSlots;
      bucket.sleepingSlots += sleepingSlots;
      bucket.hourlyUsd = roundUsd(bucket.hourlyUsd + activeHourlyUsd);

      const circuitOpen =
        node.circuitOpenUntilMs !== null && nowMs < node.circuitOpenUntilMs
          ? node.circuitOpenUntilMs
          : null;

      nodeSummaries.push({
        nodeId: node.nodeId,
        tier: node.tier,
        region: node.region,
        endpointUrl: node.endpointUrl,
        priority: node.priority,
        healthy: health.healthy,
        admissionAllowed: health.admissionAllowed,
        admissionBlockReason: health.admissionBlockReason,
        cordoned: node.cordoned,
        consecutiveFailures: node.consecutiveFailures,
        circuitOpenUntilMs: circuitOpen,
        freeRamPct: roundPct(node.freeRamPct),
        minFreeRamPct: roundPct(node.minFreeRamPct),
        totalRamMb: node.totalRamMb,
        availableRamMb: node.availableRamMb,
        maxActiveSlots: node.maxActiveSlots,
        maxWarmSlots: node.maxWarmSlots,
        activeSlots,
        frozenSlots,
        rotatingSlots,
        sleepingSlots,
        coldBootsInFlight,
        maxConcurrentColdBoots: node.maxConcurrentColdBoots,
        hourlyCostUsd: node.hourlyCostUsd,
        activeHourlyUsd,
        rawBinaryBypassed: node.rawBinaryBypassed,
        instanceType: node.instanceType,
        warmBundleIds: Array.from(warmBundles).sort(),
        rotationRecommendedSlots,
        lastHeartbeatAgeMs: Math.max(0, nowMs - node.lastHeartbeatAtMs),
      });
    }

    bareMetal.utilizationPct =
      bareMetal.capacitySlots > 0
        ? roundPct((bareMetal.activeSlots / bareMetal.capacitySlots) * 100)
        : 0;
    burstContainer.utilizationPct =
      burstContainer.capacitySlots > 0
        ? roundPct(
            (burstContainer.activeSlots / burstContainer.capacitySlots) * 100,
          )
        : 0;

    const totalCapacitySlots =
      bareMetal.capacitySlots + burstContainer.capacitySlots;
    const totalActiveSlots = bareMetal.activeSlots + burstContainer.activeSlots;
    const totalFrozenSlots = bareMetal.frozenSlots + burstContainer.frozenSlots;
    const totalRotatingSlots =
      bareMetal.rotatingSlots + burstContainer.rotatingSlots;
    const totalSleepingSlots =
      bareMetal.sleepingSlots + burstContainer.sleepingSlots;
    const estimatedHourlyUsd = roundUsd(
      bareMetal.hourlyUsd + burstContainer.hourlyUsd,
    );
    const blendedCostPerActiveSlotHrUsd =
      totalActiveSlots > 0
        ? roundUsd(estimatedHourlyUsd / totalActiveSlots)
        : 0;

    return {
      timestampMs: nowMs,
      totals: {
        totalNodes: bareMetal.nodes + burstContainer.nodes,
        healthyNodes: bareMetal.healthyNodes + burstContainer.healthyNodes,
        totalCapacitySlots,
        activeSlots: totalActiveSlots,
        frozenSlots: totalFrozenSlots,
        rotatingSlots: totalRotatingSlots,
        sleepingSlots: totalSleepingSlots,
        activeLeases: this.leases.size,
        coldBootsInFlight: totalColdBootsInFlight,
        utilizationPct:
          totalCapacitySlots > 0
            ? roundPct((totalActiveSlots / totalCapacitySlots) * 100)
            : 0,
        estimatedHourlyUsd,
        blendedCostPerActiveSlotHrUsd,
        projectedMonthlyAtCurrentUsd: roundUsd(estimatedHourlyUsd * 730),
      },
      bareMetal,
      burstContainer,
      nextAlarmMs: this.nextAlarmMs(),
      nodes: nodeSummaries,
    };
  }

  private clampTtl(ttlMs?: number): number {
    if (ttlMs === undefined || !Number.isFinite(ttlMs)) {
      return this.config.defaultLeaseTtlMs;
    }
    return Math.max(
      this.config.minLeaseTtlMs,
      Math.min(this.config.maxLeaseTtlMs, Math.floor(ttlMs)),
    );
  }

  private evaluateNodeAdmission(
    node: FleetNode,
    nowMs: number,
  ): {
    healthy: boolean;
    admissionAllowed: boolean;
    admissionBlockReason: string | null;
  } {
    const stale = nowMs - node.lastHeartbeatAtMs > this.config.heartbeatStaleMs;
    if (stale) {
      return {
        healthy: false,
        admissionAllowed: false,
        admissionBlockReason: "HEARTBEAT_STALE",
      };
    }
    if (node.cordoned) {
      return {
        healthy: true,
        admissionAllowed: false,
        admissionBlockReason: "NODE_CORDONED",
      };
    }
    if (node.circuitOpenUntilMs !== null && nowMs < node.circuitOpenUntilMs) {
      return {
        healthy: true,
        admissionAllowed: false,
        admissionBlockReason: "CIRCUIT_OPEN",
      };
    }
    if (node.freeRamPct < node.minFreeRamPct) {
      return {
        healthy: true,
        admissionAllowed: false,
        admissionBlockReason: "FREE_RAM_BELOW_THRESHOLD",
      };
    }
    return {
      healthy: true,
      admissionAllowed: true,
      admissionBlockReason: null,
    };
  }

  private getNodeSlotsInternal(nodeId: string): FleetSlot[] {
    const out: FleetSlot[] = [];
    for (const slot of this.slots.values()) {
      if (slot.nodeId === nodeId) out.push(slot);
    }
    return out;
  }

  private allocateNextSlotId(
    nodeId: string,
    excludeSlots: Set<string>,
  ): string {
    const existing = new Set(
      this.getNodeSlotsInternal(nodeId).map((s) => s.slotId),
    );
    let idx = 1;
    while (true) {
      const candidate = `slot-${String(idx).padStart(3, "0")}`;
      if (
        !existing.has(candidate) &&
        !excludeSlots.has(slotKey(nodeId, candidate))
      ) {
        return candidate;
      }
      idx += 1;
    }
  }

  private releaseLeaseInternal(
    lease: FleetLease,
    reason: "released" | "expired" | "rollback",
    nowMs: number,
  ): ReleaseTransition {
    this.leases.delete(lease.leaseId);
    if (lease.idempotencyKey) {
      if (this.idempotencyIndex.get(lease.idempotencyKey) === lease.leaseId) {
        this.idempotencyIndex.delete(lease.idempotencyKey);
      }
    }
    this.markLeaseDeleted(lease.leaseId);

    const node = this.nodes.get(lease.nodeId);
    const key = slotKey(lease.nodeId, lease.slotId);
    const slot = this.slots.get(key);

    let parkAction: ParkAction =
      lease.tier === "cf-container" ? "sleep" : "freeze";
    let newSlotState: SlotState =
      lease.tier === "cf-container" ? "sleeping" : "frozen";
    const evictedSlotIds: string[] = [];
    const evictedSlotFences: Record<string, number> = {};

    if (slot) {
      slot.activeLeaseId = null;
      slot.coldBootPending = false;
      slot.coldBootStartedAtMs = null;
      slot.lastUsedAtMs = nowMs;

      if (lease.tier === "cf-container") {
        // Cloudflare Containers scale immediately back to $0 sleep when idle.
        slot.state = "sleeping";
        parkAction = "sleep";
        newSlotState = "sleeping";
      } else {
        const maxWarm = node?.maxWarmSlots ?? 0;
        // If a bare-metal `cold_boot` provisioning lease is recovered, reaped, or released
        // before boot completes, never mark the unbooted slot `"frozen"` — stop it to `"sleeping"`.
        const isUnbootedColdBoot =
          lease.status === "provisioning" && lease.wakeAction === "cold_boot";
        if (maxWarm <= 0 || isUnbootedColdBoot) {
          slot.state = "sleeping";
          parkAction = "stop";
          newSlotState = "sleeping";
        } else {
          // Bare-metal x86sim transitions to cgroup frozen (0% CPU, ~140ms thaw).
          slot.state = "frozen";
          parkAction = "freeze";
          newSlotState = "frozen";

          // Enforce maxWarmSlots idle-frozen retention budget by evicting ALL excess LRU frozen slots.
          const nodeSlots = this.getNodeSlotsInternal(lease.nodeId);
          const frozenSlots = nodeSlots.filter(
            (s) => s.state === "frozen" && s.activeLeaseId === null,
          );
          const excess = frozenSlots.length - maxWarm;
          if (excess > 0) {
            const evictCandidates = frozenSlots
              .filter((s) => s.slotId !== slot.slotId)
              .sort((a, b) => {
                if (a.lastUsedAtMs !== b.lastUsedAtMs) {
                  return a.lastUsedAtMs - b.lastUsedAtMs;
                }
                return a.slotId.localeCompare(b.slotId);
              });
            for (const victim of evictCandidates.slice(0, excess)) {
              // Allocate a fresh monotonic fenceToken strictly above `victim.fenceToken`
              // so `POST /slots/:victim/stop` clears the `+1` tombstone left by `victim`'s
              // earlier `freeze`, while any subsequent acquire allocates above this stop's tombstone.
              const evictFence = this.allocateNextFenceToken(
                victim.fenceToken ?? 0,
              );
              victim.state = "sleeping";
              victim.fenceToken = evictFence;
              evictedSlotIds.push(victim.slotId);
              evictedSlotFences[victim.slotId] = evictFence;
              this.markSlotDirty(slotKey(lease.nodeId, victim.slotId));
            }
          }
        }
      }
      this.markSlotDirty(key);
    }

    return {
      leaseId: lease.leaseId,
      nodeId: lease.nodeId,
      slotId: lease.slotId,
      tier: lease.tier,
      endpointUrl: node?.endpointUrl ?? "",
      parkAction,
      newSlotState,
      reason,
      fenceToken: lease.fenceToken ?? slot?.fenceToken ?? 0,
      evictedSlotId: evictedSlotIds[0] ?? null,
      evictedSlotIds,
      evictedSlotFences,
    };
  }
}

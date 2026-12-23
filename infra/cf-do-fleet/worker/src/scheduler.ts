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

interface AcquireCandidate {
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

function isBetterAcquireCandidate(
  candNode: FleetNode,
  candSlotId: string,
  candWarmRank: number,
  candUtil: number,
  best: AcquireCandidate | null,
): boolean {
  if (best === null) return true;
  if (candWarmRank !== best.warmRank) return candWarmRank < best.warmRank;
  if (candNode.hourlyCostUsd !== best.node.hourlyCostUsd) {
    return candNode.hourlyCostUsd < best.node.hourlyCostUsd;
  }
  if (candNode.freeRamPct !== best.node.freeRamPct) {
    return candNode.freeRamPct > best.node.freeRamPct;
  }
  if (candUtil !== best.utilizationRatio) {
    return candUtil < best.utilizationRatio;
  }
  const nodeCmp = compareId(candNode.nodeId, best.node.nodeId);
  if (nodeCmp !== 0) return nodeCmp < 0;
  return compareId(candSlotId, best.slotId) < 0;
}

function canNodeBeatBestAtRank(
  node: FleetNode,
  util: number,
  minPossibleRank: number,
  best: AcquireCandidate | null,
): boolean {
  if (best === null) return true;
  if (minPossibleRank !== best.warmRank) return minPossibleRank < best.warmRank;
  if (node.hourlyCostUsd !== best.node.hourlyCostUsd) {
    return node.hourlyCostUsd < best.node.hourlyCostUsd;
  }
  if (node.freeRamPct !== best.node.freeRamPct) {
    return node.freeRamPct > best.node.freeRamPct;
  }
  if (util !== best.utilizationRatio) {
    return util < best.utilizationRatio;
  }
  return compareId(node.nodeId, best.node.nodeId) <= 0;
}

function compareId(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

interface NodeSlotIndex {
  slots: Map<string, FleetSlot>;
  activeCount: number;
  frozenCount: number;
  rotatingCount: number;
  sleepingCount: number;
  coldBootCount: number;
  cleanFrozen: Set<FleetSlot>;
  dirtyFrozen: Set<FleetSlot>;
  sleeping: Set<FleetSlot>;
  frozenByBundle: Map<string, Set<FleetSlot>>;
  warmBundleRefCounts: Map<string, number>;
  rotationRecommendedSlots: Set<string>;
  minCleanFrozen: FleetSlot | null;
  minCleanFrozenValid: boolean;
  minDirtyFrozen: FleetSlot | null;
  minDirtyFrozenValid: boolean;
  nextSynthIdx: number;
}

interface LeaseExpiryHeapEntry {
  leaseId: string;
  deadlineMs: number;
}

function createNodeSlotIndex(): NodeSlotIndex {
  return {
    slots: new Map(),
    activeCount: 0,
    frozenCount: 0,
    rotatingCount: 0,
    sleepingCount: 0,
    coldBootCount: 0,
    cleanFrozen: new Set(),
    dirtyFrozen: new Set(),
    sleeping: new Set(),
    frozenByBundle: new Map(),
    warmBundleRefCounts: new Map(),
    rotationRecommendedSlots: new Set(),
    minCleanFrozen: null,
    minCleanFrozenValid: true,
    minDirtyFrozen: null,
    minDirtyFrozenValid: true,
    nextSynthIdx: 1,
  };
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

  // O(1) secondary indexes maintained symmetrically on every node/slot/lease mutation.
  private nodeSlotIndexes: Map<string, NodeSlotIndex> = new Map();
  private globalColdBootSlots: Set<FleetSlot> = new Set();
  private provisioningLeases: Set<string> = new Set();
  private expiryHeap: LeaseExpiryHeapEntry[] = [];
  private leaseHeapPos: Map<string, number> = new Map();
  private sortedNodesForAcquireCache: FleetNode[] | null = null;
  private sortedNodesForStatusCache: FleetNode[] | null = null;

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

  private getOrCreateNodeSlotIndex(nodeId: string): NodeSlotIndex {
    let idx = this.nodeSlotIndexes.get(nodeId);
    if (!idx) {
      idx = createNodeSlotIndex();
      this.nodeSlotIndexes.set(nodeId, idx);
    }
    return idx;
  }

  private addSlotToIndex(slot: FleetSlot): void {
    const idx = this.getOrCreateNodeSlotIndex(slot.nodeId);
    idx.slots.set(slot.slotId, slot);

    if (slot.state === "active") {
      idx.activeCount += 1;
    } else if (slot.state === "frozen") {
      idx.frozenCount += 1;
    } else if (slot.state === "rotating") {
      idx.rotatingCount += 1;
    } else if (slot.state === "sleeping") {
      idx.sleepingCount += 1;
    }

    if (slot.coldBootPending) {
      idx.coldBootCount += 1;
      this.globalColdBootSlots.add(slot);
    }

    if (slot.rotationRecommended) {
      idx.rotationRecommendedSlots.add(slot.slotId);
    }

    if (slot.state === "frozen" || slot.state === "active") {
      const bundles = slot.installedBundleIds;
      for (let i = 0; i < bundles.length; i += 1) {
        const bid = bundles[i];
        idx.warmBundleRefCounts.set(bid, (idx.warmBundleRefCounts.get(bid) ?? 0) + 1);
      }
    }

    if (slot.activeLeaseId === null) {
      if (slot.state === "frozen") {
        if (slot.rotationRecommended) {
          idx.dirtyFrozen.add(slot);
          if (
            idx.minDirtyFrozenValid &&
            (idx.minDirtyFrozen === null ||
              slot.slotId < idx.minDirtyFrozen.slotId)
          ) {
            idx.minDirtyFrozen = slot;
          }
        } else {
          idx.cleanFrozen.add(slot);
          if (
            idx.minCleanFrozenValid &&
            (idx.minCleanFrozen === null ||
              slot.slotId < idx.minCleanFrozen.slotId)
          ) {
            idx.minCleanFrozen = slot;
          }
        }
        const bundles = slot.installedBundleIds;
        for (let i = 0; i < bundles.length; i += 1) {
          const bid = bundles[i];
          let set = idx.frozenByBundle.get(bid);
          if (!set) {
            set = new Set();
            idx.frozenByBundle.set(bid, set);
          }
          set.add(slot);
        }
      } else if (slot.state === "sleeping") {
        idx.sleeping.add(slot);
      }
    }
  }

  private removeSlotFromIndex(slot: FleetSlot, deleting = false): void {
    const idx = this.nodeSlotIndexes.get(slot.nodeId);
    if (!idx) return;

    if (deleting) {
      idx.slots.delete(slot.slotId);
      idx.nextSynthIdx = 1;
    }

    if (slot.state === "active") {
      idx.activeCount -= 1;
    } else if (slot.state === "frozen") {
      idx.frozenCount -= 1;
    } else if (slot.state === "rotating") {
      idx.rotatingCount -= 1;
    } else if (slot.state === "sleeping") {
      idx.sleepingCount -= 1;
    }

    if (slot.coldBootPending) {
      idx.coldBootCount -= 1;
      this.globalColdBootSlots.delete(slot);
    }

    if (slot.rotationRecommended) {
      idx.rotationRecommendedSlots.delete(slot.slotId);
    }

    if (slot.state === "frozen" || slot.state === "active") {
      const bundles = slot.installedBundleIds;
      for (let i = 0; i < bundles.length; i += 1) {
        const bid = bundles[i];
        const next = (idx.warmBundleRefCounts.get(bid) ?? 0) - 1;
        if (next <= 0) {
          idx.warmBundleRefCounts.delete(bid);
        } else {
          idx.warmBundleRefCounts.set(bid, next);
        }
      }
    }

    if (slot.activeLeaseId === null) {
      if (slot.state === "frozen") {
        if (slot.rotationRecommended) {
          idx.dirtyFrozen.delete(slot);
          if (idx.minDirtyFrozen === slot) {
            idx.minDirtyFrozen = null;
            idx.minDirtyFrozenValid = false;
          }
        } else {
          idx.cleanFrozen.delete(slot);
          if (idx.minCleanFrozen === slot) {
            idx.minCleanFrozen = null;
            idx.minCleanFrozenValid = false;
          }
        }
        const bundles = slot.installedBundleIds;
        for (let i = 0; i < bundles.length; i += 1) {
          const bid = bundles[i];
          const set = idx.frozenByBundle.get(bid);
          if (set) {
            set.delete(slot);
            if (set.size === 0) {
              idx.frozenByBundle.delete(bid);
            }
          }
        }
      } else if (slot.state === "sleeping") {
        idx.sleeping.delete(slot);
      }
    }
  }

  private getMinFrozenSlot(idx: NodeSlotIndex, clean: boolean): FleetSlot | null {
    if (clean) {
      if (idx.cleanFrozen.size === 0) {
        idx.minCleanFrozen = null;
        idx.minCleanFrozenValid = true;
        return null;
      }
      if (idx.minCleanFrozenValid) {
        return idx.minCleanFrozen;
      }
      let best: FleetSlot | null = null;
      for (const s of idx.cleanFrozen) {
        if (best === null || s.slotId < best.slotId) {
          best = s;
        }
      }
      idx.minCleanFrozen = best;
      idx.minCleanFrozenValid = true;
      return best;
    }

    if (idx.dirtyFrozen.size === 0) {
      idx.minDirtyFrozen = null;
      idx.minDirtyFrozenValid = true;
      return null;
    }
    if (idx.minDirtyFrozenValid) {
      return idx.minDirtyFrozen;
    }
    let best: FleetSlot | null = null;
    for (const s of idx.dirtyFrozen) {
      if (best === null || s.slotId < best.slotId) {
        best = s;
      }
    }
    idx.minDirtyFrozen = best;
    idx.minDirtyFrozenValid = true;
    return best;
  }

  private effectiveLeaseDeadlineMs(lease: FleetLease): number {
    if (lease.status === "provisioning") {
      const deadline =
        lease.provisioningDeadlineMs ??
        lease.acquiredAtMs + this.config.provisioningTimeoutMs;
      return deadline < lease.expiresAtMs ? deadline : lease.expiresAtMs;
    }
    return lease.expiresAtMs;
  }

  private heapSiftUp(i: number): void {
    const heap = this.expiryHeap;
    const pos = this.leaseHeapPos;
    const entry = heap[i];
    const d = entry.deadlineMs;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      const pEntry = heap[parent];
      if (pEntry.deadlineMs <= d) break;
      heap[i] = pEntry;
      pos.set(pEntry.leaseId, i);
      i = parent;
    }
    heap[i] = entry;
    pos.set(entry.leaseId, i);
  }

  private heapSiftDown(i: number): void {
    const heap = this.expiryHeap;
    const pos = this.leaseHeapPos;
    const len = heap.length;
    const half = len >> 1;
    const entry = heap[i];
    const d = entry.deadlineMs;
    while (i < half) {
      let child = (i << 1) + 1;
      const right = child + 1;
      if (right < len && heap[right].deadlineMs < heap[child].deadlineMs) {
        child = right;
      }
      const cEntry = heap[child];
      if (d <= cEntry.deadlineMs) break;
      heap[i] = cEntry;
      pos.set(cEntry.leaseId, i);
      i = child;
    }
    heap[i] = entry;
    pos.set(entry.leaseId, i);
  }

  private heapPop(): LeaseExpiryHeapEntry | undefined {
    const heap = this.expiryHeap;
    const len = heap.length;
    if (len === 0) return undefined;
    const top = heap[0];
    this.leaseHeapPos.delete(top.leaseId);
    const last = heap.pop()!;
    if (len > 1) {
      heap[0] = last;
      this.leaseHeapPos.set(last.leaseId, 0);
      this.heapSiftDown(0);
    }
    return top;
  }

  private indexLeaseExpiry(lease: FleetLease): void {
    const deadlineMs = this.effectiveLeaseDeadlineMs(lease);
    const existingIdx = this.leaseHeapPos.get(lease.leaseId);
    if (existingIdx !== undefined) {
      const entry = this.expiryHeap[existingIdx];
      const prev = entry.deadlineMs;
      if (deadlineMs !== prev) {
        entry.deadlineMs = deadlineMs;
        if (deadlineMs < prev) {
          this.heapSiftUp(existingIdx);
        } else {
          this.heapSiftDown(existingIdx);
        }
      }
    } else {
      const idx = this.expiryHeap.length;
      this.expiryHeap.push({ leaseId: lease.leaseId, deadlineMs });
      this.leaseHeapPos.set(lease.leaseId, idx);
      this.heapSiftUp(idx);
    }
    if (lease.status === "provisioning") {
      this.provisioningLeases.add(lease.leaseId);
    } else {
      this.provisioningLeases.delete(lease.leaseId);
    }
  }

  private unindexLeaseExpiry(leaseId: string): void {
    const idx = this.leaseHeapPos.get(leaseId);
    if (idx !== undefined) {
      this.leaseHeapPos.delete(leaseId);
      const heap = this.expiryHeap;
      const last = heap.pop()!;
      if (idx < heap.length) {
        const prev = last.deadlineMs;
        heap[idx] = last;
        this.leaseHeapPos.set(last.leaseId, idx);
        const parent = (idx - 1) >> 1;
        if (idx > 0 && prev < heap[parent].deadlineMs) {
          this.heapSiftUp(idx);
        } else {
          this.heapSiftDown(idx);
        }
      }
    }
    this.provisioningLeases.delete(leaseId);
  }

  private peekValidMinLeaseEntry(): LeaseExpiryHeapEntry | null {
    return this.expiryHeap.length > 0 ? this.expiryHeap[0] : null;
  }

  private getSortedNodesForAcquire(): FleetNode[] {
    if (!this.sortedNodesForAcquireCache) {
      this.sortedNodesForAcquireCache = Array.from(this.nodes.values()).sort(
        (a, b) => {
          if (a.priority !== b.priority) return a.priority - b.priority;
          if (a.hourlyCostUsd !== b.hourlyCostUsd) {
            return a.hourlyCostUsd - b.hourlyCostUsd;
          }
          return compareId(a.nodeId, b.nodeId);
        },
      );
    }
    return this.sortedNodesForAcquireCache;
  }

  private getSortedNodesForStatus(): FleetNode[] {
    if (!this.sortedNodesForStatusCache) {
      this.sortedNodesForStatusCache = Array.from(this.nodes.values()).sort(
        (a, b) => {
          if (a.priority !== b.priority) return a.priority - b.priority;
          return compareId(a.nodeId, b.nodeId);
        },
      );
    }
    return this.sortedNodesForStatusCache;
  }

  private invalidateSortedNodes(): void {
    this.sortedNodesForAcquireCache = null;
    this.sortedNodesForStatusCache = null;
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
    const leaseSeq = this.dirtyLeaseSeq ? this.leaseSeq : null;
    if (
      leaseSeq === null &&
      this.dirtyNodes.size === 0 &&
      this.deletedNodes.size === 0 &&
      this.dirtySlots.size === 0 &&
      this.deletedSlots.size === 0 &&
      this.dirtyLeases.size === 0 &&
      this.deletedLeases.size === 0
    ) {
      return {
        hasChanges: false,
        leaseSeq: null,
        upsertNodes: [],
        deleteNodeIds: [],
        upsertSlots: [],
        deleteSlots: [],
        upsertLeases: [],
        deleteLeaseIds: [],
      };
    }

    const upsertNodes: FleetNode[] = [];
    if (this.dirtyNodes.size > 0) {
      for (const nodeId of this.dirtyNodes) {
        const node = this.nodes.get(nodeId);
        if (node) upsertNodes.push({ ...node });
      }
    }

    const upsertSlots: FleetSlot[] = [];
    if (this.dirtySlots.size > 0) {
      for (const key of this.dirtySlots) {
        const slot = this.slots.get(key);
        if (slot) {
          upsertSlots.push({
            ...slot,
            installedBundleIds: [...slot.installedBundleIds],
          });
        }
      }
    }

    const upsertLeases: FleetLease[] = [];
    if (this.dirtyLeases.size > 0) {
      for (const leaseId of this.dirtyLeases) {
        const lease = this.leases.get(leaseId);
        if (lease) upsertLeases.push({ ...lease });
      }
    }

    const deleteNodeIds =
      this.deletedNodes.size > 0 ? Array.from(this.deletedNodes) : [];
    const deleteSlots =
      this.deletedSlots.size > 0
        ? Array.from(this.deletedSlots, parseSlotKey)
        : [];
    const deleteLeaseIds =
      this.deletedLeases.size > 0 ? Array.from(this.deletedLeases) : [];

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
    if (this.dirtyNodes.size > 0) this.dirtyNodes.clear();
    if (this.deletedNodes.size > 0) this.deletedNodes.clear();
    if (this.dirtySlots.size > 0) this.dirtySlots.clear();
    if (this.deletedSlots.size > 0) this.deletedSlots.clear();
    if (this.dirtyLeases.size > 0) this.dirtyLeases.clear();
    if (this.deletedLeases.size > 0) this.deletedLeases.clear();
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
    this.nodeSlotIndexes.clear();
    this.globalColdBootSlots.clear();
    this.provisioningLeases.clear();
    this.expiryHeap.length = 0;
    this.leaseHeapPos.clear();
    this.invalidateSortedNodes();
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
      const normalizedSlot: FleetSlot = {
        ...slot,
        fenceToken: normalizedFence,
        darlingPssMb: slot.darlingPssMb ?? null,
        rotationRecommended: slot.rotationRecommended ?? false,
        installedBundleIds: [...slot.installedBundleIds],
      };
      this.slots.set(slotKey(slot.nodeId, slot.slotId), normalizedSlot);
      this.addSlotToIndex(normalizedSlot);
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
      this.indexLeaseExpiry(normalized);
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
    this.invalidateSortedNodes();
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

        if (prev) {
          this.removeSlotFromIndex(prev);
        }
        this.slots.set(key, nextSlot);
        this.addSlotToIndex(nextSlot);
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
    if (nodeId) {
      const idx = this.nodeSlotIndexes.get(nodeId);
      if (!idx) return [];
      const out: FleetSlot[] = [];
      for (const slot of idx.slots.values()) {
        out.push({
          ...slot,
          installedBundleIds: [...slot.installedBundleIds],
        });
      }
      return out;
    }
    const out: FleetSlot[] = [];
    for (const slot of this.slots.values()) {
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
      this.indexLeaseExpiry(lease);
      this.markLeaseDirty(leaseId);
    }

    this.recordNodeDispatchSuccess(lease.nodeId);

    if (options.completeColdBoot && slot.coldBootPending) {
      const idx = this.nodeSlotIndexes.get(slot.nodeId);
      if (idx) idx.coldBootCount -= 1;
      this.globalColdBootSlots.delete(slot);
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
    if (slot.coldBootPending) {
      const idx = this.nodeSlotIndexes.get(slot.nodeId);
      if (idx) idx.coldBootCount -= 1;
      this.globalColdBootSlots.delete(slot);
      slot.coldBootPending = false;
      slot.coldBootStartedAtMs = null;
      slot.lastUsedAtMs = nowMs;
    } else {
      slot.coldBootStartedAtMs = null;
      slot.lastUsedAtMs = nowMs;
    }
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
    const excludeNodes =
      req.excludeNodeIds && req.excludeNodeIds.length > 0
        ? new Set(req.excludeNodeIds)
        : null;
    const excludeSlots =
      req.excludeSlotKeys && req.excludeSlotKeys.length > 0
        ? new Set(req.excludeSlotKeys)
        : null;

    let lowRamBlocks = 0;
    let circuitBlocks = 0;
    let coldBootBlocks = 0;
    let totalHealthyMatchingTier = 0;
    let eligibleCount = 0;

    const sortedNodes = this.getSortedNodesForAcquire();
    let chosen: AcquireCandidate | null = null;
    let chosenPriority = Number.POSITIVE_INFINITY;

    for (let nIdx = 0; nIdx < sortedNodes.length; nIdx += 1) {
      const node = sortedNodes[nIdx];
      // Once a strictly better priority tier produced a candidate, stop immediately.
      if (chosen !== null && node.priority > chosenPriority) {
        break;
      }
      if (req.preferredTier && node.tier !== req.preferredTier) continue;
      if (req.nodeId && node.nodeId !== req.nodeId) continue;
      if (excludeNodes && excludeNodes.has(node.nodeId)) continue;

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
      eligibleCount += 1;

      const idx = this.nodeSlotIndexes.get(node.nodeId);
      const activeCount = idx ? idx.activeCount : 0;
      if (activeCount >= node.maxActiveSlots) {
        continue;
      }

      const utilizationRatio = activeCount / node.maxActiveSlots;
      const minPossibleNodeRank =
        idx && idx.frozenCount > 0 ? (requestedBundle !== null ? 0 : 2) : 4;
      if (
        chosen !== null &&
        !canNodeBeatBestAtRank(node, utilizationRatio, minPossibleNodeRank, chosen)
      ) {
        continue;
      }

      const pinnedSlotId = req.slotId;

      // 1. Check frozen warm slots on this node first (O(1) via per-node indexes).
      let bestNodeFrozenSlot: FleetSlot | null = null;
      let bestNodeWarmRank = 5;
      let bestNodeAffinity = false;

      if (pinnedSlotId) {
        const pinned = idx?.slots.get(pinnedSlotId);
        if (
          pinned &&
          pinned.state === "frozen" &&
          pinned.activeLeaseId === null &&
          !(excludeSlots && excludeSlots.has(slotKey(node.nodeId, pinnedSlotId)))
        ) {
          bestNodeAffinity =
            requestedBundle !== null &&
            pinned.installedBundleIds.includes(requestedBundle);
          bestNodeWarmRank =
            (bestNodeAffinity ? 0 : 2) + (pinned.rotationRecommended ? 1 : 0);
          bestNodeFrozenSlot = pinned;
        }
      } else if (idx && idx.frozenCount > 0) {
        // 1a. Warm `--app` affinity hit (warmRank 0 or 1).
        if (requestedBundle !== null) {
          const affSet = idx.frozenByBundle.get(requestedBundle);
          if (affSet && affSet.size > 0) {
            for (const s of affSet) {
              if (excludeSlots && excludeSlots.has(slotKey(node.nodeId, s.slotId))) {
                continue;
              }
              const rank = s.rotationRecommended ? 1 : 0;
              if (
                bestNodeFrozenSlot === null ||
                rank < bestNodeWarmRank ||
                (rank === bestNodeWarmRank && s.slotId < bestNodeFrozenSlot.slotId)
              ) {
                bestNodeFrozenSlot = s;
                bestNodeWarmRank = rank;
                bestNodeAffinity = true;
              }
            }
          }
        }

        // 1b. Clean non-affinity frozen slot (warmRank 2) — only needed if no rank 0/1 found.
        if (
          bestNodeFrozenSlot === null &&
          canNodeBeatBestAtRank(node, utilizationRatio, 2, chosen)
        ) {
          if (excludeSlots === null) {
            const minClean = this.getMinFrozenSlot(idx, true);
            if (minClean) {
              bestNodeFrozenSlot = minClean;
              bestNodeWarmRank = 2;
              bestNodeAffinity = false;
            }
          } else {
            for (const s of idx.cleanFrozen) {
              if (excludeSlots.has(slotKey(node.nodeId, s.slotId))) continue;
              if (
                bestNodeFrozenSlot === null ||
                s.slotId < bestNodeFrozenSlot.slotId
              ) {
                bestNodeFrozenSlot = s;
                bestNodeWarmRank = 2;
                bestNodeAffinity = false;
              }
            }
          }
        }

        // 1c. Rotation-recommended non-affinity frozen slot (warmRank 3).
        if (
          bestNodeFrozenSlot === null &&
          canNodeBeatBestAtRank(node, utilizationRatio, 3, chosen)
        ) {
          if (excludeSlots === null) {
            const minDirty = this.getMinFrozenSlot(idx, false);
            if (minDirty) {
              bestNodeFrozenSlot = minDirty;
              bestNodeWarmRank = 3;
              bestNodeAffinity = false;
            }
          } else {
            for (const s of idx.dirtyFrozen) {
              if (excludeSlots.has(slotKey(node.nodeId, s.slotId))) continue;
              if (
                bestNodeFrozenSlot === null ||
                s.slotId < bestNodeFrozenSlot.slotId
              ) {
                bestNodeFrozenSlot = s;
                bestNodeWarmRank = 3;
                bestNodeAffinity = false;
              }
            }
          }
        }
      }

      if (
        bestNodeFrozenSlot !== null &&
        isBetterAcquireCandidate(
          node,
          bestNodeFrozenSlot.slotId,
          bestNodeWarmRank,
          utilizationRatio,
          chosen,
        )
      ) {
        chosen = {
          node,
          slot: bestNodeFrozenSlot,
          slotId: bestNodeFrozenSlot.slotId,
          wakeAction: "thaw",
          affinityHit: bestNodeAffinity,
          estimatedWakeMs: 140,
          warmRank: bestNodeWarmRank,
          utilizationRatio,
        };
        chosenPriority = node.priority;
      }

      if (req.requireWarm) {
        continue;
      }

      // Skip cold-boot evaluation once we already have a warm frozen winner in this tier
      // (a cold boot has warmRank 4 and can never beat warmRank < 4, nor can acquire fail).
      if (chosen !== null && chosen.warmRank < 4) {
        continue;
      }

      // 2. Check cold/sleeping slot or allocate a fresh slot ID up to maxActiveSlots.
      const coldBootsInFlight = idx ? idx.coldBootCount : 0;
      if (coldBootsInFlight >= node.maxConcurrentColdBoots) {
        coldBootBlocks += 1;
        continue;
      }

      let sleepingSlot: FleetSlot | null = null;
      if (pinnedSlotId) {
        const pinned = idx?.slots.get(pinnedSlotId);
        if (
          pinned &&
          pinned.state === "sleeping" &&
          pinned.activeLeaseId === null &&
          !(excludeSlots && excludeSlots.has(slotKey(node.nodeId, pinnedSlotId)))
        ) {
          sleepingSlot = pinned;
        }
      } else if (idx && idx.sleeping.size > 0) {
        for (const s of idx.sleeping) {
          if (excludeSlots && excludeSlots.has(slotKey(node.nodeId, s.slotId))) {
            continue;
          }
          sleepingSlot = s;
          break;
        }
      }

      if (sleepingSlot) {
        if (
          isBetterAcquireCandidate(
            node,
            sleepingSlot.slotId,
            4,
            utilizationRatio,
            chosen,
          )
        ) {
          const affinityHit =
            requestedBundle !== null &&
            sleepingSlot.installedBundleIds.includes(requestedBundle);
          chosen = {
            node,
            slot: sleepingSlot,
            slotId: sleepingSlot.slotId,
            wakeAction:
              node.tier === "cf-container" ? "container_wake" : "cold_boot",
            affinityHit,
            estimatedWakeMs: node.tier === "cf-container" ? 2_500 : 46_700,
            warmRank: 4,
            utilizationRatio,
          };
          chosenPriority = node.priority;
        }
      } else {
        // Synthesize a new slot ID if requested slot isn't active/frozen/rotating/excluded.
        const newSlotId =
          pinnedSlotId ?? this.allocateNextSlotId(node.nodeId, excludeSlots);
        const existingPinned = idx?.slots.get(newSlotId);
        if (
          !existingPinned &&
          !(excludeSlots && excludeSlots.has(slotKey(node.nodeId, newSlotId)))
        ) {
          if (
            isBetterAcquireCandidate(
              node,
              newSlotId,
              4,
              utilizationRatio,
              chosen,
            )
          ) {
            chosen = {
              node,
              slot: null,
              slotId: newSlotId,
              wakeAction:
                node.tier === "cf-container" ? "container_wake" : "cold_boot",
              affinityHit: false,
              estimatedWakeMs: node.tier === "cf-container" ? 2_500 : 46_700,
              warmRank: 4,
              utilizationRatio,
            };
            chosenPriority = node.priority;
          }
        }
      }
    }

    if (eligibleCount === 0) {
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
    } else {
      this.removeSlotFromIndex(slot);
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
    this.addSlotToIndex(slot);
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
    this.indexLeaseExpiry(lease);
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
    this.unindexLeaseExpiry(leaseId);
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
        this.removeSlotFromIndex(slot, true);
        this.slots.delete(key);
        this.markSlotDeleted(key);
      } else {
        this.removeSlotFromIndex(slot);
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
        this.addSlotToIndex(slot);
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
    this.indexLeaseExpiry(lease);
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
    if (this.provisioningLeases.size === 0) return [];
    const orphans: FleetLease[] = [];
    for (const leaseId of this.provisioningLeases) {
      if (excludeLeaseIds?.has(leaseId)) continue;
      const lease = this.leases.get(leaseId);
      if (lease && lease.status === "provisioning") {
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
   *
   * O(1) fast path via min-heap + `globalColdBootSlots` when nothing is expired.
   */
  reapExpired(nowMs: number = Date.now()): ReapResult {
    const topLease = this.peekValidMinLeaseEntry();
    const hasExpiredLeases = topLease !== null && topLease.deadlineMs <= nowMs;
    const hasColdBoots = this.globalColdBootSlots.size > 0;

    if (!hasExpiredLeases && !hasColdBoots) {
      return {
        reaped: [],
        expiredColdBootPermits: [],
        nextAlarmMs: topLease ? topLease.deadlineMs : null,
      };
    }

    const reaped: ReleaseTransition[] = [];
    if (hasExpiredLeases) {
      const expiredLeases: FleetLease[] = [];
      while (true) {
        const entry = this.peekValidMinLeaseEntry();
        if (!entry || entry.deadlineMs > nowMs) break;
        this.heapPop();
        const lease = this.leases.get(entry.leaseId);
        if (lease) {
          expiredLeases.push(lease);
        }
      }
      for (let i = 0; i < expiredLeases.length; i += 1) {
        reaped.push(this.releaseLeaseInternal(expiredLeases[i], "expired", nowMs));
      }
    }

    const expiredColdBootPermits: Array<{ nodeId: string; slotId: string }> = [];
    if (this.globalColdBootSlots.size > 0) {
      const expiredSlots: FleetSlot[] = [];
      for (const slot of this.globalColdBootSlots) {
        if (
          slot.coldBootPending &&
          slot.coldBootStartedAtMs !== null &&
          slot.coldBootStartedAtMs + this.config.coldBootTimeoutMs <= nowMs
        ) {
          expiredSlots.push(slot);
        }
      }
      for (let i = 0; i < expiredSlots.length; i += 1) {
        const slot = expiredSlots[i];
        this.removeSlotFromIndex(slot);
        slot.coldBootPending = false;
        slot.coldBootStartedAtMs = null;
        this.addSlotToIndex(slot);
        this.markSlotDirty(slotKey(slot.nodeId, slot.slotId));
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
   *
   * O(1) via min-heap + active cold-boot set.
   */
  nextAlarmMs(): number | null {
    const topLease = this.peekValidMinLeaseEntry();
    let earliest: number | null = topLease ? topLease.deadlineMs : null;

    if (this.globalColdBootSlots.size > 0) {
      for (const slot of this.globalColdBootSlots) {
        if (slot.coldBootPending && slot.coldBootStartedAtMs !== null) {
          const permitExpiry =
            slot.coldBootStartedAtMs + this.config.coldBootTimeoutMs;
          if (earliest === null || permitExpiry < earliest) {
            earliest = permitExpiry;
          }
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

    const sortedNodes = this.getSortedNodesForStatus();

    for (let nIdx = 0; nIdx < sortedNodes.length; nIdx += 1) {
      const node = sortedNodes[nIdx];
      const health = this.evaluateNodeAdmission(node, nowMs);
      const idx = this.nodeSlotIndexes.get(node.nodeId);
      const activeSlots = idx ? idx.activeCount : 0;
      const frozenSlots = idx ? idx.frozenCount : 0;
      const rotatingSlots = idx ? idx.rotatingCount : 0;
      const explicitSleeping = idx ? idx.sleepingCount : 0;
      const sleepingSlots = Math.max(
        explicitSleeping,
        Math.max(0, node.maxActiveSlots - activeSlots - frozenSlots - rotatingSlots),
      );
      const coldBootsInFlight = idx ? idx.coldBootCount : 0;
      totalColdBootsInFlight += coldBootsInFlight;

      const activeHourlyUsd = roundUsd(
        activeSlots * node.hourlyCostUsd +
          (frozenSlots + rotatingSlots + sleepingSlots) * node.idleHourlyCostUsd,
      );

      const warmBundleIds = idx && idx.warmBundleRefCounts.size > 0
        ? Array.from(idx.warmBundleRefCounts.keys()).sort()
        : [];
      const rotationRecommendedSlots = idx && idx.rotationRecommendedSlots.size > 0
        ? Array.from(idx.rotationRecommendedSlots).sort()
        : [];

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
        warmBundleIds,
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

  private allocateNextSlotId(
    nodeId: string,
    excludeSlots: Set<string> | null,
  ): string {
    const idx = this.nodeSlotIndexes.get(nodeId);
    const existingSlots = idx?.slots;
    let i = idx ? idx.nextSynthIdx : 1;
    while (true) {
      const candidate =
        i < 10 ? `slot-00${i}` : i < 100 ? `slot-0${i}` : `slot-${i}`;
      if (
        !(existingSlots && existingSlots.has(candidate)) &&
        !(excludeSlots && excludeSlots.has(slotKey(nodeId, candidate)))
      ) {
        if (idx && !excludeSlots) {
          idx.nextSynthIdx = i;
        }
        return candidate;
      }
      i += 1;
    }
  }

  private releaseLeaseInternal(
    lease: FleetLease,
    reason: "released" | "expired" | "rollback",
    nowMs: number,
  ): ReleaseTransition {
    this.leases.delete(lease.leaseId);
    this.unindexLeaseExpiry(lease.leaseId);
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
      this.removeSlotFromIndex(slot);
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
        }
      }
      this.addSlotToIndex(slot);
      this.markSlotDirty(key);

      if (newSlotState === "frozen") {
        // Enforce maxWarmSlots idle-frozen retention budget by evicting ALL excess LRU frozen slots.
        const maxWarm = node?.maxWarmSlots ?? 0;
        const idx = this.nodeSlotIndexes.get(lease.nodeId);
        const totalFreeFrozen = idx
          ? idx.cleanFrozen.size + idx.dirtyFrozen.size
          : 0;
        const excess = totalFreeFrozen - maxWarm;
        if (idx && excess > 0) {
          const evictCandidates: FleetSlot[] = [];
          for (const s of idx.cleanFrozen) {
            if (s.slotId !== slot.slotId) evictCandidates.push(s);
          }
          for (const s of idx.dirtyFrozen) {
            if (s.slotId !== slot.slotId) evictCandidates.push(s);
          }
          evictCandidates.sort((a, b) => {
            if (a.lastUsedAtMs !== b.lastUsedAtMs) {
              return a.lastUsedAtMs - b.lastUsedAtMs;
            }
            return compareId(a.slotId, b.slotId);
          });
          const limit = Math.min(excess, evictCandidates.length);
          for (let i = 0; i < limit; i += 1) {
            const victim = evictCandidates[i];
            // Allocate a fresh monotonic fenceToken strictly above `victim.fenceToken`
            // so `POST /slots/:victim/stop` clears the `+1` tombstone left by `victim`'s
            // earlier `freeze`, while any subsequent acquire allocates above this stop's tombstone.
            const evictFence = this.allocateNextFenceToken(
              victim.fenceToken ?? 0,
            );
            this.removeSlotFromIndex(victim);
            victim.state = "sleeping";
            victim.fenceToken = evictFence;
            this.addSlotToIndex(victim);
            evictedSlotIds.push(victim.slotId);
            evictedSlotFences[victim.slotId] = evictFence;
            this.markSlotDirty(slotKey(lease.nodeId, victim.slotId));
          }
        }
      }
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

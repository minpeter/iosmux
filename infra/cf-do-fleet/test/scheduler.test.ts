// MIT License — Copyright (c) 2026 minpeter
//
// Comprehensive unit tests for the 300-slot heterogeneous FleetScheduler:
// - 300-slot concurrent burst (200 bare-metal @ $0.002/sim-hr -> 100 CF Containers @ $0.220/sim-hr)
// - Release & alarm-driven reap back to $0 container sleep & 140ms bare-metal frozen slots
// - Warm `--app` (`bundleId`) affinity (`simflock` pattern) & rotation-aware ranking
// - `minFreeRamPct` admission gate blocking overloaded bare-metal nodes
// - Per-node serialized cold-boot semaphore, cold-boot alarm tracking & multi-slot LRU eviction
// - Row-level `drainMutations()` O(1) dirty-row tracking at 300-slot scale
// - Idempotency keys, two-phase provisioning, rollback, circuit breaker & drift-reconcile invariants

import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { FleetScheduler } from "../worker/src/scheduler.ts";

function makeFrozenSlots(count: number, prefix = "sim"): Array<{
  slotId: string;
  state: "frozen";
  installedBundleIds: string[];
}> {
  return Array.from({ length: count }, (_, idx) => ({
    slotId: `${prefix}-${String(idx + 1).padStart(3, "0")}`,
    state: "frozen" as const,
    installedBundleIds: [],
  }));
}

describe("FleetScheduler — 300-slot heterogeneous fleet", () => {
  it("fills 200 bare-metal slots first, spills next 100 to cf-container burst, and parks cleanly to frozen / $0 sleep", () => {
    const scheduler = new FleetScheduler();
    const t0 = 1_700_000_000_000;

    // 4 bare-metal Linux x86sim nodes × 50 pre-warmed frozen slots = 200 slots ($0.002/sim-hr).
    for (let i = 1; i <= 4; i += 1) {
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: `bm-node-${i}`,
          tier: "bare-metal",
          endpointUrl: `http://10.0.1.${i}:8788`,
          region: "eu-central",
          hourlyCostUsd: 0.002,
          maxActiveSlots: 50,
          maxWarmSlots: 50,
          minFreeRamPct: 15,
          freeRamPct: 62,
          totalRamMb: 131_072,
          availableRamMb: 81_264,
          rawBinaryBypassed: true,
          slots: makeFrozenSlots(50, `bm${i}-slot`),
        },
        t0,
      );
    }

    // 2 Cloudflare Containers burst pools × 50 slots = 100 overflow slots ($0.220/sim-hr active, $0 sleeping).
    for (let i = 1; i <= 2; i += 1) {
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: `cf-burst-${i}`,
          tier: "cf-container",
          endpointUrl: `https://burst-${i}.containers.internal`,
          region: "global-edge",
          instanceType: "standard-3",
          hourlyCostUsd: 0.22,
          idleHourlyCostUsd: 0,
          maxActiveSlots: 50,
          maxWarmSlots: 0,
          freeRamPct: 100,
        },
        t0,
      );
    }

    const initialStatus = scheduler.getStatus(t0);
    assert.equal(initialStatus.totals.totalCapacitySlots, 300);
    assert.equal(initialStatus.bareMetal.capacitySlots, 200);
    assert.equal(initialStatus.bareMetal.frozenSlots, 200);
    assert.equal(initialStatus.burstContainer.capacitySlots, 100);
    assert.equal(initialStatus.burstContainer.sleepingSlots, 100);
    assert.equal(initialStatus.totals.estimatedHourlyUsd, 0);

    // Phase 1: Acquire 200 leases -> ALL 200 MUST land on bare-metal (~$0.002/sim-hr, 140ms thaw).
    const bareMetalLeases: string[] = [];
    for (let i = 0; i < 200; i += 1) {
      const res = scheduler.acquire(
        {
          owner: `ci-worker-${i}`,
          bundleId: "com.acme.shop",
          ttlMs: 60_000,
        },
        t0,
      );
      assert.equal(res.ok, true, `lease ${i} should succeed`);
      if (res.ok) {
        assert.equal(res.node.tier, "bare-metal");
        assert.equal(res.wakeAction, "thaw");
        assert.equal(res.estimatedWakeMs, 140);
        bareMetalLeases.push(res.lease.leaseId);
      }
    }

    const midStatus = scheduler.getStatus(t0);
    assert.equal(midStatus.bareMetal.activeSlots, 200);
    assert.equal(midStatus.bareMetal.utilizationPct, 100);
    assert.equal(midStatus.bareMetal.hourlyUsd, 0.4); // 200 * $0.002
    assert.equal(midStatus.burstContainer.activeSlots, 0);
    assert.equal(midStatus.burstContainer.hourlyUsd, 0);
    assert.equal(midStatus.totals.estimatedHourlyUsd, 0.4);

    // Phase 2: Acquire 100 more leases -> ALL 100 seamlessly spill over to cf-container burst.
    const burstLeases: string[] = [];
    for (let i = 200; i < 300; i += 1) {
      const res = scheduler.acquire(
        {
          owner: `ci-worker-${i}`,
          bundleId: "com.acme.shop",
          ttlMs: 120_000,
        },
        t0,
      );
      assert.equal(res.ok, true, `burst lease ${i} should succeed`);
      if (res.ok) {
        assert.equal(res.node.tier, "cf-container");
        assert.equal(res.wakeAction, "container_wake");
        burstLeases.push(res.lease.leaseId);
      }
    }

    const peakStatus = scheduler.getStatus(t0);
    assert.equal(peakStatus.totals.activeSlots, 300);
    assert.equal(peakStatus.totals.utilizationPct, 100);
    assert.equal(peakStatus.bareMetal.activeSlots, 200);
    assert.equal(peakStatus.burstContainer.activeSlots, 100);
    assert.equal(peakStatus.burstContainer.utilizationPct, 100);
    assert.equal(peakStatus.burstContainer.hourlyUsd, 22); // 100 * $0.220
    assert.equal(peakStatus.totals.estimatedHourlyUsd, 22.4); // $0.40 + $22.00

    // 301st lease must fail with capacity exhausted.
    const overflow = scheduler.acquire({ owner: "ci-worker-301" }, t0);
    assert.equal(overflow.ok, false);
    if (!overflow.ok) {
      assert.equal(overflow.code, "FLEET_CAPACITY_EXHAUSTED");
    }

    // Phase 3: Explicitly release 50 burst leases -> immediately transition back to $0 sleeping!
    for (const leaseId of burstLeases.slice(0, 50)) {
      const rel = scheduler.release(leaseId, t0 + 10_000);
      assert.equal(rel.ok, true);
      if (rel.ok) {
        assert.equal(rel.transition.parkAction, "sleep");
        assert.equal(rel.transition.newSlotState, "sleeping");
      }
    }

    const halfBurstStatus = scheduler.getStatus(t0 + 10_000);
    assert.equal(halfBurstStatus.burstContainer.activeSlots, 50);
    assert.equal(halfBurstStatus.burstContainer.hourlyUsd, 11); // 50 * $0.220
    assert.equal(halfBurstStatus.totals.estimatedHourlyUsd, 11.4);

    // Refresh heartbeats at t0 + 60s.
    for (let i = 1; i <= 4; i += 1) {
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: `bm-node-${i}`,
          tier: "bare-metal",
          endpointUrl: `http://10.0.1.${i}:8788`,
          maxActiveSlots: 50,
          freeRamPct: 60,
        },
        t0 + 60_000,
      );
    }
    for (let i = 1; i <= 2; i += 1) {
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: `cf-burst-${i}`,
          tier: "cf-container",
          endpointUrl: `https://burst-${i}.containers.internal`,
          maxActiveSlots: 50,
          freeRamPct: 100,
        },
        t0 + 60_000,
      );
    }

    // Phase 4: Reap expired leases (bare-metal TTL 60s expires first, then remaining 50 burst at 120s).
    const reap1 = scheduler.reapExpired(t0 + 60_001);
    assert.equal(reap1.reaped.length, 200);
    assert.ok(
      reap1.reaped.every(
        (r) =>
          r.tier === "bare-metal" &&
          r.parkAction === "freeze" &&
          r.newSlotState === "frozen",
      ),
    );
    assert.equal(reap1.nextAlarmMs, t0 + 120_000);

    const reap2 = scheduler.reapExpired(t0 + 120_001);
    assert.equal(reap2.reaped.length, 50);
    assert.ok(
      reap2.reaped.every(
        (r) =>
          r.tier === "cf-container" &&
          r.parkAction === "sleep" &&
          r.newSlotState === "sleeping",
      ),
    );
    assert.equal(reap2.nextAlarmMs, null);

    // Final idle state: 200 bare-metal slots warm & frozen (0% CPU, 140ms thaw), 100 burst sleeping ($0).
    const finalStatus = scheduler.getStatus(t0 + 120_001);
    assert.equal(finalStatus.totals.activeSlots, 0);
    assert.equal(finalStatus.totals.activeLeases, 0);
    assert.equal(finalStatus.bareMetal.frozenSlots, 200);
    assert.equal(finalStatus.burstContainer.activeSlots, 0);
    assert.equal(finalStatus.burstContainer.sleepingSlots, 100);
    assert.equal(finalStatus.burstContainer.hourlyUsd, 0);
    assert.equal(finalStatus.totals.estimatedHourlyUsd, 0);

    // Re-acquiring immediately reuses a warm frozen slot with bundleId affinity!
    const reuse = scheduler.acquire(
      { owner: "followup-agent", bundleId: "com.acme.shop" },
      t0 + 120_002,
    );
    assert.equal(reuse.ok, true);
    if (reuse.ok) {
      assert.equal(reuse.node.tier, "bare-metal");
      assert.equal(reuse.wakeAction, "thaw");
      assert.equal(reuse.affinityHit, true);
    }
    assert.equal(bareMetalLeases.length, 200);
  });

  it("prefers clean warm frozen slots matching bundleId over bloated/rotation-recommended slots", () => {
    const scheduler = new FleetScheduler();
    const t0 = 1_700_000_000_000;

    // bm-1 has MORE free RAM (85%) but does NOT have com.acme.wallet installed.
    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-1",
        tier: "bare-metal",
        endpointUrl: "http://10.0.2.1:8788",
        maxActiveSlots: 10,
        freeRamPct: 85,
        slots: [
          {
            slotId: "sim-a1",
            state: "frozen",
            installedBundleIds: ["com.acme.checkout"],
          },
        ],
      },
      t0,
    );

    // bm-2 has BOTH a bloated affinity slot (sim-b1) and a clean affinity slot (sim-b7).
    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-2",
        tier: "bare-metal",
        endpointUrl: "http://10.0.2.2:8788",
        maxActiveSlots: 10,
        freeRamPct: 42,
        slots: [
          {
            slotId: "sim-b1",
            state: "frozen",
            installedBundleIds: ["com.acme.wallet"],
            darlingPssMb: 12,
            darlingSwapPssMb: 535, // 547 MiB > 256 MiB -> rotationRecommended!
          },
          {
            slotId: "sim-b7",
            state: "frozen",
            installedBundleIds: ["com.acme.wallet"],
            darlingPssMb: 16,
            darlingSwapPssMb: 0,
          },
        ],
      },
      t0,
    );

    const status = scheduler.getStatus(t0);
    const bm2 = status.nodes.find((n) => n.nodeId === "bm-2");
    assert.deepEqual(bm2?.rotationRecommendedSlots, ["sim-b1"]);

    // Must choose clean affinity slot `sim-b7` before bloated `sim-b1`!
    const hit = scheduler.acquire(
      { owner: "qa-wallet", bundleId: "com.acme.wallet" },
      t0,
    );
    assert.equal(hit.ok, true);
    if (hit.ok) {
      assert.equal(hit.node.nodeId, "bm-2");
      assert.equal(hit.slot.slotId, "sim-b7");
      assert.equal(hit.affinityHit, true);
      assert.equal(hit.wakeAction, "thaw");
    }

    // Request for an uninstalled app should prefer higher free RAM clean slot (`sim-a1`).
    const miss = scheduler.acquire(
      { owner: "qa-newapp", bundleId: "com.acme.brandnew" },
      t0,
    );
    assert.equal(miss.ok, true);
    if (miss.ok) {
      assert.equal(miss.node.nodeId, "bm-1");
      assert.equal(miss.slot.slotId, "sim-a1");
      assert.equal(miss.affinityHit, false);
    }
  });

  it("blocks overloaded bare-metal nodes below minFreeRamPct and routes to healthy or burst nodes", () => {
    const scheduler = new FleetScheduler();
    const t0 = 1_700_000_000_000;

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-overloaded",
        tier: "bare-metal",
        endpointUrl: "http://10.0.3.1:8788",
        maxActiveSlots: 20,
        minFreeRamPct: 15,
        freeRamPct: 11.4,
        slots: [
          {
            slotId: "sim-1",
            state: "frozen",
            installedBundleIds: ["com.acme.wallet"],
          },
        ],
      },
      t0,
    );

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-healthy",
        tier: "bare-metal",
        endpointUrl: "http://10.0.3.2:8788",
        maxActiveSlots: 1,
        minFreeRamPct: 15,
        freeRamPct: 48.5,
        slots: [{ slotId: "sim-2", state: "frozen", installedBundleIds: [] }],
      },
      t0,
    );

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "cf-burst-1",
        tier: "cf-container",
        endpointUrl: "https://burst.containers.internal",
        maxActiveSlots: 10,
        freeRamPct: 100,
      },
      t0,
    );

    const status = scheduler.getStatus(t0);
    const overloadedSummary = status.nodes.find(
      (n) => n.nodeId === "bm-overloaded",
    );
    assert.equal(overloadedSummary?.admissionAllowed, false);
    assert.equal(
      overloadedSummary?.admissionBlockReason,
      "FREE_RAM_BELOW_THRESHOLD",
    );

    const first = scheduler.acquire(
      { owner: "agent-1", bundleId: "com.acme.wallet" },
      t0,
    );
    assert.equal(first.ok, true);
    if (first.ok) {
      assert.equal(first.node.nodeId, "bm-healthy");
    }

    const second = scheduler.acquire({ owner: "agent-2" }, t0);
    assert.equal(second.ok, true);
    if (second.ok) {
      assert.equal(second.node.nodeId, "cf-burst-1");
      assert.equal(second.node.tier, "cf-container");
    }

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-healthy",
        tier: "bare-metal",
        endpointUrl: "http://10.0.3.2:8788",
        maxActiveSlots: 5,
        minFreeRamPct: 15,
        freeRamPct: 14.2,
      },
      t0 + 1_000,
    );

    const blocked = scheduler.acquire(
      { owner: "agent-3", preferredTier: "bare-metal" },
      t0 + 1_000,
    );
    assert.equal(blocked.ok, false);
    if (!blocked.ok) {
      assert.equal(blocked.code, "ADMISSION_BLOCKED_LOW_RAM");
    }
  });

  it("tracks cold-boot semaphore alarms and evicts ALL excess LRU frozen slots when maxWarmSlots shrinks", () => {
    const scheduler = new FleetScheduler({ coldBootTimeoutMs: 30_000 });
    const t0 = 1_700_000_000_000;

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-cold",
        tier: "bare-metal",
        endpointUrl: "http://10.0.4.1:8788",
        maxActiveSlots: 4,
        maxWarmSlots: 3,
        maxConcurrentColdBoots: 1,
        freeRamPct: 70,
      },
      t0,
    );

    // 1st cold boot acquires semaphore; lease TTL (300s) is longer than coldBootTimeoutMs (30s) ->
    // nextAlarmMs() MUST schedule at t0 + 30_000 so stale cold-boot permits auto-expire via alarm!
    const boot1 = scheduler.acquire({ owner: "a1", ttlMs: 300_000 }, t0);
    assert.equal(boot1.ok, true);
    assert.equal(boot1.ok && boot1.wakeAction, "cold_boot");
    assert.equal(scheduler.nextAlarmMs(), t0 + 30_000);

    const boot2Blocked = scheduler.acquire({ owner: "a2" }, t0 + 100);
    assert.equal(boot2Blocked.ok, false);
    if (!boot2Blocked.ok) {
      assert.equal(boot2Blocked.code, "COLD_BOOT_SERIALIZED");
    }

    assert.ok(boot1.ok);
    scheduler.completeColdBoot(boot1.node.nodeId, boot1.slot.slotId, t0 + 5_000);
    assert.equal(scheduler.nextAlarmMs(), t0 + 300_000);

    const boot2 = scheduler.acquire({ owner: "a2", ttlMs: 300_000 }, t0 + 5_100);
    assert.ok(boot2.ok);
    scheduler.completeColdBoot(boot2.node.nodeId, boot2.slot.slotId, t0 + 8_000);

    const boot3 = scheduler.acquire({ owner: "a3", ttlMs: 300_000 }, t0 + 8_100);
    assert.ok(boot3.ok);
    scheduler.completeColdBoot(boot3.node.nodeId, boot3.slot.slotId, t0 + 10_000);

    const boot4 = scheduler.acquire({ owner: "a4", ttlMs: 300_000 }, t0 + 10_100);
    assert.ok(boot4.ok);
    scheduler.completeColdBoot(boot4.node.nodeId, boot4.slot.slotId, t0 + 12_000);

    // Release 3 slots (all 3 fit within maxWarmSlots=3).
    assert.ok(scheduler.release(boot1.lease.leaseId, t0 + 13_000).ok);
    assert.ok(scheduler.release(boot2.lease.leaseId, t0 + 14_000).ok);
    assert.ok(scheduler.release(boot3.lease.leaseId, t0 + 15_000).ok);

    // Operator lowers maxWarmSlots from 3 -> 1 via heartbeat, then boot4 releases ->
    // MUST evict ALL 3 excess LRU frozen slots (boot1, boot2, boot3), leaving 1 frozen!
    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-cold",
        tier: "bare-metal",
        endpointUrl: "http://10.0.4.1:8788",
        maxActiveSlots: 4,
        maxWarmSlots: 1,
        freeRamPct: 70,
      },
      t0 + 15_500,
    );

    const rel4 = scheduler.release(boot4.lease.leaseId, t0 + 16_000);
    assert.equal(rel4.ok, true);
    if (rel4.ok) {
      assert.deepEqual(rel4.transition.evictedSlotIds, [
        boot1.slot.slotId,
        boot2.slot.slotId,
        boot3.slot.slotId,
      ]);
      assert.equal(rel4.transition.evictedSlotId, boot1.slot.slotId);
    }

    const status = scheduler.getStatus(t0 + 16_000);
    assert.equal(status.bareMetal.frozenSlots, 1);
    assert.equal(status.bareMetal.sleepingSlots, 3);
  });

  it("tracks exact O(1) row mutations via drainMutations() at 300-slot scale", () => {
    const scheduler = new FleetScheduler();
    const t0 = 1_700_000_000_000;

    for (let i = 1; i <= 4; i += 1) {
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: `bm-${i}`,
          tier: "bare-metal",
          endpointUrl: `http://10.0.5.${i}:8788`,
          maxActiveSlots: 50,
          maxWarmSlots: 50,
          freeRamPct: 70,
          slots: makeFrozenSlots(50, `bm${i}`),
        },
        t0,
      );
    }
    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "cf-burst-1",
        tier: "cf-container",
        endpointUrl: "https://burst.containers.internal",
        maxActiveSlots: 100,
        freeRamPct: 100,
      },
      t0,
    );

    const seedDelta = scheduler.drainMutations();
    assert.equal(seedDelta.upsertNodes.length, 5);
    assert.equal(seedDelta.upsertSlots.length, 200);

    const acq = scheduler.acquire({ owner: "delta-test", ttlMs: 30_000 }, t0);
    assert.equal(acq.ok, true);
    const acqDelta = scheduler.drainMutations();
    assert.equal(acqDelta.hasChanges, true);
    assert.equal(acqDelta.leaseSeq, 1);
    assert.equal(acqDelta.upsertNodes.length, 0);
    assert.equal(acqDelta.upsertSlots.length, 1);
    assert.equal(acqDelta.upsertLeases.length, 1);
    assert.equal(acqDelta.deleteLeaseIds.length, 0);

    assert.ok(acq.ok);
    const ren = scheduler.renew(acq.lease.leaseId, 45_000, t0 + 1_000);
    assert.equal(ren.ok, true);
    const renDelta = scheduler.drainMutations();
    assert.equal(renDelta.leaseSeq, null);
    assert.equal(renDelta.upsertNodes.length, 0);
    assert.equal(renDelta.upsertSlots.length, 1);
    assert.equal(renDelta.upsertLeases.length, 1);

    const rel = scheduler.release(acq.lease.leaseId, t0 + 2_000);
    assert.equal(rel.ok, true);
    const relDelta = scheduler.drainMutations();
    assert.equal(relDelta.upsertNodes.length, 0);
    assert.equal(relDelta.upsertSlots.length, 1);
    assert.equal(relDelta.upsertLeases.length, 0);
    assert.equal(relDelta.deleteLeaseIds.length, 1);
    assert.equal(relDelta.deleteLeaseIds[0], acq.lease.leaseId);

    assert.equal(scheduler.drainMutations().hasChanges, false);
  });

  it("preserves circuit breaker across heartbeats, prevents zombie active slots, tracks rotatingSlots, and rejects duplicate leaseIds / bad IDs", () => {
    const scheduler = new FleetScheduler({
      circuitBreakerThreshold: 2,
      circuitBreakerCooldownMs: 30_000,
    });
    const t0 = 1_700_000_000_000;

    // Reject nodeId with `::` or CRLF.
    assert.throws(() =>
      scheduler.upsertNodeHeartbeat(
        {
          nodeId: "bm::bad",
          tier: "bare-metal",
          endpointUrl: "http://10.0.6.1:8788",
          maxActiveSlots: 2,
          freeRamPct: 80,
        },
        t0,
      ),
    );

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-flaky",
        tier: "bare-metal",
        endpointUrl: "http://10.0.6.1:8788",
        maxActiveSlots: 3,
        maxWarmSlots: 3,
        freeRamPct: 75,
        slots: [
          { slotId: "sim-1", state: "frozen", installedBundleIds: [] },
          { slotId: "sim-rot", state: "rotating", installedBundleIds: [] },
        ],
      },
      t0,
    );

    // rotatingSlots is counted explicitly (NOT inside sleepingSlots).
    const stInit = scheduler.getStatus(t0);
    assert.equal(stInit.bareMetal.rotatingSlots, 1);
    assert.equal(stInit.bareMetal.frozenSlots, 1);
    assert.equal(stInit.bareMetal.sleepingSlots, 1);
    assert.equal(stInit.totals.rotatingSlots, 1);

    // Duplicate caller leaseId rejected so active slot cannot be orphaned.
    const a1 = scheduler.acquire(
      { owner: "ci-1", leaseId: "fixed-lease-1", idempotencyKey: "req-abc", ttlMs: 10_000 },
      t0,
    );
    assert.equal(a1.ok, true);
    const dupLease = scheduler.acquire(
      { owner: "ci-dup", leaseId: "fixed-lease-1", ttlMs: 10_000 },
      t0 + 100,
    );
    assert.equal(dupLease.ok, false);
    if (!dupLease.ok) {
      assert.equal(dupLease.code, "INVALID_REQUEST");
    }

    // Roll back twice -> opens circuit breaker!
    assert.ok(a1.ok);
    const rb1 = scheduler.rollbackFailedAcquire(
      a1.lease.leaseId,
      { restoreSlotState: a1.previousSlotState },
      t0 + 500,
    );
    assert.ok(rb1.ok && rb1.consecutiveFailures === 1 && !rb1.nodeCircuitOpened);

    const a2 = scheduler.acquire({ owner: "ci-2", bundleId: "com.acme.x" }, t0 + 1_000);
    assert.ok(a2.ok);
    const rb2 = scheduler.rollbackFailedAcquire(
      a2.lease.leaseId,
      { restoreSlotState: a2.previousSlotState, revertBundleId: a2.addedBundleId },
      t0 + 1_500,
    );
    assert.ok(rb2.ok && rb2.consecutiveFailures === 2 && rb2.nodeCircuitOpened);

    // Fresh outbound heartbeat MUST NOT defeat the open circuit breaker!
    // AND reporting unleased `sim-1` as `"active"` MUST NOT create a zombie active slot!
    const hbRes = scheduler.upsertNodeHeartbeatWithDrift(
      {
        nodeId: "bm-flaky",
        tier: "bare-metal",
        endpointUrl: "http://10.0.6.1:8788",
        maxActiveSlots: 3,
        maxWarmSlots: 3,
        freeRamPct: 80,
        slots: [{ slotId: "sim-1", state: "active", installedBundleIds: [] }],
      },
      t0 + 5_000,
    );
    assert.equal(hbRes.node.consecutiveFailures, 2);
    assert.equal(hbRes.node.circuitOpenUntilMs, t0 + 31_500);
    assert.equal(hbRes.driftSlotsToPark.length, 1);
    assert.equal(hbRes.driftSlotsToPark[0]?.slotId, "sim-1");
    assert.equal(scheduler.getSlot("bm-flaky", "sim-1")?.state, "frozen");

    // Still circuit-blocked before cooldown expires.
    const blocked = scheduler.acquire({ owner: "ci-3" }, t0 + 10_000);
    assert.equal(blocked.ok, false);
    if (!blocked.ok) {
      assert.equal(blocked.code, "CIRCUIT_BREAKER_OPEN");
    }

    // After cooldown expires, half-open probe succeeds -> recordNodeDispatchSuccess clears circuit!
    const recovered = scheduler.acquire({ owner: "ci-4", ttlMs: 10_000 }, t0 + 35_000);
    assert.equal(recovered.ok, true);
    scheduler.recordNodeDispatchSuccess("bm-flaky");
    const clearedNode = scheduler.getNode("bm-flaky");
    assert.equal(clearedNode?.consecutiveFailures, 0);
    assert.equal(clearedNode?.circuitOpenUntilMs, null);

    // Renew after expiry returns reapedTransitions so coordinator never drops park dispatches.
    assert.ok(recovered.ok);
    const expiredRenew = scheduler.renew(recovered.lease.leaseId, 10_000, t0 + 50_000);
    assert.equal(expiredRenew.ok, false);
    if (!expiredRenew.ok) {
      assert.equal(expiredRenew.code, "LEASE_EXPIRED");
      assert.equal(expiredRenew.reapedTransitions?.length, 1);
      assert.equal(expiredRenew.reapedTransitions?.[0]?.leaseId, recovered.lease.leaseId);
    }
  });

  it("enforces monotonic fenceTokens, owner/bundleId idempotency scoping, provisioning deadlines, peek/commit, and sleeping drift parkAction", () => {
    const scheduler = new FleetScheduler({
      coldBootTimeoutMs: 180_000,
      provisioningTimeoutMs: 25_000,
    });
    const t0 = 1_700_000_000_000;

    scheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-round3",
        tier: "bare-metal",
        endpointUrl: "https://bm-r3.fleet.example.com",
        maxActiveSlots: 2,
        maxWarmSlots: 2,
        freeRamPct: 80,
        slots: [{ slotId: "sim-sleep", state: "sleeping", installedBundleIds: [] }],
      },
      t0,
    );
    // peekMutations does NOT clear dirty sets until commitMutations() is called!
    const peek1 = scheduler.peekMutations();
    assert.equal(peek1.hasChanges, true);
    const peek2 = scheduler.peekMutations();
    assert.equal(peek2.upsertNodes.length, peek1.upsertNodes.length);
    scheduler.commitMutations();
    assert.equal(scheduler.peekMutations().hasChanges, false);

    // LOW #2: Unleased drift from `prev.state === "sleeping"` emits `parkAction: "stop"` matching nextState="sleeping"
    const drift = scheduler.upsertNodeHeartbeatWithDrift(
      {
        nodeId: "bm-round3",
        tier: "bare-metal",
        endpointUrl: "https://bm-r3.fleet.example.com",
        maxActiveSlots: 2,
        maxWarmSlots: 2,
        freeRamPct: 80,
        slots: [{ slotId: "sim-sleep", state: "active", installedBundleIds: [] }],
      },
      t0 + 1_000,
    );
    assert.equal(drift.driftSlotsToPark.length, 1);
    assert.equal(drift.driftSlotsToPark[0]?.parkAction, "stop");
    assert.equal(scheduler.getSlot("bm-round3", "sim-sleep")?.state, "sleeping");

    // Two-phase provisioning lease with 1h TTL still schedules alarm at provisioningDeadlineMs (25s)!
    const prov = scheduler.acquire(
      {
        owner: "job-A",
        bundleId: "com.acme.a",
        ttlMs: 3_600_000,
        idempotencyKey: "idem-scoped-1",
        provisioning: true,
      },
      t0 + 2_000,
    );
    assert.equal(prov.ok, true);
    if (!prov.ok) throw new Error("expected ok");
    assert.equal(prov.lease.status, "provisioning");
    assert.equal(prov.lease.provisioningDeadlineMs, t0 + 27_000);
    assert.ok(prov.lease.fenceToken >= 1);
    assert.equal(scheduler.nextAlarmMs(), t0 + 27_000);

    // Different owner reusing the same idempotencyKey MUST fail with IDEMPOTENCY_KEY_CONFLICT!
    const conflictOwner = scheduler.acquire(
      {
        owner: "job-B",
        bundleId: "com.acme.a",
        idempotencyKey: "idem-scoped-1",
      },
      t0 + 3_000,
    );
    assert.equal(conflictOwner.ok, false);
    if (!conflictOwner.ok) {
      assert.equal(conflictOwner.code, "IDEMPOTENCY_KEY_CONFLICT");
    }

    // Overlong >128 char idempotencyKey is rejected with INVALID_REQUEST.
    const tooLongKey = scheduler.acquire(
      {
        owner: "job-A",
        idempotencyKey: "k".repeat(129),
      },
      t0 + 3_000,
    );
    assert.equal(tooLongKey.ok, false);
    if (!tooLongKey.ok) {
      assert.equal(tooLongKey.code, "INVALID_REQUEST");
    }

    // Reap at provisioningDeadlineMs (25s) frees the stuck provisioning lease well before 1h TTL!
    const reapedProv = scheduler.reapExpired(t0 + 27_000);
    assert.equal(reapedProv.reaped.length, 1);
    assert.equal(reapedProv.reaped[0]?.leaseId, prov.lease.leaseId);
    assert.equal(reapedProv.reaped[0]?.fenceToken, prov.lease.fenceToken);

    // Re-acquiring the same slot monotonically increases fenceToken!
    const second = scheduler.acquire(
      {
        owner: "job-A",
        bundleId: "com.acme.a",
        idempotencyKey: "idem-scoped-1",
      },
      t0 + 28_000,
    );
    assert.equal(second.ok, true);
    if (!second.ok) throw new Error("expected second acquire");
    assert.ok(second.lease.fenceToken > prov.lease.fenceToken);

    // Replay with mismatched bundleId returns IDEMPOTENCY_KEY_CONFLICT!
    const conflictBundle = scheduler.acquire(
      {
        owner: "job-A",
        bundleId: "com.acme.other",
        idempotencyKey: "idem-scoped-1",
      },
      t0 + 29_000,
    );
    assert.equal(conflictBundle.ok, false);
    if (!conflictBundle.ok) {
      assert.equal(conflictBundle.code, "IDEMPOTENCY_KEY_CONFLICT");
    }

    // Round 4 MEDIUM #1 & HIGH #2:
    // - Recovering/reaping/releasing a bare-metal `cold_boot` provisioning lease transitions the
    //   unbooted slot to "sleeping" + parkAction "stop" (NEVER "frozen"/"freeze" even when maxWarmSlots > 0).
    // - `recoverOrphanedProvisioningLeases(nowMs, excludeLeaseIds)` protects live in-flight leases!
    const coldScheduler = new FleetScheduler({ provisioningTimeoutMs: 20_000 });
    coldScheduler.upsertNodeHeartbeat(
      {
        nodeId: "bm-cold-stop",
        tier: "bare-metal",
        endpointUrl: "https://bm-cold-stop.fleet.example.com",
        maxActiveSlots: 2,
        maxWarmSlots: 2,
        maxConcurrentColdBoots: 2,
        freeRamPct: 80,
      },
      t0,
    );
    const liveCold = coldScheduler.acquire(
      { owner: "live-cold", provisioning: true, ttlMs: 300_000 },
      t0 + 1_000,
    );
    const orphanCold = coldScheduler.acquire(
      { owner: "orphan-cold", provisioning: true, ttlMs: 300_000 },
      t0 + 1_100,
    );
    assert.equal(liveCold.ok, true);
    assert.equal(orphanCold.ok, true);
    if (!liveCold.ok || !orphanCold.ok) throw new Error("expected cold acquires");
    assert.equal(liveCold.wakeAction, "cold_boot");
    assert.equal(orphanCold.wakeAction, "cold_boot");

    // Exclude liveCold -> ONLY orphanCold is recovered, and its unbooted slot stops to "sleeping"!
    const recovered = coldScheduler.recoverOrphanedProvisioningLeases(
      t0 + 2_000,
      new Set([liveCold.lease.leaseId]),
    );
    assert.equal(recovered.length, 1);
    assert.equal(recovered[0]?.leaseId, orphanCold.lease.leaseId);
    assert.equal(recovered[0]?.parkAction, "stop");
    assert.equal(recovered[0]?.newSlotState, "sleeping");
    assert.equal(
      coldScheduler.getSlot("bm-cold-stop", orphanCold.slot.slotId)?.state,
      "sleeping",
    );
    // Live provisioning lease survived recovery untouched!
    assert.equal(
      coldScheduler.getLease(liveCold.lease.leaseId)?.status,
      "provisioning",
    );
  });

  it("maintains exact O(1) index invariants across 500 mixed acquire/activate/renew/release/rollback/reap/heartbeat ops at 300-slot scale", () => {
    const sched = new FleetScheduler({
      defaultLeaseTtlMs: 30_000,
      coldBootTimeoutMs: 60_000,
      provisioningTimeoutMs: 15_000,
    });
    const t0 = 1_700_500_000_000;

    for (let n = 0; n < 10; n += 1) {
      sched.upsertNodeHeartbeat(
        {
          nodeId: `bm-${String(n + 1).padStart(2, "0")}`,
          tier: "bare-metal",
          endpointUrl: `https://bm-${n + 1}.example.invalid`,
          maxActiveSlots: 25,
          maxWarmSlots: 20,
          freeRamPct: 45 + (n % 4) * 5,
          slots: Array.from({ length: 20 }, (_, i) => ({
            slotId: `slot-${String(i + 1).padStart(3, "0")}`,
            state: "frozen" as const,
            installedBundleIds: i % 4 === 0 ? ["com.app.alpha"] : [],
            rotationRecommended: i % 9 === 0,
          })),
        },
        t0,
      );
    }
    sched.upsertNodeHeartbeat(
      {
        nodeId: "cf-burst-01",
        tier: "cf-container",
        endpointUrl: "https://cf-burst-01.example.invalid",
        maxActiveSlots: 50,
        freeRamPct: 100,
      },
      t0,
    );
    sched.drainMutations();

    const activeIds: Array<{ id: string; expiresAtMs: number }> = [];
    const pruneExpiredTracked = (ts: number) => {
      for (let i = activeIds.length - 1; i >= 0; i -= 1) {
        if (activeIds[i].expiresAtMs <= ts) activeIds.splice(i, 1);
      }
    };
    const assertInvariants = (ts: number) => {
      const snap = sched.exportState();
      const status = sched.getStatus(ts);
      const truthActive = snap.slots.filter((s) => s.state === "active").length;
      const truthFrozen = snap.slots.filter((s) => s.state === "frozen").length;
      let truthSleeping = 0;
      for (const n of snap.nodes) {
        const nSlots = snap.slots.filter((s) => s.nodeId === n.nodeId);
        const nAct = nSlots.filter((s) => s.state === "active").length;
        const nFrz = nSlots.filter((s) => s.state === "frozen").length;
        const nRot = nSlots.filter((s) => s.state === "rotating").length;
        const nSlp = nSlots.filter((s) => s.state === "sleeping").length;
        truthSleeping += Math.max(nSlp, Math.max(0, n.maxActiveSlots - nAct - nFrz - nRot));
      }
      assert.equal(status.totals.activeSlots, truthActive);
      assert.equal(status.totals.frozenSlots, truthFrozen);
      assert.equal(status.totals.sleepingSlots, truthSleeping);
      assert.equal(status.totals.activeLeases, snap.leases.length);

      let truthMinAlarm: number | null = null;
      for (const l of snap.leases) {
        const eff =
          l.status === "provisioning" && l.provisioningDeadlineMs !== null
            ? Math.min(l.expiresAtMs, l.provisioningDeadlineMs)
            : l.expiresAtMs;
        if (truthMinAlarm === null || eff < truthMinAlarm) truthMinAlarm = eff;
      }
      for (const s of snap.slots) {
        if (s.coldBootStartedAtMs !== null) {
          const cbDeadline = s.coldBootStartedAtMs + 60_000;
          if (truthMinAlarm === null || cbDeadline < truthMinAlarm) truthMinAlarm = cbDeadline;
        }
      }
      assert.equal(sched.nextAlarmMs(), truthMinAlarm);
      assert.equal(status.nextAlarmMs, truthMinAlarm);
    };

    let now = t0 + 100;
    for (let step = 0; step < 500; step += 1) {
      now += 100;
      const op = step % 5;
      if (op === 0 || op === 1 || activeIds.length < 40) {
        const res = sched.acquire(
          {
            owner: `worker-${step}`,
            bundleId: step % 3 === 0 ? "com.app.alpha" : undefined,
            ttlMs: 10_000 + (step % 7) * 5_000,
            provisioning: step % 2 === 0,
          },
          now,
        );
        pruneExpiredTracked(now);
        assert.equal(res.ok, true);
        if (res.ok) {
          if (step % 11 === 0) {
            const rb = sched.rollbackFailedAcquire(res.lease.leaseId, {
              deleteCreatedSlot: res.createdSlot,
              restoreSlotState: res.previousSlotState,
              revertBundleId: res.addedBundleId,
              recordNodeFailure: false,
            }, now);
            assert.equal(rb.ok, true);
          } else {
            if (res.lease.status === "provisioning") {
              const act = sched.activateProvisionedLease(
                res.lease.leaseId,
                { completeColdBoot: true },
                now,
              );
              assert.equal(act.ok, true);
            }
            activeIds.push({ id: res.lease.leaseId, expiresAtMs: res.lease.expiresAtMs });
          }
        }
      } else if (op === 2 && activeIds.length > 0) {
        pruneExpiredTracked(now);
        if (activeIds.length > 0) {
          const entry = activeIds[step % activeIds.length];
          const ren = sched.renew(entry.id, 40_000, now);
          assert.equal(ren.ok, true);
          if (ren.ok) entry.expiresAtMs = ren.lease.expiresAtMs;
        }
      } else if (op === 3 && activeIds.length > 0) {
        pruneExpiredTracked(now);
        if (activeIds.length > 0) {
          const entry = activeIds.shift()!;
          const rel = sched.release(entry.id, now);
          assert.equal(rel.ok, true);
        }
      } else {
        sched.reapExpired(now);
        pruneExpiredTracked(now);
      }
      if (step % 50 === 0) {
        sched.drainMutations();
        assertInvariants(now);
      }
    }

    assertInvariants(now);
  });
});

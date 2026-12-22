// MIT License — Copyright (c) 2026 minpeter
//
// End-to-end integration tests for `FleetCoordinatorDO`, Worker edge router,
// and `BurstSimulatorContainer`:
// - Real SQLite (`node:sqlite` `DatabaseSync`) persistence across DO restarts & `alarm()`
// - O(1) incremental SQLite write-count verification at 300-slot scale
// - DO interleaving guards across `await fetch()` (pre-dispatch alarm, Idempotency-Key coalescing,
//   release/expiry mid-dispatch compensation parking, `409 LEASE_PROVISIONING`)
// - Reap transition flushing inside `acquire()` and `renew()` (never dropping burst `$0` sleep)
// - Fail-closed auth, strict token separation, pre-DO Worker edge auth & `ALLOWED_FLEET_IDS`
// - Transactional rollback, circuit breaker & cross-tier bare-metal -> CF Containers failover
// - `BurstSimulatorContainer` SQLite persistence across DO evictions, `/health` readiness backoff,
//   `/boot` dispatch, `content-length` hygiene, streaming proxy & idle `alarm()` auto-destroy
// - Slot-scoped `/proxy/:leaseId/*` isolation (blocks cross-slot & control-plane escalation),
//   real `101` WebSocket passthrough, `FLEET_API_TOKEN` stripping & streaming bodies
// - Hardened IPv4/IPv6/IPv4-mapped/trailing-dot SSRF validation + `ALLOWED_ENDPOINT_HOST_SUFFIXES`

import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import { createNodeAgentServer } from "../node-agent/src/agent.ts";
import {
  buildBurstNodeId,
  BurstSimulatorContainer,
  type CloudflareContainerHandle,
  type ContainerDurableObjectState,
} from "../worker/src/burst-container.ts";
import workerDefault, {
  canonicalizeAndAuthorizeProxyPath,
  FleetCoordinatorDO,
  type DurableObjectNamespace,
  type DurableObjectState,
  type DurableObjectStub,
  type SqlStorage,
} from "../worker/src/index.ts";

/**
 * Real SQLite adapter implementing Cloudflare Durable Object `ctx.storage`
 * via Node 22+/26+ built-in `node:sqlite` (`DatabaseSync`), with SQL statement counting.
 */
function createSqliteDurableObjectState(db = new DatabaseSync(":memory:")) {
  let scheduledAlarmMs: number | null = null;
  let writeStatements = 0;
  let readStatements = 0;

  const sql: SqlStorage = {
    exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]) {
      const trimmed = query.trim();
      const stmt = db.prepare(trimmed);
      const isQuery = /^(SELECT|PRAGMA)\b/i.test(trimmed);
      if (isQuery) {
        readStatements += 1;
        const rows = stmt.all(...(bindings as never[])) as T[];
        return { toArray: () => rows };
      }
      if (/^(INSERT|UPDATE|DELETE|REPLACE)\b/i.test(trimmed)) {
        writeStatements += 1;
      }
      stmt.run(...(bindings as never[]));
      return { toArray: () => [] as T[] };
    },
  };

  const state: DurableObjectState = {
    storage: {
      sql,
      async getAlarm() {
        return scheduledAlarmMs;
      },
      async setAlarm(time: number | Date) {
        scheduledAlarmMs = typeof time === "number" ? time : time.getTime();
      },
      async deleteAlarm() {
        scheduledAlarmMs = null;
      },
      transactionSync<T>(closure: () => T): T {
        db.exec("BEGIN IMMEDIATE");
        try {
          const out = closure();
          db.exec("COMMIT");
          return out;
        } catch (err) {
          db.exec("ROLLBACK");
          throw err;
        }
      },
    },
  };

  return {
    db,
    state,
    getAlarmSync: () => scheduledAlarmMs,
    getCounters: () => ({ writeStatements, readStatements }),
    resetCounters: () => {
      writeStatements = 0;
      readStatements = 0;
    },
  };
}

/**
 * Real SQLite-backed Cloudflare Containers DO namespace harness backed by a real local HTTP
 * `node-agent`, supporting simulated startup readiness lag and DO cold eviction/rehydration.
 */
function createSimulatedBurstNamespace(options: {
  upstreamBaseUrl: string;
  agentToken: string;
  nowMs: () => number;
  sleepAfterMs?: number;
  readyFailCount?: number;
}) {
  const instances = new Map<
    string,
    {
      db: DatabaseSync;
      ctx: ContainerDurableObjectState;
      doInstance: BurstSimulatorContainer;
      recreateDo: () => BurstSimulatorContainer;
      getRunning: () => boolean;
      getStarts: () => number;
      getDestroys: () => number;
      getAlarm: () => number | null;
      getForwardedPaths: () => string[];
      closeDb: () => void;
    }
  >();

  const namespace: DurableObjectNamespace = {
    idFromName(name: string) {
      return name;
    },
    get(id: unknown): DurableObjectStub {
      const key = String(id);
      let entry = instances.get(key);
      if (!entry) {
        const db = new DatabaseSync(":memory:");
        const sqliteHarness = createSqliteDurableObjectState(db);
        let running = false;
        let starts = 0;
        let destroys = 0;
        let remainingHealthFails = options.readyFailCount ?? 0;
        const forwardedPaths: string[] = [];

        const containerHandle: CloudflareContainerHandle = {
          get running() {
            return running;
          },
          start() {
            running = true;
            starts += 1;
            remainingHealthFails = options.readyFailCount ?? 0;
          },
          async destroy() {
            running = false;
            destroys += 1;
          },
          getTcpPort(_port: number) {
            return {
              async fetch(req: Request): Promise<Response> {
                const parsed = new URL(req.url);
                forwardedPaths.push(`${req.method.toUpperCase()} ${parsed.pathname}`);
                if (parsed.pathname === "/health" && remainingHealthFails > 0) {
                  remainingHealthFails -= 1;
                  throw new Error("ECONNREFUSED container still booting");
                }
                const target = `${options.upstreamBaseUrl.replace(/\/+$/, "")}${parsed.pathname}${parsed.search}`;
                const headers = new Headers(req.headers);
                headers.set("authorization", `Bearer ${options.agentToken}`);
                const method = req.method.toUpperCase();
                const hasBody =
                  method !== "GET" && method !== "HEAD" && req.body !== null;
                const init: RequestInit & { duplex?: "half" } = {
                  method,
                  headers,
                };
                if (hasBody) {
                  init.body = req.body;
                  init.duplex = "half";
                }
                return fetch(target, init);
              },
            };
          },
        };

        const ctx: ContainerDurableObjectState = {
          ...sqliteHarness.state,
          container: containerHandle,
        };

        const makeDo = () =>
          new BurstSimulatorContainer(ctx, {
            FLEET_AGENT_TOKEN: options.agentToken,
            BURST_SLEEP_AFTER_MS: String(options.sleepAfterMs ?? 60_000),
            BURST_READY_TIMEOUT_MS: "5000",
            BURST_READY_INITIAL_DELAY_MS: "1",
            nowMs: options.nowMs,
            sleepImpl: async () => {},
          });

        const initialDo = makeDo();

        entry = {
          db,
          ctx,
          doInstance: initialDo,
          recreateDo: () => {
            entry!.doInstance = makeDo();
            return entry!.doInstance;
          },
          getRunning: () => running,
          getStarts: () => starts,
          getDestroys: () => destroys,
          getAlarm: () => sqliteHarness.getAlarmSync(),
          getForwardedPaths: () => [...forwardedPaths],
          closeDb: () => db.close(),
        };
        instances.set(key, entry);
      }

      return {
        fetch(input: RequestInfo | URL, init?: RequestInit) {
          const req =
            input instanceof Request ? input : new Request(input, init);
          return entry!.doInstance.fetch(req);
        },
      };
    },
  };

  return {
    namespace,
    instances,
    closeAll: () => {
      for (const inst of instances.values()) {
        inst.closeDb();
      }
    },
  };
}

describe("FleetCoordinatorDO — SQLite persistence, concurrency safety, security, burst & proxy", () => {
  it("persists nodes/leases in SQLite across DO restarts, renews leases, and reaps via alarm()", async () => {
    const harness = createSqliteDurableObjectState();
    let nowMs = 1_700_000_000_000;

    const env = {
      FLEET_API_TOKEN: "api-secret-token",
      FLEET_AGENT_TOKEN: "agent-secret-token",
      nowMs: () => nowMs,
    };

    const do1 = new FleetCoordinatorDO(harness.state, env);

    // Unauthorized request must be rejected with 401 BEFORE hydrating SQLite.
    const unauth = await do1.fetch(new Request("https://fleet.local/fleet/status"));
    assert.equal(unauth.status, 401);
    assert.equal(harness.getCounters().readStatements, 0);

    // Register 1 bare-metal node + 1 burst container node via POST /nodes/heartbeat.
    const hbBm = await do1.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer agent-secret-token",
        },
        body: JSON.stringify({
          nodeId: "bm-hetzner-1",
          tier: "bare-metal",
          endpointUrl: "http://127.0.0.1:19999",
          maxActiveSlots: 1,
          maxWarmSlots: 1,
          freeRamPct: 72,
          slots: [
            {
              slotId: "slot-001",
              state: "frozen",
              installedBundleIds: ["com.acme.pay"],
            },
          ],
        }),
      }),
    );
    assert.equal(hbBm.status, 200);

    const hbBurst = await do1.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer agent-secret-token",
        },
        body: JSON.stringify({
          nodeId: "cf-burst-1",
          tier: "cf-container",
          endpointUrl: "https://burst.containers.internal",
          instanceType: "standard-3",
          hourlyCostUsd: 0.22,
          maxActiveSlots: 5,
          freeRamPct: 100,
        }),
      }),
    );
    assert.equal(hbBurst.status, 200);

    // Acquire 2 leases: 1st -> bare-metal (affinity hit), 2nd -> cf-container burst.
    const acq1Res = await do1.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-secret-token",
          "idempotency-key": "idem-alpha-1",
        },
        body: JSON.stringify({
          owner: "agent-alpha",
          bundleId: "com.acme.pay",
          leaseId: "caller-supplied-should-be-stripped",
          ttlMs: 30_000,
        }),
      }),
    );
    assert.equal(acq1Res.status, 201);
    const acq1 = (await acq1Res.json()) as {
      lease: { leaseId: string; tier: string; expiresAtMs: number };
      affinityHit: boolean;
      proxyUrl: string;
    };
    assert.equal(acq1.lease.tier, "bare-metal");
    assert.equal(acq1.affinityHit, true);
    assert.notEqual(acq1.lease.leaseId, "caller-supplied-should-be-stripped");
    assert.equal(acq1.proxyUrl, `/proxy/${acq1.lease.leaseId}`);

    // Idempotent retry returns 200 with identical leaseId (zero duplicate leases).
    const idemRetry = await do1.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-secret-token",
          "idempotency-key": "idem-alpha-1",
        },
        body: JSON.stringify({
          owner: "agent-alpha",
          bundleId: "com.acme.pay",
          ttlMs: 30_000,
        }),
      }),
    );
    assert.equal(idemRetry.status, 200);
    const idemBody = (await idemRetry.json()) as {
      idempotentReplay: boolean;
      lease: { leaseId: string };
    };
    assert.equal(idemBody.idempotentReplay, true);
    assert.equal(idemBody.lease.leaseId, acq1.lease.leaseId);

    const acq2Res = await do1.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-secret-token",
        },
        body: JSON.stringify({
          owner: "agent-beta",
          ttlMs: 20_000,
        }),
      }),
    );
    assert.equal(acq2Res.status, 201);
    const acq2 = (await acq2Res.json()) as {
      lease: { leaseId: string; tier: string; expiresAtMs: number };
    };
    assert.equal(acq2.lease.tier, "cf-container");
    assert.equal(harness.getAlarmSync(), nowMs + 20_000);

    // Simulate Durable Object eviction & cold restart on the SAME SQLite DB!
    const do2 = new FleetCoordinatorDO(harness.state, env);

    nowMs += 5_000;
    const renewRes = await do2.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(acq1.lease.leaseId)}/renew`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer api-secret-token",
          },
          body: JSON.stringify({ ttlMs: 45_000 }),
        },
      ),
    );
    assert.equal(renewRes.status, 200);
    const renewed = (await renewRes.json()) as {
      lease: { renewCount: number; expiresAtMs: number };
    };
    assert.equal(renewed.lease.renewCount, 1);
    assert.equal(renewed.lease.expiresAtMs, nowMs + 45_000);

    // Advance past acq2 expiry and fire DO alarm().
    nowMs = 1_700_000_020_500;
    await do2.alarm();

    const statusAfterAlarm1 = (await (
      await do2.fetch(
        new Request("https://fleet.local/fleet/status", {
          headers: { authorization: "Bearer api-secret-token" },
        }),
      )
    ).json()) as {
      totals: { activeLeases: number; estimatedHourlyUsd: number };
      bareMetal: { activeSlots: number };
      burstContainer: { activeSlots: number; hourlyUsd: number };
    };

    assert.equal(statusAfterAlarm1.totals.activeLeases, 1);
    assert.equal(statusAfterAlarm1.bareMetal.activeSlots, 1);
    assert.equal(statusAfterAlarm1.burstContainer.activeSlots, 0);
    assert.equal(statusAfterAlarm1.burstContainer.hourlyUsd, 0);
    assert.equal(statusAfterAlarm1.totals.estimatedHourlyUsd, 0.002);
    assert.equal(harness.getAlarmSync(), renewed.lease.expiresAtMs);

    // Release lease 1 explicitly -> alarm cleared, bare-metal slot frozen.
    const relRes = await do2.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(acq1.lease.leaseId)}/release`,
        {
          method: "POST",
          headers: { authorization: "Bearer api-secret-token" },
        },
      ),
    );
    assert.equal(relRes.status, 200);
    assert.equal(harness.getAlarmSync(), null);

    harness.db.close();
  });

  it("performs O(1) incremental SQLite row writes (<= 4 SQL writes per op) even with 300 slots loaded", async () => {
    const harness = createSqliteDurableObjectState();
    const nowMs = 1_700_000_000_000;
    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: "api-tok",
      FLEET_AGENT_TOKEN: "agent-tok",
      nowMs: () => nowMs,
    });

    for (let n = 1; n <= 4; n += 1) {
      const slots = Array.from({ length: 50 }, (_, idx) => ({
        slotId: `bm${n}-${String(idx + 1).padStart(3, "0")}`,
        state: "frozen",
        installedBundleIds: [],
      }));
      const r = await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer agent-tok",
          },
          body: JSON.stringify({
            nodeId: `bm-${n}`,
            tier: "bare-metal",
            endpointUrl: `http://10.0.10.${n}:8788`,
            maxActiveSlots: 50,
            maxWarmSlots: 50,
            freeRamPct: 65,
            slots,
          }),
        }),
      );
      assert.equal(r.status, 200);
    }

    for (let i = 0; i < 100; i += 1) {
      const r = await doInstance.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer api-tok",
          },
          body: JSON.stringify({ owner: `seed-${i}`, ttlMs: 120_000 }),
        }),
      );
      assert.equal(r.status, 201);
    }

    harness.resetCounters();
    const acqRes = await doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
        },
        body: JSON.stringify({ owner: "measured-worker", ttlMs: 120_000 }),
      }),
    );
    assert.equal(acqRes.status, 201);
    assert.ok(harness.getCounters().writeStatements <= 4);
    const acqBody = (await acqRes.json()) as { lease: { leaseId: string } };

    harness.resetCounters();
    const renRes = await doInstance.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(acqBody.lease.leaseId)}/renew`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer api-tok",
          },
          body: JSON.stringify({ ttlMs: 180_000 }),
        },
      ),
    );
    assert.equal(renRes.status, 200);
    assert.ok(harness.getCounters().writeStatements <= 2);

    harness.resetCounters();
    const relRes = await doInstance.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(acqBody.lease.leaseId)}/release`,
        {
          method: "POST",
          headers: { authorization: "Bearer api-tok" },
        },
      ),
    );
    assert.equal(relRes.status, 200);
    assert.ok(harness.getCounters().writeStatements <= 2);

    harness.db.close();
  });

  it("guards DO input-gate interleaving across await fetch(): pre-dispatch alarm, Idempotency-Key coalescing & mid-dispatch release compensation", async () => {
    const harness = createSqliteDurableObjectState();
    let nowMs = 1_700_000_000_000;
    const dispatchedActions: string[] = [];
    let alarmScheduledBeforeDispatch: number | null = null;
    let releaseDispatchGate!: () => void;
    let dispatchStartedResolve!: () => void;
    let mode: "succeed" | "fail" = "succeed";

    const resetGate = () => {
      const started = new Promise<void>((r) => {
        dispatchStartedResolve = r;
      });
      const gate = new Promise<void>((r) => {
        releaseDispatchGate = r;
      });
      return { started, gate };
    };

    let currentGate = resetGate();

    const slowFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      const parsed = new URL(url);
      dispatchedActions.push(parsed.pathname);
      if (parsed.pathname.endsWith("/thaw")) {
        alarmScheduledBeforeDispatch = harness.getAlarmSync();
        dispatchStartedResolve();
        await currentGate.gate;
        if (mode === "fail") {
          return new Response("backend crash", { status: 503 });
        }
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: "api-tok",
      FLEET_AGENT_TOKEN: "agent-tok",
      DISPATCH_NODE_ACTIONS: "true",
      MAX_ACQUIRE_ATTEMPTS: "1",
      fetchImpl: slowFetch,
      nowMs: () => nowMs,
    });

    await doInstance.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer agent-tok",
        },
        body: JSON.stringify({
          nodeId: "bm-slow",
          tier: "bare-metal",
          endpointUrl: "http://127.0.0.1:19995",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          freeRamPct: 80,
          slots: [
            { slotId: "sim-1", state: "frozen", installedBundleIds: [] },
            { slotId: "sim-2", state: "frozen", installedBundleIds: [] },
          ],
        }),
      }),
    );

    // Scenario A: Concurrent Idempotency-Key while Request 1 fails -> Request 2 MUST NOT return a deleted lease!
    mode = "fail";
    const req1FailPromise = doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
          "idempotency-key": "idem-fail-race",
        },
        body: JSON.stringify({ owner: "c1", ttlMs: 10_000 }),
      }),
    );
    await currentGate.started;
    // Alarm MUST already be set BEFORE external fetch completes!
    assert.equal(alarmScheduledBeforeDispatch, nowMs + 10_000);

    // Request 2 arrives mid-dispatch with the SAME Idempotency-Key.
    const req2FailPromise = doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
          "idempotency-key": "idem-fail-race",
        },
        body: JSON.stringify({ owner: "c1", ttlMs: 10_000 }),
      }),
    );

    releaseDispatchGate();
    const [r1Fail, r2Fail] = await Promise.all([req1FailPromise, req2FailPromise]);
    assert.equal(r1Fail.status, 502);
    assert.equal(r2Fail.status, 502); // Never returned a deleted lease!

    // Scenario B: Concurrent Idempotency-Key while Request 1 succeeds -> coalesced 200 replay AFTER ready!
    mode = "succeed";
    currentGate = resetGate();
    const req1OkPromise = doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
          "idempotency-key": "idem-ok-race",
        },
        body: JSON.stringify({ owner: "c2", ttlMs: 20_000 }),
      }),
    );
    await currentGate.started;

    // While provisioning, proxy on the provisioning lease MUST return 409 LEASE_PROVISIONING.
    const midStatus = (await (
      await doInstance.fetch(
        new Request("https://fleet.local/fleet/status", {
          headers: { authorization: "Bearer api-tok" },
        }),
      )
    ).json()) as { totals: { activeLeases: number } };
    assert.equal(midStatus.totals.activeLeases, 1);

    const req2OkPromise = doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
          "idempotency-key": "idem-ok-race",
        },
        body: JSON.stringify({ owner: "c2", ttlMs: 20_000 }),
      }),
    );

    releaseDispatchGate();
    const [r1Ok, r2Ok] = await Promise.all([req1OkPromise, req2OkPromise]);
    assert.equal(r1Ok.status, 201);
    assert.equal(r2Ok.status, 200);
    const b1 = (await r1Ok.json()) as { lease: { leaseId: string; status: string } };
    const b2 = (await r2Ok.json()) as {
      idempotentReplay: boolean;
      lease: { leaseId: string };
    };
    assert.equal(b1.lease.status, "active");
    assert.equal(b2.idempotentReplay, true);
    assert.equal(b2.lease.leaseId, b1.lease.leaseId);

    // Scenario C: Lease expires mid-dispatch -> Request returns 410 and immediately parks the slot!
    currentGate = resetGate();
    dispatchedActions.length = 0;
    const reqExpirePromise = doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
        },
        body: JSON.stringify({ owner: "c3-short-ttl", ttlMs: 1_000 }),
      }),
    );
    await currentGate.started;
    // Advance clock past the 1s TTL while `thaw` is still running on the slow host!
    nowMs += 5_000;
    releaseDispatchGate();

    const rExpired = await reqExpirePromise;
    assert.equal(rExpired.status, 410);
    assert.ok(
      dispatchedActions.some((p) => p.endsWith("/freeze")),
      `Expected compensation /freeze park, saw: ${dispatchedActions.join(", ")}`,
    );

    harness.db.close();
  });

  it("flushes reaped expired transitions during acquire() and renew() so expired burst containers always destroy to $0", async () => {
    const agentToken = "reap-agent-tok";
    const apiToken = "reap-api-tok";
    let nowMs = 1_700_000_000_000;

    const burstBackingAgent = createNodeAgentServer({
      nodeId: "cf-burst-reap-backing",
      host: "127.0.0.1",
      port: 0,
      authToken: agentToken,
      dryRun: true,
      maxActiveSlots: 4,
    });
    await new Promise<void>((resolve) =>
      burstBackingAgent.server.listen(0, "127.0.0.1", resolve),
    );

    const burstNs = createSimulatedBurstNamespace({
      upstreamBaseUrl: burstBackingAgent.getAddressUrl(),
      agentToken,
      nowMs: () => nowMs,
      sleepAfterMs: 60_000,
    });
    const harness = createSqliteDurableObjectState();

    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      BURST_CONTAINER: burstNs.namespace,
      nowMs: () => nowMs,
    });

    try {
      await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId: "cf-burst-reap",
            tier: "cf-container",
            endpointUrl: "https://burst.containers.internal",
            maxActiveSlots: 4,
            freeRamPct: 100,
          }),
        }),
      );

      // Acquire two burst leases: short (5s TTL) and long (60s TTL).
      const acqShort = (await (
        await doInstance.fetch(
          new Request("https://fleet.local/leases/acquire", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ owner: "short-job", ttlMs: 5_000 }),
          }),
        )
      ).json()) as { lease: { leaseId: string; nodeId: string; slotId: string } };

      const acqLong = (await (
        await doInstance.fetch(
          new Request("https://fleet.local/leases/acquire", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ owner: "long-job", ttlMs: 60_000 }),
          }),
        )
      ).json()) as { lease: { leaseId: string; nodeId: string; slotId: string } };

      const shortInst = burstNs.instances.get(
        `${acqShort.lease.nodeId}::${acqShort.lease.slotId}`,
      );
      assert.equal(shortInst?.getRunning(), true);

      // Advance past short lease expiry WITHOUT firing alarm(); call renew() on long lease!
      // Renew MUST dispatch `/sleep` to destroy `shortInst` back to $0!
      nowMs += 6_000;
      const renewRes = await doInstance.fetch(
        new Request(
          `https://fleet.local/leases/${encodeURIComponent(acqLong.lease.leaseId)}/renew`,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ ttlMs: 30_000 }),
          },
        ),
      );
      assert.equal(renewRes.status, 200);
      assert.equal(shortInst?.getRunning(), false);
      assert.equal(shortInst?.getDestroys(), 1);

      // Now expire `acqLong` and call `acquire()` on a fresh owner BEFORE `alarm()` fires ->
      // Acquire MUST destroy `longInst` before/during allocation (never drop reaped transition)!
      const longInst = burstNs.instances.get(
        `${acqLong.lease.nodeId}::${acqLong.lease.slotId}`,
      );
      assert.equal(longInst?.getRunning(), true);
      nowMs += 31_000;

      const acqNext = await doInstance.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "next-job", ttlMs: 10_000 }),
        }),
      );
      assert.equal(acqNext.status, 201);
      assert.equal(longInst?.getDestroys(), 1);
    } finally {
      burstNs.closeAll();
      await burstBackingAgent.close();
      harness.db.close();
    }
  });

  it("rolls back failed thaw dispatches, fails over to BurstSimulatorContainer with readiness polling + /boot, and persists container state across DO evictions & alarm()", async () => {
    const agentToken = "burst-agent-tok";
    const apiToken = "burst-api-tok";
    let nowMs = 1_700_000_000_000;

    const burstBackingAgent = createNodeAgentServer({
      nodeId: "cf-burst-backing",
      host: "127.0.0.1",
      port: 0,
      authToken: agentToken,
      dryRun: true,
      maxActiveSlots: 2,
    });
    await new Promise<void>((resolve) =>
      burstBackingAgent.server.listen(0, "127.0.0.1", resolve),
    );

    // Simulate container taking 2 failed `/health` attempts before Node 22 binds port 8788!
    const burstNs = createSimulatedBurstNamespace({
      upstreamBaseUrl: burstBackingAgent.getAddressUrl(),
      agentToken,
      nowMs: () => nowMs,
      sleepAfterMs: 30_000,
      readyFailCount: 2,
    });

    const harness = createSqliteDurableObjectState();

    const customFetch: typeof fetch = async (input, init) => {
      const urlStr = typeof input === "string" ? input : input.toString();
      if (urlStr.startsWith("http://127.0.0.1:19991/")) {
        return new Response("node overloaded / kernel panic", { status: 503 });
      }
      return fetch(input, init);
    };

    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      CIRCUIT_BREAKER_THRESHOLD: "1",
      CIRCUIT_BREAKER_COOLDOWN_MS: "60000",
      MAX_ACQUIRE_ATTEMPTS: "3",
      BURST_CONTAINER: burstNs.namespace,
      fetchImpl: customFetch,
      nowMs: () => nowMs,
    });

    try {
      await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId: "bm-dead",
            tier: "bare-metal",
            endpointUrl: "http://127.0.0.1:19991",
            maxActiveSlots: 2,
            freeRamPct: 80,
            slots: [{ slotId: "sim-dead-1", state: "frozen", installedBundleIds: [] }],
          }),
        }),
      );

      await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId: "cf-burst-pool",
            tier: "cf-container",
            endpointUrl: "https://burst.containers.internal",
            maxActiveSlots: 5,
            freeRamPct: 100,
          }),
        }),
      );

      const acqRes = await doInstance.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({
            owner: "resilient-ci",
            bundleId: "com.acme.pay",
            ttlMs: 15_000,
          }),
        }),
      );
      assert.equal(acqRes.status, 201);
      const acq = (await acqRes.json()) as {
        lease: { leaseId: string; nodeId: string; slotId: string; tier: string };
        nodeDispatch: { dispatched: boolean; ok: boolean; target: string };
        attempts: number;
        failoverHistory: Array<{
          nodeId: string;
          status?: number;
          circuitOpened: boolean;
        }>;
      };

      assert.equal(acq.attempts, 2);
      assert.equal(acq.failoverHistory.length, 1);
      assert.equal(acq.failoverHistory[0]?.nodeId, "bm-dead");
      assert.equal(acq.failoverHistory[0]?.circuitOpened, true);
      assert.equal(acq.lease.tier, "cf-container");
      assert.equal(acq.nodeDispatch.target, "cf-container-binding");

      const containerEntry = burstNs.instances.get(
        `${acq.lease.nodeId}::${acq.lease.slotId}`,
      );
      assert.ok(containerEntry);
      assert.equal(containerEntry.getRunning(), true);
      assert.equal(containerEntry.getStarts(), 1);
      // Verify readiness polling happened (3 GET /health attempts) AND fresh container dispatched `/boot` (not `/thaw`)!
      const paths = containerEntry.getForwardedPaths();
      assert.equal(
        paths.filter((p) => p === "GET /health").length,
        3,
        `Expected 3 /health readiness checks, saw ${paths.join(", ")}`,
      );
      assert.ok(
        paths.includes(`POST /slots/${acq.lease.slotId}/boot`),
        `Expected ephemeral container to dispatch /boot, saw ${paths.join(", ")}`,
      );

      // Proxy slot-scoped `GET /proxy/:leaseId/slot/:slotId/status` through DO -> BurstSimulatorContainer -> live agent!
      const proxied = await doInstance.fetch(
        new Request(
          `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}/slot/${encodeURIComponent(acq.lease.slotId)}/status`,
          { headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );
      assert.equal(proxied.status, 200);
      assert.equal(proxied.headers.get("x-fleet-proxied-tier"), "cf-container");
      const proxiedBody = (await proxied.json()) as {
        ok: boolean;
        slot: { slotId: string; state: string };
      };
      assert.equal(proxiedBody.ok, true);
      assert.equal(proxiedBody.slot.slotId, acq.lease.slotId);
      assert.equal(proxiedBody.slot.state, "active");

      // Simulate `BurstSimulatorContainer` DO eviction & cold restart on the SAME SQLite DB!
      nowMs += 10_000;
      const rehydratedBurstDo = containerEntry.recreateDo();
      const healthAfterEviction = await rehydratedBurstDo.fetch(
        new Request("https://burst-container.internal/_container/health", {
          headers: { authorization: `Bearer ${agentToken}` },
        }),
      );
      assert.equal(healthAfterEviction.status, 200);
      const bh = (await healthAfterEviction.json()) as {
        running: boolean;
        activeSlotId: string;
        wakeCount: number;
        uptimeMs: number;
      };
      assert.equal(bh.running, true);
      assert.equal(bh.activeSlotId, acq.lease.slotId);
      assert.equal(bh.wakeCount, 1);
      assert.equal(bh.uptimeMs, 10_000);

      // Early alarm before 30s idle window MUST reschedule (NOT destroy active container!).
      await rehydratedBurstDo.alarm();
      assert.equal(containerEntry.getRunning(), true);
      assert.equal(containerEntry.getDestroys(), 0);

      // Advance past both 30s idle window AND leaseExpiresAtMs (15s) + 30s grace ->
      // alarm() auto-destroys forgotten container back to $0!
      nowMs += 36_000;
      await rehydratedBurstDo.alarm();
      assert.equal(containerEntry.getRunning(), false);
      assert.equal(containerEntry.getDestroys(), 1);
      assert.equal(containerEntry.getAlarm(), null);
    } finally {
      burstNs.closeAll();
      await burstBackingAgent.close();
      harness.db.close();
    }
  });

  it("enforces strict slot-scoped proxy isolation, real 101 WS passthrough, token stripping & streaming body", async () => {
    const agentToken = "live-agent-token";
    const apiToken = "live-api-token";

    const agent = createNodeAgentServer({
      nodeId: "bm-local-proxy-test",
      host: "127.0.0.1",
      port: 0,
      authToken: agentToken,
      dryRun: true,
      maxActiveSlots: 4,
      maxWarmSlots: 4,
      initialSlots: [
        {
          slotId: "sim-proxy-01",
          state: "frozen",
          installedBundleIds: ["com.acme.demo"],
        },
        {
          slotId: "sim-proxy-02",
          state: "frozen",
          installedBundleIds: ["com.acme.other"],
        },
      ],
    });

    await new Promise<void>((resolve) =>
      agent.server.listen(0, "127.0.0.1", resolve),
    );

    const harness = createSqliteDurableObjectState();
    let nowMs = Date.now();
    const observedWs: { headers: Headers | null; response: Response | null } = {
      headers: null,
      response: null,
    };

    const proxyFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      if ((headers.get("upgrade") ?? "").toLowerCase() === "websocket") {
        observedWs.headers = headers;
        // Simulate Cloudflare `workerd` 101 Switching Protocols Response (Node's `new Response(..., { status: 101 })`
        // rejects 101 per Fetch spec, so emulate workerd's 101 Response shape cleanly).
        observedWs.response = {
          status: 101,
          statusText: "Switching Protocols",
          ok: false,
          headers: new Headers({ upgrade: "websocket" }),
          body: null,
          webSocket: { simulatedWorkerdWs: true },
        } as unknown as Response;
        return observedWs.response;
      }
      return fetch(input, init);
    };

    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: proxyFetch,
      nowMs: () => nowMs,
    });

    try {
      const hbPayload = await agent.buildHeartbeatPayload();
      const hbRes = await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify(hbPayload),
        }),
      );
      assert.equal(hbRes.status, 200);

      const acqRes = await doInstance.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({
            owner: "proxy-test",
            bundleId: "com.acme.demo",
            ttlMs: 10_000,
          }),
        }),
      );
      assert.equal(acqRes.status, 201);
      const acq = (await acqRes.json()) as {
        lease: { leaseId: string; slotId: string };
      };
      assert.equal(acq.lease.slotId, "sim-proxy-01");

      // 1. Permitted slot-scoped route succeeds!
      const okSlotStatus = await doInstance.fetch(
        new Request(
          `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}/slot/sim-proxy-01/status`,
          { headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );
      assert.equal(okSlotStatus.status, 200);
      assert.equal(
        okSlotStatus.headers.get("x-fleet-proxied-slot"),
        "sim-proxy-01",
      );

      // 2. Privilege escalation attempts MUST ALL BE BLOCKED (403 / 400)!
      const forbiddenPaths = [
        "/slots/sim-proxy-02/stop",
        "/slots/sim-proxy-01/stop",
        "/slots/sim-proxy-01/rotate",
        "/slots/sim-proxy-01/sleep",
        "/ws/slot/sim-proxy-02",
        "/slot/sim-proxy-02/status",
        "/health",
        "/slots",
        "/_container/health",
      ];
      for (const badPath of forbiddenPaths) {
        const res = await doInstance.fetch(
          new Request(
            `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}${badPath}`,
            {
              method: "POST",
              headers: { authorization: `Bearer ${apiToken}` },
            },
          ),
        );
        assert.equal(
          res.status,
          403,
          `Expected 403 PROXY_PATH_FORBIDDEN for ${badPath}, got ${res.status}`,
        );
      }

      // WHATWG `new URL(...)` normalizes `..`, `%2e%2e`, and `\` before `fetch()`,
      // which MUST still be rejected with 403 PROXY_PATH_FORBIDDEN; encoded `%2f`,
      // `%5c`, double-encoded `%252e%252e`, and invalid `%ZZ` survive URL parsing
      // and MUST be rejected with 400 INVALID_PROXY_PATH.
      const urlNormalizedTraversals = [
        "/slot/sim-proxy-01/../sim-proxy-02/status",
        "/slot/sim-proxy-01/%2e%2e/health",
        "/ws/slot/sim-proxy-01\\..\\sim-proxy-02",
      ];
      for (const normPath of urlNormalizedTraversals) {
        const res = await doInstance.fetch(
          new Request(
            `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}${normPath}`,
            { headers: { authorization: `Bearer ${apiToken}` } },
          ),
        );
        assert.equal(
          res.status,
          403,
          `Expected 403 PROXY_PATH_FORBIDDEN for URL-normalized ${normPath}, got ${res.status}`,
        );
        // Also verify direct raw-path guard rejects with 400 even without WHATWG normalization:
        const rawCheck = canonicalizeAndAuthorizeProxyPath(
          normPath,
          "sim-proxy-01",
        );
        assert.equal(rawCheck.ok, false);
        if (!rawCheck.ok) {
          assert.equal(rawCheck.status, 400);
          assert.equal(rawCheck.code, "INVALID_PROXY_PATH");
        }
      }

      const rawBadProxyPaths = [
        "/slot/sim-proxy-01%2f..%2fhealth",
        "/slot/sim-proxy-01/%252e%252e/health",
        "/slot/sim-proxy-01/%5c..%5chealth",
        "/slot/sim-proxy-01/%ZZ/status",
        "/slot/sim-proxy-01//status",
      ];
      for (const badRawPath of rawBadProxyPaths) {
        const res = await doInstance.fetch(
          new Request(
            `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}${badRawPath}`,
            { headers: { authorization: `Bearer ${apiToken}` } },
          ),
        );
        assert.equal(
          res.status,
          400,
          `Expected 400 INVALID_PROXY_PATH for ${badRawPath}, got ${res.status}`,
        );
      }

      // 3. Real 101 WebSocket Upgrade passthrough returns upstream response object verbatim!
      const wsRes = await doInstance.fetch(
        new Request(
          `https://fleet.local/proxy/${encodeURIComponent(acq.lease.leaseId)}/ws/slot/sim-proxy-01`,
          {
            method: "GET",
            headers: {
              authorization: `Bearer ${apiToken}`,
              upgrade: "websocket",
              connection: "Upgrade",
              "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
              "sec-websocket-version": "13",
            },
          },
        ),
      );
      assert.ok(observedWs.response, "Expected simulated 101 WS response");
      assert.equal(wsRes, observedWs.response);
      assert.equal(wsRes.status, 101);
      assert.equal(
        observedWs.headers?.get("authorization"),
        `Bearer ${agentToken}`,
      );

      // 4. Verify FLEET_API_TOKEN is NEVER leaked upstream if FLEET_AGENT_TOKEN is unset!
      let observedUpstreamAuth: string | null = "NOT_CALLED";
      const leakHarness = createSqliteDurableObjectState();
      const leakDo = new FleetCoordinatorDO(leakHarness.state, {
        FLEET_API_TOKEN: apiToken,
        ALLOW_INSECURE_NO_AUTH: "true", // agent token unset
        fetchImpl: async (_input, init) => {
          observedUpstreamAuth = new Headers(init?.headers).get("authorization");
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
        nowMs: () => nowMs,
      });
      await leakDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            nodeId: "bm-no-agent-tok",
            tier: "bare-metal",
            endpointUrl: "http://127.0.0.1:19998",
            maxActiveSlots: 1,
            freeRamPct: 80,
            slots: [{ slotId: "s1", state: "frozen" }],
          }),
        }),
      );
      const leakAcq = (await (
        await leakDo.fetch(
          new Request("https://fleet.local/leases/acquire", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ owner: "leak-check" }),
          }),
        )
      ).json()) as { lease: { leaseId: string } };
      await leakDo.fetch(
        new Request(
          `https://fleet.local/proxy/${encodeURIComponent(leakAcq.lease.leaseId)}/slot/s1/status`,
          { headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );
      assert.equal(observedUpstreamAuth, null);
      leakHarness.db.close();

      // 5. Expire lease via alarm() -> DO dispatches POST /slots/sim-proxy-01/freeze to live node-agent!
      nowMs += 15_000;
      await doInstance.alarm();

      const directSlots = await fetch(`${agent.getAddressUrl()}/slots`, {
        headers: { authorization: `Bearer ${agentToken}` },
      });
      const slotsJson = (await directSlots.json()) as {
        slots: Array<{ slotId: string; state: string }>;
      };
      assert.equal(slotsJson.slots[0]?.state, "frozen");
    } finally {
      await agent.close();
      harness.db.close();
    }
  });

  it("enforces fail-closed auth, token separation, Worker edge pre-DO auth, ALLOWED_FLEET_IDS, hardened SSRF & URI safety", async () => {
    // 1. Worker default export: unauthenticated or disallowed `?fleet=<uuid>` creates ZERO Durable Objects!
    let doInstantiations = 0;
    const mockNs: DurableObjectNamespace = {
      idFromName(name: string) {
        doInstantiations += 1;
        return name;
      },
      get() {
        return {
          async fetch() {
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        };
      },
    };
    const dummyCtx = { waitUntil() {} };

    // Public /health succeeds without creating a DO.
    const healthRes = await workerDefault.fetch(
      new Request("https://fleet.local/health"),
      { FLEET_COORDINATOR: mockNs },
      dummyCtx,
    );
    assert.equal(healthRes.status, 200);
    assert.equal(doInstantiations, 0);

    // Unset secrets fail CLOSED with 503 (zero DOs created!).
    const failClosedRes = await workerDefault.fetch(
      new Request("https://fleet.local/fleet/status?fleet=attacker-uuid-1"),
      { FLEET_COORDINATOR: mockNs },
      dummyCtx,
    );
    assert.equal(failClosedRes.status, 503);
    assert.equal(doInstantiations, 0);

    // Wrong token fails with 401 BEFORE idFromName() (zero DOs created!).
    const unauthEdgeRes = await workerDefault.fetch(
      new Request("https://fleet.local/fleet/status?fleet=attacker-uuid-2", {
        headers: { authorization: "Bearer wrong" },
      }),
      {
        FLEET_COORDINATOR: mockNs,
        FLEET_API_TOKEN: "api-tok",
        FLEET_AGENT_TOKEN: "agent-tok",
      },
      dummyCtx,
    );
    assert.equal(unauthEdgeRes.status, 401);
    assert.equal(doInstantiations, 0);

    // Valid API token CANNOT forge /nodes/heartbeat (no FLEET_AGENT_TOKEN ?? FLEET_API_TOKEN fallback!).
    const forgedHb = await workerDefault.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: { authorization: "Bearer api-tok" },
      }),
      {
        FLEET_COORDINATOR: mockNs,
        FLEET_API_TOKEN: "api-tok",
        FLEET_AGENT_TOKEN: "agent-tok",
      },
      dummyCtx,
    );
    assert.equal(forgedHb.status, 401);
    assert.equal(doInstantiations, 0);

    // Authenticated caller spraying arbitrary ?fleet=evil-uuid is rejected with 403 BEFORE idFromName()!
    const badFleetRes = await workerDefault.fetch(
      new Request("https://fleet.local/fleet/status?fleet=evil-uuid", {
        headers: { authorization: "Bearer api-tok" },
      }),
      {
        FLEET_COORDINATOR: mockNs,
        FLEET_API_TOKEN: "api-tok",
        ALLOWED_FLEET_IDS: "global-fleet,staging-fleet",
      },
      dummyCtx,
    );
    assert.equal(badFleetRes.status, 403);
    assert.equal(doInstantiations, 0);

    // Allowed fleet routes cleanly to DO!
    const goodFleetRes = await workerDefault.fetch(
      new Request("https://fleet.local/fleet/status", {
        headers: {
          authorization: "Bearer api-tok",
          "x-fleet-id": "staging-fleet",
        },
      }),
      {
        FLEET_COORDINATOR: mockNs,
        FLEET_API_TOKEN: "api-tok",
        ALLOWED_FLEET_IDS: "global-fleet,staging-fleet",
      },
      dummyCtx,
    );
    assert.equal(goodFleetRes.status, 200);
    assert.equal(doInstantiations, 1);

    // 2. Hardened SSRF validation (IPv6-mapped IPv4, trailing dot, private/loopback ranges, suffix allowlist).
    const harness = createSqliteDurableObjectState();
    const doInstance = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: "api-tok",
      FLEET_AGENT_TOKEN: "agent-tok",
      REQUIRE_HTTPS_ENDPOINTS: "true",
      ALLOWED_ENDPOINT_HOST_SUFFIXES: ".fleet.example.com",
    });

    const badUrls = [
      "http://169.254.169.254/latest/meta-data",
      "https://[::ffff:169.254.169.254]",
      "https://[::ffff:0:169.254.169.254]",
      "https://[64:ff9b::169.254.169.254]",
      "https://[64:ff9b:1::1]",
      "https://[::169.254.169.254]",
      "https://[fec0::1]",
      "https://[2001::1]",
      "https://[100::1]",
      "https://198.18.0.1",
      "https://192.0.0.1",
      "https://metadata.google.internal.",
      "https://[fd00:ec2::254]",
      "https://127.0.0.1",
      "https://0.0.0.0",
      "https://localhost",
      "https://[::1]",
      "https://[fe80::1]",
      "https://[fc00::1]",
      "https://10.0.0.1",
      "https://172.16.0.1",
      "https://192.168.1.1",
      "https://100.64.0.1",
      "https://attacker-controlled.example.org", // blocked by ALLOWED_ENDPOINT_HOST_SUFFIXES
      "file:///etc/passwd",
      "https://user:pass@bm-01.fleet.example.com",
      "http://bm-01.fleet.example.com:8788",
    ];

    for (const endpointUrl of badUrls) {
      const res = await doInstance.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer agent-tok",
          },
          body: JSON.stringify({
            nodeId: "bm-bad",
            tier: "bare-metal",
            endpointUrl,
            maxActiveSlots: 10,
            freeRamPct: 70,
          }),
        }),
      );
      assert.equal(res.status, 400, `Expected 400 for endpointUrl=${endpointUrl}`);
    }

    // Valid HTTPS Cloudflare Tunnel endpoint matching suffix allowlist succeeds!
    const goodRes = await doInstance.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer agent-tok",
        },
        body: JSON.stringify({
          nodeId: "bm-tunnel-01",
          tier: "bare-metal",
          endpointUrl: "https://bm-01.fleet.example.com",
          maxActiveSlots: 50,
          freeRamPct: 72,
        }),
      }),
    );
    assert.equal(goodRes.status, 200);

    // Invalid URI percent-encoding returns 400 (never 500)!
    const badUri = await doInstance.fetch(
      new Request("https://fleet.local/leases/%ZZ/release", {
        method: "POST",
        headers: { authorization: "Bearer api-tok" },
      }),
    );
    assert.equal(badUri.status, 400);

    // Invalid `::` in nodeId returns 400!
    const badNodeId = await doInstance.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer agent-tok",
        },
        body: JSON.stringify({
          nodeId: "bm::colon",
          tier: "bare-metal",
          endpointUrl: "https://bm-01.fleet.example.com",
          maxActiveSlots: 10,
          freeRamPct: 70,
        }),
      }),
    );
    assert.equal(badNodeId.status, 400);

    // Oversized > 1 MiB JSON body is rejected with 413 Payload Too Large!
    const tooBigRes = await doInstance.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer api-tok",
        },
        body: JSON.stringify({ owner: "x".repeat(1_200_000) }),
      }),
    );
    assert.equal(tooBigRes.status, 413);

    harness.db.close();
  });

  it("fences park-vs-acquire races (parkingSlotKeys + fenceToken), recovers orphaned provisioning leases on DO restart, keeps active burst leases alive on renew, and hardens SQLite rollback / 401 failover / proxy Upgrade", async () => {
    const apiToken = "r3-api-token";
    const agentToken = "r3-agent-token";
    const harness = createSqliteDurableObjectState();
    let nowMs = 1_750_000_000_000;

    // 1. Verify CRITICAL #1: `parkingSlotKeys` blocks concurrent acquire on a slot mid-park,
    //    AND monotonic `fenceToken` prevents a stale delayed sleep/freeze from killing a newer tenant!
    let releaseParkGate!: () => void;
    const parkGate = new Promise<void>((r) => {
      releaseParkGate = r;
    });
    let parkEntered!: () => void;
    const parkEnteredPromise = new Promise<void>((r) => {
      parkEntered = r;
    });
    const observedDispatches: Array<{ url: string; body: Record<string, unknown> }> = [];

    const raceDo = new FleetCoordinatorDO(harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      COLD_BOOT_DISPATCH_TIMEOUT_MS: "180000",
      fetchImpl: async (input, init) => {
        const url = String(input);
        const body = init?.body
          ? (JSON.parse(String(init.body)) as Record<string, unknown>)
          : {};
        observedDispatches.push({ url, body });
        if (url.endsWith("/slots/sim-race-1/freeze")) {
          parkEntered();
          await parkGate;
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });

    await raceDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-race",
          tier: "bare-metal",
          endpointUrl: "https://bm-race.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          freeRamPct: 80,
          slots: [
            { slotId: "sim-race-1", state: "frozen", installedBundleIds: ["com.acme.app"] },
            { slotId: "sim-race-2", state: "frozen", installedBundleIds: [] },
          ],
        }),
      }),
    );

    const acq1Res = await raceDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "t1", bundleId: "com.acme.app", ttlMs: 60_000 }),
      }),
    );
    assert.equal(acq1Res.status, 201);
    const acq1 = (await acq1Res.json()) as {
      lease: { leaseId: string; slotId: string; fenceToken: number };
    };
    assert.equal(acq1.lease.slotId, "sim-race-1");
    assert.ok(acq1.lease.fenceToken >= 1);

    // Start releasing `sim-race-1`, pausing mid-freeze dispatch.
    const releasePromise = raceDo.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(acq1.lease.leaseId)}/release`,
        { method: "POST", headers: { authorization: `Bearer ${apiToken}` } },
      ),
    );
    await parkEnteredPromise;

    // Concurrent acquire requesting same bundleId MUST NOT grab `sim-race-1` while its freeze is in flight!
    const acq2Res = await raceDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "t2", bundleId: "com.acme.app", ttlMs: 60_000 }),
      }),
    );
    assert.equal(acq2Res.status, 201);
    const acq2 = (await acq2Res.json()) as {
      lease: { leaseId: string; slotId: string };
    };
    assert.equal(
      acq2.lease.slotId,
      "sim-race-2",
      "Expected concurrent acquire to avoid slot currently mid-park",
    );

    releaseParkGate();
    const relOut = await releasePromise;
    assert.equal(relOut.status, 200);

    // Verify fenceToken was sent on both thaw and freeze dispatches!
    const freezeDispatch = observedDispatches.find((d) =>
      d.url.endsWith("/slots/sim-race-1/freeze"),
    );
    assert.equal(freezeDispatch?.body.fenceToken, acq1.lease.fenceToken);

    // 2. Verify MEDIUM #2: Cold-boot permit stays alive past 120s (wired to 180s COLD_BOOT_DISPATCH_TIMEOUT_MS).
    nowMs += 1_000;
    const coldHarness = createSqliteDurableObjectState();
    const coldBootDo = new FleetCoordinatorDO(coldHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      COLD_BOOT_DISPATCH_TIMEOUT_MS: "180000",
      fetchImpl: async () =>
        new Response(JSON.stringify({ ok: true }), { status: 202 }),
      nowMs: () => nowMs,
    });
    await coldBootDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-cold-180",
          tier: "bare-metal",
          endpointUrl: "https://bm-cold.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          maxConcurrentColdBoots: 1,
          freeRamPct: 80,
        }),
      }),
    );
    const cold1 = await coldBootDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "cold-1", ttlMs: 300_000 }),
      }),
    );
    assert.equal(cold1.status, 201);
    // At +130s (> old 120s hardcoded bug, < 180s configured) with healthy node heartbeats,
    // alarm MUST NOT expire coldBootPending!
    nowMs += 65_000;
    await coldBootDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-cold-180",
          tier: "bare-metal",
          endpointUrl: "https://bm-cold.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          maxConcurrentColdBoots: 1,
          freeRamPct: 80,
        }),
      }),
    );
    nowMs += 65_000;
    await coldBootDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-cold-180",
          tier: "bare-metal",
          endpointUrl: "https://bm-cold.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          maxConcurrentColdBoots: 1,
          freeRamPct: 80,
        }),
      }),
    );
    await coldBootDo.alarm();
    const coldBlocked = await coldBootDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "cold-2", ttlMs: 300_000 }),
      }),
    );
    assert.equal(coldBlocked.status, 429);
    coldHarness.db.close();

    // 3. Verify HIGH #1: Orphaned `status: "provisioning"` lease recovered immediately on cold DO restart!
    const orphanHarness = createSqliteDurableObjectState();
    let orphanDispatchGate!: () => void;
    const orphanGatePromise = new Promise<void>((r) => {
      orphanDispatchGate = r;
    });
    let orphanStarted!: () => void;
    const orphanStartedPromise = new Promise<void>((r) => {
      orphanStarted = r;
    });
    const deadDo = new FleetCoordinatorDO(orphanHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: async () => {
        orphanStarted();
        await orphanGatePromise;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });
    await deadDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-orphan",
          tier: "bare-metal",
          endpointUrl: "https://bm-orphan.fleet.example.com",
          maxActiveSlots: 1,
          maxWarmSlots: 1,
          freeRamPct: 80,
          slots: [{ slotId: "sim-orphan-1", state: "frozen", installedBundleIds: [] }],
        }),
      }),
    );
    const hungAcquire = deadDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
          "idempotency-key": "orphan-key-1",
        },
        body: JSON.stringify({ owner: "orphan-job", ttlMs: 3_600_000 }),
      }),
    );
    await orphanStartedPromise;

    // Simulate DO eviction/restart on the SAME SQLite database while `deadDo` was mid-fetch!
    const orphanParkUrls: string[] = [];
    const restartedDo = new FleetCoordinatorDO(orphanHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: async (input) => {
        orphanParkUrls.push(String(input));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs + 1_000,
    });

    // Retry with the SAME Idempotency-Key MUST succeed immediately instead of wedging 409 for 1 hour!
    const retryRes = await restartedDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
          "idempotency-key": "orphan-key-1",
        },
        body: JSON.stringify({ owner: "orphan-job", ttlMs: 60_000 }),
      }),
    );
    assert.equal(retryRes.status, 201);
    assert.ok(
      orphanParkUrls.some((u) => u.endsWith("/slots/sim-orphan-1/freeze")),
      "Expected cold restart to compensate-park orphaned provisioning slot",
    );
    // Clean up hung promise from simulated dead isolate.
    orphanDispatchGate();
    await hungAcquire.catch(() => {});
    orphanHarness.db.close();

    // 4. Verify MEDIUM #3 (`401` fails over as node-level failure) & MEDIUM #5 (Idempotency-Key conflict -> 409)
    //    & LOW #1 (non-WS proxy strips Upgrade/Connection headers)
    const foHarness = createSqliteDurableObjectState();
    const observedProxy: { headers: Headers | null } = { headers: null };
    const foDo = new FleetCoordinatorDO(foHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      CIRCUIT_BREAKER_THRESHOLD: "1",
      fetchImpl: async (input, init) => {
        const url = String(input);
        if (url.startsWith("https://bm-bad-auth.fleet.example.com")) {
          return new Response("Unauthorized", { status: 401 });
        }
        if (url.includes("/slot/sim-good-1/status")) {
          observedProxy.headers = new Headers(init?.headers);
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });
    for (const [nodeId, ep, slotId] of [
      ["bm-bad-auth", "https://bm-bad-auth.fleet.example.com", "sim-bad-1"],
      ["bm-good-auth", "https://bm-good-auth.fleet.example.com", "sim-good-1"],
    ]) {
      await foDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId,
            tier: "bare-metal",
            endpointUrl: ep,
            maxActiveSlots: 2,
            maxWarmSlots: 2,
            freeRamPct: 80,
            slots: [{ slotId, state: "frozen", installedBundleIds: [] }],
          }),
        }),
      );
    }
    const foAcqRes = await foDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
          "idempotency-key": "fo-idem-1",
        },
        body: JSON.stringify({ owner: "job-alpha", ttlMs: 60_000 }),
      }),
    );
    assert.equal(foAcqRes.status, 201);
    const foAcq = (await foAcqRes.json()) as {
      lease: { leaseId: string; nodeId: string };
      failoverHistory: Array<{ nodeId: string; status: number; circuitOpened: boolean }>;
    };
    assert.equal(foAcq.lease.nodeId, "bm-good-auth");
    assert.equal(foAcq.failoverHistory[0]?.status, 401);
    assert.equal(foAcq.failoverHistory[0]?.circuitOpened, true);

    // Reusing `fo-idem-1` under a different owner MUST return 409 IDEMPOTENCY_KEY_CONFLICT!
    const conflictRes = await foDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
          "idempotency-key": "fo-idem-1",
        },
        body: JSON.stringify({ owner: "job-beta", ttlMs: 60_000 }),
      }),
    );
    assert.equal(conflictRes.status, 409);

    // LOW #1: Non-WS `/slot/.../status` request with forged Upgrade/Connection headers strips them!
    const forgedUpgrade = await foDo.fetch(
      new Request(
        `https://fleet.local/proxy/${encodeURIComponent(foAcq.lease.leaseId)}/slot/sim-good-1/status`,
        {
          method: "GET",
          headers: {
            authorization: `Bearer ${apiToken}`,
            upgrade: "websocket",
            connection: "Upgrade, x-smuggled",
          },
        },
      ),
    );
    assert.equal(forgedUpgrade.status, 200);
    assert.equal(observedProxy.headers?.get("upgrade"), null);
    assert.equal(observedProxy.headers?.get("connection"), null);
    foHarness.db.close();

    // 5. Verify HIGH #2 (BurstSimulatorContainer lease-aware alarm + keepalive on renew),
    //    HIGH #3 (503 CONTAINER_NOT_RUNNING on stopped proxy),
    //    CRITICAL #1 (stale fenceToken sleep ignored without destroying live container),
    //    MEDIUM #4 (X86SIM_RUNTIME_SHA256 forwarding + bounded <=64 char FLEET_NODE_ID),
    //    LOW #4 (413 wake body cap & no state mutation when container.start() fails).
    const longSlotId = "burst-" + "s".repeat(58); // 64 chars total
    const boundedNodeId = buildBurstNodeId(longSlotId);
    assert.ok(boundedNodeId.length <= 64, `Expected <=64 chars, got ${boundedNodeId.length}`);

    const burstHarness = createSqliteDurableObjectState();
    let burstNowMs = 1_760_000_000_000;
    let running = false;
    let destroyCount = 0;
    const observedStart: { env?: Record<string, string> } = {};
    let failNextStart = true;

    const fakeContainer: CloudflareContainerHandle = {
      get running() {
        return running;
      },
      async start(opts) {
        if (failNextStart) {
          failNextStart = false;
          throw new Error("transient container start failure");
        }
        observedStart.env = opts?.env;
        running = true;
      },
      async destroy() {
        running = false;
        destroyCount += 1;
      },
      getTcpPort() {
        return {
          async fetch(req: Request) {
            const u = new URL(req.url);
            if (u.pathname === "/health") {
              return new Response(JSON.stringify({ ok: true }), { status: 200 });
            }
            return new Response(JSON.stringify({ ok: true, path: u.pathname }), {
              status: 200,
            });
          },
        };
      },
    };
    const burstState: ContainerDurableObjectState = {
      ...burstHarness.state,
      container: fakeContainer,
    };
    const burstDo = new BurstSimulatorContainer(burstState, {
      FLEET_AGENT_TOKEN: agentToken,
      BURST_SLEEP_AFTER_MS: "120000",
      BURST_READY_INITIAL_DELAY_MS: "1",
      X86SIM_RUNTIME_BUCKET_URL: "https://r2.fleet.example.com",
      X86SIM_RUNTIME_ARCHIVE_URL: "https://r2.fleet.example.com/v0.18.0.tar.xz",
      X86SIM_RUNTIME_SHA256: "a".repeat(64),
      nowMs: () => burstNowMs,
      sleepImpl: async () => {},
    });

    // HIGH #3: Proxy to stopped container returns 503 CONTAINER_NOT_RUNNING without starting container!
    const stoppedProxy = await burstDo.fetch(
      new Request("https://burst.internal/slot/b1/status", {
        headers: { authorization: `Bearer ${agentToken}` },
      }),
    );
    assert.equal(stoppedProxy.status, 503);
    assert.equal(running, false);

    // LOW #4a: Oversized wake payload returns 413 PAYLOAD_TOO_LARGE.
    const bigWake = await burstDo.fetch(
      new Request(`https://burst.internal/slots/${longSlotId}/wake`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ pad: "z".repeat(1_200_000) }),
      }),
    );
    assert.equal(bigWake.status, 413);

    // LOW #4b: Failed container.start() does NOT mutate activeSlotId!
    await assert.rejects(() =>
      burstDo.fetch(
        new Request(`https://burst.internal/slots/${longSlotId}/wake`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            leaseId: "lease-b1",
            fenceToken: 10,
            leaseExpiresAtMs: burstNowMs + 300_000,
          }),
        }),
      ),
    );
    const healthAfterFailedStart = (await (
      await burstDo.fetch(
        new Request("https://burst.internal/_container/health", {
          headers: { authorization: `Bearer ${agentToken}` },
        }),
      )
    ).json()) as { activeSlotId: string | null };
    assert.equal(healthAfterFailedStart.activeSlotId, null);

    // Successful wake with 5-minute lease (300s > 120s BURST_SLEEP_AFTER_MS) + R2 SHA256 forwarding!
    const wakeOk = await burstDo.fetch(
      new Request(`https://burst.internal/slots/${longSlotId}/wake`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "lease-b1",
          fenceToken: 10,
          leaseExpiresAtMs: burstNowMs + 300_000,
        }),
      }),
    );
    assert.equal(wakeOk.status, 200);
    assert.equal(observedStart.env?.X86SIM_RUNTIME_SHA256, "a".repeat(64));
    assert.equal(
      observedStart.env?.X86SIM_RUNTIME_ARCHIVE_URL,
      "https://r2.fleet.example.com/v0.18.0.tar.xz",
    );
    assert.ok((observedStart.env?.FLEET_NODE_ID ?? "").length <= 64);

    // HIGH #2: At +150s (> 120s BURST_SLEEP_AFTER_MS, < 300s lease TTL), alarm MUST NOT destroy container!
    burstNowMs += 150_000;
    await burstDo.alarm();
    assert.equal(running, true, "Container must stay alive during active 5m lease");
    assert.equal(destroyCount, 0);

    // CRITICAL #1: Stale sleep with older fenceToken=9 MUST be ignored without destroying container!
    const staleSleep = await burstDo.fetch(
      new Request(`https://burst.internal/slots/${longSlotId}/sleep`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ leaseId: "lease-old", fenceToken: 9 }),
      }),
    );
    assert.equal(staleSleep.status, 200);
    assert.equal(
      ((await staleSleep.json()) as { ignored: boolean }).ignored,
      true,
    );
    assert.equal(running, true);
    assert.equal(destroyCount, 0);

    // HIGH #2: Keepalive extends leaseExpiresAtMs to +600s; alarm at original +340s still keeps container alive!
    const kaRes = await burstDo.fetch(
      new Request(`https://burst.internal/slots/${longSlotId}/keepalive`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "lease-b1",
          fenceToken: 10,
          leaseExpiresAtMs: burstNowMs + 450_000,
        }),
      }),
    );
    assert.equal(kaRes.status, 200);
    burstNowMs += 200_000; // +350s total (past original 330s deadline, inside renewed 600s deadline)
    await burstDo.alarm();
    assert.equal(running, true);

    // After renewed deadline + 30s grace elapses, safety alarm auto-destroys to $0!
    burstNowMs += 300_000;
    await burstDo.alarm();
    assert.equal(running, false);
    assert.equal(destroyCount, 1);

    // Even after sleep, monotonic fenceToken is preserved so a delayed wake with fenceToken=9 returns 409!
    const staleWakeAfterSleep = await burstDo.fetch(
      new Request(`https://burst.internal/slots/${longSlotId}/wake`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ leaseId: "lease-ancient", fenceToken: 9 }),
      }),
    );
    assert.equal(staleWakeAfterSleep.status, 409);

    // Also test end-to-end coordinator -> fresh BurstSimulatorContainer keepalive on POST /leases/:id/renew!
    const kaBurstHarness = createSqliteDurableObjectState();
    let kaRunning = false;
    const kaBurstDo = new BurstSimulatorContainer(
      {
        ...kaBurstHarness.state,
        container: {
          get running() {
            return kaRunning;
          },
          async start() {
            kaRunning = true;
          },
          async destroy() {
            kaRunning = false;
          },
          getTcpPort() {
            return {
              async fetch() {
                return new Response(JSON.stringify({ ok: true }), { status: 200 });
              },
            };
          },
        },
      },
      {
        FLEET_AGENT_TOKEN: agentToken,
        BURST_SLEEP_AFTER_MS: "120000",
        BURST_READY_INITIAL_DELAY_MS: "1",
        nowMs: () => burstNowMs,
        sleepImpl: async () => {},
      },
    );
    const kaCoordHarness = createSqliteDurableObjectState();
    const kaCoordDo = new FleetCoordinatorDO(kaCoordHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      BURST_CONTAINER: {
        idFromName: (name: string) => name,
        get: () => ({
          fetch: (req: Request) => kaBurstDo.fetch(req),
        }),
      },
      nowMs: () => burstNowMs,
    });
    await kaCoordDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "cf-burst-ka",
          tier: "cf-container",
          endpointUrl: "https://burst.fleet.example.com",
          maxActiveSlots: 2,
          freeRamPct: 100,
        }),
      }),
    );
    const kaAcqRes = await kaCoordDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "ka-job", ttlMs: 300_000 }),
      }),
    );
    assert.equal(kaAcqRes.status, 201);
    const kaAcq = (await kaAcqRes.json()) as {
      lease: { leaseId: string };
    };
    burstNowMs += 150_000;
    const kaRenewRes = await kaCoordDo.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(kaAcq.lease.leaseId)}/renew`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ ttlMs: 600_000 }),
        },
      ),
    );
    assert.equal(kaRenewRes.status, 200);
    const kaRenewBody = (await kaRenewRes.json()) as {
      keepaliveDispatch?: { ok: boolean; action: string };
    };
    assert.equal(kaRenewBody.keepaliveDispatch?.ok, true);
    assert.equal(kaRenewBody.keepaliveDispatch?.action, "keepalive");
    kaCoordHarness.db.close();
    kaBurstHarness.db.close();

    // 6. Verify MEDIUM #6: SQLite write failure inside persistMutations() invalidates hydration
    //    so in-memory state can NEVER diverge from SQLite!
    const rollbackHarness = createSqliteDurableObjectState();
    let failTransactionOnce = false;
    const origTx = rollbackHarness.state.storage.transactionSync!;
    rollbackHarness.state.storage.transactionSync = <T>(fn: () => T): T => {
      if (failTransactionOnce) {
        failTransactionOnce = false;
        throw new Error("simulated SQLite disk error");
      }
      return origTx(fn);
    };
    const txDo = new FleetCoordinatorDO(rollbackHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "false",
      nowMs: () => nowMs,
    });
    await txDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-tx",
          tier: "bare-metal",
          endpointUrl: "https://bm-tx.fleet.example.com",
          maxActiveSlots: 1,
          maxWarmSlots: 1,
          freeRamPct: 80,
          slots: [{ slotId: "sim-tx-1", state: "frozen", installedBundleIds: [] }],
        }),
      }),
    );
    failTransactionOnce = true;
    await assert.rejects(() =>
      txDo.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "tx-fail", ttlMs: 60_000 }),
        }),
      ),
    );
    // Next status call MUST rehydrate from SQLite and show 0 active leases (no memory divergence)!
    const statusAfterTxErr = (await (
      await txDo.fetch(
        new Request("https://fleet.local/fleet/status", {
          headers: { authorization: `Bearer ${apiToken}` },
        }),
      )
    ).json()) as { totals: { activeSlots: number } };
    assert.equal(statusAfterTxErr.totals.activeSlots, 0);

    rollbackHarness.db.close();
    burstHarness.db.close();
    harness.db.close();
  });

  it("enforces redirect:manual on control/proxy fetch, protects live provisioning leases across SQLite rollback, compensates timed-out burst wakes, and fails fast (410/502) on dead burst keepalive", async () => {
    const apiToken = "r4-api-token";
    const agentToken = "r4-agent-token";
    let nowMs = 1_770_000_000_000;

    // 1. HIGH #1 & LOW #5: `redirect: "manual"` on control-plane AND proxy fetch, plus `content-length` stripping!
    const r1Harness = createSqliteDurableObjectState();
    const observedRedirects: string[] = [];
    const observedProxyContentLengths: Array<string | null> = [];
    const r1Do = new FleetCoordinatorDO(r1Harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: async (input, init) => {
        const url = String(input);
        observedRedirects.push(init?.redirect ?? "unset");
        if (url.includes("/slots/sim-redir/thaw")) {
          // Simulate hostile 307 redirect on control-plane dispatch -> MUST NOT be followed (`!res.ok`).
          return new Response(null, {
            status: 307,
            headers: { location: "http://169.254.169.254/latest/meta-data" },
          });
        }
        if (url.includes("/slot/sim-good/status")) {
          observedProxyContentLengths.push(
            new Headers(init?.headers).get("content-length"),
          );
          // Hostile 307 redirect on proxy -> MUST be returned directly as 307 without following!
          return new Response(null, {
            status: 307,
            headers: { location: "https://bm-z-good.fleet.example.com/slots/other/stop" },
          });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });
    for (const [nodeId, ep, slotId, freeRamPct] of [
      ["bm-a-redir", "https://bm-a-redir.fleet.example.com", "sim-redir", 90],
      ["bm-z-good", "https://bm-z-good.fleet.example.com", "sim-good", 80],
    ] as const) {
      await r1Do.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId,
            tier: "bare-metal",
            endpointUrl: ep,
            maxActiveSlots: 1,
            maxWarmSlots: 1,
            freeRamPct,
            slots: [{ slotId, state: "frozen", installedBundleIds: [] }],
          }),
        }),
      );
    }
    const r1AcqRes = await r1Do.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "redir-test", ttlMs: 60_000 }),
      }),
    );
    assert.equal(r1AcqRes.status, 201);
    const r1Acq = (await r1AcqRes.json()) as {
      lease: { leaseId: string; nodeId: string };
      failoverHistory: Array<{ nodeId: string; status: number }>;
    };
    assert.equal(r1Acq.lease.nodeId, "bm-z-good");
    assert.equal(r1Acq.failoverHistory[0]?.status, 307);

    const proxyRedir = await r1Do.fetch(
      new Request(
        `https://fleet.local/proxy/${encodeURIComponent(r1Acq.lease.leaseId)}/slot/sim-good/status`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${apiToken}`,
            "content-type": "application/json",
            "content-length": "11",
          },
          body: JSON.stringify({ ok: 1 }),
        },
      ),
    );
    assert.equal(proxyRedir.status, 307);
    assert.ok(
      observedRedirects.every((r) => r === "manual"),
      `Expected every outbound fetch to enforce redirect:manual, got ${JSON.stringify(observedRedirects)}`,
    );
    assert.equal(
      observedProxyContentLengths[0],
      null,
      "Expected content-length to be stripped on streaming proxy request",
    );
    r1Harness.db.close();

    // 2. HIGH #2: SQLite rollback rehydration inside a live isolate MUST NOT kill an active in-flight provisioning lease!
    const liveHarness = createSqliteDurableObjectState();
    let failNextTx = false;
    const origLiveTx = liveHarness.state.storage.transactionSync!;
    liveHarness.state.storage.transactionSync = <T>(fn: () => T): T => {
      if (failNextTx) {
        failNextTx = false;
        throw new Error("simulated transient SQLite error");
      }
      return origLiveTx(fn);
    };
    let releaseSlowDispatch!: () => void;
    const slowDispatchGate = new Promise<void>((r) => {
      releaseSlowDispatch = r;
    });
    let slowDispatchStarted!: () => void;
    const slowStartedPromise = new Promise<void>((r) => {
      slowDispatchStarted = r;
    });
    const liveDo = new FleetCoordinatorDO(liveHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: async () => {
        slowDispatchStarted();
        await slowDispatchGate;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });
    await liveDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-live-rehydrate",
          tier: "bare-metal",
          endpointUrl: "https://bm-live.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          freeRamPct: 80,
          slots: [
            { slotId: "sim-live-1", state: "frozen", installedBundleIds: [] },
            { slotId: "sim-live-2", state: "frozen", installedBundleIds: [] },
          ],
        }),
      }),
    );

    // Request A persists provisioning lease L1 and suspends on slowDispatchGate.
    const reqAPromise = liveDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "req-A", ttlMs: 60_000 }),
      }),
    );
    await slowStartedPromise;

    // Request B triggers a transient SQLite rollback -> sets `this.hydrated = false`!
    failNextTx = true;
    await assert.rejects(() =>
      liveDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId: "bm-live-rehydrate",
            tier: "bare-metal",
            endpointUrl: "https://bm-live.fleet.example.com",
            maxActiveSlots: 2,
            maxWarmSlots: 2,
            freeRamPct: 79,
          }),
        }),
      ),
    );

    // Request C rehydrates SQLite while Request A is STILL awaiting its external dispatch!
    const statusMidFlight = await liveDo.fetch(
      new Request("https://fleet.local/fleet/status", {
        headers: { authorization: `Bearer ${apiToken}` },
      }),
    );
    assert.equal(statusMidFlight.status, 200);

    // Now Request A's dispatch finishes -> MUST activate cleanly as 201 (NOT 409 cancelled)!
    releaseSlowDispatch();
    const reqARes = await reqAPromise;
    assert.equal(reqARes.status, 201);
    liveHarness.db.close();

    // 3. MEDIUM #2 & MEDIUM #3:
    // - Hung `burstStub.fetch()` times out cleanly AND sends fenced compensation `sleep`!
    // - `POST /leases/:id/renew` fails fast with `410 LEASE_BACKEND_LOST` on `404` & `502` on `503`!
    const burstTimeoutHarness = createSqliteDurableObjectState();
    const burstCalls: Array<{ path: string; body: Record<string, unknown> }> = [];
    let burstMode: "hang_wake" | "ok" | "keepalive_404" | "keepalive_503" = "hang_wake";
    const burstTimeoutDo = new FleetCoordinatorDO(burstTimeoutHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      COLD_BOOT_DISPATCH_TIMEOUT_MS: "50",
      BURST_WAKE_DISPATCH_TIMEOUT_MS: "50",
      DISPATCH_TIMEOUT_MS: "50",
      MAX_ACQUIRE_ATTEMPTS: "1",
      BURST_CONTAINER: {
        idFromName: (name: string) => name,
        get: () => ({
          async fetch(req: Request) {
            const u = new URL(req.url);
            const body = (await req.json().catch(() => ({}))) as Record<
              string,
              unknown
            >;
            burstCalls.push({ path: u.pathname, body });
            if (u.pathname.endsWith("/wake") && burstMode === "hang_wake") {
              await new Promise(() => {}); // Hung container stub
            }
            if (u.pathname.endsWith("/keepalive")) {
              if (burstMode === "keepalive_404") {
                return new Response(
                  JSON.stringify({ ok: false, code: "CONTAINER_NOT_RUNNING" }),
                  { status: 404 },
                );
              }
              if (burstMode === "keepalive_503") {
                return new Response("transient error", { status: 503 });
              }
            }
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        }),
      },
      nowMs: () => nowMs,
    });
    await burstTimeoutDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "cf-burst-r4",
          tier: "cf-container",
          endpointUrl: "https://burst.fleet.example.com",
          maxActiveSlots: 2,
          freeRamPct: 100,
        }),
      }),
    );

    // Timed-out wake -> returns 502 AND dispatches fenced compensation `sleep`!
    const timedOutAcq = await burstTimeoutDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "hang-job", ttlMs: 3_600_000 }),
      }),
    );
    assert.equal(timedOutAcq.status, 502);
    const compSleep = burstCalls.find(
      (c) =>
        c.path.endsWith("/sleep") &&
        c.body.reason === "acquire_rollback_compensate",
    );
    assert.ok(
      compSleep,
      "Expected fenced compensation /sleep after ambiguous cf-container wake timeout",
    );
    assert.ok(
      typeof compSleep.body.fenceToken === "number" &&
        compSleep.body.fenceToken > 0,
    );

    // Clear circuit cooldown and acquire normally to test MEDIUM #3 keepalive failures!
    nowMs += 60_000;
    burstMode = "ok";
    const okAcqRes = await burstTimeoutDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "ka-fail-job", ttlMs: 300_000 }),
      }),
    );
    assert.equal(okAcqRes.status, 201);
    const okAcq = (await okAcqRes.json()) as { lease: { leaseId: string } };

    // Transient 503 keepalive -> 502 BURST_KEEPALIVE_FAILED (lease kept for retry)
    burstMode = "keepalive_503";
    const renew502 = await burstTimeoutDo.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(okAcq.lease.leaseId)}/renew`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ ttlMs: 600_000 }),
        },
      ),
    );
    assert.equal(renew502.status, 502);

    // Permanent 404 CONTAINER_NOT_RUNNING keepalive -> 410 LEASE_BACKEND_LOST + lease released!
    burstMode = "keepalive_404";
    const renew410 = await burstTimeoutDo.fetch(
      new Request(
        `https://fleet.local/leases/${encodeURIComponent(okAcq.lease.leaseId)}/renew`,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ ttlMs: 600_000 }),
        },
      ),
    );
    assert.equal(renew410.status, 410);
    const renew410Body = (await renew410.json()) as { code: string };
    assert.equal(renew410Body.code, "LEASE_BACKEND_LOST");

    const statusAfter410 = (await (
      await burstTimeoutDo.fetch(
        new Request("https://fleet.local/fleet/status", {
          headers: { authorization: `Bearer ${apiToken}` },
        }),
      )
    ).json()) as { totals: { activeSlots: number } };
    assert.equal(statusAfter410.totals.activeSlots, 0);
    burstTimeoutHarness.db.close();

    // 4. Round 5 HIGH #1: Sibling SQLite rollback WITHOUT intervening Request C!
    //    Request A resumes directly while `this.hydrated === false`: MUST rehydrate cleanly,
    //    MUST NOT commit Request B's rolled-back lease L2, and MUST NOT destroy its own live L1!
    const r5Harness = createSqliteDurableObjectState();
    let failR5Tx = false;
    const origR5Tx = r5Harness.state.storage.transactionSync!;
    r5Harness.state.storage.transactionSync = <T>(fn: () => T): T => {
      if (failR5Tx) {
        failR5Tx = false;
        throw new Error("simulated sibling SQLite commit failure");
      }
      return origR5Tx(fn);
    };
    let releaseR5Dispatch!: () => void;
    const r5Gate = new Promise<void>((r) => {
      releaseR5Dispatch = r;
    });
    let r5Started!: () => void;
    const r5StartedPromise = new Promise<void>((r) => {
      r5Started = r;
    });
    const r5Do = new FleetCoordinatorDO(r5Harness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      fetchImpl: async () => {
        r5Started();
        await r5Gate;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      nowMs: () => nowMs,
    });
    await r5Do.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-r5-rehydrate",
          tier: "bare-metal",
          endpointUrl: "https://bm-r5.fleet.example.com",
          maxActiveSlots: 2,
          maxWarmSlots: 2,
          freeRamPct: 80,
          slots: [
            { slotId: "sim-r5-1", state: "frozen", installedBundleIds: [] },
            { slotId: "sim-r5-2", state: "frozen", installedBundleIds: [] },
          ],
        }),
      }),
    );

    // Request A starts acquiring sim-r5-1 and suspends at external fetch.
    const r5ReqAPromise = r5Do.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "r5-owner-A", ttlMs: 60_000 }),
      }),
    );
    await r5StartedPromise;

    // Sibling Request B tries to acquire sim-r5-2, mutates scheduler in memory, then fails SQLite commit!
    failR5Tx = true;
    await assert.rejects(() =>
      r5Do.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "r5-owner-B-aborted", ttlMs: 60_000 }),
        }),
      ),
    );

    // NO Request C arrives! Request A resumes directly while `hydrated === false`:
    releaseR5Dispatch();
    const r5ReqARes = await r5ReqAPromise;
    assert.equal(r5ReqARes.status, 201);

    // Verify SQLite has ONLY Request A's lease (NOT Request B's aborted lease)!
    const leaseRows = r5Harness.db
      .prepare("SELECT payload FROM fleet_leases")
      .all() as Array<{ payload: string }>;
    assert.equal(leaseRows.length, 1);
    const persistedLease = JSON.parse(leaseRows[0].payload) as {
      owner: string;
      status: string;
    };
    assert.equal(persistedLease.owner, "r5-owner-A");
    assert.equal(persistedLease.status, "active");

    // 5. Round 5 LOW #1: Malformed primitive JSON fields return 400 INVALID_REQUEST (never 500 TypeError)
    //    and caller-supplied `excludeNodeIds` is stripped!
    for (const badBody of [
      { owner: 123 },
      { owner: "valid", bundleId: 456 },
      { owner: "valid", idempotencyKey: 789 },
      { owner: "valid", ttlMs: "not-a-number" },
    ]) {
      const badRes = await r5Do.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify(badBody),
        }),
      );
      assert.equal(badRes.status, 400);
    }
    // Caller passing non-iterable `excludeNodeIds: 123` has it stripped cleanly instead of throwing!
    const strippedExcludeRes = await r5Do.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({
          owner: "valid-stripped",
          excludeNodeIds: 123,
          excludeSlotKeys: { bad: true },
          ttlMs: 60_000,
        }),
      }),
    );
    assert.equal(strippedExcludeRes.status, 201);
    r5Harness.db.close();

    // 6. Round 5 MEDIUM #2 & MEDIUM #3:
    //    - `BurstSimulatorContainer` destroys dirty running container when woken for a DIFFERENT lease!
    //    - `FleetCoordinatorDO` auto-scales `wakeTimeoutMs` to 300_000 ms when R2 hydration URL is set!
    const dirtyHarness = createSqliteDurableObjectState();
    let dirtyRunning = false;
    let dirtyStarts = 0;
    let dirtyDestroys = 0;
    const dirtyContainerDo = new BurstSimulatorContainer(
      {
        ...dirtyHarness.state,
        container: {
          get running() {
            return dirtyRunning;
          },
          async start() {
            dirtyRunning = true;
            dirtyStarts += 1;
          },
          async destroy() {
            dirtyRunning = false;
            dirtyDestroys += 1;
          },
          getTcpPort() {
            return {
              async fetch() {
                return new Response(JSON.stringify({ ok: true }), { status: 200 });
              },
            };
          },
        },
      },
      {
        FLEET_AGENT_TOKEN: agentToken,
        BURST_READY_INITIAL_DELAY_MS: "1",
        X86SIM_RUNTIME_BUCKET_URL: "https://r2.fleet.example.com",
        nowMs: () => nowMs,
        sleepImpl: async () => {},
      },
    );

    // Tenant 1 wakes slot-001 -> container starts (starts=1, destroys=0).
    const w1 = await dirtyContainerDo.fetch(
      new Request("https://burst.internal/slots/slot-001/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "L-tenant-1",
          fenceToken: 1,
          leaseExpiresAtMs: nowMs + 60_000,
        }),
      }),
    );
    assert.equal(w1.status, 200);
    assert.equal(dirtyStarts, 1);
    assert.equal(dirtyDestroys, 0);

    // Missed `/sleep` -> Tenant 2 wakes slot-001 while container is STILL running!
    // MUST destroy Tenant 1's dirty container first and fresh-start Tenant 2 (destroys=1, starts=2)!
    const w2 = await dirtyContainerDo.fetch(
      new Request("https://burst.internal/slots/slot-001/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "L-tenant-2",
          fenceToken: 2,
          leaseExpiresAtMs: nowMs + 60_000,
        }),
      }),
    );
    assert.equal(w2.status, 200);
    assert.equal(dirtyDestroys, 1);
    assert.equal(dirtyStarts, 2);

    // Verify MEDIUM #3: Coordinator with R2 hydration URL forwards `wakeTimeoutMs: 300000`!
    const r2BudgetHarness = createSqliteDurableObjectState();
    let observedWakeTimeoutMs: unknown;
    const r2BudgetDo = new FleetCoordinatorDO(r2BudgetHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      COLD_BOOT_DISPATCH_TIMEOUT_MS: "180000",
      X86SIM_RUNTIME_BUCKET_URL: "https://r2.fleet.example.com",
      BURST_CONTAINER: {
        idFromName: (name: string) => name,
        get: () => ({
          async fetch(req: Request) {
            const parsed = (await req.json()) as { wakeTimeoutMs?: unknown };
            observedWakeTimeoutMs = parsed.wakeTimeoutMs;
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        }),
      },
      nowMs: () => nowMs,
    });
    await r2BudgetDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "cf-burst-r2",
          tier: "cf-container",
          endpointUrl: "https://burst.fleet.example.com",
          maxActiveSlots: 2,
          freeRamPct: 100,
        }),
      }),
    );
    const r2Acq = await r2BudgetDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "r2-job", ttlMs: 300_000 }),
      }),
    );
    assert.equal(r2Acq.status, 201);
    assert.equal(observedWakeTimeoutMs, 300_000);
    r2BudgetHarness.db.close();
    dirtyHarness.db.close();

    // === Round 6 regressions (verifying all 6 Round 5 findings) ===

    // 1. HIGH #1: Out-of-order `sleep(L1, fence=5)` arriving BEFORE delayed `wake(L1, fence=5)`
    //    tombstones `fenceToken` to `6`, so delayed `wake(L1, 5)` returns 409 (never starts container)
    //    while next lease `wake(L2, 6)` succeeds cleanly!
    const oooHarness = createSqliteDurableObjectState();
    let oooRunning = false;
    let oooStarts = 0;
    let oooDestroys = 0;
    let failNextStartAfterDestroy = false;
    const oooBurstDo = new BurstSimulatorContainer(
      {
        ...oooHarness.state,
        container: {
          get running() {
            return oooRunning;
          },
          async start() {
            if (failNextStartAfterDestroy) {
              failNextStartAfterDestroy = false;
              throw new Error("simulated post-destroy start failure");
            }
            oooRunning = true;
            oooStarts += 1;
          },
          async destroy() {
            oooRunning = false;
            oooDestroys += 1;
          },
          getTcpPort() {
            return {
              async fetch() {
                return new Response(JSON.stringify({ ok: true }), { status: 200 });
              },
            };
          },
        },
      },
      {
        FLEET_AGENT_TOKEN: agentToken,
        BURST_READY_INITIAL_DELAY_MS: "1",
        nowMs: () => nowMs,
        sleepImpl: async () => {},
      },
    );

    // Out-of-order cancellation sleep arrives first!
    const earlySleep = await oooBurstDo.fetch(
      new Request("https://burst.internal/slots/slot-ooo/sleep", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ leaseId: "L-cancel", fenceToken: 5 }),
      }),
    );
    assert.equal(earlySleep.status, 200);
    assert.equal(oooStarts, 0);

    // Delayed wake with SAME fenceToken=5 MUST be rejected with 409 STALE_FENCE_TOKEN (0 starts)!
    const delayedWake = await oooBurstDo.fetch(
      new Request("https://burst.internal/slots/slot-ooo/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "L-cancel",
          fenceToken: 5,
          leaseExpiresAtMs: nowMs + 3_600_000,
        }),
      }),
    );
    assert.equal(delayedWake.status, 409);
    assert.equal(oooStarts, 0);
    assert.equal(oooRunning, false);

    // Duplicate sleep with fenceToken=5 is idempotently ignored (`200 ignored: true`).
    const dupSleep = await oooBurstDo.fetch(
      new Request("https://burst.internal/slots/slot-ooo/sleep", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ leaseId: "L-cancel", fenceToken: 5 }),
      }),
    );
    assert.equal(dupSleep.status, 200);
    assert.equal(
      ((await dupSleep.json()) as { ignored: boolean }).ignored,
      true,
    );

    // Next lease with fenceToken=6 wakes cleanly!
    const nextWake = await oooBurstDo.fetch(
      new Request("https://burst.internal/slots/slot-ooo/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          leaseId: "L-active-6",
          fenceToken: 6,
          leaseExpiresAtMs: nowMs + 60_000,
        }),
      }),
    );
    assert.equal(nextWake.status, 200);
    assert.equal(oooStarts, 1);

    // 2. MEDIUM #2: Cross-tenant delayed proxy carrying old `x-fleet-lease-id` or wrong `x-fleet-fence-token`
    //    is rejected with 409 (and wrong slotId rejected with 403), while matching active lease passes!
    const wrongLeaseProxy = await oooBurstDo.fetch(
      new Request("https://burst.internal/slot/slot-ooo/status", {
        headers: {
          authorization: `Bearer ${agentToken}`,
          "x-fleet-lease-id": "L-stale-tenant",
          "x-fleet-fence-token": "5",
        },
      }),
    );
    assert.equal(wrongLeaseProxy.status, 409);

    const wrongSlotProxy = await oooBurstDo.fetch(
      new Request("https://burst.internal/slot/slot-other/status", {
        headers: {
          authorization: `Bearer ${agentToken}`,
          "x-fleet-lease-id": "L-active-6",
          "x-fleet-fence-token": "6",
        },
      }),
    );
    assert.equal(wrongSlotProxy.status, 403);

    const goodLeaseProxy = await oooBurstDo.fetch(
      new Request("https://burst.internal/slot/slot-ooo/status", {
        headers: {
          authorization: `Bearer ${agentToken}`,
          "x-fleet-lease-id": "L-active-6",
          "x-fleet-fence-token": "6",
        },
      }),
    );
    assert.equal(goodLeaseProxy.status, 200);

    // 3. LOW #1: Direct null-lease wake destroys dirty container (fail-closed) AND if `start()` throws
    //    after `destroyToSleep()`, old tenant metadata + alarm are wiped cleanly in SQLite!
    const nullLeaseWake = await oooBurstDo.fetch(
      new Request("https://burst.internal/slots/slot-ooo/wake", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({}),
      }),
    );
    assert.equal(nullLeaseWake.status, 200);
    assert.equal(oooDestroys, 1);
    assert.equal(oooStarts, 2);

    // Now wake with a lease while container is running with `activeLeaseId === null`, and fail `start()`:
    // MUST destroy dirty container first (`oooDestroys === 2`) AND leave zero stale metadata/alarm!
    failNextStartAfterDestroy = true;
    await assert.rejects(() =>
      oooBurstDo.fetch(
        new Request("https://burst.internal/slots/slot-ooo/wake", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            leaseId: "L-after-null",
            fenceToken: 7,
            leaseExpiresAtMs: nowMs + 60_000,
          }),
        }),
      ),
    );
    assert.equal(oooDestroys, 2);
    const postFailHealth = (await (
      await oooBurstDo.fetch(
        new Request("https://burst.internal/_container/health", {
          headers: { authorization: `Bearer ${agentToken}` },
        }),
      )
    ).json()) as {
      activeSlotId: string | null;
      activeLeaseId: string | null;
      leaseExpiresAtMs: number | null;
    };
    assert.equal(postFailHealth.activeSlotId, null);
    assert.equal(postFailHealth.activeLeaseId, null);
    assert.equal(postFailHealth.leaseExpiresAtMs, null);
    assert.equal(oooHarness.getAlarmSync(), null);
    oooHarness.db.close();

    // 4. LOW #2: Exact `wrangler.jsonc` vars (`COLD_BOOT_DISPATCH_TIMEOUT_MS: "180000"`, no R2)
    //    yield `wakeTimeoutMs: 195_000` (not shadowed to 180_000)!
    const localBudgetHarness = createSqliteDurableObjectState();
    let localWakeTimeoutMs: unknown;
    const localBudgetDo = new FleetCoordinatorDO(localBudgetHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      COLD_BOOT_DISPATCH_TIMEOUT_MS: "180000",
      BURST_CONTAINER: {
        idFromName: (name: string) => name,
        get: () => ({
          async fetch(req: Request) {
            const parsed = (await req.json()) as { wakeTimeoutMs?: unknown };
            localWakeTimeoutMs = parsed.wakeTimeoutMs;
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        }),
      },
      nowMs: () => nowMs,
    });
    await localBudgetDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "cf-burst-local",
          tier: "cf-container",
          endpointUrl: "https://burst.fleet.example.com",
          maxActiveSlots: 2,
          freeRamPct: 100,
        }),
      }),
    );
    const localAcq = await localBudgetDo.fetch(
      new Request("https://fleet.local/leases/acquire", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${apiToken}`,
        },
        body: JSON.stringify({ owner: "local-burst-job", ttlMs: 300_000 }),
      }),
    );
    assert.equal(localAcq.status, 201);
    assert.equal(localWakeTimeoutMs, 195_000);

    // 5. LOW #3: Malformed nested heartbeat fields return 400 INVALID_REQUEST (never 500 or NaN)!
    const badHeartbeats = [
      {
        nodeId: "bm-bad-hb",
        tier: "bare-metal",
        endpointUrl: "https://bm-bad.fleet.example.com",
        maxActiveSlots: 4,
        freeRamPct: 80,
        maxConcurrentColdBoots: "bad",
      },
      {
        nodeId: "bm-bad-hb",
        tier: "bare-metal",
        endpointUrl: "https://bm-bad.fleet.example.com",
        maxActiveSlots: 4,
        freeRamPct: 80,
        rotationRecommendedSlots: 123,
      },
      {
        nodeId: "bm-bad-hb",
        tier: "bare-metal",
        endpointUrl: "https://bm-bad.fleet.example.com",
        maxActiveSlots: 4,
        freeRamPct: 80,
        slots: [{ slotId: "s1", installedBundleIds: [123] }],
      },
      {
        nodeId: "bm-bad-hb",
        tier: "bare-metal",
        endpointUrl: "https://bm-bad.fleet.example.com",
        maxActiveSlots: 4,
        freeRamPct: 80,
        maxWarmSlots: "bad",
      },
    ];
    for (const badHb of badHeartbeats) {
      const badHbRes = await localBudgetDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify(badHb),
        }),
      );
      assert.equal(badHbRes.status, 400);
    }
    localBudgetHarness.db.close();

    // 6. MEDIUM #1: Sibling SQLite rollback while `POST /nodes/heartbeat` or `GET /proxy/:id/...`
    //    is suspended at `await` rehydrates cleanly instead of reading rolled-back state or throwing 500!
    const rehydHarness = createSqliteDurableObjectState();
    let rehydFailNextTx = false;
    const rehydOrigTx = rehydHarness.state.storage.transactionSync!;
    rehydHarness.state.storage.transactionSync = <T>(fn: () => T): T => {
      if (rehydFailNextTx) {
        rehydFailNextTx = false;
        throw new Error("simulated sqlite rollback");
      }
      return rehydOrigTx(fn);
    };
    const rehydDo = new FleetCoordinatorDO(rehydHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "false",
      fetchImpl: async () =>
        new Response(JSON.stringify({ ok: true }), { status: 200 }),
      nowMs: () => nowMs,
    });
    await rehydDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({
          nodeId: "bm-rehyd",
          tier: "bare-metal",
          endpointUrl: "https://bm-rehyd.fleet.example.com",
          maxActiveSlots: 2,
          freeRamPct: 85,
          slots: [{ slotId: "s-rehyd-1", state: "frozen" }],
        }),
      }),
    );

    // Pause a heartbeat body stream mid-read while a sibling acquire hits a SQLite rollback
    // (leaving `this.hydrated = false` with dirty rolled-back lease in memory)!
    let releaseHbBody!: () => void;
    const hbBodyStarted = new Promise<void>((r) => {
      releaseHbBody = r;
    });
    let closeHbStream!: () => void;
    const pausedHbStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(
          new TextEncoder().encode(
            JSON.stringify({
              nodeId: "bm-rehyd",
              tier: "bare-metal",
              endpointUrl: "https://bm-rehyd.fleet.example.com",
              maxActiveSlots: 2,
              freeRamPct: 82,
              slots: [{ slotId: "s-rehyd-1", state: "frozen" }],
            }),
          ),
        );
        releaseHbBody();
        closeHbStream = () => controller.close();
      },
    });
    const suspendedHbPromise = rehydDo.fetch(
      new Request("https://fleet.local/nodes/heartbeat", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: pausedHbStream,
        duplex: "half",
      } as RequestInit),
    );
    await hbBodyStarted;

    // Sibling acquire triggers SQLite rollback -> `this.hydrated = false` with rolled-back lease in scheduler!
    rehydFailNextTx = true;
    await assert.rejects(() =>
      rehydDo.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "rolled-back-owner" }),
        }),
      ),
    );

    // Resume suspended heartbeat -> MUST rehydrate cleanly and return 200 (NOT 500 or commit rolled-back lease)!
    closeHbStream();
    const resumedHb = await suspendedHbPromise;
    assert.equal(resumedHb.status, 200);
    const statusAfterRehyd = (await (
      await rehydDo.fetch(
        new Request("https://fleet.local/fleet/status", {
          headers: { authorization: `Bearer ${apiToken}` },
        }),
      )
    ).json()) as { totals: { activeLeases: number } };
    assert.equal(
      statusAfterRehyd.totals.activeLeases,
      0,
      "Rolled-back sibling lease must never be committed by resuming heartbeat",
    );
    rehydHarness.db.close();

    // === Round 7 regressions (verifying all 3 Round 6 findings) ===

    // 1. HIGH #1 (Path A & B): LRU warm-slot eviction AND heartbeat drift reconciliation
    //    (both previously-parked slots AND rolled-back `deleteCreatedSlot` slots) clear the
    //    `+1` tombstone on a live `node-agent` instead of being silently ignored as `stale_fence`,
    //    and subsequent acquires on that slot still succeed!
    const fenceAgent = createNodeAgentServer({
      nodeId: "bm-fence-lru",
      host: "127.0.0.1",
      port: 0,
      authToken: agentToken,
      dryRun: true,
      maxActiveSlots: 3,
      maxWarmSlots: 1,
      initialSlots: [
        { slotId: "lru-s1", state: "frozen" },
        { slotId: "lru-s2", state: "frozen" },
      ],
    });
    await new Promise<void>((resolve) =>
      fenceAgent.server.listen(0, "127.0.0.1", resolve),
    );
    const fenceHarness = createSqliteDurableObjectState();
    const fenceDo = new FleetCoordinatorDO(fenceHarness.state, {
      FLEET_API_TOKEN: apiToken,
      FLEET_AGENT_TOKEN: agentToken,
      DISPATCH_NODE_ACTIONS: "true",
      nowMs: () => nowMs,
    });
    try {
      const hb = await fenceAgent.buildHeartbeatPayload();
      await fenceDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify(hb),
        }),
      );

      // Path A: Acquire & release lru-s1 (freeze tombstones lru-s1 on node-agent),
      // then acquire & release lru-s2 (maxWarmSlots=1 -> LRU-evicts lru-s1 via `stop`)!
      const l1 = (await (
        await fenceDo.fetch(
          new Request("https://fleet.local/leases/acquire", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ owner: "lru-o1", slotId: "lru-s1" }),
          }),
        )
      ).json()) as { lease: { leaseId: string } };
      await fenceDo.fetch(
        new Request(
          `https://fleet.local/leases/${encodeURIComponent(l1.lease.leaseId)}/release`,
          { method: "POST", headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );
      nowMs += 1_000;
      const l2 = (await (
        await fenceDo.fetch(
          new Request("https://fleet.local/leases/acquire", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${apiToken}`,
            },
            body: JSON.stringify({ owner: "lru-o2", slotId: "lru-s2" }),
          }),
        )
      ).json()) as { lease: { leaseId: string } };
      const rel2 = await fenceDo.fetch(
        new Request(
          `https://fleet.local/leases/${encodeURIComponent(l2.lease.leaseId)}/release`,
          { method: "POST", headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );
      assert.equal(rel2.status, 200);

      // Verify `lru-s1` ACTUALLY transitioned to `"sleeping"` on the real `node-agent` (NOT ignored)!
      const agentSlotsAfterEvict = (await (
        await fetch(`${fenceAgent.getAddressUrl()}/slots`, {
          headers: { authorization: `Bearer ${agentToken}` },
        })
      ).json()) as { slots: Array<{ slotId: string; state: string }> };
      assert.equal(
        agentSlotsAfterEvict.slots.find((s) => s.slotId === "lru-s1")?.state,
        "sleeping",
        "LRU eviction stop must clear the post-freeze +1 tombstone and stop lru-s1",
      );

      // Subsequent acquire on `lru-s1` MUST ALSO succeed cleanly past the post-eviction tombstone!
      const l3 = await fenceDo.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "lru-o3", slotId: "lru-s1" }),
        }),
      );
      assert.equal(l3.status, 201);
      const l3Body = (await l3.json()) as { lease: { leaseId: string } };
      await fenceDo.fetch(
        new Request(
          `https://fleet.local/leases/${encodeURIComponent(l3Body.lease.leaseId)}/release`,
          { method: "POST", headers: { authorization: `Bearer ${apiToken}` } },
        ),
      );

      // Path B: Simulate out-of-band drift on a previously-parked slot (`lru-s2` thawed directly)
      // -> coordinator heartbeat drift reconciliation MUST clear `+1` tombstone and park it!
      await fetch(`${fenceAgent.getAddressUrl()}/slots/lru-s2/thaw`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${agentToken}`,
        },
        body: JSON.stringify({ leaseId: "rogue-out-of-band" }),
      });
      const driftHb = await fenceAgent.buildHeartbeatPayload();
      const driftRes = await fenceDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify(driftHb),
        }),
      );
      assert.equal(driftRes.status, 200);
      const slotsAfterDrift = (await (
        await fetch(`${fenceAgent.getAddressUrl()}/slots`, {
          headers: { authorization: `Bearer ${agentToken}` },
        })
      ).json()) as { slots: Array<{ slotId: string; state: string }> };
      assert.notEqual(
        slotsAfterDrift.slots.find((s) => s.slotId === "lru-s2")?.state,
        "active",
        "Drift reconcile park must clear the +1 tombstone and park drifted lru-s2",
      );
    } finally {
      await fenceAgent.close();
      fenceHarness.db.close();
    }

    // 2. LOW #1: `dispatchBurstContainerAction` produces ZERO `unhandledRejection` when
    //    `timeoutPromise` wins `Promise.race` and `stubPromise` subsequently rejects via AbortSignal!
    const unhandledErrors: unknown[] = [];
    const onUnhandled = (err: unknown) => unhandledErrors.push(err);
    process.on("unhandledRejection", onUnhandled);
    const raceHarness = createSqliteDurableObjectState();
    try {
      const raceDo = new FleetCoordinatorDO(raceHarness.state, {
        FLEET_API_TOKEN: apiToken,
        FLEET_AGENT_TOKEN: agentToken,
        DISPATCH_NODE_ACTIONS: "true",
        BURST_WAKE_DISPATCH_TIMEOUT_MS: "25",
        DISPATCH_TIMEOUT_MS: "25",
        MAX_ACQUIRE_ATTEMPTS: "1",
        BURST_CONTAINER: {
          idFromName: (name: string) => name,
          get: () => ({
            fetch(req: Request) {
              if (new URL(req.url).pathname.endsWith("/sleep")) {
                return Promise.resolve(
                  new Response(JSON.stringify({ ok: true }), { status: 200 }),
                );
              }
              return new Promise<Response>((_resolve, reject) => {
                // Reject 15ms AFTER the 25ms Promise.race timeout expires!
                setTimeout(
                  () => reject(new Error("late stub rejection after timeout")),
                  40,
                );
              });
            },
          }),
        },
        nowMs: () => nowMs,
      });
      await raceDo.fetch(
        new Request("https://fleet.local/nodes/heartbeat", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            nodeId: "cf-race-reject",
            tier: "cf-container",
            endpointUrl: "https://burst.fleet.example.com",
            maxActiveSlots: 2,
            freeRamPct: 100,
          }),
        }),
      );
      const raceAcq = await raceDo.fetch(
        new Request("https://fleet.local/leases/acquire", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${apiToken}`,
          },
          body: JSON.stringify({ owner: "race-job" }),
        }),
      );
      assert.equal(raceAcq.status, 502);
      // Wait past the 40ms late stub rejection to confirm zero unhandledRejection fires!
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(
        unhandledErrors.length,
        0,
        `Expected zero unhandledRejection events, got: ${String(unhandledErrors[0])}`,
      );
    } finally {
      process.off("unhandledRejection", onUnhandled);
      raceHarness.db.close();
    }
  });
});

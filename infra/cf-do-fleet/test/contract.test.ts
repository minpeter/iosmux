// MIT License — Copyright (c) 2026 minpeter
//
// Cross-language wire contract test suite.
// Validates `infra/cf-do-fleet/contract-fixtures.json` (canonical Rust <-> TypeScript SSOT)
// against live `worker` and `node-agent` exports, constants, and HTTP responses.

import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  createNodeAgentServer,
  FIDELITY_DEFAULT_SCALE,
  MAX_INSTALL_ARTIFACT_BYTES,
  resolveFidelityScale,
} from "../node-agent/src/agent.ts";
import workerEntry, {
  canonicalizeAndAuthorizeProxyPath,
  DEFAULT_FLEET_ID,
  type FleetWorkerEnv,
  type WorkerExecutionContext,
} from "../worker/src/index.ts";
import { FleetScheduler } from "../worker/src/scheduler.ts";

interface ContractFixtures {
  schemaVersion: number;
  description: string;
  defaultFleetId: string;
  headers: {
    fleetId: string;
    leaseId: string;
    fenceToken: string;
    screenPointWidth: string;
    screenPointHeight: string;
    screenScale: string;
  };
  limits: {
    minLeaseTtlSecs: number;
    maxLeaseTtlSecs: number;
    maxInstallUploadBytes: number;
    clientAcquireTimeoutMs: number;
    maxColdBurstWakeMs: number;
  };
  staleLeaseCodes: string[];
  endpoints: {
    proxySlotPrefix: string;
    logsQueryParam: string;
    allowedGetSubpaths: string[];
    allowedPostSubpaths: string[];
  };
  fidelityDefaultScale: {
    fast: number;
    high: number;
  };
}

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const FLEET_ROOT = dirname(THIS_DIR);
const FIXTURES_PATH = join(FLEET_ROOT, "contract-fixtures.json");

async function loadContractFixtures(): Promise<ContractFixtures> {
  const raw = await readFile(FIXTURES_PATH, "utf8");
  return JSON.parse(raw) as ContractFixtures;
}

describe("Rust <-> TypeScript Wire Contract (contract-fixtures.json)", () => {
  it("matches defaultFleetId across worker edge routing and exported constants", async () => {
    const contract = await loadContractFixtures();
    assert.equal(contract.schemaVersion, 1);
    assert.equal(DEFAULT_FLEET_ID, contract.defaultFleetId);

    // Verify Worker edge routes requests omitting `x-fleet-id` to `contract.defaultFleetId`.
    const seenFleetIds: string[] = [];
    const env: FleetWorkerEnv = {
      FLEET_COORDINATOR: {
        idFromName(name: string) {
          seenFleetIds.push(name);
          return name;
        },
        get() {
          return {
            async fetch() {
              return new Response(JSON.stringify({ ok: true }), {
                status: 200,
                headers: { "content-type": "application/json" },
              });
            },
          };
        },
      },
      FLEET_API_TOKEN: "contract-api-token",
      FLEET_AGENT_TOKEN: "contract-agent-token",
      ALLOWED_FLEET_IDS: "global-fleet,staging-fleet",
    };

    const dummyCtx: WorkerExecutionContext = {
      waitUntil() {},
    };

    const resp = await workerEntry.fetch(
      new Request("https://fleet.example/v1/fleet/status", {
        method: "GET",
        headers: { authorization: "Bearer contract-api-token" },
      }),
      env,
      dummyCtx,
    );
    assert.equal(resp.status, 200);
    assert.deepEqual(seenFleetIds, [contract.defaultFleetId]);

    // Verify explicit `x-fleet-id` header overrides default fleet routing.
    const explicitResp = await workerEntry.fetch(
      new Request("https://fleet.example/v1/fleet/status", {
        method: "GET",
        headers: {
          authorization: "Bearer contract-api-token",
          [contract.headers.fleetId]: "staging-fleet",
        },
      }),
      env,
      dummyCtx,
    );
    assert.equal(explicitResp.status, 200);
    assert.equal(seenFleetIds[1], "staging-fleet");
  });

  it("enforces all allowed proxy GET/POST subpaths and rejects traversal or control-plane paths", async () => {
    const contract = await loadContractFixtures();
    const slotId = "sim-contract-01";
    assert.equal(
      contract.endpoints.proxySlotPrefix,
      "/proxy/{leaseId}/slot/{slotId}",
    );

    const allAllowed = [
      ...contract.endpoints.allowedGetSubpaths,
      ...contract.endpoints.allowedPostSubpaths,
    ];
    for (const sub of allAllowed) {
      const target = `/slot/${slotId}/${sub}`;
      const authorized = canonicalizeAndAuthorizeProxyPath(target, slotId);
      assert.equal(
        authorized.ok,
        true,
        `Contract subpath '${sub}' must be authorized by canonicalizeAndAuthorizeProxyPath`,
      );
      if (authorized.ok) {
        assert.equal(authorized.canonicalPath, target);
      }
    }

    // Traversal, wrong slot, and control-plane endpoints MUST be rejected.
    for (const forbidden of [
      `/slot/${slotId}/../slots/${slotId}/stop`,
      `/slot/other-slot/status`,
      `/slots/${slotId}/stop`,
      `/slots/${slotId}/freeze`,
      `/health`,
      `/_container/bootstrap`,
      `/slot/${slotId}/%ZZ`,
    ]) {
      const rejected = canonicalizeAndAuthorizeProxyPath(forbidden, slotId);
      assert.equal(
        rejected.ok,
        false,
        `Forbidden path '${forbidden}' must be rejected`,
      );
    }
  });

  it("enforces contract limits, fidelity scales, and screen geometry headers against live node-agent", async () => {
    const contract = await loadContractFixtures();

    // 1. Upload limit & timeout envelope invariants
    assert.equal(
      MAX_INSTALL_ARTIFACT_BYTES,
      contract.limits.maxInstallUploadBytes,
    );
    assert.ok(
      contract.limits.clientAcquireTimeoutMs >=
        contract.limits.maxColdBurstWakeMs,
      "clientAcquireTimeoutMs must be >= maxColdBurstWakeMs",
    );

    // 2. Lease TTL clamping in FleetScheduler matches min/max contract limits
    const scheduler = new FleetScheduler();
    scheduler.upsertNodeHeartbeat({
      nodeId: "bm-contract-01",
      tier: "bare-metal",
      endpointUrl: "http://127.0.0.1:9999",
      maxActiveSlots: 4,
      maxWarmSlots: 4,
      freeRamPct: 60,
      slots: [{ slotId: "slot-ttl-1", state: "frozen" }],
    });
    const maxLeaseRes = scheduler.acquire({
      owner: "t-contract",
      ttlMs: (contract.limits.maxLeaseTtlSecs + 9999) * 1000,
    });
    assert.equal(maxLeaseRes.ok, true, "Expected scheduler to grant lease");
    if (maxLeaseRes.ok) {
      const effectiveTtlMs =
        maxLeaseRes.lease.expiresAtMs - maxLeaseRes.lease.acquiredAtMs;
      assert.equal(effectiveTtlMs, contract.limits.maxLeaseTtlSecs * 1000);
    }
    assert.ok(
      contract.limits.minLeaseTtlSecs >= 1 &&
        contract.limits.minLeaseTtlSecs < contract.limits.maxLeaseTtlSecs,
    );

    // 3. Fidelity default scales
    assert.deepEqual(FIDELITY_DEFAULT_SCALE, contract.fidelityDefaultScale);
    assert.equal(
      resolveFidelityScale("fast"),
      contract.fidelityDefaultScale.fast,
    );
    assert.equal(
      resolveFidelityScale("high"),
      contract.fidelityDefaultScale.high,
    );

    // 4. Live node-agent check: headers, status geometry, logs query param, and lease binding
    const token = "contract-live-token";
    const agent = createNodeAgentServer({
      nodeId: "bm-contract-live",
      host: "127.0.0.1",
      port: 0,
      authToken: token,
      dryRun: true,
      initialSlots: [
        {
          slotId: "fast-01",
          state: "frozen",
          fidelity: "fast",
        },
        {
          slotId: "high-01",
          state: "frozen",
          fidelity: "high",
        },
      ],
    });
    await new Promise<void>((r) => agent.server.listen(0, "127.0.0.1", r));
    const baseUrl = agent.getAddressUrl();

    try {
      // Bind active leases via control-plane thaw with explicit leaseId + fenceToken
      for (const [slotId, leaseId, fenceToken] of [
        ["fast-01", "lease-contract-1", 7],
        ["high-01", "lease-contract-2", 8],
      ] as const) {
        const thawResp = await fetch(`${baseUrl}/slots/${slotId}/thaw`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ leaseId, fenceToken }),
        });
        assert.equal(thawResp.status, 200);
      }
      // Screenshot returns exact contract screen geometry headers for both `fast` (2) and `high` (3).
      for (const [slotId, leaseId, fence, expectedScale] of [
        ["fast-01", "lease-contract-1", "7", contract.fidelityDefaultScale.fast],
        ["high-01", "lease-contract-2", "8", contract.fidelityDefaultScale.high],
      ] as const) {
        const shot = await fetch(`${baseUrl}/slot/${slotId}/screenshot`, {
          headers: {
            authorization: `Bearer ${token}`,
            [contract.headers.leaseId]: leaseId,
            [contract.headers.fenceToken]: fence,
          },
        });
        assert.equal(shot.status, 200);
        assert.equal(
          shot.headers.get(contract.headers.screenScale),
          String(expectedScale),
        );
        assert.ok(
          Number(shot.headers.get(contract.headers.screenPointWidth)) > 0,
        );
        assert.ok(
          Number(shot.headers.get(contract.headers.screenPointHeight)) > 0,
        );

        const statusResp = await fetch(`${baseUrl}/slot/${slotId}/status`, {
          headers: {
            authorization: `Bearer ${token}`,
            [contract.headers.leaseId]: leaseId,
            [contract.headers.fenceToken]: fence,
          },
        });
        assert.equal(statusResp.status, 200);
        const statusJson = (await statusResp.json()) as {
          pointWidth: number;
          pointHeight: number;
          scale: number;
        };
        assert.equal(statusJson.scale, expectedScale);
        assert.ok(statusJson.pointWidth > 0);
        assert.ok(statusJson.pointHeight > 0);
      }

      // Logs endpoint accepts contract logsQueryParam (`lines`)
      const logsResp = await fetch(
        `${baseUrl}/slot/fast-01/logs?${contract.endpoints.logsQueryParam}=25`,
        {
          headers: {
            authorization: `Bearer ${token}`,
            [contract.headers.leaseId]: "lease-contract-1",
            [contract.headers.fenceToken]: "7",
          },
        },
      );
      assert.equal(logsResp.status, 200);

      // Stale lease header rejected with a contract-listed staleLeaseCode
      const staleResp = await fetch(`${baseUrl}/slot/fast-01/status`, {
        headers: {
          authorization: `Bearer ${token}`,
          [contract.headers.leaseId]: "lease-wrong",
          [contract.headers.fenceToken]: "7",
        },
      });
      assert.equal(staleResp.status, 409);
      const staleJson = (await staleResp.json()) as { code: string };
      assert.ok(
        contract.staleLeaseCodes.includes(staleJson.code),
        `Expected stale code '${staleJson.code}' to be in contract staleLeaseCodes`,
      );
    } finally {
      await agent.close();
    }
  });

  it("verifies every contract staleLeaseCode is actively emitted by worker/node-agent TypeScript sources", async () => {
    const contract = await loadContractFixtures();
    const srcDirs = [
      join(FLEET_ROOT, "worker", "src"),
      join(FLEET_ROOT, "node-agent", "src"),
    ];
    let combinedSource = "";
    for (const dir of srcDirs) {
      for (const entry of await readdir(dir)) {
        if (entry.endsWith(".ts")) {
          combinedSource += "\n" + (await readFile(join(dir, entry), "utf8"));
        }
      }
    }

    for (const code of contract.staleLeaseCodes) {
      assert.ok(
        combinedSource.includes(`"${code}"`),
        `Contract staleLeaseCode "${code}" not found in worker/src or node-agent/src`,
      );
    }
  });
});

// MIT License — Copyright (c) 2026 minpeter
//
// Comprehensive tests for Cloudflare Containers x86sim burst runtime integration:
// - R2Gateway read-only streaming, prefix scoping & traversal rejection
// - BurstSimulatorContainer DO scheduling policy (`image` vs `containerSnapshot`),
//   strict post-`start()` call ordering (`interceptOutboundHttp`, `setInactivityTimeout`),
//   `enableInternet: false`, lease-renewal inactivity sync, and `/_container/bootstrap` + `/_container/snapshot`
// - Worker edge `/admin/r2/*` and `/admin/burst/*` fail-closed auth & token separation
// - `node-agent` burst device auto-provisioning, `singleDeviceName` single-slot guard & AppRun env
// - End-to-end Python `prepare-r2-runtime.py` + `hydrate-r2.py` SHA-256 verified roundtrip

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  buildX86SimSpawnEnv,
  createNodeAgentServer,
  resolveRawX86SimBinary,
} from "../node-agent/src/agent.ts";
import {
  BurstSimulatorContainer,
  CF_CONTAINER_LIMITS,
  CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE,
  checkSnapshotSizeLimit,
  parseInstanceEnv,
  safeCloseWs,
  validateInstanceSpec,
  type CloudflareContainerHandle,
  type CloudflareContainerStartOptions,
  type ContainerDurableObjectState,
} from "../worker/src/burst-container.ts";
import workerEntry, {
  type DurableObjectState,
  type FleetWorkerEnv,
  type SqlStorage,
  type SqlStorageCursor,
} from "../worker/src/index.ts";
import {
  handleR2GatewayRequest,
  R2Gateway,
  sanitizeR2ObjectKey,
  type R2BucketLike,
  type R2ObjectBodyLike,
  type R2ObjectLike,
} from "../worker/src/r2-gateway.ts";

const TEST_DIR = dirname(fileURLToPath(import.meta.url));
const FLEET_ROOT = resolve(TEST_DIR, "..");

function execFilePromise(
  cmd: string,
  args: string[],
  env?: NodeJS.ProcessEnv,
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((res, rej) => {
    execFile(cmd, args, { env: env ?? process.env, maxBuffer: 10 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        rej(new Error(`${cmd} failed: ${err.message}\nstdout: ${stdout}\nstderr: ${stderr}`));
      } else {
        res({ stdout, stderr });
      }
    });
  });
}

function createMemoryR2Bucket(): {
  bucket: R2BucketLike;
  store: Map<string, Uint8Array>;
} {
  const store = new Map<string, Uint8Array>();

  const toStream = (bytes: Uint8Array): ReadableStream<Uint8Array> =>
    new ReadableStream({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
      },
    });

  const makeMeta = (key: string, data: Uint8Array): R2ObjectLike => ({
    key,
    size: data.byteLength,
    etag: createHash("sha256").update(data).digest("hex").slice(0, 16),
    httpEtag: `"${createHash("sha256").update(data).digest("hex").slice(0, 16)}"`,
    writeHttpMetadata(headers: Headers) {
      if (key.endsWith(".json")) {
        headers.set("content-type", "application/json");
      }
    },
  });

  const bucket: R2BucketLike = {
    async head(key: string) {
      const data = store.get(key);
      return data ? makeMeta(key, data) : null;
    },
    async get(key: string): Promise<R2ObjectBodyLike | null> {
      const data = store.get(key);
      if (!data) return null;
      return {
        ...makeMeta(key, data),
        body: toStream(data),
      };
    },
    async put(key: string, value) {
      let bytes: Uint8Array;
      if (typeof value === "string") {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value);
      } else if (ArrayBuffer.isView(value)) {
        bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
      } else if (value && typeof (value as ReadableStream<Uint8Array>).getReader === "function") {
        const reader = (value as ReadableStream<Uint8Array>).getReader();
        const chunks: Uint8Array[] = [];
        while (true) {
          const { done, value: chunk } = await reader.read();
          if (done) break;
          if (chunk) chunks.push(chunk);
        }
        bytes = Buffer.concat(chunks);
      } else {
        bytes = new Uint8Array(0);
      }
      store.set(key, bytes);
      return makeMeta(key, bytes);
    },
    async delete(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) {
        store.delete(k);
      }
    },
    async list(options) {
      const prefix = options?.prefix ?? "";
      const limit = options?.limit ?? 1000;
      const objects: R2ObjectLike[] = [];
      for (const [k, v] of Array.from(store.entries()).sort(([a], [b]) => a.localeCompare(b))) {
        if (!prefix || k.startsWith(prefix)) {
          objects.push(makeMeta(k, v));
          if (objects.length >= limit) break;
        }
      }
      return { objects, truncated: false };
    },
  };

  return { bucket, store };
}

function createSqliteState(): {
  db: DatabaseSync;
  state: DurableObjectState;
  getAlarm: () => number | null;
} {
  const db = new DatabaseSync(":memory:");
  let alarmMs: number | null = null;
  const sql: SqlStorage = {
    exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlStorageCursor<T> {
      const stmt = db.prepare(query);
      const trimmed = query.trim().toUpperCase();
      if (trimmed.startsWith("SELECT") || trimmed.startsWith("PRAGMA")) {
        const rows = stmt.all(...bindings) as T[];
        return { toArray: () => rows };
      }
      stmt.run(...bindings);
      return { toArray: () => [] };
    },
  };

  const state: DurableObjectState = {
    storage: {
      sql,
      async getAlarm() {
        return alarmMs;
      },
      async setAlarm(scheduledTime: number | Date) {
        alarmMs = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
      },
      async deleteAlarm() {
        alarmMs = null;
      },
    },
  };
  return { db, state, getAlarm: () => alarmMs };
}

describe("Cloudflare Containers x86sim Burst — R2Gateway, Snapshots, Admin & Hydrator", () => {
  it("enforces read-only streaming, prefix scoping, and traversal rejection on R2Gateway", async () => {
    const { bucket, store } = createMemoryR2Bucket();
    const manifestJson = JSON.stringify({ version: 1, runtime_id: "ios-27.2-arm64" });
    store.set("ios27/manifest.json", new TextEncoder().encode(manifestJson));
    store.set("ios27/runtime/part-0000", new Uint8Array([1, 2, 3, 4]));
    store.set("other-tenant/secret.bin", new Uint8Array([9, 9, 9]));

    const gw = new R2Gateway({}, {
      X86SIM_RUNTIME_R2: bucket,
      X86SIM_RUNTIME_R2_PREFIX: "ios27",
    });

    // GET succeeds under prefix with metadata + no-store
    const resGet = await gw.fetch(new Request("http://runtime.r2/manifest.json"));
    assert.equal(resGet.status, 200);
    assert.equal(resGet.headers.get("cache-control"), "private, no-store");
    assert.equal(resGet.headers.get("content-length"), String(manifestJson.length));
    assert.ok(resGet.headers.get("etag"));
    assert.equal(await resGet.text(), manifestJson);

    // HEAD returns content-length without body
    const resHead = await gw.fetch(
      new Request("http://runtime.r2/runtime/part-0000", { method: "HEAD" }),
    );
    assert.equal(resHead.status, 200);
    assert.equal(resHead.headers.get("content-length"), "4");
    assert.equal(await resHead.text(), "");

    // Missing object returns 404
    const resMissing = await gw.fetch(new Request("http://runtime.r2/runtime/part-9999"));
    assert.equal(resMissing.status, 404);

    // Mutations are strictly rejected (405)
    for (const method of ["PUT", "POST", "DELETE", "PATCH"]) {
      const resMut = await gw.fetch(
        new Request("http://runtime.r2/manifest.json", { method }),
      );
      assert.equal(resMut.status, 405, `Expected 405 for ${method}`);
    }

    // Traversal and unsafe keys are strictly rejected (400)
    const badKeys = [
      "",
      "/",
      "/../other-tenant/secret.bin",
      "/%2e%2e/other-tenant/secret.bin",
      "/runtime/%2fsecret",
      "/runtime\\secret",
      "/runtime/bad%00key",
      "/a//b",
      "/" + "a".repeat(600),
    ];
    for (const bad of badKeys) {
      const keyCheck = sanitizeR2ObjectKey(bad, "ios27");
      assert.equal(keyCheck.ok, false, `Expected sanitizeR2ObjectKey to reject ${JSON.stringify(bad)}`);
    }

    // Unbound bucket fails closed (503)
    const unbound = await handleR2GatewayRequest(
      new Request("http://runtime.r2/manifest.json"),
      {},
    );
    assert.equal(unbound.status, 503);
  });

  it("enforces post-start() ordering for interceptOutboundHttp & setInactivityTimeout, snapshot mutual exclusion, and /_container/bootstrap + /snapshot persistence", async () => {
    const agentToken = "tok-burst-snap";
    let nowMs = 1_760_000_000_000;
    const { bucket } = createMemoryR2Bucket();
    const sqlite = createSqliteState();

    const callOrder: string[] = [];
    const startCalls: CloudflareContainerStartOptions[] = [];
    const inactivityCalls: number[] = [];
    const execCalls: Array<{ cmd: string[]; env?: Record<string, string> }> = [];
    let running = false;
    let failInterceptOnce = false;
    let failPrepScriptOnce = false;
    const fakeR2Export = { kind: "R2GatewayWorkerEntrypoint" };

    const container: CloudflareContainerHandle = {
      get running() {
        return running;
      },
      images: { base: { tag: "iosmux-burst-base" } },
      async start(opts) {
        callOrder.push("start");
        startCalls.push(opts ?? {});
        running = true;
      },
      async interceptOutboundHttp(host, handler) {
        callOrder.push(`intercept:${host}`);
        if (!running) {
          throw new Error("The container has not been started");
        }
        assert.equal(handler, fakeR2Export);
        if (failInterceptOnce) {
          failInterceptOnce = false;
          throw new Error("simulated intercept error");
        }
      },
      async setInactivityTimeout(ms) {
        callOrder.push(`inactivity:${ms}`);
        if (!running) {
          throw new Error("The container has not been started");
        }
        inactivityCalls.push(ms);
      },
      async exec(cmd, opts) {
        callOrder.push(`exec:${cmd[0]}`);
        execCalls.push({ cmd, env: opts?.env });
        const exitCode = failPrepScriptOnce ? 1 : 0;
        failPrepScriptOnce = false;
        return {
          async output() {
            return {
              exitCode,
              stdout: new TextEncoder().encode("prepared"),
              stderr: new TextEncoder().encode(exitCode ? "unmount busy" : ""),
            };
          },
        };
      },
      async snapshotContainer(opts) {
        callOrder.push(`snapshot:${opts?.name ?? ""}`);
        return {
          id: "snap-epyc-v2-001",
          name: opts?.name ?? "x86sim-burst",
          size: 665_831_942,
        };
      },
      async destroy() {
        callOrder.push("destroy");
        running = false;
      },
      getTcpPort() {
        return {
          async fetch(req: Request) {
            const u = new URL(req.url);
            return new Response(JSON.stringify({ ok: true, path: u.pathname }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        };
      },
    };

    const doState: ContainerDurableObjectState = {
      ...sqlite.state,
      container,
      exports: { R2Gateway: fakeR2Export },
    };

    const makeDo = (extraEnv: Record<string, unknown> = {}) =>
      new BurstSimulatorContainer(doState, {
        FLEET_AGENT_TOKEN: agentToken,
        X86SIM_RUNTIME_R2: bucket,
        X86SIM_RUNTIME_R2_HOST: "runtime.r2",
        X86SIM_RUNTIME_MANIFEST_SHA256: "b".repeat(64),
        BURST_SLEEP_AFTER_MS: "120000",
        BURST_READY_INITIAL_DELAY_MS: "1",
        nowMs: () => nowMs,
        sleepImpl: async () => {},
        ...extraEnv,
      });

    try {
      // 1. If interceptOutboundHttp fails post-start(), container MUST be destroyed cleanly without state leak!
      failInterceptOnce = true;
      const burstDo = makeDo();
      await assert.rejects(() =>
        burstDo.fetch(
          new Request("https://burst.internal/_container/bootstrap", {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${agentToken}`,
            },
            body: JSON.stringify({ slotId: "builder-1", instance: "standard-4" }),
          }),
        ),
      );
      assert.equal(running, false);
      assert.deepEqual(callOrder.slice(0, 3), ["start", "intercept:runtime.r2", "destroy"]);

      // 2. Successful Stage-1 bootstrap (base image + internal R2 intercept + enableInternet: false)
      callOrder.length = 0;
      const bootRes = await burstDo.fetch(
        new Request("https://burst.internal/_container/bootstrap", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            slotId: "builder-1",
            instance: { vcpu: 4, memoryMib: 12288, diskMb: 28000 },
          }),
        }),
      );
      assert.equal(bootRes.status, 200);
      const bootBody = (await bootRes.json()) as {
        ok: boolean;
        r2Intercepted: boolean;
        snapshotId: string | null;
      };
      assert.equal(bootBody.ok, true);
      assert.equal(bootBody.r2Intercepted, true);
      assert.equal(bootBody.snapshotId, null);

      // Verify exact post-start() ordering & options
      assert.equal(callOrder[0], "start");
      assert.equal(callOrder[1], "intercept:runtime.r2");
      assert.ok(callOrder[2]?.startsWith("inactivity:"));
      const lastStart = startCalls[startCalls.length - 1];
      assert.equal(lastStart?.enableInternet, false);
      assert.deepEqual(lastStart?.image, { tag: "iosmux-burst-base" });
      assert.equal(lastStart?.containerSnapshot, undefined);
      assert.deepEqual(lastStart?.instance, { vcpu: 4, memoryMib: 12288, diskMb: 28000 });
      assert.equal(lastStart?.env?.X86SIM_RUNTIME_R2_URL, "http://runtime.r2");
      assert.equal(lastStart?.env?.X86SIM_RUNTIME_MANIFEST_SHA256, "b".repeat(64));

      // 3. Failed prepare-snapshot.sh returns 502 SNAPSHOT_PREP_FAILED without calling snapshotContainer()
      failPrepScriptOnce = true;
      const failedSnapRes = await burstDo.fetch(
        new Request("https://burst.internal/_container/snapshot", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ name: "ios27-warm-epyc", pruneForeignAot: true }),
        }),
      );
      assert.equal(failedSnapRes.status, 502);

      // 4. Successful POST /_container/snapshot persists lastSnapshot in SQLite across DO eviction!
      const snapRes = await burstDo.fetch(
        new Request("https://burst.internal/_container/snapshot", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            name: "ios27-warm-epyc",
            stopSimulators: true,
            unmountRuntime: true,
            pruneForeignAot: true,
            aotBudgetMb: 1800,
            remountAfter: true,
          }),
        }),
      );
      assert.equal(snapRes.status, 200);
      const snapBody = (await snapRes.json()) as {
        ok: boolean;
        snapshot: { id: string; size: number };
      };
      assert.equal(snapBody.snapshot.id, "snap-epyc-v2-001");
      assert.equal(execCalls[execCalls.length - 2]?.cmd[0], "/opt/iosmux-fleet/prepare-snapshot.sh");
      assert.equal(execCalls[execCalls.length - 2]?.env?.PRUNE_FOREIGN_AOT, "1");
      assert.equal(execCalls[execCalls.length - 2]?.env?.AOT_UPDATE_BUDGET_MB, "1800");
      assert.deepEqual(execCalls[execCalls.length - 1]?.cmd, [
        "/opt/iosmux-fleet/mount-runtime.sh",
        "--mount",
      ]);

      // Sleep builder container & recreate DO with X86SIM_SNAPSHOT_ID configured
      await burstDo.fetch(
        new Request("https://burst.internal/slots/builder-1/sleep", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ force: true }),
        }),
      );
      assert.equal(running, false);

      // 5. Rehydrated DO preserves lastSnapshot AND restores from containerSnapshot (NOT image!)
      const warmDo = makeDo({ X86SIM_SNAPSHOT_ID: "snap-epyc-v2-001" });
      const healthRes = await warmDo.fetch(
        new Request("https://burst.internal/_container/health", {
          headers: { authorization: `Bearer ${agentToken}` },
        }),
      );
      const healthBody = (await healthRes.json()) as {
        configuredSnapshotId: string;
        r2InterceptHost: string;
        lastSnapshot: { id: string; name: string; size: number } | null;
      };
      assert.equal(healthBody.configuredSnapshotId, "snap-epyc-v2-001");
      assert.equal(healthBody.r2InterceptHost, "runtime.r2");
      assert.equal(healthBody.lastSnapshot?.id, "snap-epyc-v2-001");
      assert.equal(healthBody.lastSnapshot?.size, 665_831_942);

      // Wake slot on standard-3 from Warm Snapshot v2
      const wakeRes = await warmDo.fetch(
        new Request("https://burst.internal/slots/burst-7/wake", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            leaseId: "lease-warm-7",
            fenceToken: 5,
            leaseExpiresAtMs: nowMs + 300_000,
          }),
        }),
      );
      assert.equal(wakeRes.status, 200);
      const warmStart = startCalls[startCalls.length - 1];
      assert.deepEqual(warmStart?.containerSnapshot, { id: "snap-epyc-v2-001" });
      assert.equal(warmStart?.image, undefined);
      assert.equal(warmStart?.instance, "standard-3");
      assert.equal(warmStart?.enableInternet, false);
      assert.equal(warmStart?.env?.X86SIM_SINGLE_DEVICE_NAME, "cf-warm");
      assert.equal(warmStart?.env?.X86SIM_RUNTIME_R2_URL, undefined);

      // 5b. Default wrangler.jsonc sets X86SIM_RUNTIME_R2_HOST="runtime.r2" WITHOUT binding X86SIM_RUNTIME_R2:
      //     must NOT trigger interceptOutboundHttp or inject X86SIM_RUNTIME_R2_URL!
      await warmDo.fetch(
        new Request("https://burst.internal/slots/burst-7/sleep", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ force: true }),
        }),
      );
      const noR2Do = makeDo({
        X86SIM_RUNTIME_R2: undefined,
        X86SIM_RUNTIME_R2_HOST: "runtime.r2",
        X86SIM_SNAPSHOT_ID: undefined,
      });
      const noR2Wake = await noR2Do.fetch(
        new Request("https://burst.internal/slots/burst-8/wake", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            leaseId: "lease-local-8",
            fenceToken: 10,
            leaseExpiresAtMs: nowMs + 300_000,
          }),
        }),
      );
      assert.equal(noR2Wake.status, 200);
      const noR2Body = (await noR2Wake.json()) as { r2Intercepted: boolean };
      assert.equal(noR2Body.r2Intercepted, false);
      assert.equal(
        startCalls[startCalls.length - 1]?.env?.X86SIM_RUNTIME_R2_URL,
        undefined,
      );

      // 6. Keepalive extending lease to 40 minutes updates setInactivityTimeout >= 40m + grace!
      const prevInactivityCount = inactivityCalls.length;
      const kaRes = await noR2Do.fetch(
        new Request("https://burst.internal/slots/burst-8/keepalive", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            leaseId: "lease-local-8",
            fenceToken: 10,
            leaseExpiresAtMs: nowMs + 2_400_000,
          }),
        }),
      );
      assert.equal(kaRes.status, 200);
      assert.equal(inactivityCalls.length, prevInactivityCount + 1);
      assert.ok(inactivityCalls[inactivityCalls.length - 1] >= 2_400_000 + 90_000);
    } finally {
      sqlite.db.close();
    }
  });

  it("gates Worker /admin/r2/* and /admin/burst/* behind ALLOW_BURST_ADMIN and FLEET_AGENT_TOKEN", async () => {
    const { bucket } = createMemoryR2Bucket();
    const forwardedBurstCalls: Array<{ name: string; method: string; path: string }> = [];

    const makeEnv = (allowAdmin: string): FleetWorkerEnv => ({
      FLEET_COORDINATOR: {
        idFromName: (n: string) => n,
        get: () => ({
          async fetch() {
            return new Response("should not hit coordinator", { status: 500 });
          },
        }),
      },
      BURST_CONTAINER: {
        idFromName: (n: string) => n,
        get: (id: unknown) => ({
          async fetch(input: RequestInfo | URL, init?: RequestInit) {
            const req = input instanceof Request ? input : new Request(input, init);
            const u = new URL(req.url);
            forwardedBurstCalls.push({
              name: String(id),
              method: req.method,
              path: u.pathname,
            });
            return new Response(JSON.stringify({ ok: true, forwardedPath: u.pathname }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        }),
      },
      X86SIM_RUNTIME_R2: bucket,
      X86SIM_RUNTIME_R2_PREFIX: "stage-v1",
      FLEET_API_TOKEN: "api-tok",
      FLEET_AGENT_TOKEN: "agent-tok",
      ALLOW_BURST_ADMIN: allowAdmin,
    });

    const ctx = { waitUntil() {} };

    // 1. Disabled by default (404 even with valid FLEET_AGENT_TOKEN)
    const disabledRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/__list__", {
        headers: { authorization: "Bearer agent-tok" },
      }),
      makeEnv("false"),
      ctx,
    );
    assert.equal(disabledRes.status, 404);

    // 2. Rejects FLEET_API_TOKEN with 401 (strict agent-token scope)
    const wrongTok = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/__list__", {
        headers: { authorization: "Bearer api-tok" },
      }),
      makeEnv("true"),
      ctx,
    );
    assert.equal(wrongTok.status, 401);

    // 3. Rejects traversal / unsafe keys on PUT:
    //    - WHATWG URL normalizes `/admin/r2/%2e%2e/escape` -> `/admin/escape` (never hits /admin/r2/, fails auth)
    //    - URL-surviving encoded separators, double-encoded dotdot, and NUL bytes return 400 INVALID_R2_KEY
    const normalizedEscape = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/%2e%2e/escape", {
        method: "PUT",
        headers: { authorization: "Bearer agent-tok" },
        body: "nope",
      }),
      makeEnv("true"),
      ctx,
    );
    assert.equal(normalizedEscape.status, 401);

    for (const badPath of [
      "/admin/r2/runtime/%2fescape",
      "/admin/r2/runtime/%252e%252e/escape",
      "/admin/r2/runtime/bad%00key",
    ]) {
      const badPut = await workerEntry.fetch(
        new Request(`https://fleet.local${badPath}`, {
          method: "PUT",
          headers: { authorization: "Bearer agent-tok" },
          body: "nope",
        }),
        makeEnv("true"),
        ctx,
      );
      assert.equal(badPut.status, 400, `Expected 400 for ${badPath}`);
      const badJson = (await badPut.json()) as { code: string };
      assert.equal(badJson.code, "INVALID_R2_KEY");
    }

    // 4. PUT -> HEAD -> LIST -> DELETE roundtrip scoped under prefix
    const env = makeEnv("true");
    const putRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/runtime/part-0000", {
        method: "PUT",
        headers: { authorization: "Bearer agent-tok" },
        body: "chunk-bytes",
      }),
      env,
      ctx,
    );
    assert.equal(putRes.status, 200);
    const putJson = (await putRes.json()) as { key: string; size: number };
    assert.equal(putJson.key, "stage-v1/runtime/part-0000");
    assert.equal(putJson.size, 11);

    const headRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/runtime/part-0000", {
        method: "HEAD",
        headers: { authorization: "Bearer agent-tok" },
      }),
      env,
      ctx,
    );
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get("content-length"), "11");

    const listRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/__list__", {
        headers: { authorization: "Bearer agent-tok" },
      }),
      env,
      ctx,
    );
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as { keys: Array<{ key: string }> };
    assert.equal(listJson.keys.length, 1);
    assert.equal(listJson.keys[0]?.key, "stage-v1/runtime/part-0000");

    const delRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/r2/runtime/part-0000", {
        method: "DELETE",
        headers: { authorization: "Bearer agent-tok" },
      }),
      env,
      ctx,
    );
    assert.equal(delRes.status, 200);

    // 5. /admin/burst/:slot/* forwards cleanly to admin-scoped BURST_CONTAINER DO stub
    const snapAdminRes = await workerEntry.fetch(
      new Request("https://fleet.local/admin/burst/snap-builder-1/snapshot", {
        method: "POST",
        headers: {
          authorization: "Bearer agent-tok",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "ios-warm" }),
      }),
      env,
      ctx,
    );
    assert.equal(snapAdminRes.status, 200);
    assert.deepEqual(forwardedBurstCalls[0], {
      name: "cf-admin::snap-builder-1",
      method: "POST",
      path: "/_container/snapshot",
    });

    const badMethod = await workerEntry.fetch(
      new Request("https://fleet.local/admin/burst/snap-builder-1/snapshot", {
        method: "GET",
        headers: { authorization: "Bearer agent-tok" },
      }),
      env,
      ctx,
    );
    assert.equal(badMethod.status, 405);
  });

  it("provisions single-slot burst devices cleanly in node-agent and enforces AppRun env & maxActiveSlots === 1 guard", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-burst-agent-"));
    try {
      // Create fake extracted x86sim v0.18.0 layout with DARLING_ID + bin/
      const x86Root = join(tmpRoot, "x86sim");
      const appDir = join(x86Root, "app", "0.18.0");
      const releaseDir = join(appDir, "tools", "launcher", "target", "release");
      await mkdir(releaseDir, { recursive: true });
      await mkdir(join(appDir, "bin"), { recursive: true });
      await writeFile(join(appDir, "DARLING_ID"), "darling-abc123\n");
      const fakeBin = join(releaseDir, "x86sim");
      await writeFile(fakeBin, "#!/bin/sh\nexit 0\n");
      await chmod(fakeBin, 0o755);

      const resolved = await resolveRawX86SimBinary({ envX86SimRoot: x86Root });
      const { injected } = await buildX86SimSpawnEnv(resolved, {
        baseEnv: {},
        homeDir: tmpRoot,
      });
      assert.equal(injected.X86SIM_APP, appDir);
      assert.equal(injected.X86SIM_VERSION, "0.18.0");
      assert.equal(injected.X86SIM_DARLING_ID, "darling-abc123");
      assert.equal(injected.A64_PREFIX_HEAL, "0");

      // Multi-slot host MUST reject singleDeviceName!
      assert.throws(
        () =>
          createNodeAgentServer({
            nodeId: "bm-multi",
            authToken: "tok",
            maxActiveSlots: 4,
            singleDeviceName: "cf-warm",
            dryRun: true,
          }),
        /singleDeviceName is only allowed on single-slot/,
      );

      // Single-slot burst container auto-creates `cf-warm` + lean tuning when device dir is missing
      const emptyProc = join(tmpRoot, "empty-proc");
      await mkdir(emptyProc, { recursive: true });
      const agent = createNodeAgentServer({
        nodeId: "cf-burst-test",
        host: "127.0.0.1",
        port: 0,
        authToken: "tok-burst",
        maxActiveSlots: 1,
        maxWarmSlots: 1,
        singleDeviceName: "cf-warm",
        autoCreateDevice: true,
        burstTuning: true,
        deviceModel: "iPhone 17 Pro",
        envX86SimRoot: x86Root,
        procDir: emptyProc,
        dryRun: true,
      });
      await new Promise<void>((res) => agent.server.listen(0, "127.0.0.1", res));

      try {
        const res1 = await fetch(`${agent.getAddressUrl()}/slots/burst-99/boot`, {
          method: "POST",
          headers: {
            authorization: "Bearer tok-burst",
            "content-type": "application/json",
          },
          body: JSON.stringify({ leaseId: "lease-99", fenceToken: 1 }),
        });
        assert.equal(res1.status, 200);
        const body1 = (await res1.json()) as {
          ok: boolean;
          phoneName: string;
          deviceAutoCreated: boolean;
          commands: string[][];
          slot: { slotId: string; state: string };
        };
        assert.equal(body1.ok, true);
        assert.equal(body1.phoneName, "cf-warm");
        assert.equal(body1.deviceAutoCreated, true);
        assert.equal(body1.slot.slotId, "burst-99");
        assert.equal(body1.slot.state, "active");
        // Verify device create + lean tuning + start + wait home all targeted `cf-warm`
        const flatCmds = body1.commands.map((c) => c.slice(1).join(" "));
        assert.ok(flatCmds.includes("device create --model iPhone 17 Pro cf-warm"));
        assert.ok(flatCmds.includes("aot --device cf-warm features preset lean"));
        assert.ok(flatCmds.includes("aot --device cf-warm features set wallpaper off"));
        assert.ok(flatCmds.includes("aot --device cf-warm features set widgets off"));
        assert.ok(flatCmds.includes("--phone cf-warm fidelity fast"));
        assert.ok(flatCmds.includes("start cf-warm --wait 45"));
        assert.ok(flatCmds.includes("--phone cf-warm wait home 120"));

        // Now pre-create `var/device-a64-cf-warm` (simulating Warm Snapshot v2!) -> skips create!
        await mkdir(join(x86Root, "var", "device-a64-cf-warm"), { recursive: true });
        const res2 = await fetch(`${agent.getAddressUrl()}/slots/burst-100/boot`, {
          method: "POST",
          headers: {
            authorization: "Bearer tok-burst",
            "content-type": "application/json",
          },
          body: JSON.stringify({ leaseId: "lease-100", fenceToken: 2 }),
        });
        assert.equal(res2.status, 200);
        const body2 = (await res2.json()) as {
          deviceAutoCreated: boolean;
          commands: string[][];
        };
        assert.equal(body2.deviceAutoCreated, false);
        assert.equal(body2.commands.length, 2);
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("roundtrips prepare-r2-runtime.py -> HTTP -> hydrate-r2.py with SHA-256 verification and fail-closed tamper detection", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-hydrate-e2e-"));
    const stageDir = join(tmpRoot, "stage");
    const srcSqfs = join(tmpRoot, "ios-27.2-test-extracted.sqfs");
    const srcAotDir = join(tmpRoot, "src-aot");
    const outAssets = join(tmpRoot, "out-assets");
    const outRoot = join(tmpRoot, "out-root");
    const outScratch = join(tmpRoot, "out-scratch");

    // Create 2.5 MiB random payload (chunked at 1 MiB -> 3 chunks!) + sample AOT cache file
    const sqfsPayload = randomBytes(2 * 1024 * 1024 + 512 * 1024);
    await writeFile(srcSqfs, sqfsPayload);
    await mkdir(srcAotDir, { recursive: true });
    const aotBytes = Buffer.from("EPYC-9684X-JIT-CACHE-PAYLOAD");
    await writeFile(join(srcAotDir, "dyld_708c4b840006004d.jc"), aotBytes);

    const prepScript = join(FLEET_ROOT, "scripts", "prepare-r2-runtime.py");
    const hydrateScript = join(
      FLEET_ROOT,
      "worker",
      "containers",
      "burst-sim",
      "hydrate-r2.py",
    );

    const server = createServer(async (req, res) => {
      const rel = (req.url ?? "/").replace(/^\/+/, "");
      const filePath = resolve(stageDir, rel);
      if (!filePath.startsWith(stageDir)) {
        res.writeHead(403);
        res.end();
        return;
      }
      try {
        const data = await readFile(filePath);
        res.writeHead(200, { "content-length": data.length });
        res.end(data);
      } catch {
        res.writeHead(404);
        res.end();
      }
    });

    try {
      const prepOut = await execFilePromise("python3", [
        prepScript,
        "--runtime-id",
        "ios-27.2-test-arm64",
        "--sqfs",
        srcSqfs,
        "--aot-dir",
        srcAotDir,
        "--aot-dir-name",
        "jc-test",
        "--chunk-mib",
        "1",
        "--output-dir",
        stageDir,
      ]);
      const shaMatch = /X86SIM_RUNTIME_MANIFEST_SHA256=([0-9a-f]{64})/.exec(prepOut.stdout);
      assert.ok(shaMatch, `Expected manifest SHA256 in output:\n${prepOut.stdout}`);
      const manifestSha = shaMatch[1];

      await new Promise<void>((res) => server.listen(0, "127.0.0.1", res));
      const addr = server.address();
      assert.ok(addr && typeof addr === "object");
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // 1. Valid SHA-256 pinned hydration succeeds byte-for-byte!
      await execFilePromise("python3", [hydrateScript], {
        ...process.env,
        X86SIM_RUNTIME_R2_URL: baseUrl,
        X86SIM_RUNTIME_MANIFEST_SHA256: manifestSha,
        X86SIM_ASSETS_DIR: outAssets,
        X86SIM_ROOT: outRoot,
        X86SIM_SCRATCH: outScratch,
      });

      const hydratedSqfs = await readFile(join(outAssets, "ios-27.2-test-extracted.sqfs"));
      assert.deepEqual(new Uint8Array(hydratedSqfs), new Uint8Array(sqfsPayload));
      const runtimeIdTxt = (await readFile(join(outAssets, "runtime-id.txt"), "utf8")).trim();
      assert.equal(runtimeIdTxt, "ios-27.2-test-arm64");
      const hydratedAot = await readFile(
        join(outScratch, "jc-test", "dyld_708c4b840006004d.jc"),
      );
      assert.deepEqual(new Uint8Array(hydratedAot), new Uint8Array(aotBytes));

      // 2. Wrong manifest SHA-256 fails closed!
      await assert.rejects(() =>
        execFilePromise("python3", [hydrateScript], {
          ...process.env,
          X86SIM_RUNTIME_R2_URL: baseUrl,
          X86SIM_RUNTIME_MANIFEST_SHA256: "0".repeat(64),
          X86SIM_ASSETS_DIR: join(tmpRoot, "bad-manifest-assets"),
          X86SIM_ROOT: outRoot,
          X86SIM_SCRATCH: outScratch,
        }),
      );

      // 3. Tampered chunk fails closed (per-part SHA-256 mismatch) & leaves no partial file!
      const part0Path = join(stageDir, "runtime", "part-0000");
      const part0Orig = await readFile(part0Path);
      const tampered = Buffer.from(part0Orig);
      tampered[0] ^= 0xff;
      await writeFile(part0Path, tampered);

      const tamperAssets = join(tmpRoot, "tamper-assets");
      await assert.rejects(() =>
        execFilePromise("python3", [hydrateScript], {
          ...process.env,
          X86SIM_RUNTIME_R2_URL: baseUrl,
          X86SIM_RUNTIME_MANIFEST_SHA256: manifestSha,
          X86SIM_ASSETS_DIR: tamperAssets,
          X86SIM_ROOT: outRoot,
          X86SIM_SCRATCH: outScratch,
        }),
      );
      await assert.rejects(() =>
        readFile(join(tamperAssets, "ios-27.2-test-extracted.sqfs")),
      );

      // 4. External insecure HTTP URL is rejected fail-closed!
      await assert.rejects(() =>
        execFilePromise("python3", [hydrateScript], {
          ...process.env,
          X86SIM_RUNTIME_R2_URL: "http://evil.example.com",
          X86SIM_ASSETS_DIR: tamperAssets,
          X86SIM_ROOT: outRoot,
          X86SIM_SCRATCH: outScratch,
        }),
      );
    } finally {
      await new Promise<void>((res) => server.close(() => res()));
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("enforces Cloudflare 2026-12-21 doubled container limits (8 vCPU / 24576 MiB / 40000 MB, ratio-free) and 20 GB snapshot payload ceiling", async () => {
    // 1. Direct unit coverage on exported platform constants and validators
    assert.equal(CF_CONTAINER_LIMITS.MAX_VCPU, 8);
    assert.equal(CF_CONTAINER_LIMITS.MAX_MEMORY_MIB, 24_576);
    assert.equal(CF_CONTAINER_LIMITS.MAX_DISK_MB, 40_000);
    assert.equal(CF_CONTAINER_LIMITS.MAX_SNAPSHOT_BYTES, 20_000_000_000);
    assert.equal(CF_CONTAINER_LIMITS.SNAPSHOT_TTL_DAYS, 30);
    assert.deepEqual(CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE, {
      vcpu: 8,
      memoryMib: 24_576,
      diskMb: 40_000,
    });

    // Valid presets & doubled custom profiles (including disk-heavy ratio-free profiles)
    assert.equal(validateInstanceSpec("standard-3"), "standard-3");
    assert.equal(validateInstanceSpec("standard-4"), "standard-4");
    assert.deepEqual(
      validateInstanceSpec({ vcpu: 8, memoryMib: 24_576, diskMb: 40_000 }),
      { vcpu: 8, memoryMib: 24_576, diskMb: 40_000 },
    );
    assert.deepEqual(
      validateInstanceSpec({ vcpu: 2, memoryMib: 8_192, diskMb: 24_000 }),
      { vcpu: 2, memoryMib: 8_192, diskMb: 24_000 },
    );
    assert.deepEqual(
      validateInstanceSpec({ vcpu: 1, memoryMib: 512, diskMb: 40_000 }),
      { vcpu: 1, memoryMib: 512, diskMb: 40_000 },
    );

    // Reject values exceeding 2026-12-21 caps or below minimums
    for (const invalid of [
      { vcpu: 0, memoryMib: 8_192, diskMb: 16_000 },
      { vcpu: 9, memoryMib: 8_192, diskMb: 16_000 },
      { vcpu: 8, memoryMib: 24_577, diskMb: 40_000 },
      { vcpu: 2, memoryMib: 128, diskMb: 16_000 },
      { vcpu: 8, memoryMib: 24_576, diskMb: 40_001 },
      { vcpu: 2, memoryMib: 8_192, diskMb: 500 },
      "BAD PRESET!",
    ]) {
      assert.equal(
        validateInstanceSpec(invalid),
        null,
        `Expected validateInstanceSpec to reject ${JSON.stringify(invalid)}`,
      );
    }

    // parseInstanceEnv supports presets, JSON custom specs, and safe fallback
    assert.equal(parseInstanceEnv(undefined), "standard-3");
    assert.equal(parseInstanceEnv("standard-3"), "standard-3");
    assert.deepEqual(
      parseInstanceEnv('{"vcpu":2,"memoryMib":8192,"diskMb":24000}'),
      { vcpu: 2, memoryMib: 8_192, diskMb: 24_000 },
    );
    assert.equal(
      parseInstanceEnv('{"vcpu":16,"memoryMib":32768,"diskMb":60000}'),
      "standard-3",
    );

    // checkSnapshotSizeLimit guards 20 GB ceiling and warns >= 85%
    const okSnap = checkSnapshotSizeLimit(9_600_000_000);
    assert.equal(okSnap.ok, true);
    assert.equal(okSnap.warning, null);
    const warnSnap = checkSnapshotSizeLimit(18_000_000_000);
    assert.equal(warnSnap.ok, true);
    assert.ok(warnSnap.warning?.includes("approaching the 20 GB"));
    const overSnap = checkSnapshotSizeLimit(20_000_000_001);
    assert.equal(overSnap.ok, false);
    assert.ok(overSnap.warning?.includes("exceeds Cloudflare max snapshot payload"));

    // 2. End-to-end DO enforcement on /_container/bootstrap, /wake, and /_container/snapshot
    const sqlite = createSqliteState();
    const startCalls: CloudflareContainerStartOptions[] = [];
    const execEnvCalls: Array<Record<string, string> | undefined> = [];
    let running = false;
    let nextSnapshotSize = 9_000_000_000;

    const container: CloudflareContainerHandle = {
      get running() {
        return running;
      },
      images: { base: { tag: "iosmux-burst-base" } },
      async start(opts) {
        startCalls.push(opts ?? {});
        running = true;
      },
      async destroy() {
        running = false;
      },
      async exec(_cmd, opts) {
        execEnvCalls.push(opts?.env);
        return {
          async output() {
            return { exitCode: 0, stdout: new Uint8Array(), stderr: new Uint8Array() };
          },
        };
      },
      async snapshotContainer(opts) {
        return {
          id: "snap-size-test",
          name: opts?.name ?? "x86sim-burst",
          size: nextSnapshotSize,
        };
      },
      getTcpPort() {
        return {
          async fetch() {
            return new Response(JSON.stringify({ ok: true }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        };
      },
    };

    const agentToken = "tok-limits-test";
    const doState: ContainerDurableObjectState = { ...sqlite.state, container };
    const burstDo = new BurstSimulatorContainer(doState, {
      FLEET_AGENT_TOKEN: agentToken,
      BURST_INSTANCE_TYPE: '{"vcpu":2,"memoryMib":8192,"diskMb":24000}',
      BURST_READY_INITIAL_DELAY_MS: "1",
      sleepImpl: async () => {},
    });

    try {
      // Bootstrap with omitted instance defaults to doubled 8 vCPU / 24576 MiB / 40000 MB builder
      const bootDefault = await burstDo.fetch(
        new Request("https://burst.internal/_container/bootstrap", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ slotId: "builder-doubled" }),
        }),
      );
      assert.equal(bootDefault.status, 200);
      assert.deepEqual(startCalls[0]?.instance, {
        vcpu: 8,
        memoryMib: 24_576,
        diskMb: 40_000,
      });

      // Bootstrap rejects > 8 vCPU / > 24576 MiB / > 40000 MB with 400
      const bootTooBig = await burstDo.fetch(
        new Request("https://burst.internal/_container/bootstrap", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            slotId: "builder-oversize",
            instance: { vcpu: 12, memoryMib: 24_576, diskMb: 40_000 },
          }),
        }),
      );
      assert.equal(bootTooBig.status, 400);

      // Snapshot rejects invalid maxSnapshotBytes > 20 GB
      const badMaxSnap = await burstDo.fetch(
        new Request("https://burst.internal/_container/snapshot", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({
            name: "snap-bad-cap",
            maxSnapshotBytes: 25_000_000_000,
          }),
        }),
      );
      assert.equal(badMaxSnap.status, 400);

      // Snapshot forwards MAX_SNAPSHOT_BYTES to prepare-snapshot.sh and returns snapshotLimits metadata
      nextSnapshotSize = 9_000_000_000;
      const okSnapRes = await burstDo.fetch(
        new Request("https://burst.internal/_container/snapshot", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ name: "snap-ok" }),
        }),
      );
      assert.equal(okSnapRes.status, 200);
      const okSnapBody = (await okSnapRes.json()) as {
        snapshotLimits: { maxBytes: number; ttlDays: number; utilizationPct: number };
      };
      assert.equal(okSnapBody.snapshotLimits.maxBytes, 20_000_000_000);
      assert.equal(okSnapBody.snapshotLimits.ttlDays, 30);
      assert.equal(okSnapBody.snapshotLimits.utilizationPct, 45);
      assert.equal(
        execEnvCalls[execEnvCalls.length - 1]?.MAX_SNAPSHOT_BYTES,
        "20000000000",
      );

      // Snapshot exceeding 20 GB cap returns 422 SNAPSHOT_SIZE_LIMIT_EXCEEDED
      nextSnapshotSize = 21_500_000_000;
      const overSnapRes = await burstDo.fetch(
        new Request("https://burst.internal/_container/snapshot", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ name: "snap-oversize" }),
        }),
      );
      assert.equal(overSnapRes.status, 422);
      const overSnapBody = (await overSnapRes.json()) as { code: string };
      assert.equal(overSnapBody.code, "SNAPSHOT_SIZE_LIMIT_EXCEEDED");

      // Custom JSON BURST_INSTANCE_TYPE is honored on normal wake
      await burstDo.fetch(
        new Request("https://burst.internal/slots/builder-doubled/sleep", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ force: true }),
        }),
      );
      const customWake = await burstDo.fetch(
        new Request("https://burst.internal/slots/burst-custom/wake", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${agentToken}`,
          },
          body: JSON.stringify({ leaseId: "lease-custom", fenceToken: 9 }),
        }),
      );
      assert.equal(customWake.status, 200);
      assert.deepEqual(startCalls[startCalls.length - 1]?.instance, {
        vcpu: 2,
        memoryMib: 8_192,
        diskMb: 24_000,
      });
    } finally {
      sqlite.db.close();
    }
  });

  it("throttles proxyGate setInactivityTimeout refreshes, keeps alarm() alive during active WS streams, and tombstones failed-wake fenceTokens", async () => {
    const agentToken = "tok-guardrails";
    let nowMs = 1_760_000_000_000;
    const sqlite = createSqliteState();

    let running = false;
    const inactivityCalls: number[] = [];
    let destroyCount = 0;
    let bootMode: "ok" | "health-fail" | "boot-throw" | "boot-500" = "ok";

    // Minimal EventTarget-style mock WebSocket returned by port.fetch on WS upgrade.
    const wsListeners = new Map<string, Array<() => void>>();
    const mockWs = {
      addEventListener(type: string, fn: () => void) {
        const list = wsListeners.get(type) ?? [];
        list.push(fn);
        wsListeners.set(type, list);
      },
      emit(type: string) {
        for (const fn of wsListeners.get(type) ?? []) {
          fn();
        }
      },
    };

    const container: CloudflareContainerHandle = {
      get running() {
        return running;
      },
      images: { base: { tag: "iosmux-burst-base" } },
      async start() {
        running = true;
      },
      async destroy() {
        destroyCount += 1;
        running = false;
      },
      async setInactivityTimeout(ms) {
        inactivityCalls.push(ms);
      },
      getTcpPort() {
        return {
          async fetch(req: Request) {
            const u = new URL(req.url);
            if (u.pathname === "/health") {
              if (bootMode === "health-fail") {
                return new Response("unhealthy", { status: 503 });
              }
              return new Response(JSON.stringify({ ok: true }), { status: 200 });
            }
            if (u.pathname.endsWith("/boot")) {
              if (bootMode === "boot-throw") {
                throw new Error("simulated boot transport reset");
              }
              if (bootMode === "boot-500") {
                return new Response("boot failed", { status: 500 });
              }
              return new Response(JSON.stringify({ ok: true }), { status: 200 });
            }
            if (u.pathname.startsWith("/ws/slot/")) {
              const res = new Response(null, { status: 200 });
              (res as unknown as { webSocket: typeof mockWs }).webSocket = mockWs;
              return res;
            }
            return new Response(JSON.stringify({ ok: true, path: u.pathname }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
        };
      },
    };

    const doState: ContainerDurableObjectState = { ...sqlite.state, container };
    const burstDo = new BurstSimulatorContainer(doState, {
      FLEET_AGENT_TOKEN: agentToken,
      BURST_SLEEP_AFTER_MS: "60000",
      BURST_READY_TIMEOUT_MS: "10",
      BURST_READY_INITIAL_DELAY_MS: "1",
      nowMs: () => nowMs,
      sleepImpl: async (ms) => {
        nowMs += ms;
      },
    });

    const authHeaders = {
      authorization: `Bearer ${agentToken}`,
      "content-type": "application/json",
    };

    try {
      // 1. Failed wake on /health readiness timeout tombstones fenceToken=10 -> retry with 10 returns 409!
      bootMode = "health-fail";
      const readyFail = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-10", fenceToken: 10 }),
        }),
      );
      assert.equal(readyFail.status, 502);
      assert.equal(running, false);

      bootMode = "ok";
      const staleAfterReady = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-10", fenceToken: 10 }),
        }),
      );
      assert.equal(staleAfterReady.status, 409);
      assert.equal(
        ((await staleAfterReady.json()) as { code: string }).code,
        "STALE_FENCE_TOKEN",
      );

      // 2. Failed wake on /boot exception tombstones fenceToken=12 -> retry with 12 returns 409!
      bootMode = "boot-throw";
      const throwFail = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-12", fenceToken: 12 }),
        }),
      );
      assert.equal(throwFail.status, 502);
      bootMode = "ok";
      const staleAfterThrow = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-12", fenceToken: 12 }),
        }),
      );
      assert.equal(staleAfterThrow.status, 409);

      // 3. Failed wake on upstream /boot 500 tombstones fenceToken=15 -> retry with 15 returns 409!
      bootMode = "boot-500";
      const http500Fail = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-15", fenceToken: 15 }),
        }),
      );
      assert.equal(http500Fail.status, 502);
      bootMode = "ok";
      const staleAfter500 = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-15", fenceToken: 15 }),
        }),
      );
      assert.equal(staleAfter500.status, 409);

      // 4. Successful wake with fenceToken=20
      inactivityCalls.length = 0;
      const okWake = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-guard/wake", {
          method: "POST",
          headers: authHeaders,
          body: JSON.stringify({ leaseId: "l-20", fenceToken: 20 }),
        }),
      );
      assert.equal(okWake.status, 200);
      assert.equal(inactivityCalls.length, 1);

      // 5. proxyGate throttles setInactivityTimeout to once every 30s
      nowMs += 10_000;
      const p1 = await burstDo.fetch(
        new Request("https://burst.internal/slot/s-guard/status", {
          method: "GET",
          headers: {
            authorization: `Bearer ${agentToken}`,
            "x-fleet-lease-id": "l-20",
            "x-fleet-fence-token": "20",
          },
        }),
      );
      assert.equal(p1.status, 200);
      assert.equal(inactivityCalls.length, 1, "must not refresh before 30s throttle");

      nowMs += 25_000; // 35s since start -> should refresh!
      const p2 = await burstDo.fetch(
        new Request("https://burst.internal/slot/s-guard/status", {
          method: "GET",
          headers: {
            authorization: `Bearer ${agentToken}`,
            "x-fleet-lease-id": "l-20",
            "x-fleet-fence-token": "20",
          },
        }),
      );
      assert.equal(p2.status, 200);
      assert.equal(inactivityCalls.length, 2, "must refresh once >= 30s elapsed");

      // 6. Active proxied WebSocket session prevents alarm() from destroying container
      const wsRes = await burstDo.fetch(
        new Request("https://burst.internal/ws/slot/s-guard/screen", {
          method: "GET",
          headers: {
            authorization: `Bearer ${agentToken}`,
            upgrade: "websocket",
            "x-fleet-lease-id": "l-20",
            "x-fleet-fence-token": "20",
          },
        }),
      );
      assert.equal(wsRes.status, 200);

      // Advance well past BURST_SLEEP_AFTER_MS (60s) and trigger alarm():
      // container MUST stay running and reschedule alarm!
      const destroysBeforeWsAlarm = destroyCount;
      nowMs += 180_000;
      await burstDo.alarm();
      assert.equal(running, true);
      assert.equal(destroyCount, destroysBeforeWsAlarm);
      assert.ok((sqlite.getAlarm() ?? 0) > nowMs);

      // Close WebSocket, advance past idle deadline, and trigger alarm():
      // container MUST now destroy cleanly to $0 sleep.
      mockWs.emit("close");
      nowMs += 120_000;
      await burstDo.alarm();
      assert.equal(running, false);
      assert.equal(destroyCount, destroysBeforeWsAlarm + 1);
    } finally {
      sqlite.db.close();
    }
  });

  it("safeCloseWs guards reserved close codes (1005/1006/1015) and WS proxy forwards Sec-WebSocket-Protocol/Extensions headers", async () => {
    // 1. Direct unit tests on safeCloseWs with a strict WHATWG-like close() that throws RangeError on invalid codes.
    const calls: Array<{ args: unknown[] }> = [];
    const strictWs = {
      close(...args: unknown[]) {
        if (args.length > 0) {
          const code = args[0] as number;
          if (code !== 1000 && !(code >= 3000 && code <= 4999)) {
            throw new RangeError(`Invalid WebSocket close code: ${code}`);
          }
        }
        calls.push({ args });
      },
    };

    safeCloseWs(strictWs, 1000, "normal");
    safeCloseWs(strictWs, 4001, "app-close");
    safeCloseWs(strictWs, 3000);
    safeCloseWs(strictWs, 1005, "no status");
    safeCloseWs(strictWs, 1006, "abnormal");
    safeCloseWs(strictWs, 1015, "tls fail");
    safeCloseWs(strictWs, 1011, "internal");
    safeCloseWs(strictWs, undefined, "none");

    assert.deepEqual(
      calls.map((c) => c.args),
      [
        [1000, "normal"],
        [4001, "app-close"],
        [3000],
        [],
        [],
        [],
        [],
        [],
      ],
    );

    // 2. End-to-end WebSocketPair proxy test verifying Sec-WebSocket-Protocol / Extensions forwarding
    //    and clean close propagation without RangeError on code 1006.
    const agentToken = "tok-ws-proxy";
    let nowMs = 1_760_000_000_000;
    const sqlite = createSqliteState();
    let running = false;

    const makeMockSocket = () => {
      const listeners = new Map<
        string,
        Array<(evt: { data?: unknown; code?: number; reason?: string }) => void>
      >();
      const closeCalls: Array<unknown[]> = [];
      return {
        accepted: false,
        closeCalls,
        accept() {
          this.accepted = true;
        },
        send(_data: unknown) {},
        close(...args: unknown[]) {
          if (args.length > 0) {
            const code = args[0] as number;
            if (code !== 1000 && !(code >= 3000 && code <= 4999)) {
              throw new RangeError(`Invalid WebSocket close code: ${code}`);
            }
          }
          closeCalls.push(args);
        },
        addEventListener(
          type: string,
          fn: (evt: { data?: unknown; code?: number; reason?: string }) => void,
        ) {
          const list = listeners.get(type) ?? [];
          list.push(fn);
          listeners.set(type, list);
        },
        emit(
          type: string,
          evt: { data?: unknown; code?: number; reason?: string } = {},
        ) {
          for (const fn of listeners.get(type) ?? []) {
            fn(evt);
          }
        },
      };
    };

    const upstreamWs = makeMockSocket();
    const wsHolder: { serverWs: ReturnType<typeof makeMockSocket> | null } = {
      serverWs: null,
    };
    const OrigWebSocketPair = (globalThis as Record<string, unknown>).WebSocketPair;
    const OrigResponse = globalThis.Response;

    class MockWebSocketPair {
      0: ReturnType<typeof makeMockSocket>;
      1: ReturnType<typeof makeMockSocket>;
      constructor() {
        this[0] = makeMockSocket();
        this[1] = makeMockSocket();
        wsHolder.serverWs = this[1];
      }
    }

    const ResponseProxy = new Proxy(OrigResponse, {
      construct(target, args, newTarget) {
        const init = args[1] as
          | (ResponseInit & { webSocket?: unknown })
          | undefined;
        if (init?.status === 101) {
          return {
            status: 101,
            headers: new Headers(init.headers),
            webSocket: init.webSocket,
          } as unknown as Response;
        }
        return Reflect.construct(target, args, newTarget);
      },
    });

    (globalThis as Record<string, unknown>).WebSocketPair = MockWebSocketPair;
    (globalThis as Record<string, unknown>).Response = ResponseProxy;

    const container: CloudflareContainerHandle = {
      get running() {
        return running;
      },
      images: { base: { tag: "iosmux-burst-base" } },
      async start() {
        running = true;
      },
      async destroy() {
        running = false;
      },
      getTcpPort() {
        return {
          async fetch(req: Request) {
            const u = new URL(req.url);
            if (u.pathname === "/health" || u.pathname.endsWith("/boot")) {
              return new OrigResponse(JSON.stringify({ ok: true }), {
                status: 200,
              });
            }
            if (u.pathname.startsWith("/ws/slot/")) {
              const res = new OrigResponse(null, {
                status: 200,
                headers: {
                  "sec-websocket-protocol": "iosmux.v1",
                  "sec-websocket-extensions": "permessage-deflate",
                  "x-internal-secret": "do-not-forward",
                },
              });
              (res as unknown as { webSocket: typeof upstreamWs }).webSocket =
                upstreamWs;
              return res;
            }
            return new OrigResponse(JSON.stringify({ ok: true }), {
              status: 200,
            });
          },
        };
      },
    };

    try {
      const burstDo = new BurstSimulatorContainer(
        { ...sqlite.state, container },
        {
          FLEET_AGENT_TOKEN: agentToken,
          BURST_SLEEP_AFTER_MS: "60000",
          BURST_READY_TIMEOUT_MS: "10",
          BURST_READY_INITIAL_DELAY_MS: "1",
          nowMs: () => nowMs,
          sleepImpl: async (ms) => {
            nowMs += ms;
          },
        },
      );

      const wakeRes = await burstDo.fetch(
        new Request("https://burst.internal/slots/s-ws/wake", {
          method: "POST",
          headers: {
            authorization: `Bearer ${agentToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ leaseId: "l-ws", fenceToken: 1 }),
        }),
      );
      assert.equal(wakeRes.status, 200);

      const wsRes = await burstDo.fetch(
        new Request("https://burst.internal/ws/slot/s-ws/screen", {
          method: "GET",
          headers: {
            authorization: `Bearer ${agentToken}`,
            upgrade: "websocket",
            "sec-websocket-protocol": "iosmux.v1",
            "x-fleet-lease-id": "l-ws",
            "x-fleet-fence-token": "1",
          },
        }),
      );
      assert.equal(wsRes.status, 101);
      assert.equal(wsRes.headers.get("sec-websocket-protocol"), "iosmux.v1");
      assert.equal(
        wsRes.headers.get("sec-websocket-extensions"),
        "permessage-deflate",
      );
      assert.equal(wsRes.headers.get("x-internal-secret"), null);
      const serverWs = wsHolder.serverWs;
      assert.ok(serverWs, "WebSocketPair server side must be created");

      // Downstream abnormal close (1006) propagates via safeCloseWs without RangeError -> close() with 0 args.
      serverWs.emit("close", { code: 1006, reason: "abrupt disconnect" });
      assert.deepEqual(upstreamWs.closeCalls, [[]]);

      // Upstream valid app close (4001) propagates code and reason intact.
      upstreamWs.emit("close", { code: 4001, reason: "slot parked" });
      assert.deepEqual(serverWs.closeCalls, [[4001, "slot parked"]]);
    } finally {
      if (OrigWebSocketPair === undefined) {
        delete (globalThis as Record<string, unknown>).WebSocketPair;
      } else {
        (globalThis as Record<string, unknown>).WebSocketPair =
          OrigWebSocketPair;
      }
      (globalThis as Record<string, unknown>).Response = OrigResponse;
      sqlite.db.close();
    }
  });
});

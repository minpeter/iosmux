// MIT License — Copyright (c) 2026 minpeter
//
// Cloudflare Worker entrypoint & barrel module for the Hybrid 300-slot iOS Simulator Fleet
// (Bare-Metal Linux x86sim + Cloudflare Containers Burst).
//
// Pre-DO Worker edge responsibilities:
// - Fail-closed bearer auth BEFORE DO routing or SQLite hydration
// - Opt-in `/admin/r2/*` and `/admin/burst/*` staging & snapshot management
// - `ALLOWED_FLEET_IDS` allowlist enforcement before Durable Object instantiation

import {
  authenticateRequest,
  canonicalizeAndAuthorizeProxyPath,
  DEFAULT_FLEET_ID,
  isAgentAuthRoute,
  jsonResponse,
  makeStreamingRequestInit,
  parseCsvList,
  safeDecodeUriComponent,
  validateEndpointUrl,
  type ValidateEndpointOptions,
} from "./auth-ssrf.ts";
import {
  BurstSimulatorContainer,
  CF_CONTAINER_LIMITS,
  CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE,
  checkSnapshotSizeLimit,
  parseInstanceEnv,
  validateInstanceSpec,
} from "./burst-container.ts";
import {
  FleetCoordinatorDO,
  type DispatchAttemptOutcome,
  type DurableObjectNamespace,
  type DurableObjectState,
  type DurableObjectStorage,
  type DurableObjectStub,
  type FailoverRecord,
  type FleetWorkerEnv,
  type SqlStorage,
  type SqlStorageCursor,
  type WorkerExecutionContext,
} from "./coordinator-do.ts";
import {
  handleR2GatewayRequest,
  R2Gateway,
  sanitizeR2ObjectKey,
} from "./r2-gateway.ts";
import { isSafeIdentifier, slotKey } from "./scheduler.ts";

// Barrel re-exports preserving 100% compatibility for `worker-entry.ts`,
// `burst-container.ts`, and all test suites.
export {
  BurstSimulatorContainer,
  CF_CONTAINER_LIMITS,
  CF_SNAPSHOT_BUILDER_DEFAULT_INSTANCE,
  canonicalizeAndAuthorizeProxyPath,
  checkSnapshotSizeLimit,
  DEFAULT_FLEET_ID,
  FleetCoordinatorDO,
  handleR2GatewayRequest,
  parseInstanceEnv,
  R2Gateway,
  sanitizeR2ObjectKey,
  validateEndpointUrl,
  validateInstanceSpec,
  type DispatchAttemptOutcome,
  type DurableObjectNamespace,
  type DurableObjectState,
  type DurableObjectStorage,
  type DurableObjectStub,
  type FailoverRecord,
  type FleetWorkerEnv,
  type SqlStorage,
  type SqlStorageCursor,
  type ValidateEndpointOptions,
  type WorkerExecutionContext,
};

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
              {
                ok: false,
                code: "NOT_FOUND",
                message: `Not found: ${keyCheck.key}`,
              },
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
              {
                ok: false,
                code: "UNSUPPORTED",
                message: "R2 delete() unavailable",
              },
              501,
            );
          }
          await bucket.delete(keyCheck.key);
          return jsonResponse({ ok: true, deleted: keyCheck.key });
        }
        return jsonResponse(
          {
            ok: false,
            code: "METHOD_NOT_ALLOWED",
            message: `Unsupported method ${method}`,
          },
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
          {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: "Invalid admin burst slotId",
          },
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
      const hasBody =
        method !== "GET" && method !== "HEAD" && request.body !== null;
      const stub = env.BURST_CONTAINER.get(
        env.BURST_CONTAINER.idFromName(slotKey("cf-admin", slotId)),
      );
      return stub.fetch(
        new Request(
          `https://burst-container.internal${targetPath}`,
          makeStreamingRequestInit(
            method,
            headers,
            hasBody ? request.body : undefined,
          ),
        ),
      );
    }

    // 2. Enforce fleet ID allowlist (defaults to `["global-fleet"]`) to prevent unbounded DO creation.
    const allowedFleets = parseCsvList(env.ALLOWED_FLEET_IDS);
    const fleetAllowlist = new Set(
      allowedFleets.length > 0 ? allowedFleets : [DEFAULT_FLEET_ID],
    );
    const fleetKey =
      request.headers.get("x-fleet-id")?.trim() ||
      url.searchParams.get("fleet")?.trim() ||
      DEFAULT_FLEET_ID;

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

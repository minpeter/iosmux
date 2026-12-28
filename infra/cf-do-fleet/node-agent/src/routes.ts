// MIT License — Copyright (c) 2026 minpeter
//
// HTTP control-plane and slot-scoped data-plane request router, body streaming,
// bearer authentication, and lease/fence validation for `node-agent`.

import { timingSafeEqual } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdtemp, readFile, rm, unlink } from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  inspectDarlingProcesses,
  pruneStaleJetsamMarks,
  readProcMeminfo,
  type PruneMarksResult,
} from "./proc-telemetry.ts";
import {
  buildScreenGeometryHeaders,
  captureSimfbPng,
  parsePngDimensions,
  resolveFidelityScale,
  resolveScreenGeometryFromPixels,
  waitStillSimfbShm,
  type SlotFidelity,
} from "./simfb.ts";
import {
  BUNDLE_ID_RE,
  extractBundleIdFromInstallOutput,
  resolveRawX86SimBinary,
  round2,
  SLOT_ID_RE,
  TUNED_X86SIM_ENV,
  type X86SimBinaryResolution,
  type X86SimCommandResult,
} from "./x86sim-cli.ts";

const MAX_JSON_BODY_BYTES = 1_048_576;
const KEY_NAME_RE = /^[A-Za-z0-9+_-]{1,64}$/;
const SAFE_ARTIFACT_FILENAME_RE = /^[A-Za-z0-9._-]{1,128}$/;
const URL_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;

/** Aligned with Cloudflare Workers HTTP request body cap (100 MiB). */
export const MAX_INSTALL_ARTIFACT_BYTES = 100 * 1024 * 1024;

/** Default cap on aggregate in-flight `.ipa`/`.app.zip` upload bytes staged on scratch disk (256 MiB). */
export const DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES = 256 * 1024 * 1024;

/** Global byte-admission tracker preventing concurrent `.ipa` upload bursts from exhausting node scratch disk. */
export class InflightUploadBudget {
  readonly limitBytes: number;
  private currentBytes = 0;

  constructor(limitBytes: number = DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES) {
    this.limitBytes = Math.max(1, Math.floor(limitBytes));
  }

  get inFlightBytes(): number {
    return this.currentBytes;
  }

  tryReserve(bytes: number): boolean {
    if (!Number.isFinite(bytes) || bytes <= 0) return false;
    const normalized = Math.floor(bytes);
    if (normalized > this.limitBytes) return false;
    if (this.currentBytes + normalized > this.limitBytes) return false;
    this.currentBytes += normalized;
    return true;
  }

  shrinkReservation(reservedBytes: number, actualBytes: number): number {
    const clampedActual = Math.max(0, Math.min(reservedBytes, Math.floor(actualBytes)));
    const excess = reservedBytes - clampedActual;
    if (excess > 0) {
      this.currentBytes = Math.max(0, this.currentBytes - excess);
    }
    return clampedActual;
  }

  release(bytes: number): void {
    if (!Number.isFinite(bytes) || bytes <= 0) return;
    this.currentBytes = Math.max(0, this.currentBytes - Math.floor(bytes));
  }
}

function resolveMaxInflightUploadBytes(configured?: number): number {
  if (
    typeof configured === "number" &&
    Number.isFinite(configured) &&
    configured > 0
  ) {
    return Math.floor(configured);
  }
  const rawEnv = process.env.FLEET_MAX_INFLIGHT_UPLOAD_BYTES?.trim();
  if (rawEnv && /^\d+$/.test(rawEnv)) {
    const parsed = Number.parseInt(rawEnv, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES;
}

/** Valid 1×1 transparent PNG used for deterministic `--dry-run` screenshot testing. */
const DRY_RUN_PNG_BYTES = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64",
);

export interface RouteManagedSlot {
  slotId: string;
  state: "sleeping" | "frozen" | "active" | "rotating";
  installedBundleIds: string[];
  activeLeaseId: string | null;
  fenceToken: number;
  fidelity: SlotFidelity;
  pointWidth: number;
  pointHeight: number;
  scale: number;
  startedAtMs: number;
  lastTransitionAtMs: number;
  lastThawDurationMs: number | null;
  rotationCount: number;
}

export interface RouteHandlerConfig {
  nodeId: string;
  authToken: string;
  region: string;
  maxActiveSlots: number;
  maxWarmSlots: number;
  minFreeRamPct: number;
  maxDarlingMemMb: number;
  maxDarlingRssMb: number;
  maxDarlingSwapPssMb: number;
  maxSlotUptimeSec: number;
  dryRun: boolean;
  meminfoPath: string;
  procDir: string;
  homeDir: string;
  xdgDataHome?: string;
  envX86SimRoot?: string;
  envX86SimBin?: string;
  bootWaitSecs: number;
  homeWaitSecs: number;
  bootRetryOnce: boolean;
  simfbDirs?: string[];
  /** Optional cap on aggregate concurrent in-flight `.ipa` upload bytes staged on scratch disk. */
  maxInflightUploadBytes?: number;
}

export interface NodeAgentRouteContext {
  config: RouteHandlerConfig;
  startedAtMs: number;
  slots: Map<string, RouteManagedSlot>;
  transitioningSlots: Set<string>;
  getMinSlotFence(slotId: string): number;
  advanceSlotFence(slotId: string, minAcceptedFence: number): void;
  withSlotLock<T>(slotId: string, fn: () => Promise<T>): Promise<T>;
  getOrCreateSlot(slotId: string): RouteManagedSlot;
  resolvePhoneName(slotId: string): string;
  scratchDir(): string;
  serializeSlot(slot: RouteManagedSlot, nowMs: number): Record<string, unknown>;
  runX86SimCommand(
    args: string[],
    timeoutMs?: number,
    options?: { stdinText?: string; redactSecret?: boolean },
  ): Promise<X86SimCommandResult>;
  ensureBurstDeviceProvisioned(
    phoneName: string,
    slot?: RouteManagedSlot,
  ): Promise<{ created: boolean; commands: string[][]; durationMs: number }>;
  performRotateLocked(
    slot: RouteManagedSlot,
    parkState: "frozen" | "sleeping",
  ): Promise<{
    commands: string[][];
    prunedMarks: PruneMarksResult;
    env: Record<string, string>;
    binary: X86SimBinaryResolution;
    durationMs: number;
  }>;
}

export function safeDecodeUriComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function parseOptionalNonNegInt(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) return null;
  return Math.floor(raw);
}

export function safeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

export function checkBearerAuth(req: IncomingMessage, authToken: string): boolean {
  if (!authToken) return false;
  const header = req.headers.authorization;
  if (!header) return false;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) return false;
  return safeTokenEquals(match[1].trim(), authToken);
}

export function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders?: Record<string, string | number>,
): void {
  if (res.destroyed || res.writableEnded || res.headersSent) {
    return;
  }
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "content-length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

export function sendBinary(
  res: ServerResponse,
  status: number,
  contentType: string,
  payload: Uint8Array,
  extraHeaders?: Record<string, string>,
): void {
  if (res.destroyed || res.writableEnded || res.headersSent) {
    return;
  }
  res.writeHead(status, {
    "content-type": contentType,
    "cache-control": "no-store",
    "content-length": payload.byteLength,
    ...(extraHeaders ?? {}),
  });
  res.end(payload);
}

type BodyParseOutcome =
  | { ok: true; data: Record<string, unknown> }
  | { ok: false; status: 400 | 413; message: string };

async function readRequestJson(req: IncomingMessage): Promise<BodyParseOutcome> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.length;
    if (totalBytes > MAX_JSON_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        message: `Request body exceeds ${MAX_JSON_BODY_BYTES} byte limit`,
      };
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return { ok: true, data: {} };
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, message: "JSON body must be an object" };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400, message: "Malformed JSON body" };
  }
}

/** Stream incoming HTTP request body directly to disk with bounded memory and strict size enforcement. */
export async function streamRequestToFile(
  req: AsyncIterable<Buffer | string> & {
    headers?: Record<string, string | string[] | undefined>;
    resume?: () => unknown;
  },
  destPath: string,
  maxBytes: number,
): Promise<
  | { ok: true; totalBytes: number }
  | { ok: false; status: 400 | 413; message: string }
> {
  const clHeader = req.headers?.["content-length"];
  const rawCl = Array.isArray(clHeader) ? clHeader[0] : clHeader;
  if (rawCl !== undefined && rawCl.trim() !== "") {
    if (!/^\d+$/.test(rawCl.trim())) {
      return { ok: false, status: 400, message: "Invalid Content-Length header" };
    }
    const declared = Number.parseInt(rawCl.trim(), 10);
    if (declared > maxBytes) {
      req.resume?.();
      return {
        ok: false,
        status: 413,
        message: `Request body exceeds ${maxBytes} byte limit`,
      };
    }
  }

  const ws = createWriteStream(destPath, { flags: "wx", mode: 0o600 });
  let writeErr: Error | null = null;
  let closed = false;
  ws.on("error", (err) => {
    if (!writeErr) writeErr = err;
  });
  ws.on("close", () => {
    closed = true;
  });

  const waitForDrain = (): Promise<void> => {
    if (writeErr) return Promise.reject(writeErr);
    if (closed || ws.closed || ws.destroyed) {
      return Promise.reject(
        writeErr ?? new Error("Write stream closed before drain"),
      );
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        ws.off("drain", onDrain);
        ws.off("error", onError);
        ws.off("close", onClose);
      };
      const onDrain = () => {
        if (settled) return;
        settled = true;
        cleanup();
        if (writeErr) reject(writeErr);
        else resolve();
      };
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };
      const onClose = () => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(writeErr ?? new Error("Write stream closed before drain"));
      };
      ws.on("drain", onDrain);
      ws.on("error", onError);
      ws.on("close", onClose);
    });
  };

  const finishStream = (): Promise<void> => {
    if (writeErr) return Promise.reject(writeErr);
    if (closed || ws.closed || ws.destroyed) {
      return Promise.reject(
        writeErr ?? new Error("Write stream closed before finish"),
      );
    }
    return new Promise<void>((resolve, reject) => {
      let settled = false;
      let finished = false;
      const cleanup = () => {
        ws.off("finish", onFinish);
        ws.off("error", onError);
        ws.off("close", onClose);
      };
      const onFinish = () => {
        finished = true;
        if (settled) return;
        settled = true;
        cleanup();
        if (writeErr) reject(writeErr);
        else resolve();
      };
      const onError = (err: Error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };
      const onClose = () => {
        if (settled) return;
        settled = true;
        cleanup();
        if (writeErr) reject(writeErr);
        else if (finished) resolve();
        else reject(new Error("Write stream closed before finish"));
      };
      ws.on("finish", onFinish);
      ws.on("error", onError);
      ws.on("close", onClose);
      ws.end((err?: Error | null) => {
        if (err) {
          if (!writeErr) writeErr = err;
          onError(err);
        }
      });
    });
  };

  let totalBytes = 0;
  try {
    for await (const chunk of req) {
      if (writeErr) throw writeErr;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        ws.destroy();
        await unlink(destPath).catch(() => {});
        return {
          ok: false,
          status: 413,
          message: `Request body exceeds ${maxBytes} byte limit`,
        };
      }
      if (!ws.write(buf)) {
        await waitForDrain();
      }
    }
    await finishStream();
    return { ok: true, totalBytes };
  } catch (err) {
    ws.destroy();
    await unlink(destPath).catch(() => {});
    throw err;
  }
}

export function validateProxyLeaseBinding(
  slot: RouteManagedSlot | undefined,
  req: IncomingMessage,
):
  | { ok: true }
  | {
      ok: false;
      status: number;
      statusText: string;
      code: string;
      message: string;
    } {
  const rawLeaseVal = req.headers["x-fleet-lease-id"];
  const rawLease = Array.isArray(rawLeaseVal) ? rawLeaseVal[0] : rawLeaseVal;
  const reqLeaseId =
    typeof rawLease === "string" && rawLease.trim() ? rawLease.trim() : null;
  const rawFenceVal = req.headers["x-fleet-fence-token"];
  const rawFence = Array.isArray(rawFenceVal) ? rawFenceVal[0] : rawFenceVal;
  let reqFenceToken: number | null = null;
  if (typeof rawFence === "string" && rawFence.trim()) {
    if (!/^\d+$/.test(rawFence.trim())) {
      return {
        ok: false,
        status: 400,
        statusText: "Bad Request",
        code: "INVALID_REQUEST",
        message: "Invalid x-fleet-fence-token header",
      };
    }
    reqFenceToken = Number.parseInt(rawFence.trim(), 10);
  }

  if (reqLeaseId === null && reqFenceToken === null) {
    return { ok: true };
  }
  if (!slot) {
    return {
      ok: false,
      status: 404,
      statusText: "Not Found",
      code: "SLOT_NOT_FOUND",
      message: "Target slot not found",
    };
  }
  if (slot.state !== "active") {
    return {
      ok: false,
      status: 410,
      statusText: "Gone",
      code: "LEASE_NOT_ACTIVE",
      message: `Slot '${slot.slotId}' is not active (state=${slot.state})`,
    };
  }
  if (reqLeaseId !== null && slot.activeLeaseId !== reqLeaseId) {
    return {
      ok: false,
      status: 409,
      statusText: "Conflict",
      code: "LEASE_MISMATCH",
      message: `Proxy lease '${reqLeaseId}' does not match active slot lease`,
    };
  }
  if (reqFenceToken !== null && slot.fenceToken !== reqFenceToken) {
    return {
      ok: false,
      status: 409,
      statusText: "Conflict",
      code: "STALE_FENCE_TOKEN",
      message: `Proxy fenceToken ${reqFenceToken} does not match active slot fenceToken ${slot.fenceToken}`,
    };
  }
  return { ok: true };
}

function validateDataPlaneInput(
  dataAction: string,
  jsonBody: Record<string, unknown>,
  parsedUrl: URL,
):
  | { ok: true }
  | { ok: false; status: number; code: string; message: string } {
  if (dataAction === "open" || dataAction === "terminate") {
    const bid =
      typeof jsonBody.bundleId === "string" ? jsonBody.bundleId.trim() : "";
    if (!BUNDLE_ID_RE.test(bid)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "bundleId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$",
      };
    }
  } else if (dataAction === "tap") {
    const hasCoords = jsonBody.x !== undefined || jsonBody.y !== undefined;
    const hasTarget = jsonBody.target !== undefined;
    if (hasCoords === hasTarget) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "tap requires either { x, y } or { target }",
      };
    }
    if (hasCoords) {
      if (
        typeof jsonBody.x !== "number" ||
        typeof jsonBody.y !== "number" ||
        !Number.isFinite(jsonBody.x) ||
        !Number.isFinite(jsonBody.y) ||
        jsonBody.x < 0 ||
        jsonBody.x > 10_000 ||
        jsonBody.y < 0 ||
        jsonBody.y > 10_000
      ) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message: "tap x and y must be finite numbers in [0, 10000]",
        };
      }
    } else {
      const t =
        typeof jsonBody.target === "string" ? jsonBody.target.trim() : "";
      if (!t || t.length > 512 || t.startsWith("-") || /[\r\n\0]/.test(t)) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message:
            "tap target must be a non-empty single-line string (<=512 chars, no leading '-')",
        };
      }
    }
  } else if (dataAction === "type") {
    if (
      typeof jsonBody.text !== "string" ||
      jsonBody.text.length > 8192 ||
      jsonBody.text.includes("\0")
    ) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "type text must be a string <= 8192 chars without NUL",
      };
    }
  } else if (dataAction === "key") {
    const k = typeof jsonBody.key === "string" ? jsonBody.key.trim() : "";
    if (!KEY_NAME_RE.test(k) || k.startsWith("-")) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "key must match ^[A-Za-z0-9+_-]{1,64}$ (no leading '-')",
      };
    }
  } else if (dataAction === "scroll") {
    const dir = jsonBody.direction;
    if (dir !== "up" && dir !== "down" && dir !== "left" && dir !== "right") {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "scroll direction must be up | down | left | right",
      };
    }
    if (jsonBody.distanceRatio !== undefined) {
      if (
        typeof jsonBody.distanceRatio !== "number" ||
        !Number.isFinite(jsonBody.distanceRatio) ||
        jsonBody.distanceRatio <= 0 ||
        jsonBody.distanceRatio > 5
      ) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message: "distanceRatio must be a finite number in (0, 5]",
        };
      }
    }
  } else if (dataAction === "appearance") {
    if (jsonBody.mode !== "light" && jsonBody.mode !== "dark") {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "appearance mode must be 'light' or 'dark'",
      };
    }
  } else if (dataAction === "open-url") {
    const u = typeof jsonBody.url === "string" ? jsonBody.url.trim() : "";
    if (
      !u ||
      u.length > 4096 ||
      u.startsWith("-") ||
      !URL_SCHEME_RE.test(u) ||
      /^file:/i.test(u) ||
      /[\s\x00-\x1f\x7f]/.test(u)
    ) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message:
          "url must be a valid non-file URI with scheme (<=4096 chars, no whitespace or control chars)",
      };
    }
  } else if (dataAction === "wait-still") {
    if (jsonBody.timeoutSecs !== undefined) {
      if (
        typeof jsonBody.timeoutSecs !== "number" ||
        !Number.isInteger(jsonBody.timeoutSecs) ||
        jsonBody.timeoutSecs < 1 ||
        jsonBody.timeoutSecs > 30
      ) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message: "timeoutSecs must be an integer in [1, 30]",
        };
      }
    }
  } else if (dataAction === "logs") {
    const bid = parsedUrl.searchParams.get("bundleId")?.trim();
    if (bid && !BUNDLE_ID_RE.test(bid)) {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "invalid bundleId query parameter",
      };
    }
    const linesRaw = parsedUrl.searchParams.get("lines")?.trim();
    if (linesRaw !== undefined && linesRaw !== "") {
      if (!/^\d+$/.test(linesRaw)) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message: "lines must be an integer in [1, 2000]",
        };
      }
      const parsedLines = Number.parseInt(linesRaw, 10);
      if (parsedLines < 1 || parsedLines > 2000) {
        return {
          ok: false,
          status: 400,
          code: "INVALID_REQUEST",
          message: "lines must be an integer in [1, 2000]",
        };
      }
    }
  } else if (dataAction === "recover") {
    if (jsonBody.service !== undefined && jsonBody.service !== "springboard") {
      return {
        ok: false,
        status: 400,
        code: "INVALID_REQUEST",
        message: "recover service, if set, must be 'springboard'",
      };
    }
  }
  return { ok: true };
}

/** Build the HTTP request handler for all `node-agent` control-plane and data-plane routes. */
export function createNodeAgentRequestHandler(
  ctx: NodeAgentRouteContext,
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const { config, slots, transitioningSlots } = ctx;
  const uploadBudget = new InflightUploadBudget(
    resolveMaxInflightUploadBytes(config.maxInflightUploadBytes),
  );

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      if (!checkBearerAuth(req, config.authToken)) {
        sendJson(res, 401, {
          ok: false,
          code: "UNAUTHORIZED",
          message: "Missing or invalid Authorization: Bearer <FLEET_AGENT_TOKEN>",
        });
        return;
      }

      const method = (req.method ?? "GET").toUpperCase();
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      } catch {
        sendJson(res, 400, {
          ok: false,
          code: "INVALID_REQUEST",
          message: "Malformed request URL",
        });
        return;
      }
      const pathname = parsedUrl.pathname;

      // GET /health (control-plane node telemetry)
      if (method === "GET" && pathname === "/health") {
        const nowMs = Date.now();
        const [memory, darling, x86simBinary] = await Promise.all([
          readProcMeminfo(config.meminfoPath),
          inspectDarlingProcesses({
            procDir: config.procDir,
            maxMemMb: config.maxDarlingMemMb,
            maxRssMb: config.maxDarlingRssMb,
            maxSwapPssMb: config.maxDarlingSwapPssMb,
          }),
          resolveRawX86SimBinary({
            homeDir: config.homeDir,
            xdgDataHome: config.xdgDataHome,
            envX86SimRoot: config.envX86SimRoot,
            envBin: config.envX86SimBin,
          }),
        ]);

        const slotList = Array.from(slots.values()).map((s) =>
          ctx.serializeSlot(s, nowMs),
        );
        const rotationRecommendedSlots = Array.from(
          new Set([
            ...slotList
              .filter((s) => (s.uptimeSec as number) >= config.maxSlotUptimeSec)
              .map((s) => s.slotId as string),
            ...darling.bloatedSlots,
          ]),
        ).sort();

        sendJson(res, 200, {
          ok: true,
          nodeId: config.nodeId,
          tier: "bare-metal",
          region: config.region,
          dryRun: config.dryRun,
          uptimeSec: Math.floor((nowMs - ctx.startedAtMs) / 1000),
          admissionAllowed: memory.freeRamPct >= config.minFreeRamPct,
          minFreeRamPct: config.minFreeRamPct,
          maxActiveSlots: config.maxActiveSlots,
          maxWarmSlots: config.maxWarmSlots,
          memory,
          darling,
          x86simBinary,
          tunedEnv: TUNED_X86SIM_ENV,
          rotationRecommendedSlots,
          slots: slotList,
        });
        return;
      }

      // Slot-scoped data-plane routes (`/slot/:id/<action>`)
      const slotDataActionMatch = /^\/slot\/([^/]+)\/([a-z-]+)$/.exec(pathname);
      if (slotDataActionMatch) {
        const slotId = safeDecodeUriComponent(slotDataActionMatch[1]);
        const dataAction = slotDataActionMatch[2];
        if (!slotId || !SLOT_ID_RE.test(slotId)) {
          sendJson(res, 400, {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: "Invalid or malformed slot ID",
          });
          return;
        }
        const preSlot = slots.get(slotId);
        if (!preSlot) {
          sendJson(res, 404, {
            ok: false,
            code: "SLOT_NOT_FOUND",
            message: `Slot '${slotId}' not found`,
          });
          return;
        }
        const preLeaseCheck = validateProxyLeaseBinding(preSlot, req);
        if (!preLeaseCheck.ok) {
          sendJson(res, preLeaseCheck.status, {
            ok: false,
            code: preLeaseCheck.code,
            message: preLeaseCheck.message,
          });
          return;
        }

        // Fast read-only status route with logical screen geometry + fidelity scale.
        if (method === "GET" && dataAction === "status") {
          const scale = resolveFidelityScale(preSlot.fidelity);
          preSlot.scale = scale;
          sendJson(res, 200, {
            ok: true,
            nodeId: config.nodeId,
            leaseId: req.headers["x-fleet-lease-id"] ?? null,
            pointWidth: preSlot.pointWidth,
            pointHeight: preSlot.pointHeight,
            scale,
            fidelity: preSlot.fidelity,
            slot: ctx.serializeSlot(preSlot, Date.now()),
          });
          return;
        }

        const isAllowedAction =
          (method === "GET" &&
            (dataAction === "ax" ||
              dataAction === "screenshot" ||
              dataAction === "logs")) ||
          (method === "POST" &&
            (dataAction === "open" ||
              dataAction === "terminate" ||
              dataAction === "install" ||
              dataAction === "tap" ||
              dataAction === "type" ||
              dataAction === "key" ||
              dataAction === "scroll" ||
              dataAction === "appearance" ||
              dataAction === "open-url" ||
              dataAction === "wait-still" ||
              dataAction === "recover"));

        if (!isAllowedAction) {
          sendJson(res, 404, {
            ok: false,
            code: "NOT_FOUND",
            message: `Unknown slot data-plane endpoint ${method} ${pathname}`,
          });
          return;
        }

        // Parse request body BEFORE acquiring the slot lock so slow/invalid uploads don't stall slot operations.
        let jsonBody: Record<string, unknown> = {};
        let installStaged: {
          tmpDir: string;
          artifactPath: string;
          filename: string;
        } | null = null;
        let reservedUploadBytes = 0;

        try {
          if (method === "POST" && dataAction === "install") {
            const rawNameHeader = req.headers["x-iosmux-filename"];
            const rawName = (
              Array.isArray(rawNameHeader) ? rawNameHeader[0] : rawNameHeader
            )?.trim();
            const filename = rawName ?? "";
            if (
              !filename ||
              filename.includes("/") ||
              filename.includes("\\") ||
              filename.startsWith(".") ||
              filename.startsWith("-") ||
              filename.includes("..") ||
              !SAFE_ARTIFACT_FILENAME_RE.test(filename) ||
              (!filename.toLowerCase().endsWith(".ipa") &&
                !filename.toLowerCase().endsWith(".app.zip"))
            ) {
              sendJson(res, 400, {
                ok: false,
                code: "INVALID_REQUEST",
                message:
                  "install requires valid x-iosmux-filename header ending in .ipa or .app.zip",
              });
              return;
            }
            if (transitioningSlots.has(slotId) || preSlot.state === "rotating") {
              sendJson(res, 409, {
                ok: false,
                code: "SLOT_TRANSITIONING",
                message: `Slot '${slotId}' is currently transitioning`,
              });
              return;
            }
            if (preSlot.state !== "active") {
              sendJson(res, 410, {
                ok: false,
                code: "LEASE_NOT_ACTIVE",
                message: `Slot '${slotId}' is not active (state=${preSlot.state})`,
              });
              return;
            }

            // Early Content-Length validation + global in-flight byte admission guard
            // BEFORE creating temp directories or writing upload bytes to scratch disk.
            const effectiveMaxUploadBytes = Math.min(
              MAX_INSTALL_ARTIFACT_BYTES,
              uploadBudget.limitBytes,
            );
            const clHeader = req.headers["content-length"];
            const rawCl = Array.isArray(clHeader) ? clHeader[0] : clHeader;
            let declaredBytes: number | null = null;
            if (rawCl !== undefined && rawCl.trim() !== "") {
              if (!/^\d+$/.test(rawCl.trim())) {
                sendJson(res, 400, {
                  ok: false,
                  code: "INVALID_REQUEST",
                  message: "Invalid Content-Length header",
                });
                return;
              }
              declaredBytes = Number.parseInt(rawCl.trim(), 10);
              if (declaredBytes === 0) {
                sendJson(res, 400, {
                  ok: false,
                  code: "INVALID_REQUEST",
                  message: "install body must not be empty",
                });
                return;
              }
              if (declaredBytes > effectiveMaxUploadBytes) {
                req.resume?.();
                sendJson(
                  res,
                  413,
                  {
                    ok: false,
                    code: "PAYLOAD_TOO_LARGE",
                    message: `Request body exceeds ${effectiveMaxUploadBytes} byte limit`,
                  },
                  { connection: "close" },
                );
                return;
              }
            }

            const reservationCandidate =
              declaredBytes !== null ? declaredBytes : effectiveMaxUploadBytes;
            if (!uploadBudget.tryReserve(reservationCandidate)) {
              req.resume?.();
              sendJson(
                res,
                503,
                {
                  ok: false,
                  code: "UPLOAD_CAPACITY_EXCEEDED",
                  message: `In-flight install upload capacity exceeded (${uploadBudget.inFlightBytes}/${uploadBudget.limitBytes} bytes in use)`,
                  inFlightBytes: uploadBudget.inFlightBytes,
                  maxInflightUploadBytes: uploadBudget.limitBytes,
                },
                { "retry-after": "5", connection: "close" },
              );
              return;
            }
            reservedUploadBytes = reservationCandidate;

            const tmpDir = await mkdtemp(join(tmpdir(), "iosmux-install-"));
            const artifactPath = join(tmpDir, filename);
            try {
              const streamRes = await streamRequestToFile(
                req,
                artifactPath,
                Math.min(MAX_INSTALL_ARTIFACT_BYTES, reservedUploadBytes),
              );
              if (!streamRes.ok) {
                await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
                sendJson(
                  res,
                  streamRes.status,
                  {
                    ok: false,
                    code:
                      streamRes.status === 413
                        ? "PAYLOAD_TOO_LARGE"
                        : "INVALID_REQUEST",
                    message: streamRes.message,
                  },
                  streamRes.status === 413 ? { connection: "close" } : undefined,
                );
                return;
              }
              if (streamRes.totalBytes === 0) {
                await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
                sendJson(res, 400, {
                  ok: false,
                  code: "INVALID_REQUEST",
                  message: "install body must not be empty",
                });
                return;
              }
              reservedUploadBytes = uploadBudget.shrinkReservation(
                reservedUploadBytes,
                streamRes.totalBytes,
              );
              installStaged = { tmpDir, artifactPath, filename };
            } catch (err) {
              await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
              throw err;
            }
          } else if (method === "POST") {
            const parsedBody = await readRequestJson(req);
            if (!parsedBody.ok) {
              sendJson(
                res,
                parsedBody.status,
                {
                  ok: false,
                  code:
                    parsedBody.status === 413
                      ? "PAYLOAD_TOO_LARGE"
                      : "INVALID_REQUEST",
                  message: parsedBody.message,
                },
                parsedBody.status === 413 ? { connection: "close" } : undefined,
              );
              return;
            }
            jsonBody = parsedBody.data;
          }

          const inputCheck = validateDataPlaneInput(dataAction, jsonBody, parsedUrl);
          if (!inputCheck.ok) {
            sendJson(res, inputCheck.status, {
              ok: false,
              code: inputCheck.code,
              message: inputCheck.message,
            });
            return;
          }

          await ctx.withSlotLock(slotId, async () => {
            if (
              res.destroyed ||
              res.writableEnded ||
              res.socket?.destroyed === true
            ) {
              return;
            }
            const slot = slots.get(slotId);
            if (!slot) {
              sendJson(res, 404, {
                ok: false,
                code: "SLOT_NOT_FOUND",
                message: `Slot '${slotId}' not found`,
              });
              return;
            }
            if (transitioningSlots.has(slotId) || slot.state === "rotating") {
              sendJson(res, 409, {
                ok: false,
                code: "SLOT_TRANSITIONING",
                message: `Slot '${slotId}' is currently transitioning`,
              });
              return;
            }
            if (slot.state !== "active") {
              sendJson(res, 410, {
                ok: false,
                code: "LEASE_NOT_ACTIVE",
                message: `Slot '${slotId}' is not active (state=${slot.state})`,
              });
              return;
            }
            const lockLeaseCheck = validateProxyLeaseBinding(slot, req);
            if (!lockLeaseCheck.ok) {
              sendJson(res, lockLeaseCheck.status, {
                ok: false,
                code: lockLeaseCheck.code,
                message: lockLeaseCheck.message,
              });
              return;
            }

            const phone = ctx.resolvePhoneName(slotId);

            if (dataAction === "open") {
              const bundleId = (jsonBody.bundleId as string).trim();
              const terminateRunning = jsonBody.terminateRunning !== false;
              const args = terminateRunning
                ? ["--phone", phone, "launch", "--terminate-running-process", bundleId]
                : ["--phone", phone, "launch", bundleId];
              let execRes: X86SimCommandResult;
              try {
                execRes = await ctx.runX86SimCommand(args, 25_000);
              } catch (err) {
                const msg = err instanceof Error ? err.message : String(err);
                if (
                  terminateRunning &&
                  (msg.includes("unknown") ||
                    msg.includes("unrecognized") ||
                    msg.includes("usage:"))
                ) {
                  execRes = await ctx.runX86SimCommand(
                    ["--phone", phone, "launch", bundleId],
                    25_000,
                  );
                } else {
                  throw err;
                }
              }
              await ctx
                .runX86SimCommand(["--phone", phone, "wait", "app", "4"], 6_000)
                .catch(() => {});
              sendJson(res, 200, {
                ok: true,
                action: "open",
                bundleId,
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "terminate") {
              const bundleId = (jsonBody.bundleId as string).trim();
              const t0 = performance.now();
              await ctx
                .runX86SimCommand(["--phone", phone, "terminate", bundleId], 15_000)
                .catch(() => {});
              sendJson(res, 200, {
                ok: true,
                action: "terminate",
                bundleId,
                dryRun: config.dryRun,
                durationMs: round2(performance.now() - t0),
              });
              return;
            }

            if (dataAction === "ax") {
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "snapshot", "--compact"],
                20_000,
              );
              const raw = config.dryRun
                ? `screen ${slot.pointWidth}x${slot.pointHeight}\n@e1 [button] "Continue" (24,700,345,52)\n@e2 [textField] "Email" (24,200,345,44)`
                : execRes.stdout;
              sendJson(res, 200, {
                ok: true,
                action: "ax",
                dryRun: config.dryRun,
                raw,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "screenshot") {
              const scale = resolveFidelityScale(slot.fidelity);
              slot.scale = scale;
              if (config.dryRun) {
                sendBinary(res, 200, "image/png", DRY_RUN_PNG_BYTES, {
                  "x-iosmux-capture-source": "dry-run",
                  ...buildScreenGeometryHeaders({
                    pointWidth: slot.pointWidth,
                    pointHeight: slot.pointHeight,
                    scale,
                  }),
                });
                return;
              }
              const shmFrame = await captureSimfbPng(phone, {
                searchDirs: config.simfbDirs,
              });
              if (shmFrame) {
                const geometry = resolveScreenGeometryFromPixels(
                  shmFrame.width,
                  shmFrame.height,
                  slot.fidelity,
                );
                slot.pointWidth = geometry.pointWidth;
                slot.pointHeight = geometry.pointHeight;
                slot.scale = geometry.scale;
                sendBinary(res, 200, "image/png", shmFrame.png, {
                  "x-iosmux-capture-source": "simfb-shm",
                  "x-iosmux-capture-ms": String(shmFrame.durationMs),
                  ...buildScreenGeometryHeaders(geometry),
                });
                return;
              }
              const tmpDir = await mkdtemp(join(tmpdir(), "iosmux-shot-"));
              const pngPath = join(tmpDir, "frame.png");
              try {
                const shotRes = await ctx.runX86SimCommand(
                  ["--phone", phone, "screenshot", pngPath],
                  20_000,
                );
                const pngBytes = await readFile(pngPath);
                const pngDims = parsePngDimensions(pngBytes);
                const geometry = pngDims
                  ? resolveScreenGeometryFromPixels(
                      pngDims.width,
                      pngDims.height,
                      slot.fidelity,
                    )
                  : {
                      pointWidth: slot.pointWidth,
                      pointHeight: slot.pointHeight,
                      scale,
                      fidelity: slot.fidelity,
                    };
                slot.pointWidth = geometry.pointWidth;
                slot.pointHeight = geometry.pointHeight;
                slot.scale = geometry.scale;
                sendBinary(res, 200, "image/png", pngBytes, {
                  "x-iosmux-capture-source": "x86sim-cli",
                  "x-iosmux-capture-ms": String(shotRes.durationMs),
                  ...buildScreenGeometryHeaders(geometry),
                });
              } finally {
                await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
              }
              return;
            }

            if (dataAction === "tap") {
              let execRes: X86SimCommandResult;
              if (jsonBody.x !== undefined && jsonBody.y !== undefined) {
                const px = Math.round(jsonBody.x as number);
                const py = Math.round(jsonBody.y as number);
                execRes = await ctx.runX86SimCommand(
                  ["--phone", phone, "tap", String(px), String(py)],
                  15_000,
                );
              } else {
                const target = (jsonBody.target as string).trim();
                try {
                  execRes = await ctx.runX86SimCommand(
                    ["--phone", phone, "tap", target, "--after", "none"],
                    15_000,
                  );
                } catch (err) {
                  const msg = err instanceof Error ? err.message : String(err);
                  if (
                    msg.includes("unknown") ||
                    msg.includes("unrecognized") ||
                    msg.includes("usage:")
                  ) {
                    execRes = await ctx.runX86SimCommand(
                      ["--phone", phone, "tap", target],
                      15_000,
                    );
                  } else {
                    throw err;
                  }
                }
              }
              sendJson(res, 200, {
                ok: true,
                action: "tap",
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "type") {
              const text = jsonBody.text as string;
              const secret = Boolean(jsonBody.secret);
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "type", "--stdin"],
                15_000,
                { stdinText: text, redactSecret: secret },
              );
              sendJson(res, 200, {
                ok: true,
                action: "type",
                secret,
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "key") {
              const key = (jsonBody.key as string).trim().toLowerCase();
              const args =
                key === "home"
                  ? ["--phone", phone, "home"]
                  : ["--phone", phone, "key", key === "enter" ? "return" : key];
              const execRes = await ctx.runX86SimCommand(args, 15_000);
              sendJson(res, 200, {
                ok: true,
                action: "key",
                key,
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "scroll") {
              const direction = jsonBody.direction as
                | "up"
                | "down"
                | "left"
                | "right";
              const ratio =
                typeof jsonBody.distanceRatio === "number"
                  ? jsonBody.distanceRatio
                  : 0.7;
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "scroll", direction, ratio.toFixed(2)],
                15_000,
              );
              sendJson(res, 200, {
                ok: true,
                action: "scroll",
                direction,
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "appearance") {
              const mode = jsonBody.mode as "light" | "dark";
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "ui", "appearance", mode],
                15_000,
              );
              sendJson(res, 200, {
                ok: true,
                action: "appearance",
                mode,
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "open-url") {
              const url = (jsonBody.url as string).trim();
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "openurl", url],
                15_000,
              );
              sendJson(res, 200, {
                ok: true,
                action: "open-url",
                dryRun: config.dryRun,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "wait-still") {
              const timeoutSecs =
                typeof jsonBody.timeoutSecs === "number"
                  ? jsonBody.timeoutSecs
                  : 5;
              if (!config.dryRun) {
                const shmRes = await waitStillSimfbShm(phone, timeoutSecs, {
                  searchDirs: config.simfbDirs,
                });
                if (shmRes) {
                  sendJson(res, 200, {
                    ok: true,
                    action: "wait-still",
                    dryRun: false,
                    source: "simfb-shm",
                    settled: shmRes.settled,
                    moved: shmRes.moved,
                    raw: shmRes.settled
                      ? `settled (${shmRes.detail})`
                      : `timeout (${shmRes.detail})`,
                    durationMs: shmRes.elapsedMs,
                  });
                  return;
                }
              }
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "wait", "still", String(timeoutSecs)],
                (timeoutSecs + 15) * 1000,
              );
              sendJson(res, 200, {
                ok: true,
                action: "wait-still",
                dryRun: config.dryRun,
                source: config.dryRun ? "dry-run" : "x86sim-cli",
                raw: config.dryRun ? "settled" : execRes.stdout,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "logs") {
              const bid = parsedUrl.searchParams.get("bundleId")?.trim();
              const linesRaw = parsedUrl.searchParams.get("lines")?.trim();
              const lines = linesRaw ? Number.parseInt(linesRaw, 10) : 200;
              const args = bid
                ? ["--phone", phone, "logs", bid, "--lines", String(lines)]
                : ["--phone", phone, "logs", "--lines", String(lines)];
              const execRes = await ctx.runX86SimCommand(args, 20_000);
              sendJson(res, 200, {
                ok: true,
                action: "logs",
                dryRun: config.dryRun,
                logs: execRes.stdout,
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "recover") {
              const args =
                jsonBody.service === "springboard"
                  ? ["recover", phone, "--service", "springboard", "--wait", "30"]
                  : ["recover", phone];
              const execRes = await ctx.runX86SimCommand(args, 135_000);
              sendJson(res, 200, {
                ok: true,
                action: "recover",
                dryRun: config.dryRun,
                detail: execRes.stdout.trim(),
                durationMs: execRes.durationMs,
              });
              return;
            }

            if (dataAction === "install" && installStaged) {
              const staged = installStaged;
              const execRes = await ctx.runX86SimCommand(
                ["--phone", phone, "install", staged.artifactPath],
                120_000,
              );
              const detectedBundle = extractBundleIdFromInstallOutput(
                execRes.stdout,
              );
              if (
                detectedBundle &&
                !slot.installedBundleIds.includes(detectedBundle)
              ) {
                slot.installedBundleIds.push(detectedBundle);
              }
              // Clean up staged artifact and release in-flight upload budget BEFORE sending 200
              // so an immediate follow-up upload from the client observes freed capacity.
              installStaged = null;
              await rm(staged.tmpDir, { recursive: true, force: true }).catch(
                () => {},
              );
              if (reservedUploadBytes > 0) {
                uploadBudget.release(reservedUploadBytes);
                reservedUploadBytes = 0;
              }
              sendJson(res, 200, {
                ok: true,
                action: "install",
                dryRun: config.dryRun,
                filename: staged.filename,
                bundleId: detectedBundle,
                stdout: execRes.stdout,
                durationMs: execRes.durationMs,
              });
              return;
            }
          });
        } finally {
          if (installStaged) {
            await rm(installStaged.tmpDir, { recursive: true, force: true }).catch(
              () => {},
            );
          }
          if (reservedUploadBytes > 0) {
            uploadBudget.release(reservedUploadBytes);
            reservedUploadBytes = 0;
          }
        }
        return;
      }

      // GET /slots
      if (method === "GET" && pathname === "/slots") {
        const nowMs = Date.now();
        sendJson(res, 200, {
          ok: true,
          nodeId: config.nodeId,
          slots: Array.from(slots.values()).map((s) => ctx.serializeSlot(s, nowMs)),
        });
        return;
      }

      // GET /x86sim/limits (read-only live host limits probe using raw launcher env)
      if (method === "GET" && pathname === "/x86sim/limits") {
        const execRes = await ctx.runX86SimCommand(["limits", "--json"], 15_000);
        let parsedLimits: unknown = null;
        if (!config.dryRun) {
          try {
            parsedLimits = JSON.parse(execRes.stdout);
          } catch {
            parsedLimits = { raw: execRes.stdout.trim() };
          }
        }
        sendJson(res, 200, {
          ok: true,
          dryRun: config.dryRun,
          binary: execRes.binary,
          command: execRes.command,
          env: execRes.env,
          durationMs: execRes.durationMs,
          limits: parsedLimits,
        });
        return;
      }

      // POST /slots/:id/(thaw|boot|freeze|stop|rotate|prune-marks)
      const slotActionMatch =
        /^\/slots\/([^/]+)\/(thaw|boot|freeze|stop|rotate|prune-marks)$/.exec(
          pathname,
        );
      if (method === "POST" && slotActionMatch) {
        const slotId = safeDecodeUriComponent(slotActionMatch[1]);
        const action = slotActionMatch[2] as
          | "thaw"
          | "boot"
          | "freeze"
          | "stop"
          | "rotate"
          | "prune-marks";

        if (!slotId || !SLOT_ID_RE.test(slotId)) {
          sendJson(res, 400, {
            ok: false,
            code: "INVALID_SLOT_ID",
            message: `Invalid slot ID '${String(slotId)}'`,
          });
          return;
        }

        const bodyOutcome = await readRequestJson(req);
        if (!bodyOutcome.ok) {
          sendJson(
            res,
            bodyOutcome.status,
            {
              ok: false,
              code:
                bodyOutcome.status === 413
                  ? "PAYLOAD_TOO_LARGE"
                  : "INVALID_JSON",
              message: bodyOutcome.message,
            },
            bodyOutcome.status === 413 ? { connection: "close" } : undefined,
          );
          return;
        }
        const body = bodyOutcome.data;

        if (
          (action === "thaw" || action === "boot") &&
          slots.get(slotId)?.state === "rotating"
        ) {
          sendJson(res, 409, {
            ok: false,
            code: "SLOT_ROTATING",
            message: `Slot '${slotId}' is currently rotating; retry on another slot`,
            slotId,
          });
          return;
        }

        await ctx.withSlotLock(slotId, async () => {
          if (
            (action === "thaw" || action === "boot") &&
            (res.destroyed ||
              res.writableEnded ||
              res.socket?.destroyed === true)
          ) {
            return;
          }

          if (action === "prune-marks") {
            const existingSlot = slots.get(slotId);
            if (existingSlot && existingSlot.state !== "sleeping") {
              sendJson(res, 409, {
                ok: false,
                code: "SLOT_NOT_STOPPED",
                message: `Slot '${slotId}' must be in 'sleeping' state before prune-marks (current state=${existingSlot.state})`,
                slotId,
              });
              return;
            }
            const minAgeMs =
              typeof body.minAgeMs === "number" && Number.isFinite(body.minAgeMs)
                ? Math.max(0, body.minAgeMs)
                : 120_000;
            const result = await pruneStaleJetsamMarks({
              slotId,
              scratchDir: ctx.scratchDir(),
              procDir: config.procDir,
              minAgeMs,
              dryRun: config.dryRun,
            });
            sendJson(res, 200, { ok: true, action: "prune-marks", result });
            return;
          }

          if (
            (action === "thaw" || action === "boot") &&
            slots.get(slotId)?.state === "rotating"
          ) {
            sendJson(res, 409, {
              ok: false,
              code: "SLOT_ROTATING",
              message: `Slot '${slotId}' is currently rotating; retry on another slot`,
              slotId,
            });
            return;
          }

          const existedBefore = slots.has(slotId);
          const minFence = ctx.getMinSlotFence(slotId);
          const slot = ctx.getOrCreateSlot(slotId);
          if (minFence > slot.fenceToken) {
            slot.fenceToken = minFence;
          }
          const bundleId =
            typeof body.bundleId === "string" ? body.bundleId.trim() : "";
          const incomingLeaseId =
            typeof body.leaseId === "string" && body.leaseId.trim()
              ? body.leaseId.trim()
              : null;
          const incomingFence = parseOptionalNonNegInt(body.fenceToken);
          const force = body.force === true;

          // Cold boot / ephemeral container wake
          if (
            action === "boot" ||
            (action === "thaw" &&
              (body.wakeAction === "cold_boot" ||
                body.wakeAction === "container_wake"))
          ) {
            if (incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 409, {
                ok: false,
                code: "STALE_FENCE_TOKEN",
                message: `Ignoring stale ${action} fenceToken ${incomingFence} (< current ${minFence})`,
                slotId,
                currentFenceToken: minFence,
              });
              return;
            }

            transitioningSlots.add(slotId);
            const phone = ctx.resolvePhoneName(slotId);
            try {
              const provisionRes = await ctx.ensureBurstDeviceProvisioned(
                phone,
                slot,
              );
              const startRes = await ctx.runX86SimCommand(
                ["start", phone, "--wait", String(config.bootWaitSecs)],
                (config.bootWaitSecs + 45) * 1000,
              );
              const executedCommands: string[][] = [
                ...provisionRes.commands,
                startRes.command,
              ];
              let extraWaitMs = 0;
              try {
                const waitRes = await ctx.runX86SimCommand(
                  ["--phone", phone, "wait", "home", String(config.homeWaitSecs)],
                  (config.homeWaitSecs + 30) * 1000,
                );
                executedCommands.push(waitRes.command);
                extraWaitMs += waitRes.durationMs;
              } catch (waitErr) {
                if (!config.bootRetryOnce) {
                  throw waitErr;
                }
                const restartRes = await ctx.runX86SimCommand(
                  ["restart", phone],
                  45_000,
                );
                const retryWaitRes = await ctx.runX86SimCommand(
                  ["--phone", phone, "wait", "home", String(config.homeWaitSecs)],
                  (config.homeWaitSecs + 30) * 1000,
                );
                executedCommands.push(restartRes.command, retryWaitRes.command);
                extraWaitMs += restartRes.durationMs + retryWaitRes.durationMs;
              }
              const completedAtMs = Date.now();
              const totalDurationMs = round2(
                provisionRes.durationMs + startRes.durationMs + extraWaitMs,
              );
              slot.state = "active";
              slot.activeLeaseId = incomingLeaseId;
              if (incomingFence !== null) {
                ctx.advanceSlotFence(slotId, incomingFence);
              }
              slot.startedAtMs = completedAtMs;
              slot.lastTransitionAtMs = completedAtMs;
              slot.lastThawDurationMs = totalDurationMs;
              if (bundleId && !slot.installedBundleIds.includes(bundleId)) {
                slot.installedBundleIds.push(bundleId);
              }

              sendJson(res, 200, {
                ok: true,
                action: action === "boot" ? "boot" : "thaw",
                wakeAction:
                  body.wakeAction === "container_wake"
                    ? "container_wake"
                    : "cold_boot",
                dryRun: config.dryRun,
                phoneName: phone,
                deviceAutoCreated: provisionRes.created,
                slot: ctx.serializeSlot(slot, completedAtMs),
                command: startRes.command,
                commands: executedCommands,
                env: startRes.env,
                binary: startRes.binary,
                durationMs: totalDurationMs,
              });
              return;
            } catch (err) {
              try {
                await ctx.runX86SimCommand(["stop", phone], 15_000);
              } catch {
                // Best-effort stop cleanup.
              }
              slot.activeLeaseId = null;
              if (!existedBefore) {
                slots.delete(slotId);
              } else {
                slot.state = "sleeping";
                slot.lastTransitionAtMs = Date.now();
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
          }

          // Warm thaw: positional `x86sim resume <slotId>`
          if (action === "thaw") {
            if (incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 409, {
                ok: false,
                code: "STALE_FENCE_TOKEN",
                message: `Ignoring stale thaw fenceToken ${incomingFence} (< current ${minFence})`,
                slotId,
                currentFenceToken: minFence,
              });
              return;
            }
            transitioningSlots.add(slotId);
            let execRes: X86SimCommandResult;
            try {
              execRes = await ctx.runX86SimCommand([
                "resume",
                ctx.resolvePhoneName(slotId),
              ]);
            } catch (err) {
              if (!existedBefore) {
                slots.delete(slotId);
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
            const completedAtMs = Date.now();
            slot.state = "active";
            slot.activeLeaseId = incomingLeaseId;
            if (incomingFence !== null) {
              ctx.advanceSlotFence(slotId, incomingFence);
            }
            slot.lastTransitionAtMs = completedAtMs;
            slot.lastThawDurationMs = execRes.durationMs;
            if (bundleId && !slot.installedBundleIds.includes(bundleId)) {
              slot.installedBundleIds.push(bundleId);
            }

            sendJson(res, 200, {
              ok: true,
              action: "thaw",
              dryRun: config.dryRun,
              slot: ctx.serializeSlot(slot, completedAtMs),
              command: execRes.command,
              env: execRes.env,
              binary: execRes.binary,
              durationMs: execRes.durationMs,
            });
            return;
          }

          // Freeze: ignore stale out-of-order park, otherwise run `x86sim pause <slotId>` and tombstone fence.
          if (action === "freeze") {
            if (!force && incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 200, {
                ok: true,
                action: "freeze",
                ignored: true,
                reason: "stale_fence",
                slot: ctx.serializeSlot(slot, Date.now()),
                currentFenceToken: minFence,
              });
              return;
            }
            if (
              !force &&
              incomingLeaseId &&
              slot.activeLeaseId &&
              incomingLeaseId !== slot.activeLeaseId
            ) {
              sendJson(res, 200, {
                ok: true,
                action: "freeze",
                ignored: true,
                reason: "lease_mismatch",
                slot: ctx.serializeSlot(slot, Date.now()),
                activeLeaseId: slot.activeLeaseId,
              });
              return;
            }
            const wasActive =
              slot.state === "active" || slot.activeLeaseId !== null;
            const tombstoneNext =
              incomingFence !== null
                ? incomingFence + 1
                : force && wasActive && minFence > 0
                  ? minFence + 1
                  : null;
            transitioningSlots.add(slotId);
            let execRes: X86SimCommandResult;
            try {
              execRes = await ctx.runX86SimCommand([
                "pause",
                ctx.resolvePhoneName(slotId),
              ]);
            } catch (err) {
              if (!existedBefore) {
                slots.delete(slotId);
              }
              if (!wasActive && tombstoneNext !== null) {
                ctx.advanceSlotFence(slotId, tombstoneNext);
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
            const completedAtMs = Date.now();
            slot.state = "frozen";
            slot.activeLeaseId = null;
            if (tombstoneNext !== null) {
              ctx.advanceSlotFence(slotId, tombstoneNext);
            }
            slot.lastTransitionAtMs = completedAtMs;

            sendJson(res, 200, {
              ok: true,
              action: "freeze",
              ignored: false,
              dryRun: config.dryRun,
              slot: ctx.serializeSlot(slot, completedAtMs),
              fenceToken: ctx.getMinSlotFence(slotId),
              command: execRes.command,
              env: execRes.env,
              binary: execRes.binary,
              durationMs: execRes.durationMs,
            });
            return;
          }

          // Stop: ignore stale out-of-order park, otherwise run `x86sim stop <slotId>` and tombstone fence.
          if (action === "stop") {
            if (!force && incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 200, {
                ok: true,
                action: "stop",
                ignored: true,
                reason: "stale_fence",
                slot: ctx.serializeSlot(slot, Date.now()),
                currentFenceToken: minFence,
              });
              return;
            }
            if (
              !force &&
              incomingLeaseId &&
              slot.activeLeaseId &&
              incomingLeaseId !== slot.activeLeaseId
            ) {
              sendJson(res, 200, {
                ok: true,
                action: "stop",
                ignored: true,
                reason: "lease_mismatch",
                slot: ctx.serializeSlot(slot, Date.now()),
                activeLeaseId: slot.activeLeaseId,
              });
              return;
            }
            const wasActive =
              slot.state === "active" || slot.activeLeaseId !== null;
            const tombstoneNext =
              incomingFence !== null
                ? incomingFence + 1
                : force && wasActive && minFence > 0
                  ? minFence + 1
                  : null;
            transitioningSlots.add(slotId);
            let execRes: X86SimCommandResult;
            try {
              execRes = await ctx.runX86SimCommand([
                "stop",
                ctx.resolvePhoneName(slotId),
              ]);
            } catch (err) {
              if (!existedBefore) {
                slots.delete(slotId);
              }
              if (!wasActive && tombstoneNext !== null) {
                ctx.advanceSlotFence(slotId, tombstoneNext);
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
            const completedAtMs = Date.now();
            slot.state = "sleeping";
            slot.activeLeaseId = null;
            if (tombstoneNext !== null) {
              ctx.advanceSlotFence(slotId, tombstoneNext);
            }
            slot.lastTransitionAtMs = completedAtMs;

            sendJson(res, 200, {
              ok: true,
              action: "stop",
              ignored: false,
              dryRun: config.dryRun,
              slot: ctx.serializeSlot(slot, completedAtMs),
              fenceToken: ctx.getMinSlotFence(slotId),
              command: execRes.command,
              env: execRes.env,
              binary: execRes.binary,
              durationMs: execRes.durationMs,
            });
            return;
          }

          // Rotate: clean <24h (`x86sim#763`) / darlingserver bloat recycling with safe recovery.
          const parkState =
            body.parkState === "sleeping" ? "sleeping" : "frozen";
          let rotOut: Awaited<ReturnType<typeof ctx.performRotateLocked>>;
          try {
            rotOut = await ctx.performRotateLocked(slot, parkState);
          } catch (err) {
            if (!existedBefore) {
              slots.delete(slotId);
            }
            throw err;
          }

          sendJson(res, 200, {
            ok: true,
            action: "rotate",
            dryRun: config.dryRun,
            slot: ctx.serializeSlot(slot, slot.startedAtMs),
            commands: rotOut.commands,
            prunedMarks: rotOut.prunedMarks,
            env: rotOut.env,
            binary: rotOut.binary,
            durationMs: rotOut.durationMs,
          });
        });
        return;
      }

      sendJson(res, 404, {
        ok: false,
        code: "NOT_FOUND",
        message: `Unknown endpoint ${method} ${pathname}`,
      });
    } catch (err) {
      if (!res.headersSent) {
        sendJson(res, 500, {
          ok: false,
          code: "INTERNAL_ERROR",
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }
  };
}

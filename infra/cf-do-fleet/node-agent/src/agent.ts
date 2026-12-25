#!/usr/bin/env node
// MIT License — Copyright (c) 2026 minpeter
//
// Zero-dependency Bare-Metal Linux `x86sim` Node Agent (Node 22+ built-ins only).
// Invokes `x86sim` strictly out-of-process via `child_process.execFile` (never links GPL code).
//
// Production-hardened & aligned with `x86sim v0.18.0`–`v0.20.0` CLI:
// - Semver-ordered raw launcher resolution (`<dataHome>/x86sim/app/<ver>/tools/launcher/target/release/x86sim`)
// - Raw launcher env injection (`X86SIM_ROOT`, `X86SIM_APP`, `X86SIM_VERSION`, `X86SIM_SCRATCH`, `<appVer>/bin` in `PATH`)
// - Real `x86sim` lifecycle commands: `resume <id>`, `pause <id>`, `stop <id>`,
//   `start <id> --wait 45` + `--phone <id> wait home 120`, `device list --json`, `limits --json`
// - Version-aware `#843` shared JIT/AOT autosave guard (`<0.19.1` guarded on multi-slot; `>=0.19.1` live autosave allowed)
// - Startup slot discovery & native background idle-slot rotation (<24h `x86sim#763` + darling bloat)
// - Safe `try/catch` rotation failure recovery (best-effort `stop` -> `sleeping`, never wedged)
// - Async bounded-concurrency `/proc` `darlingserver` PSS+SwapPss attribution & SIMFB SHM PNG capture
// - Symlink-safe (`lstat`) stale `x86sim-jetsam` / `x86sim-suspended` mark pruner under `withSlotLock`
// - Slot-scoped data-plane HTTP routes (`/slot/:id/*`) with screen geometry & fidelity scale headers
//
// Endpoints (all require `Authorization: Bearer <FLEET_AGENT_TOKEN>`):
//   GET  /health
//   GET  /slots
//   GET  /x86sim/limits
//   GET  /slot/:id/status       (data-plane, slot-scoped — proxied via `/proxy/:leaseId/slot/:id/status`)
//   GET  /slot/:id/ax           (data-plane, slot-scoped — compact AX snapshot)
//   GET  /slot/:id/screenshot   (data-plane, slot-scoped — PNG frame + X-Screen-* geometry headers)
//   GET  /slot/:id/logs         (data-plane, slot-scoped — app/device logs)
//   POST /slot/:id/open         (data-plane, slot-scoped — launch bundleId)
//   POST /slot/:id/terminate    (data-plane, slot-scoped — terminate bundleId)
//   POST /slot/:id/install      (data-plane, slot-scoped — install uploaded .ipa/.app.zip)
//   POST /slot/:id/tap          (data-plane, slot-scoped — tap coordinates or semantic target)
//   POST /slot/:id/type         (data-plane, slot-scoped — stdin text input, secret-safe)
//   POST /slot/:id/key          (data-plane, slot-scoped — hardware/nav key press)
//   POST /slot/:id/scroll       (data-plane, slot-scoped — directional scroll)
//   POST /slot/:id/appearance   (data-plane, slot-scoped — light/dark appearance)
//   POST /slot/:id/open-url     (data-plane, slot-scoped — open URL/deep link)
//   POST /slot/:id/wait-still   (data-plane, slot-scoped — wait for UI settle)
//   POST /slot/:id/recover      (data-plane, slot-scoped — recover SpringBoard/phone)
//   POST /slots/:id/thaw        (control-plane only)
//   POST /slots/:id/boot        (control-plane only)
//   POST /slots/:id/freeze      (control-plane only)
//   POST /slots/:id/stop        (control-plane only)
//   POST /slots/:id/rotate      (control-plane only)
//   POST /slots/:id/prune-marks (control-plane only)

import { createServer, type IncomingMessage, type Server } from "node:http";
import { homedir, hostname } from "node:os";
import { join, resolve } from "node:path";
import type { Duplex } from "node:stream";
import { fileURLToPath } from "node:url";

import {
  extractSlotIdFromDarlingCmdline,
  inspectDarlingProcesses,
  parseProcMeminfo,
  pruneStaleJetsamMarks,
  readProcMeminfo,
  resetDarlingInspectCache,
  type DarlingHealthReport,
  type DarlingProcessInfo,
  type MemoryTelemetry,
  type PruneMarksResult,
} from "./proc-telemetry.ts";
import {
  createNodeAgentRequestHandler,
  MAX_INSTALL_ARTIFACT_BYTES,
  streamRequestToFile,
  type RouteManagedSlot,
} from "./routes.ts";
import {
  buildScreenGeometryHeaders,
  captureSimfbPng,
  closeSimfbRingCache,
  DEFAULT_SCREEN_POINT_HEIGHT,
  DEFAULT_SCREEN_POINT_WIDTH,
  FIDELITY_DEFAULT_SCALE,
  locateSimfbRingPath,
  parsePngDimensions,
  resolveFidelityScale,
  resolveScreenGeometryFromPixels,
  waitStillSimfbShm,
  type ScreenGeometry,
  type SimfbCapturedPng,
  type SimfbWaitStillResult,
  type SlotFidelity,
} from "./simfb.ts";
import {
  buildBurstTuningCommands,
  buildX86SimSpawnEnv,
  compareVersionNames,
  detectX86SimVersion,
  execFileAsync,
  extractBundleIdFromInstallOutput,
  extractRawLauncherContext,
  hasPidnsJitCacheTmpFix,
  hasRemovedSimfbCopyThreads,
  isDirectory,
  LEGACY_X86SIM_ENV_PRE_0_20,
  mapX86SimDeviceState,
  parseEnvFloat,
  parseEnvInt,
  parseX86SimVersion,
  PIDNS_JITCACHE_FIX_MIN_VERSION,
  resolveRawX86SimBinary,
  round2,
  shouldDisableSharedJitCacheAutosave,
  shouldInjectLegacySimfbCopyThreads,
  SIMFB_COPY_THREADS_REMOVED_MIN_VERSION,
  SLOT_ID_RE,
  TUNED_X86SIM_ENV,
  type RawLauncherContext,
  type X86SimBinaryResolution,
  type X86SimCommandResult,
  type X86SimVersion,
} from "./x86sim-cli.ts";

// Barrel re-exports preserving 100% compatibility for tests, CLI, and programmatic consumers.
export {
  buildBurstTuningCommands,
  buildScreenGeometryHeaders,
  buildX86SimSpawnEnv,
  captureSimfbPng,
  closeSimfbRingCache,
  compareVersionNames,
  DEFAULT_SCREEN_POINT_HEIGHT,
  DEFAULT_SCREEN_POINT_WIDTH,
  detectX86SimVersion,
  extractBundleIdFromInstallOutput,
  extractRawLauncherContext,
  extractSlotIdFromDarlingCmdline,
  FIDELITY_DEFAULT_SCALE,
  hasPidnsJitCacheTmpFix,
  hasRemovedSimfbCopyThreads,
  inspectDarlingProcesses,
  LEGACY_X86SIM_ENV_PRE_0_20,
  locateSimfbRingPath,
  MAX_INSTALL_ARTIFACT_BYTES,
  parseEnvFloat,
  parseEnvInt,
  parsePngDimensions,
  parseProcMeminfo,
  parseX86SimVersion,
  PIDNS_JITCACHE_FIX_MIN_VERSION,
  pruneStaleJetsamMarks,
  readProcMeminfo,
  resetDarlingInspectCache,
  resolveFidelityScale,
  resolveRawX86SimBinary,
  resolveScreenGeometryFromPixels,
  shouldDisableSharedJitCacheAutosave,
  shouldInjectLegacySimfbCopyThreads,
  SIMFB_COPY_THREADS_REMOVED_MIN_VERSION,
  streamRequestToFile,
  TUNED_X86SIM_ENV,
  waitStillSimfbShm,
  type DarlingHealthReport,
  type DarlingProcessInfo,
  type MemoryTelemetry,
  type PruneMarksResult,
  type RawLauncherContext,
  type ScreenGeometry,
  type SimfbCapturedPng,
  type SimfbWaitStillResult,
  type SlotFidelity,
  type X86SimBinaryResolution,
  type X86SimCommandResult,
  type X86SimVersion,
};

export type ManagedSlot = RouteManagedSlot;

export interface NodeAgentConfig {
  nodeId: string;
  host: string;
  port: number;
  authToken: string;
  endpointUrl?: string;
  region: string;
  maxActiveSlots: number;
  maxWarmSlots: number;
  minFreeRamPct: number;
  hourlyCostUsd: number;
  maxConcurrentColdBoots: number;
  /** Per-slot `darlingserver` (PSS + SwapPss) bloat rotation limit in MiB (default 256 MiB). */
  maxDarlingMemMb: number;
  maxDarlingRssMb: number;
  maxDarlingSwapPssMb: number;
  maxSlotUptimeSec: number;
  /** Automatically rotate idle `frozen` slots exceeding uptime or darling bloat limits on an independent background timer. */
  autoRotateIdleSlots: boolean;
  /** Interval in ms between independent background idle-slot rotation sweeps (default max(heartbeatIntervalMs, 30000)). */
  idleRotationIntervalMs: number;
  /** Max idle slots rotated per background sweep to avoid staggering host load (default 1). */
  maxRotationsPerSweep: number;
  coordinatorUrl?: string;
  heartbeatIntervalMs: number;
  heartbeatTimeoutMs: number;
  dryRun: boolean;
  meminfoPath: string;
  procDir: string;
  homeDir: string;
  xdgDataHome?: string;
  xdgCacheHome?: string;
  /** Explicit scratch directory override (takes precedence over process.env.X86SIM_SCRATCH). */
  x86simScratch?: string;
  envX86SimRoot?: string;
  envX86SimBin?: string;
  bootWaitSecs: number;
  homeWaitSecs: number;
  /**
   * Single-slot burst container override: map the container's single active slot to a
   * pre-migrated Warm Snapshot v2 device name (e.g. `"cf-warm"`). Strictly rejected unless
   * `maxActiveSlots === 1` to prevent multi-slot aliasing on bare-metal hosts.
   */
  singleDeviceName?: string;
  /** Auto-create the target `x86sim` device before cold-boot if absent (burst containers). */
  autoCreateDevice: boolean;
  /** Device model used when `autoCreateDevice` creates a fresh phone (default `"iPhone 17 Pro"`). */
  deviceModel: string;
  /** Apply 2-vCPU lean burst tuning (`preset lean`, `wallpaper off`, `widgets off`, `fidelity fast`) on auto-created devices. */
  burstTuning: boolean;
  /** Default slot rendering fidelity (`"fast"` -> 2x scale, `"high"` -> 3x scale). */
  defaultFidelity: SlotFidelity;
  /** Retry `x86sim restart` + `wait home` once if pass-1 cold boot stalls on a fresh data dir. */
  bootRetryOnce: boolean;
  /**
   * Controls whether shared host JIT/AOT cache autosave (`X86SIM_A64_JITCACHE_AUTOSAVE=0`,
   * `X86SIM_A64_AOT_LIVE=0`) is disabled when spawning `x86sim`.
   */
  disableSharedJitCacheAutosave?: boolean;
  /** Optional custom directories to search for `SIMFB` SHM ring files. */
  simfbDirs?: string[];
  initialSlots?: Array<{
    slotId: string;
    state?: ManagedSlot["state"];
    installedBundleIds?: string[];
    fidelity?: SlotFidelity;
    pointWidth?: number;
    pointHeight?: number;
  }>;
  fetchImpl?: typeof fetch;
}

export interface NodeAgentHandle {
  server: Server;
  config: NodeAgentConfig;
  getAddressUrl(): string;
  discoverExistingSlots(): Promise<ManagedSlot[]>;
  rotateIdleSlotsIfNeeded(maxRotations?: number): Promise<string[]>;
  buildHeartbeatPayload(): Promise<Record<string, unknown>>;
  sendHeartbeatOnce(coordinatorUrl?: string): Promise<{
    ok: boolean;
    status: number;
    body?: unknown;
  }>;
  startHeartbeatLoop(coordinatorUrl?: string): void;
  stopHeartbeatLoop(): void;
  close(): Promise<void>;
}

/**
 * Create the zero-dependency bare-metal Linux `x86sim` Node Agent HTTP server.
 */
export function createNodeAgentServer(
  partialConfig: Partial<NodeAgentConfig> & { authToken: string },
): NodeAgentHandle {
  const startedAtMs = Date.now();
  const resolvedNodeId = partialConfig.nodeId ?? `bm-${hostname()}`;
  if (!SLOT_ID_RE.test(resolvedNodeId)) {
    throw new RangeError(
      `Invalid nodeId '${resolvedNodeId}' (must match ${SLOT_ID_RE.source})`,
    );
  }

  const hasExplicitXdgCache = partialConfig.xdgCacheHome !== undefined;
  const burstTuning = partialConfig.burstTuning ?? false;
  const defaultFidelity: SlotFidelity =
    partialConfig.defaultFidelity ?? (burstTuning ? "fast" : "high");

  const config: NodeAgentConfig = {
    nodeId: resolvedNodeId,
    host: partialConfig.host ?? "127.0.0.1",
    port: partialConfig.port ?? 8788,
    authToken: partialConfig.authToken,
    endpointUrl: partialConfig.endpointUrl,
    region: partialConfig.region ?? "eu-central",
    maxActiveSlots: partialConfig.maxActiveSlots ?? 50,
    maxWarmSlots: partialConfig.maxWarmSlots ?? 50,
    minFreeRamPct: partialConfig.minFreeRamPct ?? 15,
    hourlyCostUsd: partialConfig.hourlyCostUsd ?? 0.002,
    maxConcurrentColdBoots: partialConfig.maxConcurrentColdBoots ?? 1,
    maxDarlingMemMb: partialConfig.maxDarlingMemMb ?? 256,
    maxDarlingRssMb: partialConfig.maxDarlingRssMb ?? 4096,
    maxDarlingSwapPssMb: partialConfig.maxDarlingSwapPssMb ?? 1024,
    maxSlotUptimeSec: partialConfig.maxSlotUptimeSec ?? 20 * 3600,
    autoRotateIdleSlots: partialConfig.autoRotateIdleSlots ?? true,
    idleRotationIntervalMs:
      partialConfig.idleRotationIntervalMs ??
      Math.max(partialConfig.heartbeatIntervalMs ?? 15_000, 30_000),
    maxRotationsPerSweep: Math.max(1, partialConfig.maxRotationsPerSweep ?? 1),
    coordinatorUrl: partialConfig.coordinatorUrl,
    heartbeatIntervalMs: partialConfig.heartbeatIntervalMs ?? 15_000,
    heartbeatTimeoutMs: partialConfig.heartbeatTimeoutMs ?? 10_000,
    dryRun: partialConfig.dryRun ?? false,
    meminfoPath: partialConfig.meminfoPath ?? "/proc/meminfo",
    procDir: partialConfig.procDir ?? "/proc",
    homeDir: partialConfig.homeDir ?? homedir(),
    xdgDataHome: partialConfig.xdgDataHome ?? process.env.XDG_DATA_HOME,
    xdgCacheHome: partialConfig.xdgCacheHome ?? process.env.XDG_CACHE_HOME,
    x86simScratch: partialConfig.x86simScratch,
    envX86SimRoot:
      partialConfig.envX86SimRoot ??
      (partialConfig.xdgDataHome === undefined &&
      partialConfig.homeDir === undefined
        ? process.env.X86SIM_ROOT
        : undefined),
    envX86SimBin: partialConfig.envX86SimBin ?? process.env.X86SIM_BIN,
    bootWaitSecs: partialConfig.bootWaitSecs ?? 45,
    homeWaitSecs: partialConfig.homeWaitSecs ?? 120,
    singleDeviceName: partialConfig.singleDeviceName?.trim() || undefined,
    autoCreateDevice: partialConfig.autoCreateDevice ?? false,
    deviceModel: partialConfig.deviceModel?.trim() || "iPhone 17 Pro",
    burstTuning,
    defaultFidelity,
    bootRetryOnce: partialConfig.bootRetryOnce ?? false,
    disableSharedJitCacheAutosave: partialConfig.disableSharedJitCacheAutosave,
    simfbDirs: partialConfig.simfbDirs,
    initialSlots: partialConfig.initialSlots,
    fetchImpl: partialConfig.fetchImpl,
  };

  if (config.singleDeviceName) {
    if (!SLOT_ID_RE.test(config.singleDeviceName)) {
      throw new RangeError(
        `Invalid singleDeviceName '${config.singleDeviceName}' (must match ${SLOT_ID_RE.source})`,
      );
    }
    if (config.maxActiveSlots !== 1) {
      throw new RangeError(
        "singleDeviceName is only allowed on single-slot burst containers (maxActiveSlots === 1)",
      );
    }
  }

  let activeCoordinatorUrl: string | null = config.coordinatorUrl ?? null;
  const slots = new Map<string, ManagedSlot>();
  const slotFenceWatermarks = new Map<string, number>();
  const transitioningSlots = new Set<string>();
  const slotLocks = new Map<string, Promise<void>>();
  const detectedX86SimVersions = new Map<string, X86SimVersion | null>();

  function getMinSlotFence(slotId: string): number {
    return Math.max(
      slots.get(slotId)?.fenceToken ?? 0,
      slotFenceWatermarks.get(slotId) ?? 0,
    );
  }

  function advanceSlotFence(slotId: string, minAcceptedFence: number): void {
    const next = Math.max(getMinSlotFence(slotId), minAcceptedFence);
    slotFenceWatermarks.set(slotId, next);
    const current = slots.get(slotId);
    if (current && next > current.fenceToken) {
      current.fenceToken = next;
    }
  }

  for (const init of config.initialSlots ?? []) {
    if (!SLOT_ID_RE.test(init.slotId)) {
      throw new RangeError(`Invalid initial slotId '${init.slotId}'`);
    }
    const fidelity: SlotFidelity = init.fidelity ?? config.defaultFidelity;
    slots.set(init.slotId, {
      slotId: init.slotId,
      state: init.state ?? "frozen",
      installedBundleIds: [...(init.installedBundleIds ?? [])],
      activeLeaseId: null,
      fenceToken: 0,
      fidelity,
      pointWidth: init.pointWidth ?? DEFAULT_SCREEN_POINT_WIDTH,
      pointHeight: init.pointHeight ?? DEFAULT_SCREEN_POINT_HEIGHT,
      scale: resolveFidelityScale(fidelity),
      startedAtMs,
      lastTransitionAtMs: startedAtMs,
      lastThawDurationMs: null,
      rotationCount: 0,
    });
  }

  /** Serialize lifecycle transitions targeting the same `slotId` to prevent races. */
  async function withSlotLock<T>(slotId: string, fn: () => Promise<T>): Promise<T> {
    const prev = slotLocks.get(slotId) ?? Promise.resolve();
    let releaseLock!: () => void;
    const next = new Promise<void>((resolveLock) => {
      releaseLock = resolveLock;
    });
    const chained = prev.then(() => next);
    slotLocks.set(slotId, chained);
    await prev;
    try {
      return await fn();
    } finally {
      releaseLock();
      if (slotLocks.get(slotId) === chained) {
        slotLocks.delete(slotId);
      }
    }
  }

  function getOrCreateSlot(slotId: string): ManagedSlot {
    let slot = slots.get(slotId);
    if (!slot) {
      const now = Date.now();
      const fidelity = config.defaultFidelity;
      slot = {
        slotId,
        state: "sleeping",
        installedBundleIds: [],
        activeLeaseId: null,
        fenceToken: 0,
        fidelity,
        pointWidth: DEFAULT_SCREEN_POINT_WIDTH,
        pointHeight: DEFAULT_SCREEN_POINT_HEIGHT,
        scale: resolveFidelityScale(fidelity),
        startedAtMs: now,
        lastTransitionAtMs: now,
        lastThawDurationMs: null,
        rotationCount: 0,
      };
      slots.set(slotId, slot);
    }
    return slot;
  }

  function resolvePhoneName(slotId: string): string {
    if (config.singleDeviceName && config.maxActiveSlots === 1) {
      return config.singleDeviceName;
    }
    return slotId;
  }

  function resolveX86SimRootDir(): string {
    if (config.envX86SimRoot?.trim()) {
      return config.envX86SimRoot.trim();
    }
    const dataHome =
      config.xdgDataHome?.trim() || join(config.homeDir, ".local", "share");
    return join(dataHome, "x86sim");
  }

  async function ensureBurstDeviceProvisioned(
    phoneName: string,
    slot?: ManagedSlot,
  ): Promise<{ created: boolean; commands: string[][]; durationMs: number }> {
    if (!config.autoCreateDevice) {
      return { created: false, commands: [], durationMs: 0 };
    }
    const deviceDir = join(
      resolveX86SimRootDir(),
      "var",
      `device-a64-${phoneName}`,
    );
    if (await isDirectory(deviceDir)) {
      return { created: false, commands: [], durationMs: 0 };
    }

    const commands: string[][] = [];
    let totalDurationMs = 0;
    const createRes = await runX86SimCommand(
      ["device", "create", "--model", config.deviceModel, phoneName],
      30_000,
    );
    commands.push(createRes.command);
    totalDurationMs += createRes.durationMs;

    if (config.burstTuning) {
      if (slot) {
        slot.fidelity = "fast";
        slot.scale = resolveFidelityScale("fast");
      }
      for (const args of buildBurstTuningCommands(phoneName)) {
        try {
          const tuneRes = await runX86SimCommand(args, 15_000);
          commands.push(tuneRes.command);
          totalDurationMs += tuneRes.durationMs;
        } catch {
          // Best-effort tuning: older x86sim builds may omit individual feature flags.
        }
      }
    }

    return {
      created: true,
      commands,
      durationMs: round2(totalDurationMs),
    };
  }

  function scratchDir(): string {
    if (config.x86simScratch?.trim()) {
      return config.x86simScratch.trim();
    }
    if (hasExplicitXdgCache && config.xdgCacheHome?.trim()) {
      return join(config.xdgCacheHome.trim(), "x86sim");
    }
    if (process.env.X86SIM_SCRATCH?.trim()) {
      return process.env.X86SIM_SCRATCH.trim();
    }
    const cacheHome =
      config.xdgCacheHome?.trim() || join(config.homeDir, ".cache");
    return join(cacheHome, "x86sim");
  }

  function serializeSlot(slot: ManagedSlot, nowMs: number) {
    return {
      slotId: slot.slotId,
      state: slot.state,
      installedBundleIds: [...slot.installedBundleIds],
      fidelity: slot.fidelity,
      pointWidth: slot.pointWidth,
      pointHeight: slot.pointHeight,
      scale: resolveFidelityScale(slot.fidelity),
      uptimeSec: Math.max(0, Math.floor((nowMs - slot.startedAtMs) / 1000)),
      lastThawDurationMs: slot.lastThawDurationMs,
      rotationCount: slot.rotationCount,
    };
  }

  async function runX86SimCommand(
    args: string[],
    timeoutMs = 30_000,
    options?: { stdinText?: string; redactSecret?: boolean },
  ): Promise<X86SimCommandResult> {
    const binary = await resolveRawX86SimBinary({
      homeDir: config.homeDir,
      xdgDataHome: config.xdgDataHome,
      envX86SimRoot: config.envX86SimRoot,
      envBin: config.envX86SimBin,
    });
    let detectedVersion: X86SimVersion | null = null;
    if (detectedX86SimVersions.has(binary.path)) {
      detectedVersion = detectedX86SimVersions.get(binary.path) ?? null;
    } else {
      detectedVersion = config.dryRun
        ? binary.context?.version
          ? parseX86SimVersion(binary.context.version)
          : null
        : await detectX86SimVersion(binary);
      detectedX86SimVersions.set(binary.path, detectedVersion);
    }
    const { fullEnv, injected } = await buildX86SimSpawnEnv(binary, {
      homeDir: config.homeDir,
      xdgCacheHome: hasExplicitXdgCache ? config.xdgCacheHome : undefined,
      x86simScratch: scratchDir(),
      disableSharedJitCacheAutosave: config.disableSharedJitCacheAutosave,
      detectedVersion,
      maxActiveSlots: config.maxActiveSlots,
    });
    const t0 = performance.now();
    const command = [binary.path, ...args];

    if (config.dryRun) {
      const durationMs = round2(performance.now() - t0);
      return {
        binary,
        command,
        env: injected,
        stdout: `[dry-run] ${command.join(" ")}`,
        stderr: "",
        durationMs,
      };
    }

    const out = await execFileAsync(binary.path, args, fullEnv, timeoutMs, options);
    const durationMs = round2(performance.now() - t0);
    return {
      binary,
      command,
      env: injected,
      stdout: out.stdout,
      stderr: out.stderr,
      durationMs,
    };
  }

  async function performRotateLocked(
    slot: ManagedSlot,
    parkState: "frozen" | "sleeping",
  ): Promise<{
    commands: string[][];
    prunedMarks: PruneMarksResult;
    env: Record<string, string>;
    binary: X86SimBinaryResolution;
    durationMs: number;
  }> {
    slot.state = "rotating";
    slot.activeLeaseId = null;
    if (activeCoordinatorUrl) {
      void sendHeartbeatOnce(activeCoordinatorUrl).catch(() => {});
    }
    try {
      const phone = resolvePhoneName(slot.slotId);
      const stopRes = await runX86SimCommand(["stop", phone]);
      const prunedMarks = await pruneStaleJetsamMarks({
        slotId: phone,
        scratchDir: scratchDir(),
        procDir: config.procDir,
        minAgeMs: 0,
        dryRun: config.dryRun,
      });
      const commands: string[][] = [stopRes.command];
      let totalDurationMs = stopRes.durationMs;

      if (parkState === "frozen") {
        const startRes = await runX86SimCommand(
          ["start", phone, "--wait", String(config.bootWaitSecs)],
          (config.bootWaitSecs + 45) * 1000,
        );
        const waitRes = await runX86SimCommand(
          ["--phone", phone, "wait", "home", String(config.homeWaitSecs)],
          (config.homeWaitSecs + 30) * 1000,
        );
        const pauseRes = await runX86SimCommand(["pause", phone]);
        commands.push(startRes.command, waitRes.command, pauseRes.command);
        totalDurationMs = round2(
          totalDurationMs +
            startRes.durationMs +
            waitRes.durationMs +
            pauseRes.durationMs,
        );
      }

      const completedAtMs = Date.now();
      slot.state = parkState;
      slot.startedAtMs = completedAtMs;
      slot.lastTransitionAtMs = completedAtMs;
      slot.rotationCount += 1;

      return {
        commands,
        prunedMarks,
        env: stopRes.env,
        binary: stopRes.binary,
        durationMs: totalDurationMs,
      };
    } catch (err) {
      try {
        await runX86SimCommand(["stop", resolvePhoneName(slot.slotId)], 15_000);
      } catch {
        // Ignore secondary cleanup error.
      }
      slot.state = "sleeping";
      slot.lastTransitionAtMs = Date.now();
      throw err;
    }
  }

  async function discoverExistingSlots(): Promise<ManagedSlot[]> {
    if (config.dryRun) {
      return Array.from(slots.values());
    }
    try {
      const res = await runX86SimCommand(["device", "list", "--json"], 15_000);
      const parsed = JSON.parse(res.stdout) as {
        phones?: Array<{
          name?: string;
          state?: string;
          uptime_ms?: number | null;
        }>;
      };
      const nowMs = Date.now();
      for (const phone of parsed.phones ?? []) {
        const name = phone.name?.trim();
        if (!name || !SLOT_ID_RE.test(name)) continue;
        if (slots.has(name)) continue;
        const uptimeMs =
          typeof phone.uptime_ms === "number" && Number.isFinite(phone.uptime_ms)
            ? Math.max(0, phone.uptime_ms)
            : 0;
        const fidelity = config.defaultFidelity;
        slots.set(name, {
          slotId: name,
          state: mapX86SimDeviceState(phone.state ?? "off"),
          installedBundleIds: [],
          activeLeaseId: null,
          fenceToken: 0,
          fidelity,
          pointWidth: DEFAULT_SCREEN_POINT_WIDTH,
          pointHeight: DEFAULT_SCREEN_POINT_HEIGHT,
          scale: resolveFidelityScale(fidelity),
          startedAtMs: nowMs - uptimeMs,
          lastTransitionAtMs: nowMs,
          lastThawDurationMs: null,
          rotationCount: 0,
        });
      }
    } catch {
      // Non-fatal: startup discovery degrades gracefully if x86sim is unavailable.
    }
    return Array.from(slots.values());
  }

  async function rotateIdleSlotsIfNeeded(
    maxRotations: number = config.maxRotationsPerSweep,
  ): Promise<string[]> {
    const nowMs = Date.now();
    const darling = await inspectDarlingProcesses({
      procDir: config.procDir,
      maxMemMb: config.maxDarlingMemMb,
      maxRssMb: config.maxDarlingRssMb,
      maxSwapPssMb: config.maxDarlingSwapPssMb,
    });
    const bloatedSet = new Set(darling.bloatedSlots);
    const candidates: string[] = [];

    for (const slot of slots.values()) {
      if (slot.state !== "frozen") continue;
      const uptimeSec = Math.max(0, Math.floor((nowMs - slot.startedAtMs) / 1000));
      if (uptimeSec >= config.maxSlotUptimeSec || bloatedSet.has(slot.slotId)) {
        candidates.push(slot.slotId);
      }
    }

    const limit = Math.max(1, maxRotations);
    const rotated: string[] = [];
    for (const slotId of candidates.slice(0, limit)) {
      await withSlotLock(slotId, async () => {
        const current = slots.get(slotId);
        if (!current || current.state !== "frozen") return;
        try {
          await performRotateLocked(current, "frozen");
          rotated.push(slotId);
        } catch (err) {
          console.error(
            `[node-agent:${config.nodeId}] idle rotation failed for ${slotId}:`,
            err instanceof Error ? err.message : String(err),
          );
        }
      });
    }
    return rotated;
  }

  const requestHandler = createNodeAgentRequestHandler({
    config,
    startedAtMs,
    slots,
    transitioningSlots,
    getMinSlotFence,
    advanceSlotFence,
    withSlotLock,
    getOrCreateSlot,
    resolvePhoneName,
    scratchDir,
    serializeSlot,
    runX86SimCommand,
    ensureBurstDeviceProvisioned,
    performRotateLocked,
  });

  const server = createServer(requestHandler);

  // Reject WebSocket upgrade requests immediately so stray upgrade sockets never hang.
  server.on("upgrade", (_req: IncomingMessage, socket: Duplex) => {
    try {
      socket.write(
        "HTTP/1.1 426 Upgrade Required\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nWebSocket upgrades are not supported by node-agent",
      );
    } catch {
      // Ignore write failures on broken sockets
    }
    socket.destroy();
  });

  function getAddressUrl(): string {
    if (config.endpointUrl) return config.endpointUrl;
    const addr = server.address();
    if (addr && typeof addr === "object") {
      const host =
        addr.address === "::" || addr.address === "0.0.0.0"
          ? "127.0.0.1"
          : addr.address;
      return `http://${host}:${addr.port}`;
    }
    return `http://${config.host}:${config.port}`;
  }

  async function buildHeartbeatPayload(): Promise<Record<string, unknown>> {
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

    const bloatedSet = new Set(darling.bloatedSlots);
    const rotationRecommendedSlots: string[] = [];

    const slotReports = Array.from(slots.values()).map((s) => {
      const slotDarling = darling.bySlot[s.slotId];
      const uptimeSec = Math.max(0, Math.floor((nowMs - s.startedAtMs) / 1000));
      const rotationRecommended =
        uptimeSec >= config.maxSlotUptimeSec || bloatedSet.has(s.slotId);
      if (rotationRecommended) {
        rotationRecommendedSlots.push(s.slotId);
      }
      return {
        slotId: s.slotId,
        state: s.state,
        installedBundleIds: [...s.installedBundleIds],
        uptimeSec,
        darlingRssMb: slotDarling?.rssMb,
        darlingPssMb: slotDarling?.pssMb,
        darlingSwapPssMb: slotDarling?.swapPssMb,
        rotationRecommended,
      };
    });

    rotationRecommendedSlots.sort();

    return {
      nodeId: config.nodeId,
      tier: "bare-metal",
      endpointUrl: getAddressUrl(),
      region: config.region,
      priority: 1,
      hourlyCostUsd: config.hourlyCostUsd,
      maxActiveSlots: config.maxActiveSlots,
      maxWarmSlots: config.maxWarmSlots,
      minFreeRamPct: config.minFreeRamPct,
      freeRamPct: memory.freeRamPct,
      totalRamMb: memory.totalMb,
      availableRamMb: memory.availableMb,
      maxConcurrentColdBoots: config.maxConcurrentColdBoots,
      rawBinaryBypassed: x86simBinary.appImageBypassed,
      rotationRecommendedSlots,
      slots: slotReports,
    };
  }

  async function sendHeartbeatOnce(
    coordinatorUrlOverride?: string,
  ): Promise<{ ok: boolean; status: number; body?: unknown }> {
    const baseUrl = (coordinatorUrlOverride ?? config.coordinatorUrl ?? "")
      .trim()
      .replace(/\/+$/, "");
    if (!baseUrl) {
      throw new Error("No coordinatorUrl configured for heartbeat");
    }
    const payload = await buildHeartbeatPayload();
    const fetchFn = config.fetchImpl ?? fetch;
    const signal =
      typeof AbortSignal !== "undefined" &&
      typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(config.heartbeatTimeoutMs)
        : undefined;
    const response = await fetchFn(`${baseUrl}/nodes/heartbeat`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${config.authToken}`,
      },
      body: JSON.stringify(payload),
      redirect: "manual",
      ...(signal ? { signal } : {}),
    });
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      body = undefined;
    }
    return { ok: response.ok, status: response.status, body };
  }

  let heartbeatTimer: ReturnType<typeof setTimeout> | null = null;
  let rotationTimer: ReturnType<typeof setTimeout> | null = null;
  let heartbeatRunning = false;
  let rotationSweepRunning = false;
  let activeRotationSweep: Promise<void> | null = null;

  function scheduleUnrefTimer(
    fn: () => void,
    delayMs: number,
  ): ReturnType<typeof setTimeout> {
    const timer = setTimeout(fn, delayMs);
    const maybeUnref = (timer as unknown as { unref?: () => void }).unref;
    if (typeof maybeUnref === "function") {
      maybeUnref.call(timer);
    }
    return timer;
  }

  function startHeartbeatLoop(coordinatorUrlOverride?: string): void {
    const target = coordinatorUrlOverride ?? config.coordinatorUrl;
    if (!target || heartbeatRunning) return;
    heartbeatRunning = true;
    activeCoordinatorUrl = target;

    const heartbeatTick = async () => {
      if (!heartbeatRunning) return;
      try {
        await sendHeartbeatOnce(target);
      } catch (err) {
        console.error(
          `[node-agent:${config.nodeId}] heartbeat error:`,
          err instanceof Error ? err.message : String(err),
        );
      } finally {
        if (heartbeatRunning) {
          heartbeatTimer = scheduleUnrefTimer(
            heartbeatTick,
            config.heartbeatIntervalMs,
          );
        }
      }
    };

    const rotationTick = async () => {
      if (!heartbeatRunning || !config.autoRotateIdleSlots) return;
      if (!rotationSweepRunning) {
        rotationSweepRunning = true;
        let sweepPromise: Promise<void> | null = null;
        sweepPromise = (async () => {
          try {
            await rotateIdleSlotsIfNeeded(config.maxRotationsPerSweep);
          } catch (err) {
            console.error(
              `[node-agent:${config.nodeId}] idle rotation sweep error:`,
              err instanceof Error ? err.message : String(err),
            );
          } finally {
            rotationSweepRunning = false;
            if (activeRotationSweep === sweepPromise) {
              activeRotationSweep = null;
            }
          }
        })();
        activeRotationSweep = sweepPromise;
        await sweepPromise;
      }
      if (heartbeatRunning) {
        rotationTimer = scheduleUnrefTimer(
          rotationTick,
          config.idleRotationIntervalMs,
        );
      }
    };

    void heartbeatTick();
    if (config.autoRotateIdleSlots) {
      rotationTimer = scheduleUnrefTimer(
        rotationTick,
        config.idleRotationIntervalMs,
      );
    }
  }

  function stopHeartbeatLoop(): void {
    heartbeatRunning = false;
    activeCoordinatorUrl = config.coordinatorUrl ?? null;
    if (heartbeatTimer) {
      clearTimeout(heartbeatTimer);
      heartbeatTimer = null;
    }
    if (rotationTimer) {
      clearTimeout(rotationTimer);
      rotationTimer = null;
    }
  }

  async function close(): Promise<void> {
    stopHeartbeatLoop();
    closeSimfbRingCache();
    await new Promise<void>((resolveClose, rejectClose) => {
      if (!server.listening) {
        resolveClose();
        return;
      }
      server.close((err) => {
        if (err) rejectClose(err);
        else resolveClose();
      });
      server.closeIdleConnections?.();
    });
    if (activeRotationSweep) {
      await activeRotationSweep.catch(() => {});
    }
  }

  return {
    server,
    config,
    getAddressUrl,
    discoverExistingSlots,
    rotateIdleSlotsIfNeeded,
    buildHeartbeatPayload,
    sendHeartbeatOnce,
    startHeartbeatLoop,
    stopHeartbeatLoop,
    close,
  };
}

async function main(): Promise<void> {
  const authToken = process.env.FLEET_AGENT_TOKEN?.trim();
  if (!authToken) {
    console.error(
      "[node-agent] FLEET_AGENT_TOKEN environment variable is required.",
    );
    process.exit(1);
  }

  const port = parseEnvInt(process.env.FLEET_AGENT_PORT, 8788, 1);
  const host = process.env.FLEET_AGENT_HOST?.trim() || "127.0.0.1";
  const dryRun =
    process.env.FLEET_DRY_RUN === "1" || process.env.FLEET_DRY_RUN === "true";
  const burstTuning =
    process.env.X86SIM_BURST_TUNING === "1" ||
    process.env.X86SIM_BURST_TUNING === "true";
  const envFidelity = process.env.X86SIM_FIDELITY?.trim().toLowerCase();
  const defaultFidelity: SlotFidelity | undefined =
    envFidelity === "fast" || envFidelity === "high" ? envFidelity : undefined;

  const handle = createNodeAgentServer({
    nodeId: process.env.FLEET_NODE_ID?.trim() || `bm-${hostname()}`,
    host,
    port,
    authToken,
    endpointUrl: process.env.FLEET_NODE_ENDPOINT_URL?.trim() || undefined,
    region: process.env.FLEET_REGION?.trim() || "eu-central",
    maxActiveSlots: parseEnvInt(process.env.FLEET_MAX_ACTIVE_SLOTS, 50, 1),
    maxWarmSlots: parseEnvInt(process.env.FLEET_MAX_WARM_SLOTS, 50, 0),
    minFreeRamPct: parseEnvFloat(process.env.FLEET_MIN_FREE_RAM_PCT, 15, 0),
    hourlyCostUsd: parseEnvFloat(process.env.FLEET_HOURLY_COST_USD, 0.002, 0),
    maxDarlingMemMb: parseEnvInt(process.env.FLEET_DARLING_MAX_MEM_MB, 256, 0),
    maxSlotUptimeSec: parseEnvInt(
      process.env.FLEET_MAX_SLOT_UPTIME_SEC,
      20 * 3600,
      60,
    ),
    coordinatorUrl: process.env.FLEET_COORDINATOR_URL?.trim() || undefined,
    heartbeatIntervalMs: parseEnvInt(
      process.env.FLEET_HEARTBEAT_INTERVAL_MS,
      15_000,
      1_000,
    ),
    heartbeatTimeoutMs: parseEnvInt(
      process.env.FLEET_HEARTBEAT_TIMEOUT_MS,
      10_000,
      1_000,
    ),
    bootWaitSecs: parseEnvInt(process.env.X86SIM_BOOT_WAIT_SECS, 45, 5),
    homeWaitSecs: parseEnvInt(process.env.X86SIM_HOME_WAIT_SECS, 180, 15),
    singleDeviceName: process.env.X86SIM_SINGLE_DEVICE_NAME?.trim() || undefined,
    autoCreateDevice:
      process.env.X86SIM_AUTO_CREATE_DEVICE === "1" ||
      process.env.X86SIM_AUTO_CREATE_DEVICE === "true",
    deviceModel: process.env.X86SIM_DEVICE_MODEL?.trim() || "iPhone 17 Pro",
    burstTuning,
    ...(defaultFidelity ? { defaultFidelity } : {}),
    bootRetryOnce:
      process.env.X86SIM_BOOT_RETRY_ONCE === "1" ||
      process.env.X86SIM_BOOT_RETRY_ONCE === "true",
    disableSharedJitCacheAutosave: (() => {
      const raw =
        process.env.FLEET_DISABLE_SHARED_JITCACHE_AUTOSAVE?.trim().toLowerCase();
      if (!raw || raw === "auto") return undefined;
      if (raw === "1" || raw === "true") return true;
      if (raw === "0" || raw === "false") return false;
      return undefined;
    })(),
    dryRun,
  });

  const discovered = await handle.discoverExistingSlots();

  await new Promise<void>((resolveListen, rejectListen) => {
    handle.server.once("error", rejectListen);
    handle.server.listen(port, host, () => resolveListen());
  });

  console.log(
    `[node-agent] listening on ${handle.getAddressUrl()} (nodeId=${handle.config.nodeId}, dryRun=${dryRun}, discoveredSlots=${discovered.length})`,
  );

  if (handle.config.coordinatorUrl) {
    handle.startHeartbeatLoop();
    console.log(
      `[node-agent] heartbeat loop -> ${handle.config.coordinatorUrl} every ${handle.config.heartbeatIntervalMs}ms`,
    );
  }

  const shutdown = async () => {
    await handle.close();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));

if (isDirectExecution) {
  void main();
}

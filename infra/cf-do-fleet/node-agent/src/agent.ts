#!/usr/bin/env node
// MIT License — Copyright (c) 2026 minpeter
//
// Zero-dependency Bare-Metal Linux `x86sim` Node Agent (Node 22+ built-ins only).
// Invokes `x86sim` strictly out-of-process via `child_process.execFile` (never links GPL code).
//
// Production-hardened & aligned with `x86sim v0.18.0`–`v0.19.1` CLI + Track 1A / Track 2 findings:
// - Semver-ordered raw launcher resolution (`<dataHome>/x86sim/app/<ver>/tools/launcher/target/release/x86sim`)
// - Raw launcher env injection (`X86SIM_ROOT`, `X86SIM_APP`, `X86SIM_VERSION`, `X86SIM_SCRATCH`, `<appVer>/bin` in `PATH`; kept as `<0.19.0` fallback alongside `#812`)
// - Real `x86sim` lifecycle commands: `resume <id>`, `pause <id>`, `stop <id>`,
//   `start <id> --wait 45` + `--phone <id> wait home 120`, `device list --json`, `limits --json`
// - Version-aware `#843` shared JIT/AOT autosave guard (`<0.19.1` guarded on multi-slot; `>=0.19.1` live autosave allowed via `#844` + `dynarmic#19`/`#851`)
// - Startup slot discovery & native background idle-slot rotation (<24h `x86sim#763` + darling bloat)
// - Safe `try/catch` rotation failure recovery (best-effort `stop` -> `sleeping`, never wedged)
// - Per-slot `darlingserver` PSS+SwapPss attribution via `/proc/<pid>/cmdline` & `smaps_rollup`
// - Symlink-safe (`lstat`) stale `x86sim-jetsam` / `x86sim-suspended` mark pruner under `withSlotLock`
// - Strict RFC 6455 WebSocket server (`/ws/slot/:id`): masked-only client frames, fragment
//   reassembly, bounded frame/buffer caps (close `1009`), control-frame `<= 125B` guard (`1002`),
//   and automatic socket teardown when a slot is parked/rotated/re-leased
// - Slot-scoped data-plane status route (`GET /slot/:id/status`) matching coordinator proxy allowlist
//
// Endpoints (all require `Authorization: Bearer <FLEET_AGENT_TOKEN>`):
//   GET  /health
//   GET  /slots
//   GET  /x86sim/limits
//   GET  /slot/:id/status       (data-plane, slot-scoped — proxied via `/proxy/:leaseId/slot/:id/status`)
//   GET  /slot/:id/ax           (data-plane, slot-scoped — compact AX snapshot)
//   GET  /slot/:id/screenshot   (data-plane, slot-scoped — PNG frame)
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
//   WS   /ws/slot/:id           (data-plane, slot-scoped — proxied via `/proxy/:leaseId/ws/slot/:id`)

import { execFile } from "node:child_process";
import { createHash, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  createWriteStream,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statSync,
  writeSync,
} from "node:fs";
import {
  access,
  lstat,
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  unlink,
  writeFile,
} from "node:fs/promises";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { Duplex } from "node:stream";
import { homedir, hostname, tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

export interface MemoryTelemetry {
  totalBytes: number;
  availableBytes: number;
  totalMb: number;
  availableMb: number;
  freeRamPct: number;
  swapTotalMb: number;
  swapFreeMb: number;
  source: string;
}

export interface DarlingProcessInfo {
  pid: number;
  comm: string;
  slotId: string | null;
  rssMb: number;
  pssMb: number;
  swapPssMb: number;
  totalMemMb: number;
  vmSwapMb: number;
}

export interface DarlingHealthReport {
  processCount: number;
  totalRssMb: number;
  totalPssMb: number;
  totalSwapPssMb: number;
  maxProcessRssMb: number;
  maxProcessSwapPssMb: number;
  maxProcessTotalMemMb: number;
  needsRotation: boolean;
  bloatedSlots: string[];
  reasons: string[];
  processes: DarlingProcessInfo[];
  bySlot: Record<
    string,
    { pid: number; rssMb: number; pssMb: number; swapPssMb: number; totalMemMb: number }
  >;
}

export interface RawLauncherContext {
  x86simRoot: string;
  appVersionDir: string;
  appBinDir: string;
  version: string;
}

export interface X86SimBinaryResolution {
  path: string;
  appImageBypassed: boolean;
  estimatedOverheadSavedMs: number;
  source: "raw-extracted-app" | "env-override" | "path-fallback";
  context: RawLauncherContext | null;
}

export interface PruneMarksResult {
  slotId: string;
  dryRun: boolean;
  scannedFiles: number;
  prunedFiles: number;
  skippedSymlinks: number;
  reclaimedBytes: number;
  directories: string[];
  skippedReason?: string;
}

export interface ManagedSlot {
  slotId: string;
  state: "sleeping" | "frozen" | "active" | "rotating";
  installedBundleIds: string[];
  /** Currently bound lease ID (used with `fenceToken` to ignore stale delayed parks). */
  activeLeaseId: string | null;
  /** Monotonic per-slot fence token set by coordinator on boot/thaw. */
  fenceToken: number;
  startedAtMs: number;
  lastTransitionAtMs: number;
  lastThawDurationMs: number | null;
  rotationCount: number;
}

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
  /** Per-slot `darlingserver` (PSS + SwapPss) bloat rotation limit in MiB (aligned with Track 1A: 256 MiB). */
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
  /** Retry `x86sim restart` + `wait home` once if pass-1 cold boot stalls on a fresh data dir. */
  bootRetryOnce: boolean;
  /**
   * Controls whether shared host JIT/AOT cache autosave (`X86SIM_A64_JITCACHE_AUTOSAVE=0`,
   * `X86SIM_A64_AOT_LIVE=0`) is disabled when spawning `x86sim`:
   * - `undefined` (default / auto): single-slot nodes (`maxActiveSlots <= 1`) allow live JIT/AOT
   *   training; multi-slot nodes (`maxActiveSlots > 1`) inspect `x86sim --version` and keep the
   *   guard active on `< 0.19.1` (or unparseable versions, preventing `#843` `.tmp.<pid>`
   *   cross-PID-namespace collisions) while re-enabling live autosave on `>= 0.19.1`
   *   (fixed upstream by `#844` + `x86sim/dynarmic#19` / `#851`).
   * - `true`: always disable shared autosave unless explicitly overridden in `process.env`.
   * - `false`: always allow live autosave.
   */
  disableSharedJitCacheAutosave?: boolean;
  /** Optional custom directories to search for `SIMFB` SHM ring files (defaults to `/dev/shm`, `$XDG_RUNTIME_DIR`, `/run/user/$uid`). */
  simfbDirs?: string[];
  initialSlots?: Array<{
    slotId: string;
    state?: ManagedSlot["state"];
    installedBundleIds?: string[];
  }>;
  fetchImpl?: typeof fetch;
}

export const TUNED_X86SIM_ENV: Readonly<Record<string, string>> = Object.freeze({
  SIMFB_MAX_INFLIGHT: "1",
  DARLING_RPC_SPIN: "256",
  SIMFB_SURFACE_LOCK: "0",
  SIMFB_COPY_THREADS: "4",
  X86SIM_IO_BOOT_MAX: "400M",
  X86SIM_IO_TEST_MAX: "400M",
});

const SLOT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const WS_PROTOCOL_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const MAX_JSON_BODY_BYTES = 1_048_576;
const MAX_WS_FRAME_BYTES = 262_144; // 256 KiB max frame / reassembled message
const MAX_WS_PENDING_BYTES = 524_288; // 512 KiB max buffered socket bytes
const WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function safeDecodeUriComponent(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

function parseOptionalNonNegInt(raw: unknown): number | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0) return null;
  return Math.floor(raw);
}

export function parseEnvInt(
  raw: string | undefined,
  fallback: number,
  min = 0,
): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback;
}

export function parseEnvFloat(
  raw: string | undefined,
  fallback: number,
  min = 0,
): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number.parseFloat(raw.trim());
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback;
}

export interface X86SimVersion {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

/** First `x86sim` release containing `#844` + `x86sim/dynarmic#19` / `#851` (closes `#843`). */
export const PIDNS_JITCACHE_FIX_MIN_VERSION: Readonly<X86SimVersion> = Object.freeze({
  major: 0,
  minor: 19,
  patch: 1,
  prerelease: null,
});

/**
 * Parse an `x86sim --version` banner or version token (e.g. `x86Sim 0.19.1 (Darling ...)` or `v0.20.0`).
 * Returns `null` when the string does not start with a valid `MAJOR.MINOR.PATCH` version.
 */
export function parseX86SimVersion(raw: string): X86SimVersion | null {
  const firstLine = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return null;

  const strippedPrefix = firstLine.replace(/^x86sim\s+/i, "");
  const token = strippedPrefix.split(/\s+/)[0]?.replace(/^v/i, "").replace(/[,;)]+$/, "");
  if (!token) return null;

  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    token,
  );
  if (!match) return null;

  const major = Number.parseInt(match[1], 10);
  const minor = Number.parseInt(match[2], 10);
  const patch = Number.parseInt(match[3], 10);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }

  return {
    major,
    minor,
    patch,
    prerelease: match[4] ?? null,
  };
}

/**
 * Returns `true` iff `version` includes the cross-PID-namespace `O_EXCL` random-suffix JIT/AOT
 * cache temp-file fix (`x86sim >= 0.19.1`, upstream `#844` + `dynarmic#19` / `#851`).
 * Prereleases such as `0.19.1-rc1` and unknown/`null` versions fail safe (`false`).
 * Local checkout suffixes like `0.19.1-dirty` are treated as `0.19.1`.
 */
export function hasPidnsJitCacheTmpFix(
  version: X86SimVersion | null | undefined,
): boolean {
  if (!version) return false;
  const min = PIDNS_JITCACHE_FIX_MIN_VERSION;
  if (version.major !== min.major) return version.major > min.major;
  if (version.minor !== min.minor) return version.minor > min.minor;
  if (version.patch !== min.patch) return version.patch > min.patch;
  return version.prerelease === null || version.prerelease.toLowerCase() === "dirty";
}

/**
 * Resolve whether `X86SIM_A64_JITCACHE_AUTOSAVE=0` / `X86SIM_A64_AOT_LIVE=0` should be injected.
 * Explicit `true`/`false` overrides always win; otherwise single-slot nodes (`maxActiveSlots <= 1`)
 * allow live JIT training and multi-slot nodes guard only `< 0.19.1` (or unknown versions).
 */
export function shouldDisableSharedJitCacheAutosave(options: {
  explicit?: boolean;
  maxActiveSlots?: number;
  version?: X86SimVersion | null;
}): boolean {
  if (typeof options.explicit === "boolean") {
    return options.explicit;
  }
  if ((options.maxActiveSlots ?? 1) <= 1) {
    return false;
  }
  return !hasPidnsJitCacheTmpFix(options.version ?? null);
}

/**
 * Probe the installed `x86sim` binary version via `x86sim --version` (bounded timeout, fail-safe `null`).
 */
export async function detectX86SimVersion(
  binary: X86SimBinaryResolution,
  options?: { baseEnv?: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<X86SimVersion | null> {
  const env: NodeJS.ProcessEnv = { ...(options?.baseEnv ?? process.env) };
  if (binary.context) {
    if (!env.X86SIM_ROOT) env.X86SIM_ROOT = binary.context.x86simRoot;
    if (!env.X86SIM_APP) env.X86SIM_APP = binary.context.appVersionDir;
    if (!env.X86SIM_VERSION) env.X86SIM_VERSION = binary.context.version;
  }
  try {
    const out = await execFileAsync(
      binary.path,
      ["--version"],
      env,
      options?.timeoutMs ?? 3_000,
    );
    return parseX86SimVersion(out.stdout) ?? parseX86SimVersion(out.stderr);
  } catch {
    return null;
  }
}

/**
 * Compare version directory names numerically (e.g. `0.19.1` > `0.19.1-rc1` > `0.19.0` > `0.18.0`,
 * matching Track 1A `compare_version_names`), falling back to lexicographic order.
 */
export function compareVersionNames(a: string, b: string): number {
  const parseParts = (
    raw: string,
  ): { nums: number[]; prerelease: string | null } | null => {
    const stripped = raw.replace(/^v/i, "");
    const dashIdx = stripped.indexOf("-");
    const core = dashIdx === -1 ? stripped : stripped.slice(0, dashIdx);
    const prerelease = dashIdx === -1 ? null : stripped.slice(dashIdx + 1);
    const parts = core.split(".");
    if (parts.length === 0) return null;
    const nums: number[] = [];
    for (const p of parts) {
      if (!/^\d+$/.test(p)) return null;
      nums.push(Number.parseInt(p, 10));
    }
    return { nums, prerelease };
  };

  const pa = parseParts(a);
  const pb = parseParts(b);
  if (pa && pb) {
    const len = Math.max(pa.nums.length, pb.nums.length);
    for (let i = 0; i < len; i += 1) {
      const va = pa.nums[i] ?? 0;
      const vb = pb.nums[i] ?? 0;
      if (va !== vb) return va - vb;
    }
    if (pa.prerelease === null && pb.prerelease !== null) return 1;
    if (pa.prerelease !== null && pb.prerelease === null) return -1;
    if (pa.prerelease !== null && pb.prerelease !== null) {
      return pa.prerelease.localeCompare(pb.prerelease);
    }
    return 0;
  }
  return a.localeCompare(b);
}

/**
 * Extract `<x86simRoot>`, `<appVersionDir>`, and `<appVersionDir>/bin` from a raw launcher path
 * matching Track 1A's exact layout: `<x86simRoot>/app/<version>/tools/launcher/target/release/x86sim`.
 */
export function extractRawLauncherContext(
  binPath: string,
): RawLauncherContext | null {
  if (basename(binPath) !== "x86sim") return null;
  const releaseDir = dirname(binPath);
  if (basename(releaseDir) !== "release") return null;
  const targetDir = dirname(releaseDir);
  if (basename(targetDir) !== "target") return null;
  const launcherDir = dirname(targetDir);
  if (basename(launcherDir) !== "launcher") return null;
  const toolsDir = dirname(launcherDir);
  if (basename(toolsDir) !== "tools") return null;
  const appVersionDir = dirname(toolsDir);
  const appDir = dirname(appVersionDir);
  if (basename(appDir) !== "app") return null;
  const x86simRoot = dirname(appDir);
  return {
    x86simRoot,
    appVersionDir,
    appBinDir: join(appVersionDir, "bin"),
    version: basename(appVersionDir),
  };
}

/**
 * Parse Linux `/proc/meminfo` text (matching `iosmux-core/src/sim_guard.rs` semantics).
 * Uses `MemAvailable` when present, falling back to `MemFree + Buffers + Cached`.
 */
export function parseProcMeminfo(raw: string): MemoryTelemetry | null {
  let memTotalKb: number | null = null;
  let memAvailableKb: number | null = null;
  let memFreeKb = 0;
  let buffersKb = 0;
  let cachedKb = 0;
  let swapTotalKb = 0;
  let swapFreeKb = 0;

  for (const line of raw.split("\n")) {
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim();
    const rest = line.slice(colon + 1).trim();
    const firstToken = rest.split(/\s+/)[0];
    if (!firstToken) continue;
    const val = Number.parseInt(firstToken, 10);
    if (!Number.isFinite(val) || val < 0) continue;

    switch (key) {
      case "MemTotal":
        memTotalKb = val;
        break;
      case "MemAvailable":
        memAvailableKb = val;
        break;
      case "MemFree":
        memFreeKb = val;
        break;
      case "Buffers":
        buffersKb = val;
        break;
      case "Cached":
        cachedKb = val;
        break;
      case "SwapTotal":
        swapTotalKb = val;
        break;
      case "SwapFree":
        swapFreeKb = val;
        break;
      default:
        break;
    }
  }

  if (memTotalKb === null || memTotalKb <= 0) return null;
  const availKb = Math.min(
    memTotalKb,
    memAvailableKb ?? memFreeKb + buffersKb + cachedKb,
  );
  const totalBytes = memTotalKb * 1024;
  const availableBytes = availKb * 1024;
  const freeRamPct = round2((availableBytes / totalBytes) * 100);

  return {
    totalBytes,
    availableBytes,
    totalMb: Math.floor(memTotalKb / 1024),
    availableMb: Math.floor(availKb / 1024),
    freeRamPct,
    swapTotalMb: Math.floor(swapTotalKb / 1024),
    swapFreeMb: Math.floor(swapFreeKb / 1024),
    source: "linux:/proc/meminfo",
  };
}

export async function readProcMeminfo(
  meminfoPath = "/proc/meminfo",
): Promise<MemoryTelemetry> {
  const raw = await readFile(meminfoPath, "utf8");
  const parsed = parseProcMeminfo(raw);
  if (!parsed) {
    throw new Error(`Failed to parse Linux meminfo from ${meminfoPath}`);
  }
  return parsed;
}

function parseKbField(raw: string, key: string): number {
  const re = new RegExp(`^${key}:\\s*(\\d+)`, "m");
  const match = re.exec(raw);
  if (!match) return 0;
  const parsed = Number.parseInt(match[1], 10);
  return Number.isFinite(parsed) ? parsed : 0;
}

/**
 * Extract the simulator slot/device name from a `darlingserver` `/proc/<pid>/cmdline`
 * (e.g. `.../a64prefix-bench-ocr/...` -> `bench-ocr`, matching Track 1A exact segment parsing).
 */
export function extractSlotIdFromDarlingCmdline(cmdlineRaw: string): string | null {
  const args = cmdlineRaw.split("\0").filter(Boolean);
  for (const arg of args) {
    const match = /(?:^|\/)a64prefix-([a-zA-Z0-9._-]+)(?:\/|$)/.exec(arg);
    if (match?.[1]) return match[1];
  }
  for (const arg of args) {
    const match = /(?:^|\/)device-a64-([a-zA-Z0-9._-]+)(?:\/|$)/.exec(arg);
    if (match?.[1]) return match[1];
  }
  return null;
}

interface CachedSmapsEntry {
  rssKb: number;
  vmSwapKb: number;
  pssKb: number;
  swapPssKb: number;
  cachedAtMs: number;
}

const DARLING_SMAPS_CACHE = new Map<number, CachedSmapsEntry>();
let DARLING_FALLBACK_PIDS = new Set<number>();
let DARLING_LAST_FULL_SCAN_MS = 0;

/** Reset cached `darlingserver` PID/smaps telemetry (primarily for deterministic tests/benchmarks). */
export function resetDarlingInspectCache(): void {
  DARLING_SMAPS_CACHE.clear();
  DARLING_FALLBACK_PIDS = new Set();
  DARLING_LAST_FULL_SCAN_MS = 0;
}

function isNumericEntry(entry: string): boolean {
  const len = entry.length;
  if (len === 0) return false;
  for (let i = 0; i < len; i += 1) {
    const c = entry.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return true;
}

function collectCgroupDarlingCandidatePids(): {
  foundAnyScope: boolean;
  pids: number[];
} {
  const pids: number[] = [];
  const seen = new Set<number>();
  let foundAnyScope = false;

  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  const roots: string[] = [];
  if (uid !== null) {
    roots.push(
      `/sys/fs/cgroup/user.slice/user-${uid}.slice/user@${uid}.service/x86sim.slice`,
    );
  }
  roots.push("/sys/fs/cgroup/x86sim-fleet");

  for (const root of roots) {
    let entries: string[];
    try {
      entries = readdirSync(root);
    } catch {
      continue;
    }
    for (let i = 0; i < entries.length; i += 1) {
      const name = entries[i];
      const procsPath = join(root, name, "cgroup.procs");
      let raw: string;
      try {
        raw = readFileSync(procsPath, "utf8");
      } catch {
        continue;
      }
      foundAnyScope = true;
      let start = 0;
      for (let j = 0; j <= raw.length; j += 1) {
        if (j === raw.length || raw.charCodeAt(j) === 10) {
          if (j > start) {
            const pid = Number.parseInt(raw.slice(start, j), 10);
            if (Number.isFinite(pid) && pid > 0 && !seen.has(pid)) {
              seen.add(pid);
              pids.push(pid);
            }
          }
          start = j + 1;
        }
      }
    }
  }

  return { foundAnyScope, pids };
}

function discoverDarlingPidsByProcCommScan(procDir: string): number[] {
  let entries: string[];
  try {
    entries = readdirSync(procDir);
  } catch {
    return [];
  }
  const found: number[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!isNumericEntry(entry)) continue;
    let comm: string;
    try {
      comm = readFileSync(join(procDir, entry, "comm"), "utf8");
    } catch {
      continue;
    }
    if (comm.includes("darlingserver")) {
      found.push(Number.parseInt(entry, 10));
    }
  }
  return found;
}

/**
 * Inspect `darlingserver` processes in `/proc` for per-slot & aggregate PSS/RSS/SwapPss bloat.
 *
 * Performance architecture (~500x–2,500x faster than naive full-`/proc` `Promise.all` scans):
 * 1. On live `/proc`, discovers candidate PIDs directly from cgroup v2 simulator scopes
 *    (`x86sim.slice/*.scope` + `/sys/fs/cgroup/x86sim-fleet/*`) in <0.5ms, supplemented by a
 *    periodic `comm`-first fallback sweep (default 30s) for un-scoped processes.
 * 2. Reads `/proc/<pid>/comm` BEFORE `/proc/<pid>/cmdline` so non-darling processes never open
 *    `cmdline`, `status`, or `smaps_rollup` and never saturate Node's 4-thread libuv pool.
 * 3. Reads O(1) `/proc/<pid>/status` (`VmRSS` + `VmSwap`, ~0.04ms) BEFORE `/proc/<pid>/smaps_rollup`
 *    (which acquires kernel `mmap_lock` and walks all `darlingserver` VMAs in 15–50ms!):
 *    - Since `Pss <= VmRSS` and `SwapPss <= VmSwap` mathematically, unbloated processes with
 *      `VmRSS + VmSwap <= maxMemMb` skip the expensive `smaps_rollup` page-table walk unless
 *      `exactPss: true` is requested.
 *    - Above the bloat threshold, exact `smaps_rollup` is read and cached per `(pid, rssKb, vmSwapKb)`
 *      for `smapsCacheTtlMs` (default 30s on live `/proc`, 0 on synthetic test `procDir`s).
 */
export async function inspectDarlingProcesses(options?: {
  procDir?: string;
  maxMemMb?: number;
  maxRssMb?: number;
  maxSwapPssMb?: number;
  /** Cache TTL for expensive kernel `smaps_rollup` walks (defaults to 30000ms on `/proc`, 0 on custom `procDir`). */
  smapsCacheTtlMs?: number;
  /** Interval between full `/proc` fallback sweeps when cgroup v2 scopes are present (default 30000ms). */
  fullScanIntervalMs?: number;
  /** Force reading `smaps_rollup` even when `VmRSS + VmSwap <= maxMemMb`. */
  exactPss?: boolean;
  /** Bypass cgroup/PID/smaps caches completely. */
  bypassCache?: boolean;
}): Promise<DarlingHealthReport> {
  const procDir = options?.procDir ?? "/proc";
  const isRealProc = procDir === "/proc";
  const maxMemMb = options?.maxMemMb ?? 256;
  const maxRssMb = options?.maxRssMb ?? 4096;
  const maxSwapPssMb = options?.maxSwapPssMb ?? 1024;
  const bypassCache = options?.bypassCache === true;
  const exactPss = options?.exactPss === true;
  const smapsCacheTtlMs =
    bypassCache || !isRealProc
      ? 0
      : (options?.smapsCacheTtlMs ?? 30_000);
  const fullScanIntervalMs = options?.fullScanIntervalMs ?? 30_000;
  const nowMs = Date.now();

  const emptyReport: DarlingHealthReport = {
    processCount: 0,
    totalRssMb: 0,
    totalPssMb: 0,
    totalSwapPssMb: 0,
    maxProcessRssMb: 0,
    maxProcessSwapPssMb: 0,
    maxProcessTotalMemMb: 0,
    needsRotation: false,
    bloatedSlots: [],
    reasons: [],
    processes: [],
    bySlot: {},
  };

  let candidatePids: number[] = [];
  let checkCmdlineFallbackOnNonMatch = false;

  if (isRealProc && !bypassCache) {
    const cg = collectCgroupDarlingCandidatePids();
    const pidSet = new Set<number>(cg.pids);

    // Refresh un-scoped fallback PIDs periodically via fast sync `comm`-first scan.
    if (
      !cg.foundAnyScope ||
      nowMs - DARLING_LAST_FULL_SCAN_MS >= fullScanIntervalMs
    ) {
      const scanned = discoverDarlingPidsByProcCommScan(procDir);
      DARLING_FALLBACK_PIDS = new Set(scanned);
      DARLING_LAST_FULL_SCAN_MS = nowMs;
    }
    for (const p of DARLING_FALLBACK_PIDS) {
      pidSet.add(p);
    }
    candidatePids = Array.from(pidSet);
  } else {
    let entries: string[];
    try {
      entries = readdirSync(procDir);
    } catch {
      return emptyReport;
    }
    for (let i = 0; i < entries.length; i += 1) {
      const e = entries[i];
      if (isNumericEntry(e)) {
        candidatePids.push(Number.parseInt(e, 10));
      }
    }
    // Small synthetic test procDirs may match `darlingserver` via cmdline even if comm differs.
    checkCmdlineFallbackOnNonMatch = !isRealProc && candidatePids.length <= 64;
  }

  const maxMemKb = maxMemMb > 0 ? maxMemMb * 1024 : 0;
  const processes: DarlingProcessInfo[] = [];
  const alivePids = new Set<number>();

  for (let i = 0; i < candidatePids.length; i += 1) {
    const pid = candidatePids[i];
    const pidDir = join(procDir, String(pid));

    let comm: string;
    try {
      comm = readFileSync(join(pidDir, "comm"), "utf8").trim();
    } catch {
      DARLING_FALLBACK_PIDS.delete(pid);
      DARLING_SMAPS_CACHE.delete(pid);
      continue;
    }

    let cmdline = "";
    const commMatched = comm.includes("darlingserver");
    if (!commMatched) {
      if (!checkCmdlineFallbackOnNonMatch) continue;
      try {
        cmdline = readFileSync(join(pidDir, "cmdline"), "utf8");
      } catch {
        continue;
      }
      if (!cmdline.includes("darlingserver")) continue;
    } else {
      try {
        cmdline = readFileSync(join(pidDir, "cmdline"), "utf8");
      } catch {
        // Ignore vanished or inaccessible cmdline
      }
    }

    alivePids.add(pid);

    let rssKb = 0;
    let vmSwapKb = 0;
    try {
      const statusRaw = readFileSync(join(pidDir, "status"), "utf8");
      rssKb = parseKbField(statusRaw, "VmRSS");
      vmSwapKb = parseKbField(statusRaw, "VmSwap");
    } catch {
      continue;
    }

    let pssKb = rssKb;
    let swapPssKb = vmSwapKb;

    // Upper-bound short-circuit: `Pss <= VmRSS` and `SwapPss <= VmSwap` always hold.
    // Only pay the 15-50ms kernel `smaps_rollup` `mmap_lock` walk when exact PSS is requested
    // OR when `VmRSS + VmSwap` actually exceeds the bloat threshold (or threshold disabled).
    const needsSmapsCheck =
      exactPss || maxMemKb === 0 || rssKb + vmSwapKb > maxMemKb;

    if (needsSmapsCheck) {
      const cached =
        smapsCacheTtlMs > 0 ? DARLING_SMAPS_CACHE.get(pid) : undefined;
      if (
        cached &&
        nowMs - cached.cachedAtMs < smapsCacheTtlMs &&
        Math.abs(cached.rssKb - rssKb) <= 1024 &&
        Math.abs(cached.vmSwapKb - vmSwapKb) <= 1024
      ) {
        pssKb = cached.pssKb;
        swapPssKb = cached.swapPssKb;
      } else {
        try {
          const smapsRaw = readFileSync(join(pidDir, "smaps_rollup"), "utf8");
          pssKb = parseKbField(smapsRaw, "Pss");
          swapPssKb = parseKbField(smapsRaw, "SwapPss");
          if (rssKb === 0) {
            rssKb = parseKbField(smapsRaw, "Rss");
          }
          if (smapsCacheTtlMs > 0) {
            DARLING_SMAPS_CACHE.set(pid, {
              rssKb,
              vmSwapKb,
              pssKb,
              swapPssKb,
              cachedAtMs: nowMs,
            });
          }
        } catch {
          pssKb = rssKb;
          swapPssKb = vmSwapKb;
        }
      }
    }

    const pssMb = round2(pssKb / 1024);
    const swapPssMb = round2(swapPssKb / 1024);
    const totalMemMb = round2((pssKb + swapPssKb) / 1024);

    processes.push({
      pid,
      comm,
      slotId: extractSlotIdFromDarlingCmdline(cmdline),
      rssMb: round2(rssKb / 1024),
      pssMb,
      swapPssMb,
      totalMemMb,
      vmSwapMb: round2(vmSwapKb / 1024),
    });
  }

  // Prune stale PID cache entries to keep memory bounded across long agent uptimes.
  if (isRealProc && DARLING_SMAPS_CACHE.size > alivePids.size + 16) {
    for (const pid of DARLING_SMAPS_CACHE.keys()) {
      if (!alivePids.has(pid)) DARLING_SMAPS_CACHE.delete(pid);
    }
  }

  const bySlot: DarlingHealthReport["bySlot"] = {};
  const bloatedSlotSet = new Set<string>();

  for (const proc of processes) {
    if (proc.slotId) {
      const prev = bySlot[proc.slotId];
      if (!prev || proc.totalMemMb > prev.totalMemMb) {
        bySlot[proc.slotId] = {
          pid: proc.pid,
          rssMb: proc.rssMb,
          pssMb: proc.pssMb,
          swapPssMb: proc.swapPssMb,
          totalMemMb: proc.totalMemMb,
        };
      }
      if (maxMemMb > 0 && proc.totalMemMb > maxMemMb) {
        bloatedSlotSet.add(proc.slotId);
      }
    }
  }

  const totalRssMb = round2(processes.reduce((acc, p) => acc + p.rssMb, 0));
  const totalPssMb = round2(processes.reduce((acc, p) => acc + p.pssMb, 0));
  const totalSwapPssMb = round2(
    processes.reduce((acc, p) => acc + p.swapPssMb, 0),
  );
  const maxProcessRssMb = processes.reduce(
    (max, p) => Math.max(max, p.rssMb),
    0,
  );
  const maxProcessSwapPssMb = processes.reduce(
    (max, p) => Math.max(max, p.swapPssMb),
    0,
  );
  const maxProcessTotalMemMb = processes.reduce(
    (max, p) => Math.max(max, p.totalMemMb),
    0,
  );

  const reasons: string[] = [];
  if (maxMemMb > 0 && maxProcessTotalMemMb > maxMemMb) {
    reasons.push(
      `darlingserver Pss+SwapPss ${maxProcessTotalMemMb} MiB exceeds threshold ${maxMemMb} MiB`,
    );
  }
  if (maxRssMb > 0 && maxProcessRssMb > maxRssMb) {
    reasons.push(
      `darlingserver RSS ${maxProcessRssMb} MiB exceeds threshold ${maxRssMb} MiB`,
    );
  }
  if (maxSwapPssMb > 0 && maxProcessSwapPssMb > maxSwapPssMb) {
    reasons.push(
      `darlingserver SwapPss ${maxProcessSwapPssMb} MiB exceeds threshold ${maxSwapPssMb} MiB`,
    );
  }

  return {
    processCount: processes.length,
    totalRssMb,
    totalPssMb,
    totalSwapPssMb,
    maxProcessRssMb,
    maxProcessSwapPssMb,
    maxProcessTotalMemMb,
    needsRotation: reasons.length > 0,
    bloatedSlots: Array.from(bloatedSlotSet).sort(),
    reasons,
    processes,
    bySlot,
  };
}

// ============================================================================
// Zero-copy `SIMFB` v1/v2/v3 shared-memory framebuffer reader (pure MIT Node)
// Reads `/dev/shm/x86sim-a64-<phone>-simfb.ring` directly without spawning an
// `x86sim` subprocess or writing temporary PNG files to disk (~5-35ms vs 150-400ms).
// ============================================================================

const SIMFB_HEADER_SIZE = 4096;
const SIMFB_MAGIC_LE = 0x52424653; // "SFBR" LE
const SIMFB_MAGIC_BE = 0x53464252; // "SFBR" BE
const SIMFB_OFF_MAGIC = 0;
const SIMFB_OFF_VERSION = 4;
const SIMFB_OFF_NSLOTS = 8;
const SIMFB_OFF_SLOT_BYTES_U32 = 12;
const SIMFB_OFF_SLOT_BYTES_U64 = 16;
const SIMFB_OFF_LATEST = 40;
const SIMFB_OFF_WANT_NS = 48;
const SIMFB_OFF_HELD = 56;
const SIMFB_OFF_SLOTS_BASE = 64;
const SIMFB_SLOT_HDR_SIZE = 32;
const SIMFB_MAX_NSLOTS = 4;
const SIMFB_MAX_DIMENSION = 16_384;
const SIMFB_WANT_HORIZON_NS = 3_000_000_000n;
const SIMFB_U64_MAX = 0xffff_ffff_ffff_ffffn;
const SIMFB_MAX_SNAPSHOT_RETRIES = 3;
const SIMFB_PNG_SIG = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const SIMFB_EMPTY_BUF = Buffer.alloc(0);

const PNG_CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function pngCrc32(buf: Uint8Array, start: number, end: number): number {
  let c = 0xffffffff;
  for (let i = start; i < end; i += 1) {
    c = PNG_CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type: string, data: Uint8Array): Buffer {
  const out = Buffer.allocUnsafe(12 + data.byteLength);
  out.writeUInt32BE(data.byteLength, 0);
  out.write(type, 4, 4, "ascii");
  if (data.byteLength > 0) {
    out.set(data, 8);
  }
  const crc = pngCrc32(out, 4, 8 + data.byteLength);
  out.writeUInt32BE(crc, 8 + data.byteLength);
  return out;
}

interface CachedSimfbRing {
  path: string;
  fd: number;
  writable: boolean;
  dev: number;
  ino: number;
  size: number;
  version: number;
  nslots: number;
  slotBytes: number;
  hdrBuf: Buffer;
  rawSlotBuf: Buffer | null;
  scanlineBuf: Buffer | null;
  rowScratch: Buffer | null;
}

const SIMFB_RING_CACHE = new Map<string, CachedSimfbRing>();

/** Close all cached `SIMFB` SHM ring file descriptors cleanly. */
export function closeSimfbRingCache(): void {
  for (const entry of SIMFB_RING_CACHE.values()) {
    try {
      closeSync(entry.fd);
    } catch {
      // Ignore already-closed fd
    }
  }
  SIMFB_RING_CACHE.clear();
}

/** Locate the `SIMFB` shared-memory ring file for a phone name (strictly path-traversal safe). */
export function locateSimfbRingPath(
  phone: string,
  searchDirs?: string[],
): string | null {
  const trimmed = phone.trim();
  if (
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return null;
  }

  const names =
    !trimmed || trimmed.toLowerCase() === "default"
      ? ["x86sim-a64-simfb.ring", "x86sim-a64-default-simfb.ring"]
      : [`x86sim-a64-${trimmed}-simfb.ring`];

  const dirs: string[] = [];
  if (searchDirs && searchDirs.length > 0) {
    for (const d of searchDirs) {
      if (d && !dirs.includes(d)) dirs.push(d);
    }
  } else {
    dirs.push("/dev/shm");
    const xdg = process.env.XDG_RUNTIME_DIR?.trim();
    if (xdg && !dirs.includes(xdg)) dirs.push(xdg);
    if (typeof process.getuid === "function") {
      const runUser = `/run/user/${process.getuid()}`;
      if (!dirs.includes(runUser)) dirs.push(runUser);
    }
  }

  for (const dir of dirs) {
    for (const name of names) {
      const candidate = join(dir, name);
      try {
        const st = statSync(candidate);
        if (st.isFile() && st.size >= SIMFB_HEADER_SIZE) {
          return candidate;
        }
      } catch {
        // Missing or unreadable candidate
      }
    }
  }
  return null;
}

function openOrGetCachedSimfbRing(ringPath: string): CachedSimfbRing | null {
  let st: { dev: number; ino: number; size: number; isFile(): boolean };
  try {
    st = statSync(ringPath);
  } catch {
    const stale = SIMFB_RING_CACHE.get(ringPath);
    if (stale) {
      try {
        closeSync(stale.fd);
      } catch {}
      SIMFB_RING_CACHE.delete(ringPath);
    }
    return null;
  }
  if (!st.isFile() || st.size < SIMFB_HEADER_SIZE) return null;

  const existing = SIMFB_RING_CACHE.get(ringPath);
  if (
    existing &&
    existing.dev === st.dev &&
    existing.ino === st.ino &&
    existing.size === st.size
  ) {
    return existing;
  }

  if (existing) {
    try {
      closeSync(existing.fd);
    } catch {}
    SIMFB_RING_CACHE.delete(ringPath);
  }

  let fd = -1;
  let writable = false;
  try {
    fd = openSync(ringPath, "r+");
    writable = true;
  } catch {
    try {
      fd = openSync(ringPath, "r");
      writable = false;
    } catch {
      return null;
    }
  }

  const hdrBuf = Buffer.allocUnsafe(256);
  try {
    const n = readSync(fd, hdrBuf, 0, 256, 0);
    if (n < 256) {
      closeSync(fd);
      return null;
    }
  } catch {
    try {
      closeSync(fd);
    } catch {}
    return null;
  }

  const magic = hdrBuf.readUInt32LE(SIMFB_OFF_MAGIC);
  if (magic !== SIMFB_MAGIC_LE && magic !== SIMFB_MAGIC_BE) {
    closeSync(fd);
    return null;
  }
  const version = hdrBuf.readUInt32LE(SIMFB_OFF_VERSION);
  if (version < 1 || version > 3) {
    closeSync(fd);
    return null;
  }
  const nslots = hdrBuf.readUInt32LE(SIMFB_OFF_NSLOTS);
  if (nslots < 1 || nslots > SIMFB_MAX_NSLOTS) {
    closeSync(fd);
    return null;
  }
  const sb32 = hdrBuf.readUInt32LE(SIMFB_OFF_SLOT_BYTES_U32);
  const slotBytes =
    sb32 > 0 ? sb32 : Number(hdrBuf.readBigUInt64LE(SIMFB_OFF_SLOT_BYTES_U64));
  if (
    !Number.isSafeInteger(slotBytes) ||
    slotBytes <= 0 ||
    SIMFB_HEADER_SIZE + nslots * slotBytes > st.size
  ) {
    closeSync(fd);
    return null;
  }

  const entry: CachedSimfbRing = {
    path: ringPath,
    fd,
    writable,
    dev: st.dev,
    ino: st.ino,
    size: st.size,
    version,
    nslots,
    slotBytes,
    hdrBuf,
    rawSlotBuf: null,
    scanlineBuf: null,
    rowScratch: null,
  };
  SIMFB_RING_CACHE.set(ringPath, entry);
  return entry;
}

const SIMFB_WANT_BUF = Buffer.allocUnsafe(8);

function bumpSimfbWantNs(
  ring: CachedSimfbRing,
  horizonNs: bigint = SIMFB_WANT_HORIZON_NS,
): void {
  if (!ring.writable) return;
  try {
    const targetNs = BigInt(Date.now()) * 1_000_000n + horizonNs;
    const curBytes = readSync(ring.fd, SIMFB_WANT_BUF, 0, 8, SIMFB_OFF_WANT_NS);
    if (curBytes === 8) {
      const current = SIMFB_WANT_BUF.readBigUInt64LE(0);
      if (targetNs > current) {
        SIMFB_WANT_BUF.writeBigUInt64LE(targetNs, 0);
        writeSync(ring.fd, SIMFB_WANT_BUF, 0, 8, SIMFB_OFF_WANT_NS);
      }
    }
  } catch {
    // Non-fatal: producer may still have a fresh frame in the ring
  }
}

async function waitSimfbIfHeld(ring: CachedSimfbRing): Promise<void> {
  const heldBuf = Buffer.allocUnsafe(8);
  const deadline = Date.now() + 250;
  while (Date.now() < deadline) {
    try {
      if (readSync(ring.fd, heldBuf, 0, 8, SIMFB_OFF_HELD) !== 8) return;
      if (heldBuf.readBigUInt64LE(0) !== 1n) return;
    } catch {
      return;
    }
    await new Promise<void>((r) => setTimeout(r, 5));
  }
}

export interface SimfbCapturedPng {
  png: Buffer;
  width: number;
  height: number;
  seq: bigint;
  durationMs: number;
}

/**
 * Capture a PNG screenshot directly from the `SIMFB` SHM ring file in memory.
 * Returns `null` if the ring is absent, empty, or invalid so callers fall back to `x86sim screenshot`.
 */
export async function captureSimfbPng(
  phone: string,
  options?: { searchDirs?: string[]; readOnly?: boolean },
): Promise<SimfbCapturedPng | null> {
  const t0 = performance.now();
  const ringPath = locateSimfbRingPath(phone, options?.searchDirs);
  if (!ringPath) return null;
  const ring = openOrGetCachedSimfbRing(ringPath);
  if (!ring) return null;

  if (!options?.readOnly) {
    bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
    await waitSimfbIfHeld(ring);
  }

  const seqCheckBuf = Buffer.allocUnsafe(8);

  for (let attempt = 0; attempt < SIMFB_MAX_SNAPSHOT_RETRIES; attempt += 1) {
    let n: number;
    try {
      n = readSync(ring.fd, ring.hdrBuf, 0, 256, 0);
    } catch {
      return null;
    }
    if (n < 256) return null;

    const latest = ring.hdrBuf.readBigUInt64LE(SIMFB_OFF_LATEST);
    if (latest === SIMFB_U64_MAX) return null;
    const slotIdx = Number(latest % BigInt(ring.nslots));
    const slotHdrOff = SIMFB_OFF_SLOTS_BASE + slotIdx * SIMFB_SLOT_HDR_SIZE;
    const seqBefore = ring.hdrBuf.readBigUInt64LE(slotHdrOff);
    if (seqBefore === 0n) return null;

    const width = ring.hdrBuf.readUInt32LE(slotHdrOff + 16);
    const height = ring.hdrBuf.readUInt32LE(slotHdrOff + 20);
    const stride = ring.hdrBuf.readUInt32LE(slotHdrOff + 24);
    if (
      width === 0 ||
      height === 0 ||
      width > SIMFB_MAX_DIMENSION ||
      height > SIMFB_MAX_DIMENSION
    ) {
      return null;
    }
    const rowBytes = width * 4;
    if (stride < rowBytes) return null;
    const neededBytes = height * stride;
    if (neededBytes > ring.slotBytes) return null;

    const dataOff = SIMFB_HEADER_SIZE + slotIdx * ring.slotBytes;
    if (!ring.rawSlotBuf || ring.rawSlotBuf.byteLength < neededBytes) {
      ring.rawSlotBuf = Buffer.allocUnsafe(neededBytes);
    }
    const rawSlot = ring.rawSlotBuf;

    try {
      let readTotal = 0;
      while (readTotal < neededBytes) {
        const chunk = readSync(
          ring.fd,
          rawSlot,
          readTotal,
          neededBytes - readTotal,
          dataOff + readTotal,
        );
        if (chunk <= 0) return null;
        readTotal += chunk;
      }
      if (readSync(ring.fd, seqCheckBuf, 0, 8, slotHdrOff) !== 8) return null;
    } catch {
      return null;
    }

    const seqAfter = seqCheckBuf.readBigUInt64LE(0);
    if (seqAfter !== seqBefore) {
      continue;
    }

    const rgbRowStride = width * 3 + 1;
    const scanLen = height * rgbRowStride;
    if (!ring.scanlineBuf || ring.scanlineBuf.byteLength < scanLen) {
      ring.scanlineBuf = Buffer.allocUnsafe(scanLen);
    }
    const scanlines = ring.scanlineBuf.subarray(0, scanLen);

    let d = 0;
    for (let y = 0; y < height; y += 1) {
      scanlines[d] = 0; // PNG Filter: None (optimal for zlib level=1 speed & ratio on UI screens)
      d += 1;
      let s = y * stride;
      const sEnd = s + rowBytes;
      for (; s < sEnd; s += 4) {
        // BGRA/BGRX -> RGB
        scanlines[d] = rawSlot[s + 2];
        scanlines[d + 1] = rawSlot[s + 1];
        scanlines[d + 2] = rawSlot[s];
        d += 3;
      }
    }

    const idat = deflateSync(scanlines, { level: 1 });
    const ihdr = Buffer.allocUnsafe(13);
    ihdr.writeUInt32BE(width, 0);
    ihdr.writeUInt32BE(height, 4);
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // RGB24
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;

    const png = Buffer.concat([
      SIMFB_PNG_SIG,
      makePngChunk("IHDR", ihdr),
      makePngChunk("IDAT", idat),
      makePngChunk("IEND", SIMFB_EMPTY_BUF),
    ]);

    return {
      png,
      width,
      height,
      seq: seqBefore,
      durationMs: round2(performance.now() - t0),
    };
  }

  return null;
}

interface SimfbBodyFingerprint {
  seq: bigint;
  luma: Uint8Array;
}

function snapshotSimfbBodyLuma(ring: CachedSimfbRing): SimfbBodyFingerprint | null {
  const SAMPLE_W = 32;
  const SAMPLE_H = 64;
  const seqCheckBuf = Buffer.allocUnsafe(8);

  for (let attempt = 0; attempt < SIMFB_MAX_SNAPSHOT_RETRIES; attempt += 1) {
    let n: number;
    try {
      n = readSync(ring.fd, ring.hdrBuf, 0, 256, 0);
    } catch {
      return null;
    }
    if (n < 256) return null;

    const latest = ring.hdrBuf.readBigUInt64LE(SIMFB_OFF_LATEST);
    if (latest === SIMFB_U64_MAX) return null;
    const slotIdx = Number(latest % BigInt(ring.nslots));
    const slotHdrOff = SIMFB_OFF_SLOTS_BASE + slotIdx * SIMFB_SLOT_HDR_SIZE;
    const seqBefore = ring.hdrBuf.readBigUInt64LE(slotHdrOff);
    if (seqBefore === 0n) return null;

    const width = ring.hdrBuf.readUInt32LE(slotHdrOff + 16);
    const height = ring.hdrBuf.readUInt32LE(slotHdrOff + 20);
    const stride = ring.hdrBuf.readUInt32LE(slotHdrOff + 24);
    const rowBytes = width * 4;
    if (
      width === 0 ||
      height === 0 ||
      width > SIMFB_MAX_DIMENSION ||
      height > SIMFB_MAX_DIMENSION ||
      stride < rowBytes ||
      height * stride > ring.slotBytes
    ) {
      return null;
    }

    const dataOff = SIMFB_HEADER_SIZE + slotIdx * ring.slotBytes;
    if (!ring.rowScratch || ring.rowScratch.byteLength < rowBytes) {
      ring.rowScratch = Buffer.allocUnsafe(rowBytes);
    }
    const rowBuf = ring.rowScratch;

    const yStart = Math.floor((height * 6) / 100);
    const bodyH = Math.max(1, height - yStart);
    const luma = new Uint8Array(SAMPLE_W * SAMPLE_H);
    let outIdx = 0;

    try {
      for (let sy = 0; sy < SAMPLE_H; sy += 1) {
        const y = yStart + Math.floor((sy * bodyH) / SAMPLE_H);
        const r = readSync(ring.fd, rowBuf, 0, rowBytes, dataOff + y * stride);
        if (r < rowBytes) return null;
        for (let sx = 0; sx < SAMPLE_W; sx += 1) {
          const off = Math.floor((sx * width) / SAMPLE_W) * 4;
          const b = rowBuf[off];
          const g = rowBuf[off + 1];
          const rr = rowBuf[off + 2];
          luma[outIdx] = (77 * rr + 150 * g + 29 * b) >> 8;
          outIdx += 1;
        }
      }
      if (readSync(ring.fd, seqCheckBuf, 0, 8, slotHdrOff) !== 8) return null;
    } catch {
      return null;
    }

    if (seqCheckBuf.readBigUInt64LE(0) === seqBefore) {
      return { seq: seqBefore, luma };
    }
  }

  return null;
}

export interface SimfbWaitStillResult {
  settled: boolean;
  moved: boolean;
  elapsedMs: number;
  detail: string;
}

/**
 * Zero-subprocess visual settle detector reading directly from the `SIMFB` SHM ring.
 * Matches `iosmux-driver-x86sim::simfb::wait_still_from_path` (`250ms` quiet window below 6%
 * status bar, `meanL1 <= 1.2` noise floor). Returns `null` if the ring is unavailable.
 */
export async function waitStillSimfbShm(
  phone: string,
  timeoutSecs: number,
  options?: { searchDirs?: string[]; quietWindowMs?: number; pollIntervalMs?: number },
): Promise<SimfbWaitStillResult | null> {
  const ringPath = locateSimfbRingPath(phone, options?.searchDirs);
  if (!ringPath) return null;
  const ring = openOrGetCachedSimfbRing(ringPath);
  if (!ring) return null;

  const startMs = performance.now();
  const timeoutMs = Math.max(1, timeoutSecs) * 1000;
  const quietWindowMs = options?.quietWindowMs ?? 250;
  const pollIntervalMs = options?.pollIntervalMs ?? 25;
  const deadlineMs = startMs + timeoutMs;

  bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
  await waitSimfbIfHeld(ring);

  let prevFp = snapshotSimfbBodyLuma(ring);
  if (!prevFp) return null;
  let lastSeq = prevFp.seq;
  let lastChangeMs = performance.now();
  let moved = false;

  while (true) {
    const now = performance.now();
    if (now - lastChangeMs >= quietWindowMs) {
      return {
        settled: true,
        moved,
        elapsedMs: round2(now - startMs),
        detail: `simfb_shm_quiet (seq=${lastSeq.toString()})`,
      };
    }
    const remaining = deadlineMs - now;
    if (remaining <= 0) {
      return {
        settled: false,
        moved,
        elapsedMs: round2(now - startMs),
        detail: `simfb_shm_timeout (seq=${lastSeq.toString()})`,
      };
    }

    bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
    const untilQuiet = quietWindowMs - (now - lastChangeMs);
    const slice = Math.max(5, Math.min(pollIntervalMs, remaining, untilQuiet));
    await new Promise<void>((r) => setTimeout(r, slice));

    const curFp = snapshotSimfbBodyLuma(ring);
    if (curFp && curFp.seq !== lastSeq) {
      lastSeq = curFp.seq;
      let sum = 0;
      const len = curFp.luma.length;
      for (let i = 0; i < len; i += 1) {
        const diff = prevFp.luma[i] - curFp.luma[i];
        sum += diff < 0 ? -diff : diff;
      }
      const meanL1 = sum / Math.max(1, len);
      if (meanL1 > 1.2) {
        moved = true;
        lastChangeMs = performance.now();
        prevFp = curFp;
      }
    }
  }
}

async function isExecutableFile(candidate: string): Promise<boolean> {
  try {
    await access(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function isDirectory(candidate: string): Promise<boolean> {
  try {
    return (await stat(candidate)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Locate the highest-semver extracted raw `x86sim` binary inside
 * `<XDG_DATA_HOME or $HOME/.local/share>/x86sim/app/<version>/tools/launcher/target/release/x86sim`
 * (or legacy `<version>/x86sim`), bypassing the ~453–719 ms AppImage FUSE wrapper. Strictly read-only.
 */
export async function resolveRawX86SimBinary(options?: {
  homeDir?: string;
  xdgDataHome?: string;
  envX86SimRoot?: string;
  envBin?: string;
}): Promise<X86SimBinaryResolution> {
  if (options?.envBin?.trim()) {
    const bin = options.envBin.trim();
    const ctx = extractRawLauncherContext(bin);
    const looksExtracted =
      ctx !== null || bin.includes("/.local/share/x86sim/app/");
    return {
      path: bin,
      appImageBypassed: looksExtracted,
      estimatedOverheadSavedMs: looksExtracted ? 453 : 0,
      source: "env-override",
      context: ctx,
    };
  }

  const home = options?.homeDir ?? homedir();
  const dataHome = options?.xdgDataHome?.trim() || join(home, ".local", "share");
  const explicitRoot =
    options?.envX86SimRoot?.trim() ||
    (options?.homeDir === undefined && options?.xdgDataHome === undefined
      ? process.env.X86SIM_ROOT?.trim()
      : undefined);

  const appRoots: string[] = [];
  if (explicitRoot) {
    appRoots.push(join(explicitRoot, "app"));
  }
  const defaultAppRoot = join(dataHome, "x86sim", "app");
  if (!appRoots.includes(defaultAppRoot)) {
    appRoots.push(defaultAppRoot);
  }

  for (const appRoot of appRoots) {
    try {
      const entries = await readdir(appRoot, { withFileTypes: true });
      const candidates: Array<{ version: string; path: string }> = [];

      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const versionDir = join(appRoot, entry.name);
        const canonicalLauncher = join(
          versionDir,
          "tools",
          "launcher",
          "target",
          "release",
          "x86sim",
        );
        if (await isExecutableFile(canonicalLauncher)) {
          candidates.push({ version: entry.name, path: canonicalLauncher });
          continue;
        }
        const directLauncher = join(versionDir, "x86sim");
        if (await isExecutableFile(directLauncher)) {
          candidates.push({ version: entry.name, path: directLauncher });
        }
      }

      if (candidates.length > 0) {
        candidates.sort((a, b) => compareVersionNames(a.version, b.version));
        const best = candidates[candidates.length - 1];
        return {
          path: best.path,
          appImageBypassed: true,
          estimatedOverheadSavedMs: 453,
          source: "raw-extracted-app",
          context: extractRawLauncherContext(best.path),
        };
      }
    } catch {
      // appRoot does not exist or is unreadable; try next candidate root.
    }
  }

  return {
    path: "x86sim",
    appImageBypassed: false,
    estimatedOverheadSavedMs: 0,
    source: "path-fallback",
    context: null,
  };
}

/**
 * Build the exact execution environment for raw `x86sim` invocations
 * (matches Track 1A `X86SimDriver::run_cli_raw()` so `check`/`limits`/`start`/`pause`/`resume`
 * produce byte-identical behavior to the AppImage wrapper).
 * Note: `x86sim >= v0.19.0` (#812) auto-discovers its data dir when run directly, while keeping
 * `X86SIM_ROOT`/`X86SIM_APP`/`X86SIM_VERSION`/`X86SIM_SCRATCH` here preserves `< 0.19.0` support.
 */
export async function buildX86SimSpawnEnv(
  binary: X86SimBinaryResolution,
  options: {
    baseEnv?: NodeJS.ProcessEnv;
    homeDir: string;
    xdgCacheHome?: string;
    x86simScratch?: string;
    disableSharedJitCacheAutosave?: boolean;
    detectedVersion?: X86SimVersion | null;
    maxActiveSlots?: number;
  },
): Promise<{ fullEnv: NodeJS.ProcessEnv; injected: Record<string, string> }> {
  const baseEnv = options.baseEnv ?? process.env;
  const injected: Record<string, string> = { ...TUNED_X86SIM_ENV };

  const shouldDisableAutosave = shouldDisableSharedJitCacheAutosave({
    explicit: options.disableSharedJitCacheAutosave,
    maxActiveSlots: options.maxActiveSlots,
    version: options.detectedVersion,
  });

  if (shouldDisableAutosave) {
    if (baseEnv.X86SIM_A64_JITCACHE_AUTOSAVE === undefined) {
      injected.X86SIM_A64_JITCACHE_AUTOSAVE = "0";
    }
    if (baseEnv.X86SIM_A64_AOT_LIVE === undefined) {
      injected.X86SIM_A64_AOT_LIVE = "0";
    }
  }

  if (binary.context) {
    if (!baseEnv.X86SIM_ROOT) {
      injected.X86SIM_ROOT = binary.context.x86simRoot;
    }
    if (!baseEnv.X86SIM_APP) {
      injected.X86SIM_APP = binary.context.appVersionDir;
    }
    if (!baseEnv.X86SIM_VERSION) {
      injected.X86SIM_VERSION = binary.context.version;
    }
    if (!baseEnv.A64_PREFIX_HEAL) {
      injected.A64_PREFIX_HEAL = "0";
    }
    if (!baseEnv.X86SIM_DARLING_ID) {
      try {
        const darlingId = (
          await readFile(join(binary.context.appVersionDir, "DARLING_ID"), "utf8")
        ).trim();
        if (darlingId) {
          injected.X86SIM_DARLING_ID = darlingId;
        }
      } catch {
        // Optional file; ignore if absent.
      }
    }
    if (options.x86simScratch?.trim()) {
      injected.X86SIM_SCRATCH = options.x86simScratch.trim();
    } else if (options.xdgCacheHome?.trim()) {
      injected.X86SIM_SCRATCH = join(options.xdgCacheHome.trim(), "x86sim");
    } else if (!baseEnv.X86SIM_SCRATCH) {
      injected.X86SIM_SCRATCH = join(options.homeDir, ".cache", "x86sim");
    }
    if (await isDirectory(binary.context.appBinDir)) {
      const currentPath = baseEnv.PATH ?? "";
      const parts = currentPath.split(":").filter(Boolean);
      if (!parts.includes(binary.context.appBinDir)) {
        injected.PATH = currentPath
          ? `${binary.context.appBinDir}:${currentPath}`
          : binary.context.appBinDir;
      }
    }
  } else if (options.x86simScratch?.trim()) {
    injected.X86SIM_SCRATCH = options.x86simScratch.trim();
  }

  return {
    fullEnv: {
      ...baseEnv,
      ...injected,
    },
    injected,
  };
}

type LiveGuestPidState =
  | { kind: "stopped" }
  | { kind: "live"; pids: Set<string> }
  | { kind: "unknown"; reason: string };

async function collectCgroupProcsRecursive(
  dir: string,
  depth: number,
  outPids: string[],
): Promise<void> {
  if (depth > 16) return;
  const dirInfo = await lstat(dir);
  if (dirInfo.isSymbolicLink() || !dirInfo.isDirectory()) {
    throw new Error("cgroup path is not a regular directory");
  }
  const procsPath = join(dir, "cgroup.procs");
  const procsInfo = await lstat(procsPath);
  if (procsInfo.isSymbolicLink()) {
    throw new Error("cgroup.procs is a symlink");
  }
  const cgProcsRaw = await readFile(procsPath, "utf8");
  for (const lpid of cgProcsRaw.split(/\s+/)) {
    if (/^\d+$/.test(lpid)) outPids.push(lpid);
  }
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
    try {
      await collectCgroupProcsRecursive(join(dir, entry.name), depth + 1, outPids);
    } catch {
      // Child cgroup vanished concurrently; continue walking siblings.
    }
  }
}

async function discoverLiveGuestDarwinPids(
  prefixDir: string,
  procDir: string,
  cgroupRoot = "/sys/fs/cgroup",
): Promise<LiveGuestPidState> {
  const initPidPath = join(prefixDir, ".init.pid");
  let info;
  try {
    info = await lstat(initPidPath);
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "ENOENT") return { kind: "stopped" };
    return { kind: "unknown", reason: `lstat(.init.pid) failed: ${code ?? "error"}` };
  }
  if (info.isSymbolicLink() || !info.isFile()) {
    return { kind: "unknown", reason: ".init.pid is symlink or non-file" };
  }
  let initPid: string;
  try {
    initPid = (await readFile(initPidPath, "utf8")).trim();
  } catch {
    return { kind: "unknown", reason: "failed to read .init.pid" };
  }
  if (!/^\d+$/.test(initPid)) {
    return { kind: "unknown", reason: "invalid numeric .init.pid" };
  }

  const initProcDir = join(procDir, initPid);
  try {
    const pInfo = await lstat(initProcDir);
    if (!pInfo.isDirectory()) return { kind: "unknown", reason: "proc entry not directory" };
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "ENOENT") return { kind: "stopped" };
    return { kind: "unknown", reason: `proc check failed: ${code ?? "error"}` };
  }

  let cgRaw: string;
  try {
    cgRaw = await readFile(join(initProcDir, "cgroup"), "utf8");
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "ENOENT") {
      try {
        await lstat(initProcDir);
      } catch (e2) {
        if ((e2 as { code?: string } | null)?.code === "ENOENT") {
          return { kind: "stopped" };
        }
      }
    }
    return { kind: "unknown", reason: "unable to read cgroup file" };
  }
  const cgLine = cgRaw
    .split(/\r?\n/)
    .find((line) => line.startsWith("0::"));
  if (!cgLine) {
    return { kind: "unknown", reason: "cgroup v2 hierarchy unavailable" };
  }
  const cgRel = cgLine.slice(3).trim();
  if (!cgRel || cgRel.includes("..")) {
    return { kind: "unknown", reason: "invalid cgroup v2 path" };
  }

  const hostPids: string[] = [];
  try {
    await collectCgroupProcsRecursive(
      join(cgroupRoot, cgRel.replace(/^\/+/, "")),
      0,
      hostPids,
    );
  } catch {
    return { kind: "unknown", reason: "failed reading cgroup.procs" };
  }

  const live = new Set<string>();
  for (const lpid of hostPids) {
    try {
      const statusRaw = await readFile(join(procDir, lpid, "status"), "utf8");
      for (const line of statusRaw.split(/\r?\n/)) {
        if (line.startsWith("NSpid:")) {
          const parts = line.slice(6).trim().split(/\s+/);
          if (parts.length >= 2) {
            const dpid = parts[parts.length - 1];
            if (/^\d+$/.test(dpid)) live.add(dpid);
          }
          break;
        }
      }
    } catch {
      // Process exited concurrently.
    }
  }
  if (live.size === 0) {
    return { kind: "unknown", reason: "running init yielded zero guest Darwin PIDs" };
  }
  return { kind: "live", pids: live };
}

/**
 * Track 2 zero-modification mitigation: prune stale numeric PID mark files under
 * `<scratch>/a64prefix-<slotId>/private/var/run/x86sim-{jetsam,suspended}/`
 * older than `minAgeMs` (default 120s).
 *
 * Security invariants:
 * - Validates `SLOT_ID_RE` to block path traversal by programmatic callers (L1).
 * - Fails closed unless prefix is confirmed stopped (no live `.init.pid`), eliminating
 *   guest-side symlink swap TOCTOU races in Node's path-based `unlink()` (H5/H6).
 * - Uses `lstat()` on EVERY path component from `a64prefix-<slotId>` down to each mark file.
 */
export async function pruneStaleJetsamMarks(options: {
  slotId: string;
  scratchDir: string;
  procDir?: string;
  cgroupRoot?: string;
  minAgeMs?: number;
  nowMs?: number;
  dryRun?: boolean;
}): Promise<PruneMarksResult> {
  const minAgeMs = options.minAgeMs ?? 120_000;
  const nowMs = options.nowMs ?? Date.now();
  const dryRun = options.dryRun ?? false;

  if (!SLOT_ID_RE.test(options.slotId)) {
    return {
      slotId: options.slotId,
      dryRun,
      scannedFiles: 0,
      prunedFiles: 0,
      skippedSymlinks: 0,
      reclaimedBytes: 0,
      directories: [],
      skippedReason: "INVALID_SLOT_ID",
    };
  }

  const prefixDir = join(options.scratchDir, `a64prefix-${options.slotId}`);
  const privateDir = join(prefixDir, "private");
  const varDir = join(privateDir, "var");
  const runBase = join(varDir, "run");
  const dirs = [
    join(runBase, "x86sim-jetsam"),
    join(runBase, "x86sim-suspended"),
  ];

  let scannedFiles = 0;
  let prunedFiles = 0;
  let skippedSymlinks = 0;
  let reclaimedBytes = 0;

  // Verify no intermediate prefix directory component is a symlink.
  for (const ancestor of [prefixDir, privateDir, varDir, runBase]) {
    try {
      const info = await lstat(ancestor);
      if (info.isSymbolicLink() || !info.isDirectory()) {
        skippedSymlinks += info.isSymbolicLink() ? 1 : 0;
        return {
          slotId: options.slotId,
          dryRun,
          scannedFiles,
          prunedFiles,
          skippedSymlinks,
          reclaimedBytes,
          directories: dirs,
        };
      }
    } catch {
      return {
        slotId: options.slotId,
        dryRun,
        scannedFiles,
        prunedFiles,
        skippedSymlinks,
        reclaimedBytes,
        directories: dirs,
      };
    }
  }

  const pidState = await discoverLiveGuestDarwinPids(
    prefixDir,
    options.procDir ?? "/proc",
    options.cgroupRoot ?? "/sys/fs/cgroup",
  );
  // Fail closed whenever the prefix has a running guest or indeterminate init/cgroup state:
  // Node lacks `unlinkat`, so pruning only confirmed-stopped prefixes eliminates symlink TOCTOU
  // and protects active guest PIDs from accidental deletion.
  if (pidState.kind !== "stopped") {
    return {
      slotId: options.slotId,
      dryRun,
      scannedFiles,
      prunedFiles,
      skippedSymlinks,
      reclaimedBytes,
      directories: dirs,
      skippedReason:
        pidState.kind === "live"
          ? "PREFIX_RUNNING"
          : `PID_STATE_UNKNOWN:${pidState.reason}`,
    };
  }

  for (const dir of dirs) {
    try {
      const dirInfo = await lstat(dir);
      if (dirInfo.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }
      if (!dirInfo.isDirectory()) continue;
    } catch {
      continue;
    }

    let names: string[];
    try {
      names = await readdir(dir);
    } catch {
      continue;
    }
    for (const name of names) {
      if (!/^\d+$/.test(name)) continue;
      scannedFiles += 1;
      const fullPath = join(dir, name);
      try {
        const info = await lstat(fullPath);
        if (info.isSymbolicLink()) {
          skippedSymlinks += 1;
          continue;
        }
        if (!info.isFile()) continue;
        if (nowMs - info.mtimeMs < minAgeMs) continue;
        if (!dryRun) {
          await unlink(fullPath);
        }
        prunedFiles += 1;
        reclaimedBytes += info.size;
      } catch {
        // File vanished concurrently; safe to ignore.
      }
    }
  }

  return {
    slotId: options.slotId,
    dryRun,
    scannedFiles,
    prunedFiles,
    skippedSymlinks,
    reclaimedBytes,
    directories: dirs,
  };
}

function safeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function sendJson(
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

const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
const KEY_NAME_RE = /^[A-Za-z0-9+_-]{1,64}$/;
const SAFE_ARTIFACT_FILENAME_RE = /^[A-Za-z0-9._-]{1,128}$/;
const URL_SCHEME_RE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
/** Aligned with Cloudflare Workers HTTP request body cap (100 MiB). */
const MAX_INSTALL_ARTIFACT_BYTES = 100 * 1024 * 1024;
/** Valid 1×1 transparent PNG used for deterministic `--dry-run` screenshot testing. */
const DRY_RUN_PNG_BYTES = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64",
);

const IGNORED_BUNDLE_EXTENSIONS = [
  ".app",
  ".ipa",
  ".zip",
  ".plist",
  ".xcarchive",
  ".png",
  ".tar",
  ".gz",
  ".tgz",
];

function isProbableBundleId(token: string): boolean {
  if (
    token.length < 3 ||
    token.includes("/") ||
    token.includes("\\") ||
    token.includes("=") ||
    !BUNDLE_ID_RE.test(token)
  ) {
    return false;
  }
  const lower = token.toLowerCase();
  if (IGNORED_BUNDLE_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
    return false;
  }
  const parts = token.split(".");
  if (parts.length < 2) return false;
  const first = parts[0];
  if (!first || !/^[A-Za-z-]+$/.test(first)) return false;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (!p || !/^[A-Za-z0-9_-]+$/.test(p)) return false;
  }
  return true;
}

export function extractBundleIdFromInstallOutput(stdout: string): string | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const key of ["bundle_id", "bundleId", "CFBundleIdentifier"]) {
        const val = parsed[key];
        if (typeof val === "string") {
          const clean = val.trim();
          if (clean && isProbableBundleId(clean)) return clean;
        }
      }
    }
  } catch {
    // Plain-text stdout; scan bottom-up below.
  }

  const lines = trimmed.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    const eqMatch = /(?:bundle_id=|bundle id:\s*)([^\s"',()]+)/i.exec(line);
    if (eqMatch) {
      const candidate = eqMatch[1].replace(/^["',()[\]:;]+|["',()[\]:;]+$/g, "");
      if (isProbableBundleId(candidate)) return candidate;
    }
    const tokens = line.split(/\s+/);
    for (let j = tokens.length - 1; j >= 0; j--) {
      const clean = tokens[j].replace(/^["',()[\]:;]+|["',()[\]:;]+$/g, "");
      if (isProbableBundleId(clean)) return clean;
    }
  }
  return null;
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
  // Persistent error listener ensures subsequent async fs errors can NEVER crash node-agent.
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

function sendBinary(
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

function execFileAsync(
  bin: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeoutMs = 30_000,
  options?: { stdinText?: string; redactSecret?: boolean },
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolvePromise, reject) => {
    const child = execFile(
      bin,
      args,
      { env, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const secret = options?.redactSecret ? options.stdinText : undefined;
        const sanitize = (text: string) =>
          secret && secret.length > 0 ? text.split(secret).join("[REDACTED]") : text;
        if (err) {
          const safeStderr = sanitize(stderr).trim();
          const safeMsg = sanitize(err.message);
          reject(
            new Error(
              `Command failed (${bin} ${args.join(" ")}): ${safeMsg}${safeStderr ? ` | stderr: ${safeStderr}` : ""}`,
            ),
          );
          return;
        }
        resolvePromise({ stdout: sanitize(stdout), stderr: sanitize(stderr) });
      },
    );
    if (options?.stdinText !== undefined && child.stdin) {
      child.stdin.on("error", () => {
        // Ignore EPIPE when child exits before consuming stdin.
      });
      child.stdin.end(options.stdinText);
    }
  });
}

/** Encode a single unmasked server-to-client RFC 6455 WebSocket text frame. */
function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    const frame = Buffer.allocUnsafe(2 + payload.length);
    frame[0] = 0x81; // FIN + text opcode
    frame[1] = payload.length;
    payload.copy(frame, 2);
    return frame;
  }
  if (payload.length < 65536) {
    const frame = Buffer.allocUnsafe(4 + payload.length);
    frame[0] = 0x81;
    frame[1] = 126;
    frame.writeUInt16BE(payload.length, 2);
    payload.copy(frame, 4);
    return frame;
  }
  const frame = Buffer.allocUnsafe(10 + payload.length);
  frame[0] = 0x81;
  frame[1] = 127;
  frame.writeBigUInt64BE(BigInt(payload.length), 2);
  payload.copy(frame, 10);
  return frame;
}

/** Encode a server-to-client RFC 6455 Close frame (code + optional UTF-8 reason <= 123B). */
function encodeWsCloseFrame(code: number, reason = ""): Buffer {
  const reasonBuf = Buffer.from(reason, "utf8").subarray(0, 123);
  const payloadLen = 2 + reasonBuf.length;
  const frame = Buffer.allocUnsafe(2 + payloadLen);
  frame[0] = 0x88; // FIN + Close opcode
  frame[1] = payloadLen;
  frame.writeUInt16BE(code, 2);
  reasonBuf.copy(frame, 4);
  return frame;
}

type DecodedWsFrameResult =
  | { status: "incomplete" }
  | {
      status: "ok";
      fin: boolean;
      opcode: number;
      payload: Buffer;
      consumed: number;
    }
  | { status: "error"; closeCode: 1002 | 1009; reason: string };

/**
 * Hardened RFC 6455 client-to-server frame decoder:
 * - Enforces masked frames (§5.1), RSV1-3 == 0, valid opcodes
 * - Enforces 63-bit payload MSB == 0 and `MAX_WS_FRAME_BYTES` BEFORE buffering payload (prevents OOM DoS)
 * - Enforces control frames (`opcode >= 0x08`) MUST be `FIN=1` and `payload <= 125B` (§5.5)
 */
function decodeWsFrame(buf: Buffer): DecodedWsFrameResult {
  if (buf.length < 2) return { status: "incomplete" };
  const b0 = buf[0];
  const b1 = buf[1];
  const fin = (b0 & 0x80) !== 0;
  const rsv = b0 & 0x70;
  const opcode = b0 & 0x0f;
  const masked = (b1 & 0x80) !== 0;

  if (rsv !== 0) {
    return { status: "error", closeCode: 1002, reason: "Non-zero RSV bits" };
  }
  if (!masked) {
    return {
      status: "error",
      closeCode: 1002,
      reason: "Client WebSocket frames must be masked (RFC 6455 §5.1)",
    };
  }

  const isControl = opcode >= 0x08;
  const validOpcode =
    opcode === 0x00 ||
    opcode === 0x01 ||
    opcode === 0x02 ||
    opcode === 0x08 ||
    opcode === 0x09 ||
    opcode === 0x0a;
  if (!validOpcode) {
    return { status: "error", closeCode: 1002, reason: "Unsupported opcode" };
  }
  if (isControl && !fin) {
    return {
      status: "error",
      closeCode: 1002,
      reason: "Control frames must not be fragmented (RFC 6455 §5.5)",
    };
  }

  let payloadLen = b1 & 0x7f;
  let offset = 2;

  if (payloadLen === 126) {
    if (isControl) {
      return {
        status: "error",
        closeCode: 1002,
        reason: "Control frame payload exceeds 125 bytes (RFC 6455 §5.5)",
      };
    }
    if (buf.length < 4) return { status: "incomplete" };
    payloadLen = buf.readUInt16BE(2);
    offset = 4;
  } else if (payloadLen === 127) {
    if (isControl) {
      return {
        status: "error",
        closeCode: 1002,
        reason: "Control frame payload exceeds 125 bytes (RFC 6455 §5.5)",
      };
    }
    if (buf.length < 10) return { status: "incomplete" };
    const bigLen = buf.readBigUInt64BE(2);
    if (bigLen >= 1n << 63n) {
      return {
        status: "error",
        closeCode: 1002,
        reason: "Invalid 64-bit WebSocket payload length (MSB set)",
      };
    }
    if (bigLen > BigInt(MAX_WS_FRAME_BYTES)) {
      return {
        status: "error",
        closeCode: 1009,
        reason: `Frame payload exceeds ${MAX_WS_FRAME_BYTES} byte limit`,
      };
    }
    payloadLen = Number(bigLen);
    offset = 10;
  }

  if (payloadLen > MAX_WS_FRAME_BYTES) {
    return {
      status: "error",
      closeCode: 1009,
      reason: `Frame payload exceeds ${MAX_WS_FRAME_BYTES} byte limit`,
    };
  }

  const totalFrameBytes = offset + 4 + payloadLen;
  if (buf.length < totalFrameBytes) return { status: "incomplete" };

  const payload = Buffer.allocUnsafe(payloadLen);
  const mask = buf.subarray(offset, offset + 4);
  const data = buf.subarray(offset + 4, offset + 4 + payloadLen);
  for (let i = 0; i < payloadLen; i += 1) {
    payload[i] = data[i] ^ mask[i & 3];
  }

  return {
    status: "ok",
    fin,
    opcode,
    payload,
    consumed: totalFrameBytes,
  };
}

function mapX86SimDeviceState(rawState: string): ManagedSlot["state"] {
  const lower = rawState.trim().toLowerCase();
  if (lower === "paused" || lower === "frozen") return "frozen";
  if (lower === "running" || lower === "starting" || lower === "booted") {
    return "active";
  }
  return "sleeping";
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
 * Create the zero-dependency bare-metal Linux `x86sim` Node Agent HTTP + WebSocket server.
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
    // Enforce <24h per-slot rotation ceiling (`x86sim#763` mitigation): default 20h.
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
    burstTuning: partialConfig.burstTuning ?? false,
    bootRetryOnce: partialConfig.bootRetryOnce ?? false,
    // `undefined` => auto/version-aware (live on single-slot & `>= 0.19.1`, guarded on multi-slot `< 0.19.1`).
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
  /** Per-slot monotonic fence watermark (survives unknown-slot tombstoning without phantom `slots` entries). */
  const slotFenceWatermarks = new Map<string, number>();
  /** Slots currently executing an async `x86sim` lifecycle transition (blocks mid-transition WS upgrades). */
  const transitioningSlots = new Set<string>();
  const slotLocks = new Map<string, Promise<void>>();
  const wsSocketsBySlot = new Map<string, Set<Duplex>>();
  /** Cached `x86sim --version` probes keyed by resolved binary path (avoids per-call subprocess overhead). */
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

  function validateProxyLeaseBinding(
    slot: ManagedSlot | undefined,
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
    const rawLease = Array.isArray(rawLeaseVal)
      ? rawLeaseVal[0]
      : rawLeaseVal;
    const reqLeaseId =
      typeof rawLease === "string" && rawLease.trim() ? rawLease.trim() : null;
    const rawFenceVal = req.headers["x-fleet-fence-token"];
    const rawFence = Array.isArray(rawFenceVal)
      ? rawFenceVal[0]
      : rawFenceVal;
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

  for (const init of config.initialSlots ?? []) {
    if (!SLOT_ID_RE.test(init.slotId)) {
      throw new RangeError(`Invalid initial slotId '${init.slotId}'`);
    }
    slots.set(init.slotId, {
      slotId: init.slotId,
      state: init.state ?? "frozen",
      installedBundleIds: [...(init.installedBundleIds ?? [])],
      activeLeaseId: null,
      fenceToken: 0,
      startedAtMs,
      lastTransitionAtMs: startedAtMs,
      lastThawDurationMs: null,
      rotationCount: 0,
    });
  }

  function registerSlotWs(slotId: string, sock: Duplex): void {
    let set = wsSocketsBySlot.get(slotId);
    if (!set) {
      set = new Set<Duplex>();
      wsSocketsBySlot.set(slotId, set);
    }
    set.add(sock);
  }

  function unregisterSlotWs(slotId: string, sock: Duplex): void {
    const set = wsSocketsBySlot.get(slotId);
    if (!set) return;
    set.delete(sock);
    if (set.size === 0) wsSocketsBySlot.delete(slotId);
  }

  /** Gracefully flush an RFC 6455 close frame then destroy any lingering sockets for `slotId`. */
  function closeSlotWebSockets(
    slotId: string,
    closeCode = 1001,
    reason = "slot_parked",
  ): void {
    const set = wsSocketsBySlot.get(slotId);
    if (!set || set.size === 0) return;
    const closeFrame = encodeWsCloseFrame(closeCode, reason);
    for (const sock of Array.from(set)) {
      set.delete(sock);
      try {
        if (!sock.destroyed) {
          const fallbackTimer = setTimeout(() => {
            if (!sock.destroyed) {
              sock.destroy();
            }
          }, 250);
          const maybeUnref = (
            fallbackTimer as unknown as { unref?: () => void }
          ).unref;
          if (typeof maybeUnref === "function") {
            maybeUnref.call(fallbackTimer);
          }
          sock.on("close", () => clearTimeout(fallbackTimer));
          sock.end(closeFrame);
        }
      } catch {
        // Ignore already-closed sockets
      }
    }
    wsSocketsBySlot.delete(slotId);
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
      slot = {
        slotId,
        state: "sleeping",
        installedBundleIds: [],
        activeLeaseId: null,
        fenceToken: 0,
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

  /**
   * Ensure the underlying `x86sim` phone exists before cold-boot in ephemeral burst containers
   * (`autoCreateDevice: true`), applying empirically proven 2-vCPU lean tuning when `burstTuning`
   * is enabled (`preset lean`, `wallpaper off`, `widgets off`, `fidelity fast`).
   */
  async function ensureBurstDeviceProvisioned(
    phoneName: string,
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
      const tuningCalls: string[][] = [
        ["aot", "--device", phoneName, "features", "preset", "lean"],
        ["aot", "--device", phoneName, "features", "set", "wallpaper", "off"],
        ["aot", "--device", phoneName, "features", "set", "widgets", "off"],
        ["--phone", phoneName, "fidelity", "fast"],
      ];
      for (const args of tuningCalls) {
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
      uptimeSec: Math.max(0, Math.floor((nowMs - slot.startedAtMs) / 1000)),
      lastThawDurationMs: slot.lastThawDurationMs,
      rotationCount: slot.rotationCount,
    };
  }

  async function runX86SimCommand(
    args: string[],
    timeoutMs = 30_000,
    options?: { stdinText?: string; redactSecret?: boolean },
  ): Promise<{
    binary: X86SimBinaryResolution;
    command: string[];
    env: Record<string, string>;
    stdout: string;
    stderr: string;
    durationMs: number;
  }> {
    const binary = await resolveRawX86SimBinary({
      homeDir: config.homeDir,
      xdgDataHome: config.xdgDataHome,
      envX86SimRoot: config.envX86SimRoot,
      envBin: config.envX86SimBin,
    });
    let detectedVersion: X86SimVersion | null = null;
    if (
      config.disableSharedJitCacheAutosave === undefined &&
      config.maxActiveSlots > 1
    ) {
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

  /**
   * Perform safe slot rotation under `withSlotLock` with `try/catch` recovery so a
   * failed `stop`/`start`/`wait home`/`pause` NEVER wedges `slot.state` in `"rotating"`.
   */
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
    closeSlotWebSockets(slot.slotId, 1001, "slot_rotating");
    slot.state = "rotating";
    slot.activeLeaseId = null;
    // Notify coordinator immediately (best-effort, non-blocking) so it stops routing 15s thaws here.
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
      // Best-effort cleanup so a half-booted simulator is never left running unleased,
      // and slot state transitions cleanly to `"sleeping"` instead of wedging in `"rotating"`.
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

  /**
   * Discover existing `x86sim` simulator instances on host startup via `x86sim device list --json`
   * so agent restarts recover slot inventory instead of resetting `slots` to empty.
   */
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
        slots.set(name, {
          slotId: name,
          state: mapX86SimDeviceState(phone.state ?? "off"),
          installedBundleIds: [],
          activeLeaseId: null,
          fenceToken: 0,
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

  /**
   * Rotate idle `frozen` slots exceeding `maxSlotUptimeSec` (`x86sim#763` <24h ceiling)
   * or `darlingserver` Pss+SwapPss bloat limit (`maxDarlingMemMb`). Never touches `active` slots.
   */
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

  function checkBearerAuth(req: IncomingMessage): boolean {
    if (!config.authToken) return false;
    const header = req.headers.authorization;
    if (!header) return false;
    const match = /^Bearer\s+(.+)$/i.exec(header.trim());
    if (!match) return false;
    return safeTokenEquals(match[1].trim(), config.authToken);
  }

  const server = createServer(async (req, res) => {
    try {
      if (!checkBearerAuth(req)) {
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
          serializeSlot(s, nowMs),
        );
        const rotationRecommendedSlots = Array.from(
          new Set([
            ...slotList
              .filter((s) => s.uptimeSec >= config.maxSlotUptimeSec)
              .map((s) => s.slotId),
            ...darling.bloatedSlots,
          ]),
        ).sort();

        sendJson(res, 200, {
          ok: true,
          nodeId: config.nodeId,
          tier: "bare-metal",
          region: config.region,
          dryRun: config.dryRun,
          uptimeSec: Math.floor((nowMs - startedAtMs) / 1000),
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

      // Slot-scoped data-plane routes (`/slot/:id/<action>` — proxied via `/proxy/:leaseId/slot/:id/<action>`)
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

        // Fast read-only status route (non-blocking, matches existing contract)
        if (method === "GET" && dataAction === "status") {
          sendJson(res, 200, {
            ok: true,
            nodeId: config.nodeId,
            leaseId: req.headers["x-fleet-lease-id"] ?? null,
            slot: serializeSlot(preSlot, Date.now()),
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
        let installStaged: { tmpDir: string; artifactPath: string; filename: string } | null =
          null;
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
          // Pre-check slot existence & lease binding BEFORE streaming up to 100 MiB to disk.
          const preSlot = slots.get(slotId);
          if (!preSlot) {
            sendJson(res, 404, {
              ok: false,
              code: "SLOT_NOT_FOUND",
              message: `Slot '${slotId}' not found`,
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
          const preLeaseCheck = validateProxyLeaseBinding(preSlot, req);
          if (!preLeaseCheck.ok) {
            sendJson(res, preLeaseCheck.status, {
              ok: false,
              code: preLeaseCheck.code,
              message: preLeaseCheck.message,
            });
            return;
          }

          const tmpDir = await mkdtemp(join(tmpdir(), "iosmux-install-"));
          const artifactPath = join(tmpDir, filename);
          try {
            const streamRes = await streamRequestToFile(
              req,
              artifactPath,
              MAX_INSTALL_ARTIFACT_BYTES,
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
            installStaged = { tmpDir, artifactPath, filename };
          } catch (err) {
            await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
            throw err;
          }
        } else if (method === "POST") {
          const parsedBody = await readRequestJson(req);
          if (!parsedBody.ok) {
            sendJson(res, parsedBody.status, {
              ok: false,
              code:
                parsedBody.status === 413
                  ? "PAYLOAD_TOO_LARGE"
                  : "INVALID_REQUEST",
              message: parsedBody.message,
            });
            return;
          }
          jsonBody = parsedBody.data;
        }

        // Validate inputs strictly before acquiring slot lock.
        const validateDataPlaneInput = ():
          | { ok: true }
          | { ok: false; status: number; code: string; message: string } => {
          if (dataAction === "open" || dataAction === "terminate") {
            const bid =
              typeof jsonBody.bundleId === "string"
                ? jsonBody.bundleId.trim()
                : "";
            if (!BUNDLE_ID_RE.test(bid)) {
              return {
                ok: false,
                status: 400,
                code: "INVALID_REQUEST",
                message: "bundleId must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$",
              };
            }
          } else if (dataAction === "tap") {
            const hasCoords =
              jsonBody.x !== undefined || jsonBody.y !== undefined;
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
                typeof jsonBody.target === "string"
                  ? jsonBody.target.trim()
                  : "";
              if (
                !t ||
                t.length > 512 ||
                t.startsWith("-") ||
                /[\r\n\0]/.test(t)
              ) {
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
            const k =
              typeof jsonBody.key === "string" ? jsonBody.key.trim() : "";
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
            if (
              dir !== "up" &&
              dir !== "down" &&
              dir !== "left" &&
              dir !== "right"
            ) {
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
            const u =
              typeof jsonBody.url === "string" ? jsonBody.url.trim() : "";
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
            if (
              jsonBody.service !== undefined &&
              jsonBody.service !== "springboard"
            ) {
              return {
                ok: false,
                status: 400,
                code: "INVALID_REQUEST",
                message: "recover service, if set, must be 'springboard'",
              };
            }
          }
          return { ok: true };
        };

        const inputCheck = validateDataPlaneInput();
        if (!inputCheck.ok) {
          sendJson(res, inputCheck.status, {
            ok: false,
            code: inputCheck.code,
            message: inputCheck.message,
          });
          return;
        }

        try {
          await withSlotLock(slotId, async () => {
          if (res.destroyed || res.writableEnded || res.socket?.destroyed === true) {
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

          const phone = resolvePhoneName(slotId);

          if (dataAction === "open") {
            const bundleId = (jsonBody.bundleId as string).trim();
            const terminateRunning = jsonBody.terminateRunning !== false;
            const args = terminateRunning
              ? ["--phone", phone, "launch", "--terminate-running-process", bundleId]
              : ["--phone", phone, "launch", bundleId];
            let execRes: Awaited<ReturnType<typeof runX86SimCommand>>;
            try {
              execRes = await runX86SimCommand(args, 25_000);
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              if (
                terminateRunning &&
                (msg.includes("unknown") ||
                  msg.includes("unrecognized") ||
                  msg.includes("usage:"))
              ) {
                execRes = await runX86SimCommand(
                  ["--phone", phone, "launch", bundleId],
                  25_000,
                );
              } else {
                throw err;
              }
            }
            await runX86SimCommand(["--phone", phone, "wait", "app", "4"], 6_000).catch(
              () => {},
            );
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
            await runX86SimCommand(
              ["--phone", phone, "terminate", bundleId],
              15_000,
            ).catch(() => {});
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
            const execRes = await runX86SimCommand(
              ["--phone", phone, "snapshot", "--compact"],
              20_000,
            );
            const raw = config.dryRun
              ? `screen 393x852\n@e1 [button] "Continue" (24,700,345,52)\n@e2 [textField] "Email" (24,200,345,44)`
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
            if (config.dryRun) {
              sendBinary(res, 200, "image/png", DRY_RUN_PNG_BYTES, {
                "x-iosmux-capture-source": "dry-run",
              });
              return;
            }
            const shmFrame = await captureSimfbPng(phone, {
              searchDirs: config.simfbDirs,
            });
            if (shmFrame) {
              sendBinary(res, 200, "image/png", shmFrame.png, {
                "x-iosmux-capture-source": "simfb-shm",
                "x-iosmux-capture-ms": String(shmFrame.durationMs),
              });
              return;
            }
            const tmpDir = await mkdtemp(join(tmpdir(), "iosmux-shot-"));
            const pngPath = join(tmpDir, "frame.png");
            try {
              const shotRes = await runX86SimCommand(
                ["--phone", phone, "screenshot", pngPath],
                20_000,
              );
              const pngBytes = await readFile(pngPath);
              sendBinary(res, 200, "image/png", pngBytes, {
                "x-iosmux-capture-source": "x86sim-cli",
                "x-iosmux-capture-ms": String(shotRes.durationMs),
              });
            } finally {
              await rm(tmpDir, { recursive: true, force: true }).catch(() => {});
            }
            return;
          }

          if (dataAction === "tap") {
            let execRes: Awaited<ReturnType<typeof runX86SimCommand>>;
            if (jsonBody.x !== undefined && jsonBody.y !== undefined) {
              const px = Math.round(jsonBody.x as number);
              const py = Math.round(jsonBody.y as number);
              execRes = await runX86SimCommand(
                ["--phone", phone, "tap", String(px), String(py)],
                15_000,
              );
            } else {
              const target = (jsonBody.target as string).trim();
              try {
                execRes = await runX86SimCommand(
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
                  execRes = await runX86SimCommand(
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
            const execRes = await runX86SimCommand(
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
            const execRes = await runX86SimCommand(args, 15_000);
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
            const direction = jsonBody.direction as "up" | "down" | "left" | "right";
            const ratio =
              typeof jsonBody.distanceRatio === "number"
                ? jsonBody.distanceRatio
                : 0.7;
            const execRes = await runX86SimCommand(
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
            const execRes = await runX86SimCommand(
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
            const execRes = await runX86SimCommand(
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
                  raw: shmRes.settled ? `settled (${shmRes.detail})` : `timeout (${shmRes.detail})`,
                  durationMs: shmRes.elapsedMs,
                });
                return;
              }
            }
            const execRes = await runX86SimCommand(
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
              : ["--phone", phone, "logs"];
            const execRes = await runX86SimCommand(args, 20_000);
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
            const execRes = await runX86SimCommand(args, 135_000);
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
            const execRes = await runX86SimCommand(
              ["--phone", phone, "install", installStaged.artifactPath],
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
            sendJson(res, 200, {
              ok: true,
              action: "install",
              dryRun: config.dryRun,
              filename: installStaged.filename,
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
        }
        return;
      }

      // GET /slots
      if (method === "GET" && pathname === "/slots") {
        const nowMs = Date.now();
        sendJson(res, 200, {
          ok: true,
          nodeId: config.nodeId,
          slots: Array.from(slots.values()).map((s) => serializeSlot(s, nowMs)),
        });
        return;
      }

      // GET /x86sim/limits (read-only live host limits probe using raw launcher env)
      if (method === "GET" && pathname === "/x86sim/limits") {
        const execRes = await runX86SimCommand(["limits", "--json"], 15_000);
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
          sendJson(res, bodyOutcome.status, {
            ok: false,
            code:
              bodyOutcome.status === 413
                ? "PAYLOAD_TOO_LARGE"
                : "INVALID_JSON",
            message: bodyOutcome.message,
          });
          return;
        }
        const body = bodyOutcome.data;

        // Fail fast with 409 SLOT_ROTATING before queuing on `withSlotLock` so a 47–165s
        // background idle rotation does not cause 15s thaw timeouts or trip the node breaker.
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

        await withSlotLock(slotId, async () => {
          // For wake actions (`thaw`/`boot`), if the caller already disconnected/timed out while
          // waiting for the slot lock, abort before spawning `x86sim` so we never leak an unleased
          // active simulator. NEVER skip `freeze`/`stop` park commands on disconnect so timed-out
          // parks queued behind a slow boot/rotate still park the simulator safely.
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
              scratchDir: scratchDir(),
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
          const minFence = getMinSlotFence(slotId);
          const slot = getOrCreateSlot(slotId);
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

          // Cold boot / ephemeral container wake:
          // `x86sim start <slotId> --wait 45` + `x86sim --phone <slotId> wait home 120`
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

            closeSlotWebSockets(slotId, 1008, "lease_superseded");
            transitioningSlots.add(slotId);
            const phone = resolvePhoneName(slotId);
            try {
              const provisionRes = await ensureBurstDeviceProvisioned(phone);
              const startRes = await runX86SimCommand(
                ["start", phone, "--wait", String(config.bootWaitSecs)],
                (config.bootWaitSecs + 45) * 1000,
              );
              const executedCommands: string[][] = [
                ...provisionRes.commands,
                startRes.command,
              ];
              let extraWaitMs = 0;
              try {
                const waitRes = await runX86SimCommand(
                  ["--phone", phone, "wait", "home", String(config.homeWaitSecs)],
                  (config.homeWaitSecs + 30) * 1000,
                );
                executedCommands.push(waitRes.command);
                extraWaitMs += waitRes.durationMs;
              } catch (waitErr) {
                if (!config.bootRetryOnce) {
                  throw waitErr;
                }
                // First boot on a fresh data directory can stall once before Home Screen;
                // restart cleanly once and wait again when `X86SIM_BOOT_RETRY_ONCE=1`.
                const restartRes = await runX86SimCommand(
                  ["restart", phone],
                  45_000,
                );
                const retryWaitRes = await runX86SimCommand(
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
                advanceSlotFence(slotId, incomingFence);
              }
              slot.startedAtMs = completedAtMs;
              slot.lastTransitionAtMs = completedAtMs;
              slot.lastThawDurationMs = totalDurationMs;
              if (bundleId && !slot.installedBundleIds.includes(bundleId)) {
                slot.installedBundleIds.push(bundleId);
              }
              // Second synchronous teardown closes any WS that raced before state mutation.
              closeSlotWebSockets(slotId, 1008, "lease_superseded");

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
                slot: serializeSlot(slot, completedAtMs),
                command: startRes.command,
                commands: executedCommands,
                env: startRes.env,
                binary: startRes.binary,
                durationMs: totalDurationMs,
              });
              return;
            } catch (err) {
              // Kill any half-booted simulator process and avoid leaving a phantom warm slot.
              try {
                await runX86SimCommand(["stop", phone], 15_000);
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
              closeSlotWebSockets(slotId, 1001, "slot_boot_failed");
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
          }

          // Warm thaw: real `x86sim v0.18.0` uses positional `x86sim resume <slotId>`.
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
            closeSlotWebSockets(slotId, 1008, "lease_superseded");
            transitioningSlots.add(slotId);
            let execRes: Awaited<ReturnType<typeof runX86SimCommand>>;
            try {
              execRes = await runX86SimCommand(["resume", resolvePhoneName(slotId)]);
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
              advanceSlotFence(slotId, incomingFence);
            }
            slot.lastTransitionAtMs = completedAtMs;
            slot.lastThawDurationMs = execRes.durationMs;
            if (bundleId && !slot.installedBundleIds.includes(bundleId)) {
              slot.installedBundleIds.push(bundleId);
            }
            // Second synchronous teardown closes any WS that raced before state mutation.
            closeSlotWebSockets(slotId, 1008, "lease_superseded");

            sendJson(res, 200, {
              ok: true,
              action: "thaw",
              dryRun: config.dryRun,
              slot: serializeSlot(slot, completedAtMs),
              command: execRes.command,
              env: execRes.env,
              binary: execRes.binary,
              durationMs: execRes.durationMs,
            });
            return;
          }

          // Freeze: ignore stale out-of-order park (older fenceToken / mismatched activeLeaseId),
          // otherwise close active slot WebSockets + positional `x86sim pause <slotId>` and
          // permanently tombstone `incomingFence + 1` so delayed wakes with the same fenceToken
          // can never defeat cancellation.
          if (action === "freeze") {
            if (!force && incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 200, {
                ok: true,
                action: "freeze",
                ignored: true,
                reason: "stale_fence",
                slot: serializeSlot(slot, Date.now()),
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
                slot: serializeSlot(slot, Date.now()),
                activeLeaseId: slot.activeLeaseId,
              });
              return;
            }
            const wasActive = slot.state === "active" || slot.activeLeaseId !== null;
            const tombstoneNext =
              incomingFence !== null
                ? incomingFence + 1
                : force && wasActive && minFence > 0
                  ? minFence + 1
                  : null;
            closeSlotWebSockets(slotId, 1001, "slot_frozen");
            transitioningSlots.add(slotId);
            let execRes: Awaited<ReturnType<typeof runX86SimCommand>>;
            try {
              execRes = await runX86SimCommand(["pause", resolvePhoneName(slotId)]);
            } catch (err) {
              if (!existedBefore) {
                slots.delete(slotId);
              }
              // Out-of-order cancellation arriving before a delayed wake (slot not active yet):
              // tombstone the fence watermark even if `x86sim pause` failed on an unbooted slot.
              if (!wasActive && tombstoneNext !== null) {
                advanceSlotFence(slotId, tombstoneNext);
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
            const completedAtMs = Date.now();
            slot.state = "frozen";
            slot.activeLeaseId = null;
            if (tombstoneNext !== null) {
              advanceSlotFence(slotId, tombstoneNext);
            }
            slot.lastTransitionAtMs = completedAtMs;
            // Second synchronous teardown closes any WS that raced during `x86sim pause`.
            closeSlotWebSockets(slotId, 1001, "slot_frozen");

            sendJson(res, 200, {
              ok: true,
              action: "freeze",
              ignored: false,
              dryRun: config.dryRun,
              slot: serializeSlot(slot, completedAtMs),
              fenceToken: getMinSlotFence(slotId),
              command: execRes.command,
              env: execRes.env,
              binary: execRes.binary,
              durationMs: execRes.durationMs,
            });
            return;
          }

          // Stop: ignore stale out-of-order park, otherwise close WS + positional `x86sim stop <slotId>`
          // and permanently tombstone `incomingFence + 1` against delayed out-of-order wakes.
          if (action === "stop") {
            if (!force && incomingFence !== null && incomingFence < minFence) {
              if (!existedBefore) slots.delete(slotId);
              sendJson(res, 200, {
                ok: true,
                action: "stop",
                ignored: true,
                reason: "stale_fence",
                slot: serializeSlot(slot, Date.now()),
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
                slot: serializeSlot(slot, Date.now()),
                activeLeaseId: slot.activeLeaseId,
              });
              return;
            }
            const wasActive = slot.state === "active" || slot.activeLeaseId !== null;
            const tombstoneNext =
              incomingFence !== null
                ? incomingFence + 1
                : force && wasActive && minFence > 0
                  ? minFence + 1
                  : null;
            closeSlotWebSockets(slotId, 1001, "slot_stopped");
            transitioningSlots.add(slotId);
            let execRes: Awaited<ReturnType<typeof runX86SimCommand>>;
            try {
              execRes = await runX86SimCommand(["stop", resolvePhoneName(slotId)]);
            } catch (err) {
              if (!existedBefore) {
                slots.delete(slotId);
              }
              if (!wasActive && tombstoneNext !== null) {
                advanceSlotFence(slotId, tombstoneNext);
              }
              throw err;
            } finally {
              transitioningSlots.delete(slotId);
            }
            const completedAtMs = Date.now();
            slot.state = "sleeping";
            slot.activeLeaseId = null;
            if (tombstoneNext !== null) {
              advanceSlotFence(slotId, tombstoneNext);
            }
            slot.lastTransitionAtMs = completedAtMs;
            // Second synchronous teardown closes any WS that raced during `x86sim stop`.
            closeSlotWebSockets(slotId, 1001, "slot_stopped");

            sendJson(res, 200, {
              ok: true,
              action: "stop",
              ignored: false,
              dryRun: config.dryRun,
              slot: serializeSlot(slot, completedAtMs),
              fenceToken: getMinSlotFence(slotId),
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
          let rotOut: Awaited<ReturnType<typeof performRotateLocked>>;
          try {
            rotOut = await performRotateLocked(slot, parkState);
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
            slot: serializeSlot(slot, slot.startedAtMs),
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
  });

  // Hardened RFC 6455 WebSocket upgrade endpoint (`/ws/slot/:slotId`) for live control/frame
  // streaming tunneled through `FleetCoordinatorDO` `/proxy/:leaseId/ws/slot/:slotId`.
  server.on("upgrade", (req: IncomingMessage, socket: Duplex, head: Buffer) => {
    const rejectHttp = (statusLine: string, message: string, extraHeaders = "") => {
      try {
        socket.write(
          `HTTP/1.1 ${statusLine}\r\nContent-Type: text/plain\r\n${extraHeaders}Connection: close\r\n\r\n${message}`,
        );
      } catch {
        // Ignore write failures on broken sockets
      }
      socket.destroy();
    };

    try {
      if ((req.method ?? "").toUpperCase() !== "GET") {
        rejectHttp("405 Method Not Allowed", "WebSocket upgrade requires GET");
        return;
      }
      if (!checkBearerAuth(req)) {
        rejectHttp("401 Unauthorized", "Unauthorized");
        return;
      }

      let parsedUrl: URL;
      try {
        parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      } catch {
        rejectHttp("400 Bad Request", "Malformed WebSocket upgrade URL");
        return;
      }

      const wsMatch = /^\/ws\/slot\/([^/]+)$/.exec(parsedUrl.pathname);
      if (!wsMatch) {
        rejectHttp("404 Not Found", "Unknown WebSocket path");
        return;
      }

      const rawUpgrade = req.headers.upgrade;
      const upgradeHeader = (
        Array.isArray(rawUpgrade) ? rawUpgrade.join(",") : (rawUpgrade ?? "")
      )
        .trim()
        .toLowerCase();
      const rawConnection = req.headers.connection;
      const connectionHeader = (
        Array.isArray(rawConnection)
          ? rawConnection.join(",")
          : (rawConnection ?? "")
      ).toLowerCase();
      const rawWsVersion = req.headers["sec-websocket-version"];
      const wsVersion =
        typeof rawWsVersion === "string" ? rawWsVersion.trim() : "";
      const wsKey = req.headers["sec-websocket-key"];

      if (
        upgradeHeader !== "websocket" ||
        !connectionHeader
          .split(",")
          .map((t) => t.trim())
          .includes("upgrade") ||
        typeof wsKey !== "string" ||
        !wsKey.trim()
      ) {
        rejectHttp("400 Bad Request", "Invalid WebSocket upgrade headers");
        return;
      }

      if (wsVersion !== "13") {
        rejectHttp(
          "426 Upgrade Required",
          "Sec-WebSocket-Version: 13 required",
          "Sec-WebSocket-Version: 13\r\n",
        );
        return;
      }

      const slotId = safeDecodeUriComponent(wsMatch[1]);
      if (!slotId || !SLOT_ID_RE.test(slotId)) {
        rejectHttp("400 Bad Request", "Invalid slot ID");
        return;
      }

      const slot = slots.get(slotId);
      if (transitioningSlots.has(slotId)) {
        rejectHttp(
          "409 Conflict",
          `Slot '${slotId}' is currently transitioning; retry after transition completes`,
        );
        return;
      }
      const wsLeaseCheck = validateProxyLeaseBinding(slot, req);
      if (!wsLeaseCheck.ok) {
        rejectHttp(
          `${wsLeaseCheck.status} ${wsLeaseCheck.statusText}`,
          wsLeaseCheck.message,
        );
        return;
      }

      const acceptKey = createHash("sha1")
        .update(`${wsKey.trim()}${WS_MAGIC_GUID}`)
        .digest("base64");

      const responseHeaders = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${acceptKey}`,
        `X-Fleet-Node-Id: ${config.nodeId}`,
        `X-Fleet-Slot-Id: ${slotId}`,
      ];

      // Echo first valid requested subprotocol per RFC 6455 §4.2.2.
      const rawProto = req.headers["sec-websocket-protocol"];
      if (typeof rawProto === "string" && rawProto.trim()) {
        const firstProto = rawProto
          .split(",")
          .map((p) => p.trim())
          .find((p) => WS_PROTOCOL_TOKEN_RE.test(p));
        if (firstProto) {
          responseHeaders.push(`Sec-WebSocket-Protocol: ${firstProto}`);
        }
      }

      responseHeaders.push("", "");
      socket.write(responseHeaders.join("\r\n"));

      registerSlotWs(slotId, socket);
      socket.write(
        encodeWsTextFrame(
          JSON.stringify({
            type: "connected",
            nodeId: config.nodeId,
            slotId,
            leaseId: req.headers["x-fleet-lease-id"] ?? null,
            slotState: slot?.state ?? "unknown",
          }),
        ),
      );

      let pending = head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
      let fragmentedOpcode: number | null = null;
      let fragmentedChunks: Buffer[] = [];
      let fragmentedBytes = 0;
      let closed = false;

      const closeWithCode = (code: number, reason: string) => {
        if (closed) return;
        closed = true;
        unregisterSlotWs(slotId, socket);
        try {
          if (!socket.destroyed) {
            const fallbackTimer = setTimeout(() => {
              if (!socket.destroyed) {
                socket.destroy();
              }
            }, 250);
            const maybeUnref = (
              fallbackTimer as unknown as { unref?: () => void }
            ).unref;
            if (typeof maybeUnref === "function") {
              maybeUnref.call(fallbackTimer);
            }
            socket.on("close", () => clearTimeout(fallbackTimer));
            socket.end(encodeWsCloseFrame(code, reason));
          }
        } catch {
          // Ignore write errors
        }
      };

      const handleCompleteMessage = (opcode: number, payload: Buffer) => {
        if (opcode !== 0x01) return; // Text frames acknowledged as JSON/text
        const text = payload.toString("utf8");
        let parsed: Record<string, unknown> | null = null;
        try {
          const val = JSON.parse(text) as unknown;
          if (val && typeof val === "object") {
            parsed = val as Record<string, unknown>;
          }
        } catch {
          parsed = null;
        }
        const currentSlot = slots.get(slotId);
        socket.write(
          encodeWsTextFrame(
            JSON.stringify({
              type: "ack",
              nodeId: config.nodeId,
              slotId,
              slotState: currentSlot?.state ?? "unknown",
              echo: parsed ?? text,
            }),
          ),
        );
      };

      const drainFrames = () => {
        while (!closed && pending.length > 0) {
          const decoded = decodeWsFrame(pending);
          if (decoded.status === "incomplete") break;
          if (decoded.status === "error") {
            closeWithCode(decoded.closeCode, decoded.reason);
            return;
          }
          pending = pending.subarray(decoded.consumed);

          // Control frames may arrive interleaved inside fragmented messages (RFC 6455 §5.4).
          if (decoded.opcode === 0x08) {
            closeWithCode(1000, "normal_closure");
            return;
          }
          if (decoded.opcode === 0x09) {
            // Ping -> Pong (decoded.payload.length guaranteed <= 125 by decodeWsFrame)
            const pong = Buffer.allocUnsafe(2 + decoded.payload.length);
            pong[0] = 0x8a;
            pong[1] = decoded.payload.length;
            decoded.payload.copy(pong, 2);
            socket.write(pong);
            continue;
          }
          if (decoded.opcode === 0x0a) {
            // Pong — ignore cleanly
            continue;
          }

          // Data & continuation frame reassembly (RFC 6455 §5.4)
          if (decoded.opcode === 0x00) {
            if (fragmentedOpcode === null) {
              closeWithCode(1002, "Unexpected continuation frame");
              return;
            }
            fragmentedBytes += decoded.payload.length;
            if (fragmentedBytes > MAX_WS_FRAME_BYTES) {
              closeWithCode(1009, "Reassembled message exceeds limit");
              return;
            }
            fragmentedChunks.push(decoded.payload);
            if (decoded.fin) {
              const full = Buffer.concat(fragmentedChunks);
              const op = fragmentedOpcode;
              fragmentedOpcode = null;
              fragmentedChunks = [];
              fragmentedBytes = 0;
              handleCompleteMessage(op, full);
            }
            continue;
          }

          // New data frame (0x01 text or 0x02 binary)
          if (fragmentedOpcode !== null) {
            closeWithCode(
              1002,
              "New data frame received before previous fragmented message finished",
            );
            return;
          }
          if (!decoded.fin) {
            fragmentedOpcode = decoded.opcode;
            fragmentedChunks = [decoded.payload];
            fragmentedBytes = decoded.payload.length;
            continue;
          }
          handleCompleteMessage(decoded.opcode, decoded.payload);
        }
      };

      if (pending.length > MAX_WS_PENDING_BYTES) {
        closeWithCode(1009, "Initial WebSocket buffer exceeds limit");
        return;
      }

      drainFrames();
      socket.on("data", (chunk: Buffer) => {
        if (closed) return;
        if (pending.length + chunk.length > MAX_WS_PENDING_BYTES) {
          closeWithCode(1009, "WebSocket input buffer limit exceeded");
          return;
        }
        pending =
          pending.length === 0
            ? Buffer.from(chunk)
            : Buffer.concat([pending, chunk]);
        drainFrames();
      });
      socket.on("close", () => {
        closed = true;
        unregisterSlotWs(slotId, socket);
      });
      socket.on("error", () => {
        closed = true;
        unregisterSlotWs(slotId, socket);
      });
    } catch {
      rejectHttp("400 Bad Request", "Invalid WebSocket upgrade request");
    }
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

  function scheduleUnrefTimer(fn: () => void, delayMs: number): ReturnType<typeof setTimeout> {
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

    // Heartbeat loop is strictly decoupled from slot rotation so 47–165s rotations
    // can NEVER starve heartbeats past HEARTBEAT_STALE_MS (90s).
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
    for (const slotId of Array.from(wsSocketsBySlot.keys())) {
      closeSlotWebSockets(slotId, 1001, "agent_shutdown");
    }
    await new Promise<void>((resolveClose, rejectClose) => {
      if (!server.listening) {
        resolveClose();
        return;
      }
      server.close((err) => {
        if (err) rejectClose(err);
        else resolveClose();
      });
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
    burstTuning:
      process.env.X86SIM_BURST_TUNING === "1" ||
      process.env.X86SIM_BURST_TUNING === "true",
    bootRetryOnce:
      process.env.X86SIM_BOOT_RETRY_ONCE === "1" ||
      process.env.X86SIM_BOOT_RETRY_ONCE === "true",
    disableSharedJitCacheAutosave: (() => {
      const raw = process.env.FLEET_DISABLE_SHARED_JITCACHE_AUTOSAVE?.trim().toLowerCase();
      if (!raw || raw === "auto") return undefined;
      if (raw === "1" || raw === "true") return true;
      if (raw === "0" || raw === "false") return false;
      return undefined;
    })(),
    dryRun,
  });

  // Reconcile existing host `x86sim` simulators on startup so restarts preserve pool state.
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

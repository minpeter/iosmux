// MIT License — Copyright (c) 2026 minpeter
//
// Async Linux `/proc` & cgroup v2 telemetry for `node-agent`:
// - `/proc/meminfo` parsing (`MemAvailable` + fallback)
// - Bounded-concurrency async `darlingserver` process & PSS/SwapPss inspection
// - Symlink-safe (`lstat`) stale `x86sim-jetsam` / `x86sim-suspended` mark pruner

import { lstat, readdir, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";

import { round2, SLOT_ID_RE } from "./x86sim-cli.ts";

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

const PROC_READ_CONCURRENCY = 16;

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  const workerCount = Math.min(Math.max(1, concurrency), items.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIndex;
      if (idx >= items.length) return;
      nextIndex = idx + 1;
      results[idx] = await fn(items[idx]);
    }
  }

  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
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
 * (e.g. `.../a64prefix-sim-01/...` -> `sim-01`).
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

/** Reset cached `darlingserver` PID/smaps telemetry (primarily for deterministic tests). */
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

async function collectCgroupDarlingCandidatePids(): Promise<{
  foundAnyScope: boolean;
  pids: number[];
}> {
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
      entries = await readdir(root);
    } catch {
      continue;
    }
    const scopeProcs = await mapWithConcurrency(
      entries,
      PROC_READ_CONCURRENCY,
      async (name) => {
        try {
          return await readFile(join(root, name, "cgroup.procs"), "utf8");
        } catch {
          return null;
        }
      },
    );
    for (const raw of scopeProcs) {
      if (raw === null) continue;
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

async function discoverDarlingPidsByProcCommScan(procDir: string): Promise<number[]> {
  let entries: string[];
  try {
    entries = await readdir(procDir);
  } catch {
    return [];
  }
  const numericEntries = entries.filter(isNumericEntry);
  const matches = await mapWithConcurrency(
    numericEntries,
    PROC_READ_CONCURRENCY,
    async (entry) => {
      try {
        const comm = await readFile(join(procDir, entry, "comm"), "utf8");
        return comm.includes("darlingserver") ? Number.parseInt(entry, 10) : null;
      } catch {
        return null;
      }
    },
  );
  const found: number[] = [];
  for (const pid of matches) {
    if (pid !== null) found.push(pid);
  }
  return found;
}

/**
 * Inspect `darlingserver` processes in `/proc` asynchronously with bounded concurrency
 * for per-slot & aggregate PSS/RSS/SwapPss bloat so 50-slot heartbeats never block the event loop.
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
    bypassCache || !isRealProc ? 0 : (options?.smapsCacheTtlMs ?? 30_000);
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
    const cg = await collectCgroupDarlingCandidatePids();
    const pidSet = new Set<number>(cg.pids);

    if (
      !cg.foundAnyScope ||
      nowMs - DARLING_LAST_FULL_SCAN_MS >= fullScanIntervalMs
    ) {
      const scanned = await discoverDarlingPidsByProcCommScan(procDir);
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
      entries = await readdir(procDir);
    } catch {
      return emptyReport;
    }
    for (let i = 0; i < entries.length; i += 1) {
      const e = entries[i];
      if (isNumericEntry(e)) {
        candidatePids.push(Number.parseInt(e, 10));
      }
    }
    checkCmdlineFallbackOnNonMatch = !isRealProc && candidatePids.length <= 64;
  }

  const maxMemKb = maxMemMb > 0 ? maxMemMb * 1024 : 0;
  const alivePids = new Set<number>();

  const inspected = await mapWithConcurrency(
    candidatePids,
    PROC_READ_CONCURRENCY,
    async (pid): Promise<DarlingProcessInfo | null> => {
      const pidDir = join(procDir, String(pid));

      let comm: string;
      try {
        comm = (await readFile(join(pidDir, "comm"), "utf8")).trim();
      } catch {
        DARLING_FALLBACK_PIDS.delete(pid);
        DARLING_SMAPS_CACHE.delete(pid);
        return null;
      }

      let cmdline = "";
      const commMatched = comm.includes("darlingserver");
      if (!commMatched) {
        if (!checkCmdlineFallbackOnNonMatch) return null;
        try {
          cmdline = await readFile(join(pidDir, "cmdline"), "utf8");
        } catch {
          return null;
        }
        if (!cmdline.includes("darlingserver")) return null;
      } else {
        try {
          cmdline = await readFile(join(pidDir, "cmdline"), "utf8");
        } catch {
          // Ignore vanished or inaccessible cmdline
        }
      }

      alivePids.add(pid);

      let rssKb = 0;
      let vmSwapKb = 0;
      try {
        const statusRaw = await readFile(join(pidDir, "status"), "utf8");
        rssKb = parseKbField(statusRaw, "VmRSS");
        vmSwapKb = parseKbField(statusRaw, "VmSwap");
      } catch {
        return null;
      }

      let pssKb = rssKb;
      let swapPssKb = vmSwapKb;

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
            const smapsRaw = await readFile(
              join(pidDir, "smaps_rollup"),
              "utf8",
            );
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

      return {
        pid,
        comm,
        slotId: extractSlotIdFromDarlingCmdline(cmdline),
        rssMb: round2(rssKb / 1024),
        pssMb,
        swapPssMb,
        totalMemMb,
        vmSwapMb: round2(vmSwapKb / 1024),
      };
    },
  );

  const processes: DarlingProcessInfo[] = [];
  for (const proc of inspected) {
    if (proc !== null) processes.push(proc);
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
  await mapWithConcurrency(hostPids, PROC_READ_CONCURRENCY, async (lpid) => {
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
  });
  if (live.size === 0) {
    return { kind: "unknown", reason: "running init yielded zero guest Darwin PIDs" };
  }
  return { kind: "live", pids: live };
}

/**
 * Symlink-safe stale jetsam mark GC: prune stale numeric PID mark files under
 * `<scratch>/a64prefix-<slotId>/private/var/run/x86sim-{jetsam,suspended}/`
 * older than `minAgeMs` (default 120s).
 *
 * Security invariants:
 * - Validates `SLOT_ID_RE` to block path traversal by programmatic callers.
 * - Fails closed unless prefix is confirmed stopped (no live `.init.pid`), eliminating
 *   guest-side symlink swap TOCTOU races in Node's path-based `unlink()`.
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

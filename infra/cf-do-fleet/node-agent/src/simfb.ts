// MIT License — Copyright (c) 2026 minpeter
//
// Async SIMFB v1/v2/v3 shared-memory framebuffer reader, async PNG encoder,
// and screen geometry / fidelity scale helpers for `node-agent`.

import { open, stat, type FileHandle } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { deflate, type ZlibOptions } from "node:zlib";

const deflateAsync = promisify(
  deflate as (
    buf: Uint8Array | string,
    options: ZlibOptions,
    cb: (err: Error | null, result: Buffer) => void,
  ) => void,
);

export type SlotFidelity = "fast" | "high";

export const FIDELITY_DEFAULT_SCALE: Readonly<Record<SlotFidelity, number>> =
  Object.freeze({
    fast: 2,
    high: 3,
  });

export const DEFAULT_SCREEN_POINT_WIDTH = 393;
export const DEFAULT_SCREEN_POINT_HEIGHT = 852;

export interface ScreenGeometry {
  pointWidth: number;
  pointHeight: number;
  scale: number;
  fidelity: SlotFidelity;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/** Resolve pixel scale for a given fidelity (`fast` -> 2, `high` -> 3). */
export function resolveFidelityScale(fidelity: SlotFidelity): number {
  return FIDELITY_DEFAULT_SCALE[fidelity];
}

/** Compute logical point dimensions and scale from captured pixel dimensions + fidelity. */
export function resolveScreenGeometryFromPixels(
  pixelWidth: number,
  pixelHeight: number,
  fidelity: SlotFidelity,
): ScreenGeometry {
  const scale = resolveFidelityScale(fidelity);
  return {
    pointWidth: round2(pixelWidth / scale),
    pointHeight: round2(pixelHeight / scale),
    scale,
    fidelity,
  };
}

/** Parse PNG IHDR width & height from an in-memory PNG buffer (returns `null` if invalid). */
export function parsePngDimensions(
  png: Uint8Array,
): { width: number; height: number } | null {
  if (png.byteLength < 24) return null;
  if (
    png[0] !== 137 ||
    png[1] !== 80 ||
    png[2] !== 78 ||
    png[3] !== 71 ||
    png[4] !== 13 ||
    png[5] !== 10 ||
    png[6] !== 26 ||
    png[7] !== 10
  ) {
    return null;
  }
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  if (width === 0 || height === 0) return null;
  return { width, height };
}

/** Build `X-Screen-*` response headers matching `contract-fixtures.json`. */
export function buildScreenGeometryHeaders(
  geometry: Pick<ScreenGeometry, "pointWidth" | "pointHeight" | "scale">,
): Record<string, string> {
  return {
    "x-screen-point-width": String(geometry.pointWidth),
    "x-screen-point-height": String(geometry.pointHeight),
    "x-screen-scale": String(geometry.scale),
  };
}

// ============================================================================
// Async `SIMFB` v1/v2/v3 shared-memory framebuffer reader (pure MIT Node)
// Reads `/dev/shm/x86sim-a64-<phone>-simfb.ring` directly without spawning an
// `x86sim` subprocess or blocking the Node event loop.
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
  handle: FileHandle;
  writable: boolean;
  dev: number;
  ino: number;
  size: number;
  version: number;
  nslots: number;
  slotBytes: number;
}

const SIMFB_RING_CACHE = new Map<string, CachedSimfbRing>();

/** Close all cached `SIMFB` SHM ring file handles cleanly. */
export function closeSimfbRingCache(): void {
  for (const entry of SIMFB_RING_CACHE.values()) {
    void entry.handle.close().catch(() => {});
  }
  SIMFB_RING_CACHE.clear();
}

/** Locate the `SIMFB` shared-memory ring file for a phone name (strictly path-traversal safe). */
export async function locateSimfbRingPath(
  phone: string,
  searchDirs?: string[],
): Promise<string | null> {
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
        const st = await stat(candidate);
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

async function openOrGetCachedSimfbRing(
  ringPath: string,
): Promise<CachedSimfbRing | null> {
  let st: { dev: number; ino: number; size: number; isFile(): boolean };
  try {
    st = await stat(ringPath);
  } catch {
    const stale = SIMFB_RING_CACHE.get(ringPath);
    if (stale) {
      SIMFB_RING_CACHE.delete(ringPath);
      await stale.handle.close().catch(() => {});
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
    SIMFB_RING_CACHE.delete(ringPath);
    await existing.handle.close().catch(() => {});
  }

  let handle: FileHandle;
  let writable = false;
  try {
    handle = await open(ringPath, "r+");
    writable = true;
  } catch {
    try {
      handle = await open(ringPath, "r");
      writable = false;
    } catch {
      return null;
    }
  }

  const hdrBuf = Buffer.allocUnsafe(256);
  try {
    const { bytesRead } = await handle.read(hdrBuf, 0, 256, 0);
    if (bytesRead < 256) {
      await handle.close().catch(() => {});
      return null;
    }
  } catch {
    await handle.close().catch(() => {});
    return null;
  }

  const magic = hdrBuf.readUInt32LE(SIMFB_OFF_MAGIC);
  if (magic !== SIMFB_MAGIC_LE && magic !== SIMFB_MAGIC_BE) {
    await handle.close().catch(() => {});
    return null;
  }
  const version = hdrBuf.readUInt32LE(SIMFB_OFF_VERSION);
  if (version < 1 || version > 3) {
    await handle.close().catch(() => {});
    return null;
  }
  const nslots = hdrBuf.readUInt32LE(SIMFB_OFF_NSLOTS);
  if (nslots < 1 || nslots > SIMFB_MAX_NSLOTS) {
    await handle.close().catch(() => {});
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
    await handle.close().catch(() => {});
    return null;
  }

  // Re-check cache in case a concurrent async open populated it first.
  const raced = SIMFB_RING_CACHE.get(ringPath);
  if (
    raced &&
    raced.dev === st.dev &&
    raced.ino === st.ino &&
    raced.size === st.size
  ) {
    await handle.close().catch(() => {});
    return raced;
  }

  const entry: CachedSimfbRing = {
    path: ringPath,
    handle,
    writable,
    dev: st.dev,
    ino: st.ino,
    size: st.size,
    version,
    nslots,
    slotBytes,
  };
  SIMFB_RING_CACHE.set(ringPath, entry);
  return entry;
}

async function bumpSimfbWantNs(
  ring: CachedSimfbRing,
  horizonNs: bigint = SIMFB_WANT_HORIZON_NS,
): Promise<void> {
  if (!ring.writable) return;
  const wantBuf = Buffer.allocUnsafe(8);
  try {
    const targetNs = BigInt(Date.now()) * 1_000_000n + horizonNs;
    const { bytesRead } = await ring.handle.read(
      wantBuf,
      0,
      8,
      SIMFB_OFF_WANT_NS,
    );
    if (bytesRead === 8) {
      const current = wantBuf.readBigUInt64LE(0);
      if (targetNs > current) {
        wantBuf.writeBigUInt64LE(targetNs, 0);
        await ring.handle.write(wantBuf, 0, 8, SIMFB_OFF_WANT_NS);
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
      const { bytesRead } = await ring.handle.read(
        heldBuf,
        0,
        8,
        SIMFB_OFF_HELD,
      );
      if (bytesRead !== 8) return;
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
 * Capture a PNG screenshot asynchronously from the `SIMFB` SHM ring file in memory.
 * Uses `fs.promises.open` + async `zlib.deflate` so live captures never block the event loop.
 * Returns `null` if the ring is absent, empty, or invalid so callers fall back to `x86sim screenshot`.
 */
export async function captureSimfbPng(
  phone: string,
  options?: { searchDirs?: string[]; readOnly?: boolean },
): Promise<SimfbCapturedPng | null> {
  const t0 = performance.now();
  const ringPath = await locateSimfbRingPath(phone, options?.searchDirs);
  if (!ringPath) return null;
  const ring = await openOrGetCachedSimfbRing(ringPath);
  if (!ring) return null;

  if (!options?.readOnly) {
    await bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
    await waitSimfbIfHeld(ring);
  }

  const hdrBuf = Buffer.allocUnsafe(256);
  const seqCheckBuf = Buffer.allocUnsafe(8);

  for (let attempt = 0; attempt < SIMFB_MAX_SNAPSHOT_RETRIES; attempt += 1) {
    let bytesRead: number;
    try {
      ({ bytesRead } = await ring.handle.read(hdrBuf, 0, 256, 0));
    } catch {
      return null;
    }
    if (bytesRead < 256) return null;

    const latest = hdrBuf.readBigUInt64LE(SIMFB_OFF_LATEST);
    if (latest === SIMFB_U64_MAX) return null;
    const slotIdx = Number(latest % BigInt(ring.nslots));
    const slotHdrOff = SIMFB_OFF_SLOTS_BASE + slotIdx * SIMFB_SLOT_HDR_SIZE;
    const seqBefore = hdrBuf.readBigUInt64LE(slotHdrOff);
    if (seqBefore === 0n) return null;

    const width = hdrBuf.readUInt32LE(slotHdrOff + 16);
    const height = hdrBuf.readUInt32LE(slotHdrOff + 20);
    const stride = hdrBuf.readUInt32LE(slotHdrOff + 24);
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
    const rawSlot = Buffer.allocUnsafe(neededBytes);

    try {
      let readTotal = 0;
      while (readTotal < neededBytes) {
        const res = await ring.handle.read(
          rawSlot,
          readTotal,
          neededBytes - readTotal,
          dataOff + readTotal,
        );
        if (res.bytesRead <= 0) return null;
        readTotal += res.bytesRead;
      }
      const seqRes = await ring.handle.read(seqCheckBuf, 0, 8, slotHdrOff);
      if (seqRes.bytesRead !== 8) return null;
    } catch {
      return null;
    }

    const seqAfter = seqCheckBuf.readBigUInt64LE(0);
    if (seqAfter !== seqBefore) {
      continue;
    }

    const rgbRowStride = width * 3 + 1;
    const scanlines = Buffer.allocUnsafe(height * rgbRowStride);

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

    const idat = await deflateAsync(scanlines, { level: 1 });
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

async function snapshotSimfbBodyLuma(
  ring: CachedSimfbRing,
): Promise<SimfbBodyFingerprint | null> {
  const SAMPLE_W = 32;
  const SAMPLE_H = 64;
  const hdrBuf = Buffer.allocUnsafe(256);
  const seqCheckBuf = Buffer.allocUnsafe(8);

  for (let attempt = 0; attempt < SIMFB_MAX_SNAPSHOT_RETRIES; attempt += 1) {
    let bytesRead: number;
    try {
      ({ bytesRead } = await ring.handle.read(hdrBuf, 0, 256, 0));
    } catch {
      return null;
    }
    if (bytesRead < 256) return null;

    const latest = hdrBuf.readBigUInt64LE(SIMFB_OFF_LATEST);
    if (latest === SIMFB_U64_MAX) return null;
    const slotIdx = Number(latest % BigInt(ring.nslots));
    const slotHdrOff = SIMFB_OFF_SLOTS_BASE + slotIdx * SIMFB_SLOT_HDR_SIZE;
    const seqBefore = hdrBuf.readBigUInt64LE(slotHdrOff);
    if (seqBefore === 0n) return null;

    const width = hdrBuf.readUInt32LE(slotHdrOff + 16);
    const height = hdrBuf.readUInt32LE(slotHdrOff + 20);
    const stride = hdrBuf.readUInt32LE(slotHdrOff + 24);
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
    const rowBuf = Buffer.allocUnsafe(rowBytes);

    const yStart = Math.floor((height * 6) / 100);
    const bodyH = Math.max(1, height - yStart);
    const luma = new Uint8Array(SAMPLE_W * SAMPLE_H);
    let outIdx = 0;

    try {
      for (let sy = 0; sy < SAMPLE_H; sy += 1) {
        const y = yStart + Math.floor((sy * bodyH) / SAMPLE_H);
        const r = await ring.handle.read(rowBuf, 0, rowBytes, dataOff + y * stride);
        if (r.bytesRead < rowBytes) return null;
        for (let sx = 0; sx < SAMPLE_W; sx += 1) {
          const off = Math.floor((sx * width) / SAMPLE_W) * 4;
          const b = rowBuf[off];
          const g = rowBuf[off + 1];
          const rr = rowBuf[off + 2];
          luma[outIdx] = (77 * rr + 150 * g + 29 * b) >> 8;
          outIdx += 1;
        }
      }
      const seqRes = await ring.handle.read(seqCheckBuf, 0, 8, slotHdrOff);
      if (seqRes.bytesRead !== 8) return null;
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
 * Zero-subprocess visual settle detector reading asynchronously from the `SIMFB` SHM ring.
 * Matches `iosmux-driver-x86sim::simfb::wait_still_from_path` (`250ms` quiet window below 6%
 * status bar, `meanL1 <= 1.2` noise floor). Returns `null` if the ring is unavailable.
 */
export async function waitStillSimfbShm(
  phone: string,
  timeoutSecs: number,
  options?: { searchDirs?: string[]; quietWindowMs?: number; pollIntervalMs?: number },
): Promise<SimfbWaitStillResult | null> {
  const ringPath = await locateSimfbRingPath(phone, options?.searchDirs);
  if (!ringPath) return null;
  const ring = await openOrGetCachedSimfbRing(ringPath);
  if (!ring) return null;

  const startMs = performance.now();
  const timeoutMs = Math.max(1, timeoutSecs) * 1000;
  const quietWindowMs = options?.quietWindowMs ?? 250;
  const pollIntervalMs = options?.pollIntervalMs ?? 25;
  const deadlineMs = startMs + timeoutMs;

  await bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
  await waitSimfbIfHeld(ring);

  let prevFp = await snapshotSimfbBodyLuma(ring);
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

    await bumpSimfbWantNs(ring, SIMFB_WANT_HORIZON_NS);
    const untilQuiet = quietWindowMs - (now - lastChangeMs);
    const slice = Math.max(5, Math.min(pollIntervalMs, remaining, untilQuiet));
    await new Promise<void>((r) => setTimeout(r, slice));

    const curFp = await snapshotSimfbBodyLuma(ring);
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

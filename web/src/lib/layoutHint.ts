import { meterOf, parseDetail, streamActionForDevice } from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import type { DeviceOverview, OverviewResponse } from '@/types';

const STORAGE_KEY = 'iosmux.layout-hint.v1';

export interface SkeletonDeviceHint {
  kind: string;
  pw: number;
  ph: number;
  selected?: boolean;
}

export interface SkeletonRackHint {
  host: string;
  hasLock: boolean;
  slotCount: number;
  devices: SkeletonDeviceHint[];
}

export interface LayoutHint {
  version?: string;
  racks: SkeletonRackHint[];
  selected: {
    kind: string;
    pw: number;
    ph: number;
    hasStreamAction: boolean;
    meterCount: number;
  };
}

/**
 * Default cold-start structural hint representing a standard multi-host iOS fleet
 * so initial loads without cached state still align closely with the settled workspace.
 */
export const DEFAULT_LAYOUT_HINT: LayoutHint = {
  racks: [
    {
      host: 'remote',
      hasLock: true,
      slotCount: 2,
      devices: [
        { kind: 'iphone_sim', pw: 402, ph: 874 },
        { kind: 'ipad_sim', pw: 1032, ph: 1376 },
      ],
    },
    {
      host: 'local',
      hasLock: false,
      slotCount: 0,
      devices: [
        { kind: 'iphone_sim', pw: 402, ph: 874 },
        { kind: 'x86sim_watch', pw: 205, ph: 251 },
        { kind: 'x86sim_vision', pw: 1280, ph: 720 },
        { kind: 'physical_iphone', pw: 402, ph: 874, selected: true },
      ],
    },
  ],
  selected: {
    kind: 'physical_iphone',
    pw: 402,
    ph: 874,
    hasStreamAction: false,
    meterCount: 0,
  },
};

function isFinitePos(n: unknown): n is number {
  return typeof n === 'number' && Number.isFinite(n) && n > 0;
}

export function readLayoutHint(): LayoutHint {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_LAYOUT_HINT;
    const parsed = JSON.parse(raw) as Partial<LayoutHint>;
    if (!Array.isArray(parsed.racks) || !parsed.racks.length || !parsed.selected) {
      return DEFAULT_LAYOUT_HINT;
    }
    const racks: SkeletonRackHint[] = [];
    for (const r of parsed.racks.slice(0, 6)) {
      if (!r || !Array.isArray(r.devices) || !r.devices.length) continue;
      const devices: SkeletonDeviceHint[] = r.devices.slice(0, 16).map((d) => ({
        kind: typeof d?.kind === 'string' ? d.kind : 'iphone_sim',
        pw: isFinitePos(d?.pw) ? d.pw : 402,
        ph: isFinitePos(d?.ph) ? d.ph : 874,
        selected: Boolean(d?.selected),
      }));
      racks.push({
        host: typeof r.host === 'string' ? r.host : '',
        hasLock: Boolean(r.hasLock),
        slotCount:
          typeof r.slotCount === 'number' && Number.isFinite(r.slotCount)
            ? Math.max(0, Math.min(12, Math.round(r.slotCount)))
            : 0,
        devices,
      });
    }
    if (!racks.length) return DEFAULT_LAYOUT_HINT;
    return {
      version: typeof parsed.version === 'string' ? parsed.version : undefined,
      racks,
      selected: {
        kind: typeof parsed.selected.kind === 'string' ? parsed.selected.kind : 'physical_iphone',
        pw: isFinitePos(parsed.selected.pw) ? parsed.selected.pw : 402,
        ph: isFinitePos(parsed.selected.ph) ? parsed.selected.ph : 874,
        hasStreamAction: Boolean(parsed.selected.hasStreamAction),
        meterCount:
          typeof parsed.selected.meterCount === 'number' &&
          Number.isFinite(parsed.selected.meterCount)
            ? Math.max(0, Math.min(4, Math.round(parsed.selected.meterCount)))
            : 0,
      },
    };
  } catch {
    return DEFAULT_LAYOUT_HINT;
  }
}

export function buildLayoutHint(
  data: OverviewResponse,
  selectedDevice: DeviceOverview | null,
  dimsMap: Record<string, [number, number]>,
): LayoutHint | null {
  const devices = data.devices || [];
  if (!devices.length) return null;

  const racksMap = new Map<string, DeviceOverview[]>();
  for (const d of devices) {
    const key = d.host || '';
    const existing = racksMap.get(key);
    if (existing) existing.push(d);
    else racksMap.set(key, [d]);
  }

  const hostLocks = data.host_locks || [];
  const racks: SkeletonRackHint[] = [...racksMap.entries()].map(([host, list]) => {
    const lock = hostLocks.find((l) => l.host === host);
    const slotCount = lock
      ? Math.max(
          Number(lock.max_concurrent_sims) || 0,
          ...(Array.isArray(lock.active_crawl_slots)
            ? lock.active_crawl_slots.map((s) => s + 1)
            : []),
          0,
        )
      : 0;
    return {
      host,
      hasLock: Boolean(lock),
      slotCount: Math.min(slotCount, 12),
      devices: list.map((d) => {
        const [pw, ph] = sizeOfDevice(d, dimsMap);
        return {
          kind: d.kind || 'iphone_sim',
          pw,
          ph,
          selected: selectedDevice ? d.id === selectedDevice.id : false,
        };
      }),
    };
  });

  const target = selectedDevice ?? devices[0];
  const [pw, ph] = sizeOfDevice(target, dimsMap);
  const meterCount = (target.details || [])
    .flatMap(parseDetail)
    .reduce((acc, entry) => acc + (meterOf(entry) ? 1 : 0), 0);

  return {
    version: data.version,
    racks,
    selected: {
      kind: target.kind || 'physical_iphone',
      pw,
      ph,
      hasStreamAction: Boolean(streamActionForDevice(target)),
      meterCount: Math.min(meterCount, 4),
    },
  };
}

export function saveLayoutHint(
  data: OverviewResponse,
  selectedDevice: DeviceOverview | null,
  dimsMap: Record<string, [number, number]>,
): void {
  const hint = buildLayoutHint(data, selectedDevice, dimsMap);
  if (!hint) return;
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(hint));
  } catch {
    // storage blocked
  }
}

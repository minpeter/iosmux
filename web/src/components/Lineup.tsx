import { type CSSProperties, type ReactElement, useEffect, useState } from 'react';
import { SlotPips } from '@/components/Controls';
import { DeviceSilhouette } from '@/components/DeviceSilhouette';
import { Icon } from '@/components/SvgDefs';
import { hostBusy, statusOf, toneOf } from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import type { DeviceOverview, HostLockOverview, LeaseOverview } from '@/types';

function compactHostBusy(label: string): string {
  if (/phase A/i.test(label)) return 'Phase A';
  if (/phase B/i.test(label)) return 'Phase B';
  return label;
}

export function Lineup({
  loaded,
  syncErr,
  devices,
  hostLocks,
  leases,
  dimsMap,
  selectedId,
  onSelect,
}: {
  loaded: boolean;
  syncErr: string | null;
  devices: DeviceOverview[];
  hostLocks: HostLockOverview[];
  leases: LeaseOverview[];
  dimsMap: Record<string, [number, number]>;
  selectedId: string | null;
  onSelect: (id: string) => void;
}): ReactElement {
  const [viewportH, setViewportH] = useState<number>(() =>
    typeof window !== 'undefined' ? window.innerHeight : 900,
  );

  useEffect(() => {
    const onResize = () => setViewportH(window.innerHeight);
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
  }, []);

  if (!loaded) {
    return (
      <nav className="lineup" id="lineup" aria-label="Devices">
        <p className="blank">
          {syncErr ? `Can’t reach iosmux: ${syncErr}. Retrying…` : 'Reading devices…'}
        </p>
      </nav>
    );
  }

  if (!devices.length) {
    return (
      <nav className="lineup" id="lineup" aria-label="Devices">
        <p className="blank">
          No devices configured. Run <span className="mono">iosmux init</span> and restart{' '}
          <span className="mono">iosmux ui</span>.
        </p>
      </nav>
    );
  }

  const racks = new Map<string, DeviceOverview[]>();
  for (const d of devices) {
    const key = d.host || '';
    const existing = racks.get(key);
    if (existing) existing.push(d);
    else racks.set(key, [d]);
  }

  const room = devices.length > 12 ? 30 : viewportH < 760 || devices.length > 8 ? 38 : 46;
  const tallest = Math.max(...devices.map((d) => sizeOfDevice(d, dimsMap)[1]));
  let n = 0;

  return (
    <nav className="lineup" id="lineup" aria-label="Devices">
      {[...racks.entries()].map(([host, list]) => {
        const lock = hostLocks.find((l) => l.host === host);
        const busyLabel = lock ? hostBusy(lock) : '';
        const shortBusy = busyLabel ? compactHostBusy(busyLabel) : '';
        return (
          <section
            key={`r:${host}`}
            className="rack"
            style={{ '--n': list.length } as CSSProperties}
            aria-label={host || 'This machine'}
          >
            <header>
              <b>{host || 'This machine'}</b>
              {lock ? (
                <span className="rack-meta" title={busyLabel || 'Idle'}>
                  <SlotPips lock={lock} />
                  {shortBusy ? <span className="busy">{shortBusy}</span> : null}
                </span>
              ) : null}
            </header>
            <div className="cells">
              {list.map((d) => {
                n += 1;
                const hotkey = n;
                const lease = leases.find((l) => l.device_id === d.id);
                const [w, ht] = sizeOfDevice(d, dimsMap);
                const selected = d.id === selectedId;
                return (
                  <button
                    key={d.id}
                    type="button"
                    className={`cell is-${toneOf(d)}`}
                    data-id={d.id}
                    data-n={hotkey}
                    aria-pressed={selected ? 'true' : 'false'}
                    title={`${d.id}${hotkey < 10 ? ` (press ${hotkey})` : ''}`}
                    onClick={() => onSelect(d.id)}
                  >
                    <span className="sil" style={{ height: room + 8 }}>
                      <DeviceSilhouette
                        kind={d.kind}
                        width={w}
                        height={ht}
                        room={room}
                        tallest={tallest}
                      />
                    </span>
                    <span className="nm">{d.id}</span>
                    <span className="st">
                      {lease ? (
                        <>
                          <Icon name="lock" />
                          <span className="sr">Leased,</span>
                        </>
                      ) : null}
                      {statusOf(d)}
                    </span>
                  </button>
                );
              })}
            </div>
          </section>
        );
      })}
    </nav>
  );
}

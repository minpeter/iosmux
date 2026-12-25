import { type CSSProperties, type ReactElement, useEffect, useState } from 'react';
import { SlotPips } from '@/components/Controls';
import { DeviceSilhouette } from '@/components/DeviceSilhouette';
import { Icon } from '@/components/SvgDefs';
import { hostBusy, statusOf, toneOf } from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import type { LayoutHint } from '@/lib/layoutHint';
import type { DeviceOverview, HostLockOverview, LeaseOverview } from '@/types';

function compactHostBusy(label: string): string {
  if (/phase A/i.test(label)) return 'Phase A';
  if (/phase B/i.test(label)) return 'Phase B';
  return label;
}

export function Lineup({
  loaded,
  syncErr,
  layoutHint,
  devices,
  hostLocks,
  leases,
  dimsMap,
  selectedId,
  onSelect,
}: {
  loaded: boolean;
  syncErr: string | null;
  layoutHint: LayoutHint;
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
    if (syncErr) {
      return (
        <nav className="lineup" id="lineup" aria-label="Devices">
          <p className="blank">{`Can’t reach iosmux: ${syncErr}. Retrying…`}</p>
        </nav>
      );
    }

    const totalHintDevices = layoutHint.racks.reduce((sum, r) => sum + r.devices.length, 0);
    const room =
      totalHintDevices > 12 ? 32 : viewportH < 760 || totalHintDevices > 8 ? 40 : 48;
    const tallest = Math.max(
      1,
      ...layoutHint.racks.flatMap((r) => r.devices.map((d) => d.ph)),
    );

    return (
      <nav
        className="lineup is-loading"
        id="lineup"
        aria-label="Devices"
        aria-busy="true"
        data-skeleton="true"
      >
        {layoutHint.racks.map((rack, rIdx) => (
          <section
            key={`sk-rack-${rIdx}`}
            className="rack"
            style={{ '--n': rack.devices.length } as CSSProperties}
            aria-hidden="true"
          >
            <header>
              <span
                className="skel skel-host"
                data-skeleton="true"
                style={{ width: rIdx === 0 ? 52 : 76 }}
              />
              {rack.hasLock && rack.slotCount > 0 ? (
                <span className="pips skel-pips">
                  {Array.from({ length: Math.min(rack.slotCount, 6) }, (_, pIdx) => (
                    <i key={pIdx} />
                  ))}
                </span>
              ) : null}
            </header>
            <div className="cells">
              {rack.devices.map((d, dIdx) => (
                <div
                  key={`sk-cell-${rIdx}-${dIdx}`}
                  className={`cell cell-skel${d.selected ? ' is-selected-skel' : ''}`}
                  data-skeleton="true"
                >
                  <span className="sil" style={{ height: room + 8 }}>
                    <DeviceSilhouette
                      kind={d.kind}
                      width={d.pw}
                      height={d.ph}
                      room={room}
                      tallest={tallest}
                      skeleton
                    />
                  </span>
                  <span className="nm">
                    <span className="skel skel-nm" data-skeleton="true" />
                  </span>
                  <span className="st">
                    <span className="skel skel-st" data-skeleton="true" />
                  </span>
                </div>
              ))}
            </div>
          </section>
        ))}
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

  const room = devices.length > 12 ? 32 : viewportH < 760 || devices.length > 8 ? 40 : 48;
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
                const tone = toneOf(d);
                const status = statusOf(d);
                const showStatusDot =
                  tone === 'ready' || tone === 'degraded' || tone === 'unavailable';
                return (
                  <button
                    key={d.id}
                    type="button"
                    className={`cell is-${tone}`}
                    data-id={d.id}
                    data-n={hotkey}
                    aria-pressed={selected ? 'true' : 'false'}
                    aria-label={`${d.id}, ${status}${lease ? ', leased' : ''}${hotkey < 10 ? `, press ${hotkey}` : ''}`}
                    onClick={() => onSelect(d.id)}
                  >
                    <span className="sil" style={{ height: room + 8 }}>
                      <DeviceSilhouette
                        kind={d.kind}
                        width={w}
                        height={ht}
                        room={room}
                        tallest={tallest}
                        tone={tone}
                        selected={selected}
                      />
                    </span>
                    <span className="nm">{d.id}</span>
                    <span className="st">
                      {lease ? (
                        <>
                          <Icon name="lock" />
                          <span className="sr">Leased,</span>
                        </>
                      ) : showStatusDot ? (
                        <i className={`st-dot is-${tone}`} aria-hidden="true" />
                      ) : null}
                      {status}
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

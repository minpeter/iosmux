import { type ReactElement, useState } from 'react';
import { ActionButton } from '@/components/Controls';
import { Icon } from '@/components/SvgDefs';
import {
  meterOf,
  num,
  parseDetail,
  statusOf,
  tidySummary,
  toneOf,
  when,
} from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import type { DetailEntry, DeviceOverview, LeaseOverview, MeterSpec } from '@/types';

/** Insert soft wrap opportunity after compact commas so long RSD service lists wrap cleanly between tokens. */
function wrapFriendly(text: string): string {
  return text.replace(/,(?=\S)/g, ',\u200b');
}

export function LeaseRow({
  lease,
  showDeviceId = true,
  busyKeys,
  armedKey,
  onReleaseLease,
}: {
  lease: LeaseOverview;
  showDeviceId?: boolean;
  busyKeys: Set<string>;
  armedKey: string | null;
  onReleaseLease: (deviceId: string) => void;
}): ReactElement {
  const keyId = `release:${lease.device_id}`;
  const meta = [
    lease.expires_at ? `until ${when(lease.expires_at)}` : '',
    lease.pid ? `pid ${lease.pid}` : '',
    lease.fencing_token ? `#${lease.fencing_token}` : '',
  ]
    .filter(Boolean)
    .join(' · ');

  const notes = [lease.note, lease.purpose].filter(Boolean).join(' — ');

  return (
    <div className={showDeviceId ? 'item' : 'lease-card'}>
      <div className="item-h">
        {showDeviceId ? (
          <b>{lease.device_id}</b>
        ) : (
          <span className="mono lease-owner" title={lease.owner}>
            {lease.owner}
          </span>
        )}
        <ActionButton
          label="Release"
          confirmLabel="Confirm release"
          doing="Releasing…"
          className="small"
          title="Force-release this lease"
          busy={busyKeys.has(keyId)}
          armed={armedKey === keyId}
          onClick={() => onReleaseLease(lease.device_id)}
        />
      </div>
      {showDeviceId ? <p className="mono">{lease.owner}</p> : null}
      {meta ? <p className="quiet-meta">{meta}</p> : null}
      {notes ? <p className="quiet-note">{notes}</p> : null}
    </div>
  );
}

export function DeviceTab({
  loaded,
  meterHintCount = 0,
  device,
  lease,
  dimsMap,
  busyKeys,
  armedKey,
  onReleaseLease,
  onCopy,
}: {
  loaded: boolean;
  meterHintCount?: number;
  device: DeviceOverview | null;
  lease: LeaseOverview | null;
  dimsMap: Record<string, [number, number]>;
  busyKeys: Set<string>;
  armedKey: string | null;
  onReleaseLease: (deviceId: string) => void;
  onCopy: (text: string, what: string) => void;
}): ReactElement {
  const [diagOpen, setDiagOpen] = useState(false);

  if (!loaded) {
    return (
      <div className="skel-panel" aria-busy="true" data-skeleton="true">
        <section className="sec">
          <div className="sec-h">
            <h3>Device</h3>
          </div>
          <dl className="kv" aria-hidden="true">
            <div>
              <dt>Status</dt>
              <dd>
                <span className="skel skel-val" style={{ width: 64 }} data-skeleton="true" />
              </dd>
            </div>
            <div>
              <dt>Model</dt>
              <dd className="skel-stack">
                <span className="skel skel-val" style={{ width: '92%' }} data-skeleton="true" />
                <span className="skel skel-val" style={{ width: '74%' }} data-skeleton="true" />
              </dd>
            </div>
            <div>
              <dt>Host</dt>
              <dd>
                <span className="skel skel-val" style={{ width: '68%' }} data-skeleton="true" />
              </dd>
            </div>
            <div>
              <dt>Screen</dt>
              <dd>
                <span className="skel skel-val" style={{ width: 92 }} data-skeleton="true" />
              </dd>
            </div>
            <div>
              <dt>UDID</dt>
              <dd>
                <span className="skel skel-val" style={{ width: '84%' }} data-skeleton="true" />
              </dd>
            </div>
          </dl>
        </section>

        {meterHintCount > 0 ? (
          <section className="sec" aria-hidden="true">
            <div className="sec-h">
              <h3>Host</h3>
            </div>
            {Array.from({ length: meterHintCount }, (_, i) => (
              <div key={i} className="meter">
                <p>
                  <span className="skel skel-val" style={{ width: 56 }} data-skeleton="true" />
                  <span className="skel skel-val" style={{ width: 108 }} data-skeleton="true" />
                </p>
                <div className="bar">
                  <span className="skel skel-bar" data-skeleton="true" />
                </div>
              </div>
            ))}
          </section>
        ) : null}

        <section className="sec" aria-hidden="true">
          <div className="sec-h">
            <span className="diag-title">
              <Icon name="chevron" className="chev" />
              <h3>Diagnostics</h3>
            </span>
            <span className="skel skel-val" style={{ width: 48 }} data-skeleton="true" />
          </div>
        </section>
      </div>
    );
  }

  if (!device) {
    return <p className="empty">Select a device to inspect it.</p>;
  }

  const all = (device.details || []).flatMap(parseDetail);
  const meters: MeterSpec[] = [];
  const faults: DetailEntry[] = [];
  const rows: DetailEntry[] = [];

  for (const entry of all) {
    const meter = meterOf(entry);
    if (meter) meters.push(meter);
    else if (/error/i.test(entry.k) && entry.v) faults.push(entry);
    else rows.push(entry);
  }

  const size = sizeOfDevice(device, dimsMap);
  const tone = toneOf(device);
  const summary = device.summary ? tidySummary(device.summary) : '';
  const hostLine = [
    device.host || 'This machine',
    device.driver,
    device.sim_backend && device.sim_backend !== 'auto' ? device.sim_backend : '',
  ]
    .filter(Boolean)
    .join(' · ');

  return (
    <div key={`dev:${device.id}`}>
      {faults.map((f, idx) => (
        <div key={idx} className="fault">
          <b>{f.k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())}</b>
          {f.v}
        </div>
      ))}

      {lease ? (
        <section className="sec">
          <div className="sec-h">
            <h3>Lease</h3>
          </div>
          <LeaseRow
            lease={lease}
            showDeviceId={false}
            busyKeys={busyKeys}
            armedKey={armedKey}
            onReleaseLease={onReleaseLease}
          />
        </section>
      ) : null}

      <section className="sec">
        <div className="sec-h">
          <h3>Device</h3>
        </div>
        <dl className="kv">
          <div>
            <dt>Status</dt>
            <dd className="status-val">
              <i className={`inline-dot is-${tone}`} aria-hidden="true" />
              <span className={`tone is-${tone}`}>{statusOf(device)}</span>
            </dd>
          </div>
          {summary ? (
            <div>
              <dt>Model</dt>
              <dd>{wrapFriendly(summary)}</dd>
            </div>
          ) : null}
          <div>
            <dt>Host</dt>
            <dd>{hostLine}</dd>
          </div>
          <div>
            <dt>Screen</dt>
            <dd className="mono">{`${num(size[0])} × ${num(size[1])} pt`}</dd>
          </div>
          {device.udid ? (
            <div>
              <dt>UDID</dt>
              <dd>
                <span className="copyable">
                  <span className="mono udid-trim" title={device.udid}>
                    {device.udid}
                  </span>
                  <button
                    type="button"
                    className="link"
                    onClick={() => onCopy(device.udid!, 'the UDID')}
                  >
                    Copy
                  </button>
                </span>
              </dd>
            </div>
          ) : null}
        </dl>
      </section>

      {meters.length ? (
        <section className="sec">
          <div className="sec-h">
            <h3>Host</h3>
          </div>
          {meters.map((m) => (
            <div key={m.name} className="meter" title={m.foot || ''}>
              <p>
                <b>{m.name}</b>
                <span>{m.text}</span>
              </p>
              <div className="bar">
                <i
                  className={m.hot ? 'hot' : undefined}
                  style={{ width: `${Math.max(0, Math.min(100, m.used))}%` }}
                />
                {m.mark != null ? <u style={{ left: `${m.mark}%` }} /> : null}
              </div>
              {m.hot && m.foot ? <small className="hot-foot">{m.foot}</small> : null}
            </div>
          ))}
        </section>
      ) : null}

      <section className="sec">
        <details
          className="diag-disclosure"
          open={diagOpen}
          onToggle={(ev) => setDiagOpen(ev.currentTarget.open)}
        >
          <summary className="sec-h">
            <span className="diag-title">
              <Icon name="chevron" className="chev" />
              <h3>Diagnostics</h3>
              {rows.length ? <span className="count">{rows.length}</span> : null}
            </span>
            {all.length ? (
              <button
                type="button"
                className="link"
                onClick={(ev) => {
                  ev.preventDefault();
                  ev.stopPropagation();
                  onCopy((device.details || []).join('\n'), 'diagnostics');
                }}
              >
                Copy all
              </button>
            ) : null}
          </summary>
          {diagOpen ? (
            rows.length ? (
              <dl className="kv">
                {rows.map((e, idx) =>
                  e.k ? (
                    <div key={idx} className={e.sub ? 'sub' : undefined}>
                      <dt>
                        <span className="mono">{e.k}</span>
                      </dt>
                      <dd>{wrapFriendly(e.v)}</dd>
                    </div>
                  ) : (
                    <div key={idx}>
                      <dd style={{ gridColumn: '1 / -1' }}>{wrapFriendly(e.v)}</dd>
                    </div>
                  ),
                )}
              </dl>
            ) : (
              <p className="none">
                {all.length ? 'Nothing else reported.' : 'No diagnostics reported.'}
              </p>
            )
          ) : null}
        </details>
      </section>
    </div>
  );
}

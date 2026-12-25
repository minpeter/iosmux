import type { ReactElement } from 'react';
import { ActionButton, SafeLink, SlotPips } from '@/components/Controls';
import { LeaseRow } from '@/components/DeviceTab';
import { isIdle, plural, slotsOf, stateName, when } from '@/lib/format';
import type { HostLockOverview, LeaseOverview, ServiceOverview } from '@/types';

export function SessionsTab({
  loaded,
  hostLocks,
  leases,
  services,
  busyKeys,
  armedKey,
  onStartService,
  onStopService,
  onReleaseLease,
}: {
  loaded: boolean;
  hostLocks: HostLockOverview[];
  leases: LeaseOverview[];
  services: ServiceOverview[];
  busyKeys: Set<string>;
  armedKey: string | null;
  onStartService: (backend: string) => void;
  onStopService: (id: string) => void;
  onReleaseLease: (deviceId: string) => void;
}): ReactElement {
  if (!loaded) {
    return (
      <div className="skel-panel" aria-busy="true" data-skeleton="true">
        <section className="sec" aria-hidden="true">
          <div className="sec-h">
            <h3>Services</h3>
          </div>
          <span className="skel skel-val" style={{ width: '58%' }} data-skeleton="true" />
        </section>
        <section className="sec" aria-hidden="true">
          <div className="sec-h">
            <h3>Leases</h3>
          </div>
          <span className="skel skel-val" style={{ width: '52%' }} data-skeleton="true" />
        </section>
        <section className="sec" aria-hidden="true">
          <div className="sec-h">
            <h3>Host locks</h3>
          </div>
          <div className="skel-stack">
            <span className="skel skel-val" style={{ width: '44%' }} data-skeleton="true" />
            <span className="skel skel-val" style={{ width: '82%' }} data-skeleton="true" />
            <span className="skel skel-val" style={{ width: '74%' }} data-skeleton="true" />
          </div>
        </section>
      </div>
    );
  }

  return (
    <>
      <section className="sec">
        <div className="sec-h">
          <h3>Services</h3>
          <div>
            <ActionButton
              label="+ WebKit CDP"
              doing="Starting…"
              className="small"
              title="Start a WebKit CDP proxy"
              busy={busyKeys.has('start:webkit')}
              onClick={() => onStartService('webkit')}
            />
            <ActionButton
              label="+ x86sim Hub"
              doing="Starting…"
              className="small"
              title="Start the x86sim Hub"
              busy={busyKeys.has('start:x86sim-hub')}
              onClick={() => onStartService('x86sim-hub')}
            />
            {services.length ? (
              <ActionButton
                label="Stop all"
                confirmLabel="Confirm stop all"
                doing="Stopping…"
                className="small"
                busy={busyKeys.has('stop:all')}
                armed={armedKey === 'stop:all'}
                onClick={() => onStopService('all')}
              />
            ) : null}
          </div>
        </div>
        {services.length ? (
          services.map((s) => (
            <div key={s.id} className="item">
              <div className="item-h">
                <b>{s.id}</b>
                <ActionButton
                  label="Stop"
                  doing="Stopping…"
                  className="small"
                  busy={busyKeys.has(`stop:${s.id}`)}
                  onClick={() => onStopService(s.id)}
                />
              </div>
              <p>
                {`${s.backend} on ${s.ssh_host || 'this machine'}, `}
                <span className={`tone ${s.alive ? 'is-ready' : 'is-unavailable'}`}>
                  {s.alive ? 'running' : 'not running'}
                </span>
                {s.started_at ? ` since ${when(s.started_at)}` : ''}
              </p>
              {s.url ? (
                <p className="mono">
                  <SafeLink url={s.url} />
                </p>
              ) : null}
            </div>
          ))
        ) : (
          <p className="none">No services running.</p>
        )}
      </section>

      <section className="sec">
        <div className="sec-h">
          <h3>Leases</h3>
        </div>
        {leases.length ? (
          leases.map((l) => (
            <LeaseRow
              key={l.device_id}
              lease={l}
              busyKeys={busyKeys}
              armedKey={armedKey}
              onReleaseLease={onReleaseLease}
            />
          ))
        ) : (
          <p className="none">No device is leased.</p>
        )}
      </section>

      <section className="sec">
        <div className="sec-h">
          <h3>Host locks</h3>
        </div>
        {hostLocks.length ? (
          hostLocks.map((l) => {
            const { on, max } = slotsOf(l);
            const phase = l.phase_state || l.lock_state;
            const subtitle = [
              l.transport === 'ssh' ? `SSH to ${l.ssh_target || l.host}` : l.transport,
              l.memory_budget_gb ? `${l.memory_budget_gb} GB budget` : '',
              l.enforce_two_phase ? 'two-phase enforced' : 'two-phase off',
              l.remote_lock ? 'locked remotely' : 'locked locally',
            ]
              .filter(Boolean)
              .join(', ');

            return (
              <div key={l.host} className="item">
                <div className="item-h">
                  <b>{l.host}</b>
                </div>
                <p>{subtitle}</p>
                <dl className="lanes">
                  <div className={!isIdle(phase) ? 'on' : undefined}>
                    <dt>Phase</dt>
                    <dd>{stateName(phase)}</dd>
                  </div>
                  <div className={on.length > 0 ? 'on' : undefined}>
                    <dt>Simulator slots</dt>
                    <dd>
                      {`${on.length} of ${max}`}
                      <SlotPips lock={l} />
                    </dd>
                  </div>
                  <div className={!isIdle(l.upload_state) ? 'on' : undefined}>
                    <dt>Upload</dt>
                    <dd>{stateName(l.upload_state)}</dd>
                  </div>
                  <div className={!isIdle(l.cold_boot_state) ? 'on' : undefined}>
                    <dt>Cold boot</dt>
                    <dd>{stateName(l.cold_boot_state)}</dd>
                  </div>
                </dl>

                {(l.holders || []).map((x, idx) => (
                  <div key={idx} className={`holder${x.stale ? ' stale' : ''}`}>
                    <p>
                      <b>{x.op}</b>
                      {` holds ${x.lock_name}${x.phase ? `, phase ${x.phase}` : ''}${x.slot != null ? `, slot ${x.slot}` : ''}${x.stale ? ' (stale)' : x.active_flock ? '' : ' (not locked)'}`}
                    </p>
                    <p>
                      {`pid ${x.pid} on ${x.host}, ${when(x.acquired_at)} to ${when(x.expires_at)}`}
                    </p>
                  </div>
                ))}

                {(l.locks || []).length ? (
                  <details>
                    <summary>{plural(l.locks!.length, 'lock file')}</summary>
                    <div className="files">
                      {l.locks!.map((f, idx) => (
                        <div key={idx}>
                          <p>
                            {`${f.lock_name}, ${f.stale ? 'stale' : f.active_flock ? 'held' : 'free'}`}
                          </p>
                          <p className="mono">{f.path}</p>
                        </div>
                      ))}
                    </div>
                  </details>
                ) : null}
              </div>
            );
          })
        ) : (
          <p className="none">No remote hosts configured.</p>
        )}
      </section>
    </>
  );
}

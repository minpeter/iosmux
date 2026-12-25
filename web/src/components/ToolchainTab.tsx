import type { CSSProperties, ReactElement, RefObject } from 'react';
import { SafeLink } from '@/components/Controls';
import type { EcosystemReport, EcosystemTool, ToolFilter } from '@/types';

function setOfTool(t: EcosystemTool): Exclude<ToolFilter, 'all'> {
  if (t.installed) return 'local';
  const paths = t.remote_paths || {};
  return Object.keys(paths).length ? 'remote' : 'missing';
}

export function ToolchainTab({
  loaded,
  ecosystem,
  toolFind,
  toolSet,
  toolFindRef,
  toolsBodyRef,
  onToolFindChange,
  onToolSetChange,
}: {
  loaded: boolean;
  ecosystem: EcosystemReport | null | undefined;
  toolFind: string;
  toolSet: ToolFilter;
  toolFindRef: RefObject<HTMLInputElement | null>;
  toolsBodyRef: RefObject<HTMLDivElement | null>;
  onToolFindChange: (next: string) => void;
  onToolSetChange: (next: ToolFilter) => void;
}): ReactElement {
  const tools = ecosystem?.tools || [];
  const hosts =
    ecosystem?.probed_hosts && ecosystem.probed_hosts.length ? ecosystem.probed_hosts : ['local'];
  const count = (s: Exclude<ToolFilter, 'all'>) => tools.filter((t) => setOfTool(t) === s).length;
  const q = toolFind.trim().toLowerCase();

  const hits = tools.filter(
    (t) =>
      (toolSet === 'all' || setOfTool(t) === toolSet) &&
      (!q ||
        [t.id, t.binary, t.category, t.summary, t.iosmux_surface]
          .join(' ')
          .toLowerCase()
          .includes(q)),
  );

  const segments: Array<[ToolFilter, string, number]> = [
    ['all', 'All', tools.length],
    ['local', 'Local', count('local')],
    ['remote', 'Remote', count('remote')],
    ['missing', 'Missing', count('missing')],
  ];

  const renderGroup = (id: Exclude<ToolFilter, 'all'>, title: string) => {
    const list = hits.filter((t) => setOfTool(t) === id);
    if (!list.length) return null;
    return (
      <section key={`g:${id}`}>
        <h3>
          {title} <span>{list.length}</span>
        </h3>
        {list.map((t) => {
          const paths = t.remote_paths || {};
          return (
            <details key={`t:${t.id}`}>
              <summary className="mx-row">
                <span>
                  <b>{t.id}</b>
                  <small>{t.summary}</small>
                </span>
                {hosts.map((x) => {
                  const on = x === 'local' ? Boolean(t.installed) : Boolean(paths[x]);
                  return (
                    <span key={x} className={`dot${on ? '' : ' no'}`}>
                      <span className="sr">{`${on ? 'on' : 'not on'} ${x}`}</span>
                    </span>
                  );
                })}
              </summary>
              <dl className="kv">
                <div>
                  <dt>Category</dt>
                  <dd>{String(t.category || '').replace(/_/g, ' ')}</dd>
                </div>
                {t.binary && t.binary !== t.id ? (
                  <div>
                    <dt>Binary</dt>
                    <dd>
                      <span className="mono">{t.binary}</span>
                    </dd>
                  </div>
                ) : null}
                {t.iosmux_surface ? (
                  <div>
                    <dt>Used by</dt>
                    <dd>{t.iosmux_surface}</dd>
                  </div>
                ) : null}
                {t.resolved_path ? (
                  <div>
                    <dt>local</dt>
                    <dd>
                      <span className="mono">{t.resolved_path}</span>
                    </dd>
                  </div>
                ) : null}
                {Object.entries(paths).map(([x, p]) => (
                  <div key={x}>
                    <dt>{x}</dt>
                    <dd>
                      <span className="mono">{p}</span>
                    </dd>
                  </div>
                ))}
                {t.install_hint ? (
                  <div>
                    <dt>Install</dt>
                    <dd>{t.install_hint}</dd>
                  </div>
                ) : null}
                {t.platforms && t.platforms.length ? (
                  <div>
                    <dt>Platforms</dt>
                    <dd>{t.platforms.join(', ')}</dd>
                  </div>
                ) : null}
                {t.license ? (
                  <div>
                    <dt>License</dt>
                    <dd>{t.license}</dd>
                  </div>
                ) : null}
                {t.upstream ? (
                  <div>
                    <dt>Upstream</dt>
                    <dd>
                      <SafeLink url={t.upstream} />
                    </dd>
                  </div>
                ) : null}
              </dl>
            </details>
          );
        })}
      </section>
    );
  };

  return (
    <>
      <div className="tools-bar">
        <input
          ref={toolFindRef}
          className="find"
          id="tool-find"
          type="search"
          placeholder="Search tools"
          aria-label="Search tools"
          autoComplete="off"
          spellCheck={false}
          value={toolFind}
          onChange={(ev) => onToolFindChange(ev.target.value)}
        />
        <div className="seg" id="tool-seg" role="group" aria-label="Show tools">
          {ecosystem
            ? segments.map(([id, name, n]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={toolSet === id ? 'true' : 'false'}
                  onClick={() => {
                    onToolSetChange(id);
                    if (toolsBodyRef.current) toolsBodyRef.current.scrollTop = 0;
                  }}
                >
                  {`${name} ${n}`}
                </button>
              ))
            : null}
        </div>
      </div>

      <div className="body scroll" id="tools-body" ref={toolsBodyRef}>
        {!loaded ? (
          <div className="skel-panel" aria-busy="true" data-skeleton="true">
            <div className="sec skel-stack" aria-hidden="true">
              {Array.from({ length: 6 }, (_, i) => (
                <span
                  key={i}
                  className="skel skel-val"
                  style={{ width: `${88 - (i % 3) * 14}%` }}
                  data-skeleton="true"
                />
              ))}
            </div>
          </div>
        ) : !ecosystem ? (
          <p className="empty">No toolchain report in the last sync.</p>
        ) : !hits.length ? (
          <div className="empty">
            <p>
              {q
                ? `No tools match “${toolFind.trim()}”${toolSet === 'all' ? '' : ' in this group'}.`
                : 'No tools in this group.'}
            </p>
            {q ? (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  onToolFindChange('');
                  toolFindRef.current?.focus();
                }}
              >
                Clear search
              </button>
            ) : null}
          </div>
        ) : (
          <div className="mx" style={{ '--cols': hosts.length } as CSSProperties}>
            <div className="mx-row mx-top">
              <span>{`${ecosystem.available_anywhere_count ?? '?'} of ${ecosystem.total ?? tools.length} available`}</span>
              {hosts.map((x) => (
                <span key={x} title={x}>
                  {x}
                </span>
              ))}
            </div>
            {renderGroup('local', 'On this machine')}
            {renderGroup('remote', 'Only on a remote host')}
            {renderGroup('missing', 'Not installed')}
          </div>
        )}
      </div>
    </>
  );
}

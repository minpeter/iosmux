import type { ReactElement, RefObject } from 'react';
import { ActionButton } from '@/components/Controls';
import { clock, plural } from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import type { AxCacheEntry, DeviceOverview, Point } from '@/types';

export function ElementsTab({
  loaded,
  device,
  ax,
  dimsMap,
  axFind,
  axFindRef,
  axBodyRef,
  busyKeys,
  onAxFindChange,
  onReadAx,
  onTapAt,
  onCopy,
  onSpotChange,
}: {
  loaded: boolean;
  device: DeviceOverview | null;
  ax: AxCacheEntry | null;
  dimsMap: Record<string, [number, number]>;
  axFind: string;
  axFindRef: RefObject<HTMLInputElement | null>;
  axBodyRef: RefObject<HTMLDivElement | null>;
  busyKeys: Set<string>;
  onAxFindChange: (next: string) => void;
  onReadAx: () => void;
  onTapAt: (p: Point) => void;
  onCopy: (text: string, what: string) => void;
  onSpotChange: (p: Point | null) => void;
}): ReactElement {
  const hasTree = Boolean(device && ax && ax.tree);
  const query = axFind.trim().toLowerCase();
  const hits =
    ax && ax.tree
      ? query
        ? ax.tree.rows.filter((r) => r.raw.toLowerCase().includes(query))
        : ax.tree.rows
      : [];

  const readBusy = device ? busyKeys.has(`read-ax:@${device.id}`) : false;
  const readButton = (
    <ActionButton
      label={ax && (ax.tree || ax.err) ? 'Read again' : 'Read elements'}
      doing="Reading…"
      busy={readBusy}
      onClick={onReadAx}
    />
  );

  const [pw, ph] = sizeOfDevice(device, dimsMap);

  return (
    <>
      <div className="tools-bar" id="ax-bar" hidden={!hasTree}>
        <div className="row">
          <input
            ref={axFindRef}
            className="find"
            id="ax-find"
            type="search"
            placeholder="Filter elements…"
            aria-label="Filter accessibility elements"
            autoComplete="off"
            spellCheck={false}
            value={axFind}
            onChange={(ev) => onAxFindChange(ev.target.value)}
          />
          <span className="row" id="ax-acts">
            {hasTree && ax && ax.tree ? (
              <>
                <ActionButton
                  label={axFind.trim() ? 'Copy matches' : 'Copy'}
                  onClick={() =>
                    onCopy(
                      axFind.trim() ? hits.map((r) => r.raw).join('\n') : ax.text,
                      axFind.trim() ? plural(hits.length, 'matching line') : 'the element tree',
                    )
                  }
                />
                {readButton}
              </>
            ) : null}
          </span>
        </div>
        <p className="cap" id="ax-cap">
          {hasTree && ax && ax.tree ? (
            <>
              {axFind.trim()
                ? `${hits.length} of ${plural(ax.tree.rows.length, 'line')} match. `
                : ''}
              {`${plural(ax.count, 'element')}${ax.tree.front ? ` in ${ax.tree.front}` : ''}, read ${ax.at ? clock(ax.at) : ''}.`}
              {ax.stale ? (
                <>
                  {' '}
                  <span className="warn">You have tapped since, so this may be out of date.</span>
                </>
              ) : null}
            </>
          ) : null}
        </p>
      </div>

      <div
        className="body scroll"
        id="ax-body"
        ref={axBodyRef}
        onPointerLeave={() => onSpotChange(null)}
        onBlur={(ev) => {
          if (!ev.currentTarget.contains(ev.relatedTarget as Node | null)) {
            onSpotChange(null);
          }
        }}
      >
        {!loaded ? (
          <div className="skel-panel" aria-busy="true" data-skeleton="true">
            <div className="sec skel-stack" aria-hidden="true">
              <span className="skel skel-val" style={{ width: '90%' }} data-skeleton="true" />
              <span className="skel skel-val" style={{ width: '72%' }} data-skeleton="true" />
              <span className="skel skel-btn" style={{ width: 112 }} data-skeleton="true" />
            </div>
          </div>
        ) : !device ? (
          <p className="empty">Select a device to read its elements.</p>
        ) : (
          <>
            {ax?.err ? (
              <div className="fault">
                <b>Couldn’t read elements</b>
                {ax.err}
              </div>
            ) : null}

            {!ax || !ax.tree ? (
              <div className="empty">
                <p>
                  {`The accessibility tree lists what is on screen on ${device.id}, with the point each element would be tapped at.`}
                </p>
                {readButton}
              </div>
            ) : hits.length ? (
              <ul className="ax">
                {hits.map((r, idx) => {
                  if (r.ref == null || r.x == null || r.y == null) {
                    return (
                      <li key={`raw-${idx}`}>
                        <span />
                        <span className="raw">{r.raw}</span>
                        <span />
                      </li>
                    );
                  }
                  const x = r.x;
                  const y = r.y;
                  const reach = x >= 0 && y >= 0 && x <= pw && y <= ph;
                  return (
                    <li
                      key={`${r.ref}-${idx}`}
                      data-x={x}
                      data-y={y}
                      onPointerEnter={() => onSpotChange({ x, y })}
                      onFocus={() => onSpotChange({ x, y })}
                    >
                      <span className="ref" title={r.ref}>
                        {r.ref}
                      </span>
                      <span className="txt">
                        <em>{r.role}</em>{' '}
                        {r.label ? <b>{r.label}</b> : null}
                        {r.val != null ? (
                          <>
                            {' '}
                            <em>value</em> {r.val}
                          </>
                        ) : null}
                        {r.id ? (
                          <>
                            {' '}
                            <em>#{r.id}</em>
                          </>
                        ) : null}
                        {r.flags ? (
                          <>
                            {' '}
                            <span className="flag">{r.flags}</span>
                          </>
                        ) : null}
                      </span>
                      <span className="at">
                        {`${x}, ${y}`}
                        {reach ? (
                          <button
                            type="button"
                            aria-label={`Tap ${r.label || r.role} at ${x}, ${y}`}
                            onClick={() => onTapAt({ x, y })}
                          >
                            Tap
                          </button>
                        ) : null}
                      </span>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div className="empty">
                <p>
                  {axFind.trim()
                    ? `No elements match “${axFind.trim()}”.`
                    : 'The tree came back empty.'}
                </p>
                {axFind.trim() ? (
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      onAxFindChange('');
                      axFindRef.current?.focus();
                    }}
                  >
                    Clear filter
                  </button>
                ) : null}
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}

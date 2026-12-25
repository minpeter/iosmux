import type { ReactElement } from 'react';
import { Icon } from '@/components/SvgDefs';
import { clock } from '@/lib/format';
import type { ThemeMode } from '@/types';

/**
 * Brand wordmark & version anchored in the right inspector panel footer.
 * Pure typographic wordmark (zero invented SVG logo).
 */
export function PanelFooter({
  version,
  loaded,
}: {
  version?: string;
  loaded: boolean;
}): ReactElement {
  const versionLabel = version ? (version.startsWith('v') ? version : `v${version}`) : null;
  return (
    <footer className="panel-foot" aria-label="Application version">
      <h1>iosmux</h1>
      {versionLabel ? (
        <span className="ver mono" id="version">
          {versionLabel}
        </span>
      ) : !loaded ? (
        <span
          className="skel skel-ver"
          data-skeleton="true"
          aria-hidden="true"
        />
      ) : null}
    </footer>
  );
}

/**
 * Quiet right-column utility bar: exception-only status indicator (dot appears only
 * on error or active probe, avoiding permanent green-dot clutter) plus refresh and theme controls.
 */
export function UtilBar({
  loaded,
  refreshing,
  syncErr,
  syncedAt,
  theme,
  onRefresh,
  onCycleTheme,
}: {
  loaded: boolean;
  refreshing: boolean;
  syncErr: string | null;
  syncedAt: Date | null;
  theme: ThemeMode;
  onRefresh: () => void;
  onCycleTheme: () => void;
}): ReactElement {
  const isInitialLoading = !loaded && !syncErr;
  const showDot = Boolean(syncErr || refreshing);

  const syncText = refreshing
    ? 'Syncing…'
    : syncErr
      ? syncedAt
        ? `Offline · ${clock(syncedAt)}`
        : 'Offline'
      : syncedAt
        ? clock(syncedAt)
        : '';

  const syncTitle = syncErr
    ? `Sync failed: ${syncErr}`
    : syncedAt
      ? `Last synced at ${clock(syncedAt)}`
      : 'Syncing devices';

  const themeLabel = `Theme: ${theme === 'auto' ? 'match system' : theme}`;

  return (
    <div className="util">
      <p id="sync" role="status" className={syncErr ? 'bad' : undefined} title={syncTitle}>
        {isInitialLoading ? (
          <span
            className="skel skel-sync"
            data-skeleton="true"
            aria-label="Syncing devices"
          />
        ) : (
          <>
            {showDot ? (
              <i
                className={`sync-dot${syncErr ? ' is-bad' : ' is-busy'}`}
                aria-hidden="true"
              />
            ) : null}
            <span>{syncText}</span>
          </>
        )}
      </p>
      <button
        type="button"
        className="btn ghost square"
        id="refresh"
        aria-label="Probe all devices again"
        title="Probe all devices again"
        aria-disabled={refreshing ? 'true' : 'false'}
        onClick={() => {
          if (!refreshing) onRefresh();
        }}
      >
        <Icon name="sync" className={refreshing ? 'spin' : undefined} />
      </button>
      <button
        type="button"
        className="btn ghost square"
        id="theme"
        aria-label={themeLabel}
        title={themeLabel}
        onClick={onCycleTheme}
      >
        <Icon name={theme} />
      </button>
    </div>
  );
}

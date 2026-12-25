import type { ReactElement } from 'react';
import { Icon } from '@/components/SvgDefs';
import { clock } from '@/lib/format';
import type { ThemeMode } from '@/types';

export function BrandHeader({ version }: { version?: string }): ReactElement {
  return (
    <header className="brand">
      <h1>iosmux</h1>
      {version ? (
        <p className="ver mono" id="version">
          {version.startsWith('v') ? version : `v${version}`}
        </p>
      ) : null}
    </header>
  );
}

export function UtilBar({
  refreshing,
  syncErr,
  syncedAt,
  theme,
  onRefresh,
  onCycleTheme,
}: {
  refreshing: boolean;
  syncErr: string | null;
  syncedAt: Date | null;
  theme: ThemeMode;
  onRefresh: () => void;
  onCycleTheme: () => void;
}): ReactElement {
  const syncText = refreshing
    ? 'Syncing…'
    : syncErr
      ? syncedAt
        ? `Offline · ${clock(syncedAt)}`
        : 'Offline'
      : syncedAt
        ? clock(syncedAt)
        : 'Connecting…';

  const syncTitle = syncErr
    ? `Sync failed: ${syncErr}`
    : syncedAt
      ? `Last synced at ${clock(syncedAt)}`
      : 'Connecting to iosmux';

  const themeLabel = `Theme: ${theme === 'auto' ? 'match system' : theme}`;

  return (
    <div className="util">
      <p id="sync" role="status" className={syncErr ? 'bad' : undefined} title={syncTitle}>
        <i
          className={`sync-dot${syncErr ? ' is-bad' : syncedAt && !refreshing ? ' is-ok' : ''}`}
          aria-hidden="true"
        />
        <span>{syncText}</span>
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

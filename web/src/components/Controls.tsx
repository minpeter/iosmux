import type { ReactElement } from 'react';
import { Icon } from '@/components/SvgDefs';
import { webUrl } from '@/lib/format';
import type { HostLockOverview } from '@/types';
import { slotsOf } from '@/lib/format';

export function ActionButton({
  label,
  doing,
  confirmLabel,
  busy,
  armed,
  kbd,
  title,
  className,
  onClick,
}: {
  label: string;
  doing?: string;
  confirmLabel?: string;
  busy?: boolean;
  armed?: boolean;
  kbd?: string;
  title?: string;
  className?: string;
  onClick: () => void;
}): ReactElement {
  const classes = ['btn', className || '', armed ? 'armed' : ''].filter(Boolean).join(' ');
  return (
    <button
      type="button"
      className={classes}
      title={title}
      aria-disabled={busy ? 'true' : 'false'}
      onClick={() => {
        if (!busy) onClick();
      }}
    >
      {busy ? (
        <>
          <Icon name="sync" className="spin" />
          {doing || label}
        </>
      ) : armed && confirmLabel ? (
        confirmLabel
      ) : (
        label
      )}
      {kbd ? <kbd aria-hidden="true">{kbd}</kbd> : null}
    </button>
  );
}

export function SafeLink({ url, text }: { url?: string | null; text?: string }): ReactElement {
  const href = webUrl(url);
  if (href) {
    return (
      <a href={href} target="_blank" rel="noopener noreferrer">
        {text || url}
      </a>
    );
  }
  return <>{text || url || ''}</>;
}

export function SlotPips({ lock }: { lock: HostLockOverview }): ReactElement | null {
  const { on, max } = slotsOf(lock);
  if (!max) return null;
  const label = `${on.length} of ${max} simulator slots in use`;
  return (
    <span className="pips" role="img" aria-label={label} title={label}>
      {Array.from({ length: Math.min(max, 12) }, (_, i) => (
        <i key={i} className={on.includes(i) ? 'on' : undefined} />
      ))}
    </span>
  );
}

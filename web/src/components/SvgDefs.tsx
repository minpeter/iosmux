import type { ReactElement } from 'react';

export type IconName = 'sync' | 'auto' | 'light' | 'dark' | 'lock' | 'x' | 'frame' | 'chevron';

export function Icon({ name, className }: { name: IconName; className?: string }): ReactElement {
  return (
    <svg className={className ? `ic ${className}` : 'ic'} aria-hidden="true">
      <use href={`#i-${name}`} />
    </svg>
  );
}

/**
 * Shared SVG icon sprite and precision hardware material gradients for Apple
 * device silhouettes in the Mission Control shelf.
 */
export function SvgDefs(): ReactElement {
  return (
    <svg
      width={0}
      height={0}
      style={{ position: 'absolute', pointerEvents: 'none' }}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        {/* Brushed titanium / anodized aluminum chassis gradients */}
        <linearGradient id="hw-chassis" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-metal-hi)" />
          <stop offset="48%" stopColor="var(--hw-metal-mid)" />
          <stop offset="100%" stopColor="var(--hw-metal-lo)" />
        </linearGradient>
        <linearGradient id="hw-chassis-active" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-metal-sel-hi)" />
          <stop offset="50%" stopColor="var(--hw-metal-sel-mid)" />
          <stop offset="100%" stopColor="var(--hw-metal-sel-lo)" />
        </linearGradient>
        <linearGradient id="hw-rim" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-rim-hi)" />
          <stop offset="100%" stopColor="var(--hw-rim-lo)" />
        </linearGradient>

        {/* Awake OLED glass: quiet studio titanium-sapphire aurora (no flat neon fill) */}
        <linearGradient id="hw-glass-ready" x1="15%" y1="0%" x2="85%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-ready-top)" />
          <stop offset="52%" stopColor="var(--hw-ready-mid)" />
          <stop offset="100%" stopColor="var(--hw-ready-bot)" />
        </linearGradient>

        {/* Sleeping / parked laminated obsidian glass */}
        <linearGradient id="hw-glass-parked" x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-sleep-top)" />
          <stop offset="100%" stopColor="var(--hw-sleep-bot)" />
        </linearGradient>

        {/* Degraded: dimmed charcoal OLED with restrained warm-amber floor */}
        <linearGradient id="hw-glass-degraded" x1="15%" y1="0%" x2="85%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-warn-top)" />
          <stop offset="100%" stopColor="var(--hw-warn-bot)" />
        </linearGradient>

        {/* Unavailable: quiet dimmed obsidian glass (state read via dot + label) */}
        <linearGradient id="hw-glass-unavailable" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="var(--hw-unavail-top)" />
          <stop offset="100%" stopColor="var(--hw-unavail-bot)" />
        </linearGradient>

        {/* Subtle diagonal laminated-glass specular sheen */}
        <linearGradient id="hw-sheen" x1="0%" y1="0%" x2="85%" y2="75%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.22" />
          <stop offset="36%" stopColor="#ffffff" stopOpacity="0.06" />
          <stop offset="62%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>

        {/* Apple Watch contoured fluoroelastomer strap */}
        <linearGradient id="hw-strap" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="var(--hw-strap-edge)" />
          <stop offset="50%" stopColor="var(--hw-strap-mid)" />
          <stop offset="100%" stopColor="var(--hw-strap-edge)" />
        </linearGradient>

        {/* Apple Vision Pro laminated curved visor highlight */}
        <linearGradient id="hw-visor-sheen" x1="12%" y1="0%" x2="72%" y2="85%">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.26" />
          <stop offset="32%" stopColor="#ffffff" stopOpacity="0.07" />
          <stop offset="58%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
      </defs>

      <symbol id="i-sync" viewBox="0 0 16 16">
        <path d="M13.5 8a5.5 5.5 0 1 1-1.7-4M13.5 1.8v2.9h-2.9" />
      </symbol>
      <symbol id="i-auto" viewBox="0 0 16 16">
        <circle cx="8" cy="8" r="5.5" />
        <path d="M8 2.5v11a5.5 5.5 0 0 0 0-11z" fill="currentColor" />
      </symbol>
      <symbol id="i-light" viewBox="0 0 16 16">
        <circle cx="8" cy="8" r="2.8" />
        <path d="M8 1.5v1.3M8 13.2v1.3M1.5 8h1.3M13.2 8h1.3M3.4 3.4l.9.9M11.7 11.7l.9.9M3.4 12.6l.9-.9M11.7 4.3l.9-.9" />
      </symbol>
      <symbol id="i-dark" viewBox="0 0 16 16">
        <path d="M13.2 9.7A5.6 5.6 0 0 1 6.3 2.8a5.6 5.6 0 1 0 6.9 6.9z" />
      </symbol>
      <symbol id="i-lock" viewBox="0 0 16 16">
        <rect x="3" y="7" width="10" height="6.5" rx="1.5" />
        <path d="M5.2 7V5a2.8 2.8 0 0 1 5.6 0v2" />
      </symbol>
      <symbol id="i-x" viewBox="0 0 16 16">
        <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />
      </symbol>
      <symbol id="i-frame" viewBox="0 0 16 16">
        <path d="M2 5V3.2A1.2 1.2 0 0 1 3.2 2H5M11 2h1.8A1.2 1.2 0 0 1 14 3.2V5M14 11v1.8a1.2 1.2 0 0 1-1.2 1.2H11M5 14H3.2A1.2 1.2 0 0 1 2 12.8V11" />
        <circle cx="8" cy="8" r="2" />
      </symbol>
      <symbol id="i-chevron" viewBox="0 0 16 16">
        <path d="M6 4.2 10 8l-4 3.8" />
      </symbol>
    </svg>
  );
}

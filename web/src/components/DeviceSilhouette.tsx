import type { ReactElement } from 'react';
import { formOf, VISOR_PATH } from '@/lib/geometry';

/**
 * Clean proportional form-factor silhouette displayed in the top device shelf.
 */
export function DeviceSilhouette({
  kind,
  width,
  height,
  room,
  tallest,
}: {
  kind?: string;
  width: number;
  height: number;
  room: number;
  tallest: number;
}): ReactElement {
  const form = formOf(kind, width, height);
  let gh = room * Math.pow(height / Math.max(1, tallest), 0.55);
  let gw = (gh * width) / Math.max(1, height);
  if (gw > 76) {
    gh *= 76 / gw;
    gw = 76;
  }
  gw = Math.max(12, Math.round(gw));
  gh = Math.max(12, Math.round(gh));

  if (form === 'watch') {
    const vw = gw + 6;
    const vh = gh + 12;
    return (
      <svg width={vw} height={vh} viewBox={`0 0 ${vw} ${vh}`} aria-hidden="true">
        <rect x={6} y={0} width={Math.max(4, gw - 6)} height={vh} rx={2.5} className="g-strap" />
        <rect x={gw + 2} y={6 + gh * 0.28} width={3.5} height={gh * 0.24} rx={1.5} className="g-body" />
        <rect x={3} y={6} width={gw} height={gh} rx={6} className="g-body" />
        <rect x={5.5} y={8.5} width={Math.max(4, gw - 5)} height={Math.max(4, gh - 5)} rx={4} className="g-scr" />
      </svg>
    );
  }

  if (form === 'vision') {
    return (
      <svg width={gw} height={gh} viewBox={`0 0 ${gw} ${gh}`} aria-hidden="true">
        <g transform={`scale(${gw / 1520} ${gh / 900})`}>
          <path d={VISOR_PATH} className="g-body" />
          <path d={VISOR_PATH} transform="translate(76 63) scale(.9 .86)" className="g-scr" />
        </g>
      </svg>
    );
  }

  if (form === 'tv') {
    const vh = gh + 6;
    return (
      <svg width={gw} height={vh} viewBox={`0 0 ${gw} ${vh}`} aria-hidden="true">
        <rect x={gw / 2 - 2} y={gh - 1} width={4} height={6} rx={0} className="g-body" />
        <rect x={gw * 0.32} y={gh + 4} width={gw * 0.36} height={2} rx={1} className="g-body" />
        <rect x={0} y={0} width={gw} height={gh} rx={2.5} className="g-body" />
        <rect x={2} y={2} width={gw - 4} height={gh - 4} rx={1} className="g-scr" />
      </svg>
    );
  }

  const rx = form === 'phone' ? 5 : form === 'window' ? 3 : 4;
  const inset = form === 'tablet' ? 2.5 : 2;
  return (
    <svg width={gw} height={gh} viewBox={`0 0 ${gw} ${gh}`} aria-hidden="true">
      <rect x={0} y={0} width={gw} height={gh} rx={rx} className="g-body" />
      <rect
        x={inset}
        y={inset}
        width={Math.max(4, gw - 2 * inset)}
        height={Math.max(4, gh - 2 * inset)}
        rx={Math.max(1, rx - inset + 0.5)}
        className="g-scr"
      />
    </svg>
  );
}

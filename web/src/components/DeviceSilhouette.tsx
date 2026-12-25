import type { ReactElement } from 'react';
import { formOf, VISOR_PATH } from '@/lib/geometry';
import type { DeviceTone } from '@/types';

function screenFill(tone: DeviceTone): string {
  switch (tone) {
    case 'ready':
      return 'url(#hw-glass-ready)';
    case 'degraded':
      return 'url(#hw-glass-degraded)';
    case 'unavailable':
      return 'url(#hw-glass-unavailable)';
    default:
      return 'url(#hw-glass-parked)';
  }
}

/**
 * Precision Apple-grade proportional hardware mockups displayed in the top device shelf.
 * Renders real industrial markers (Dynamic Island, physical side buttons, Digital Crown +
 * contoured watch strap, Vision Pro curved laminated visor) with restrained OLED optics
 * instead of flat solid-color rectangles.
 */
export function DeviceSilhouette({
  kind,
  width,
  height,
  room,
  tallest,
  tone = 'parked',
  selected = false,
  skeleton = false,
}: {
  kind?: string;
  width: number;
  height: number;
  room: number;
  tallest: number;
  tone?: DeviceTone;
  selected?: boolean;
  skeleton?: boolean;
}): ReactElement {
  const form = formOf(kind, width, height);
  let gh = room * Math.pow(height / Math.max(1, tallest), 0.55);
  let gw = (gh * width) / Math.max(1, height);
  if (gw > 76) {
    gh *= 76 / gw;
    gw = 76;
  }
  gw = Math.max(14, Math.round(gw));
  gh = Math.max(14, Math.round(gh));

  const chassisFill = skeleton
    ? 'var(--skel-hw-body)'
    : selected || tone === 'ready'
      ? 'url(#hw-chassis-active)'
      : 'url(#hw-chassis)';
  const scrFill = skeleton ? 'var(--skel-hw-scr)' : screenFill(tone);
  const awake = !skeleton && tone === 'ready';

  /* ---- Apple Watch: contoured sport band + squircle titanium case + Digital Crown + Side Button */
  if (form === 'watch') {
    const padL = 2;
    const padR = 5;
    const bandExt = 7;
    const vw = gw + padL + padR;
    const vh = gh + bandExt * 2;
    const cx = padL;
    const cy = bandExt;
    const strapTopW = Math.max(8, gw * 0.54);
    const strapLugW = Math.max(10, gw * 0.72);
    const midX = cx + gw / 2;
    const topBandPath = [
      `M ${midX - strapTopW / 2} 0.5`,
      `L ${midX + strapTopW / 2} 0.5`,
      `C ${midX + strapTopW / 2} ${bandExt * 0.58}, ${midX + strapLugW / 2} ${bandExt * 0.78}, ${midX + strapLugW / 2} ${cy + 1.5}`,
      `L ${midX - strapLugW / 2} ${cy + 1.5}`,
      `C ${midX - strapLugW / 2} ${bandExt * 0.78}, ${midX - strapTopW / 2} ${bandExt * 0.58}, ${midX - strapTopW / 2} 0.5 Z`,
    ].join(' ');
    const botBandPath = [
      `M ${midX - strapLugW / 2} ${cy + gh - 1.5}`,
      `L ${midX + strapLugW / 2} ${cy + gh - 1.5}`,
      `C ${midX + strapLugW / 2} ${cy + gh + bandExt * 0.22}, ${midX + strapTopW / 2} ${cy + gh + bandExt * 0.42}, ${midX + strapTopW / 2} ${vh - 0.5}`,
      `L ${midX - strapTopW / 2} ${vh - 0.5}`,
      `C ${midX - strapTopW / 2} ${cy + gh + bandExt * 0.42}, ${midX - strapLugW / 2} ${cy + gh + bandExt * 0.22}, ${midX - strapLugW / 2} ${cy + gh - 1.5} Z`,
    ].join(' ');
    const caseRx = Math.min(7, gw * 0.34);
    const scrInset = 2.1;
    const scrW = Math.max(6, gw - scrInset * 2);
    const scrH = Math.max(6, gh - scrInset * 2);
    const crownX = cx + gw - 0.4;
    const crownY = cy + gh * 0.21;
    const crownH = Math.max(5, gh * 0.25);

    return (
      <svg
        width={vw}
        height={vh}
        viewBox={`0 0 ${vw} ${vh}`}
        className={`hw-svg${skeleton ? ' is-skel' : ''}`}
        aria-hidden="true"
      >
        <path d={topBandPath} fill={skeleton ? 'var(--skel-hw-strap)' : 'url(#hw-strap)'} />
        <path d={botBandPath} fill={skeleton ? 'var(--skel-hw-strap)' : 'url(#hw-strap)'} />
        {/* Digital Crown + flush Side Button */}
        <rect
          x={crownX}
          y={crownY}
          width={2.8}
          height={crownH}
          rx={1.2}
          className="hw-btn"
        />
        <rect
          x={cx + gw - 0.2}
          y={cy + gh * 0.55}
          width={1.5}
          height={Math.max(4, gh * 0.22)}
          rx={0.75}
          className="hw-btn"
        />
        {/* Titanium squircle case */}
        <rect
          x={cx}
          y={cy}
          width={gw}
          height={gh}
          rx={caseRx}
          fill={chassisFill}
          className="hw-case"
        />
        {/* Edge-to-edge OLED sapphire face */}
        <rect
          x={cx + scrInset}
          y={cy + scrInset}
          width={scrW}
          height={scrH}
          rx={Math.max(2.5, caseRx - scrInset + 0.3)}
          fill={scrFill}
          className="hw-scr"
        />
        {!skeleton ? (
          <>
            <rect
              x={cx + scrInset}
              y={cy + scrInset}
              width={scrW}
              height={scrH}
              rx={Math.max(2.5, caseRx - scrInset + 0.3)}
              fill="url(#hw-sheen)"
            />
            {awake ? (
              <g className="hw-watch-dial">
                <circle cx={cx + gw / 2} cy={cy + gh / 2} r={Math.min(scrW, scrH) * 0.3} />
                <line
                  x1={cx + gw / 2}
                  y1={cy + gh / 2}
                  x2={cx + gw / 2 - scrW * 0.16}
                  y2={cy + gh / 2 - scrH * 0.13}
                />
                <line
                  x1={cx + gw / 2}
                  y1={cy + gh / 2}
                  x2={cx + gw / 2 + scrW * 0.19}
                  y2={cy + gh / 2 - scrH * 0.16}
                />
              </g>
            ) : null}
          </>
        ) : null}
      </svg>
    );
  }

  /* ---- Apple Vision Pro: laminated curved visor + aluminum frame + knit band flanks + top crown */
  if (form === 'vision') {
    const padX = 3;
    const padT = 2;
    const vw = gw + padX * 2;
    const vh = gh + padT + 1;
    const sx = gw / 1520;
    const sy = gh / 900;
    return (
      <svg
        width={vw}
        height={vh}
        viewBox={`0 0 ${vw} ${vh}`}
        className={`hw-svg${skeleton ? ' is-skel' : ''}`}
        aria-hidden="true"
      >
        {/* Subtle side audio strap flanks */}
        <rect
          x={0.5}
          y={padT + gh * 0.24}
          width={4}
          height={gh * 0.42}
          rx={2}
          fill={skeleton ? 'var(--skel-hw-strap)' : 'url(#hw-strap)'}
        />
        <rect
          x={vw - 4.5}
          y={padT + gh * 0.24}
          width={4}
          height={gh * 0.42}
          rx={2}
          fill={skeleton ? 'var(--skel-hw-strap)' : 'url(#hw-strap)'}
        />
        {/* Top-right Digital Crown & top-left Capture button */}
        <rect
          x={padX + gw * 0.72}
          y={0.6}
          width={4.2}
          height={1.8}
          rx={0.9}
          className="hw-btn"
        />
        <rect
          x={padX + gw * 0.2}
          y={0.9}
          width={3.4}
          height={1.4}
          rx={0.7}
          className="hw-btn"
        />
        <g transform={`translate(${padX} ${padT}) scale(${sx} ${sy})`}>
          <path d={VISOR_PATH} fill={chassisFill} className="hw-case" />
          <path
            d={VISOR_PATH}
            transform="translate(76 62) scale(.9 .865)"
            fill={scrFill}
            className="hw-scr"
          />
          {!skeleton ? (
            <>
              <path
                d={VISOR_PATH}
                transform="translate(76 62) scale(.9 .865)"
                fill="url(#hw-visor-sheen)"
              />
              {/* Curved brow glass glint */}
              <path
                d="M270 112 C520 82, 1000 82, 1250 112"
                fill="none"
                stroke="#ffffff"
                strokeOpacity={awake ? 0.34 : 0.16}
                strokeWidth={26}
                strokeLinecap="round"
              />
            </>
          ) : null}
        </g>
      </svg>
    );
  }

  /* ---- Apple TV / Cinema Display */
  if (form === 'tv') {
    const vh = gh + 7;
    const inset = 2;
    return (
      <svg
        width={gw}
        height={vh}
        viewBox={`0 0 ${gw} ${vh}`}
        className={`hw-svg${skeleton ? ' is-skel' : ''}`}
        aria-hidden="true"
      >
        <rect x={gw / 2 - 2} y={gh - 0.5} width={4} height={5.5} rx={0.5} className="hw-btn" />
        <rect x={gw * 0.3} y={gh + 4.5} width={gw * 0.4} height={2} rx={1} className="hw-btn" />
        <rect x={0.5} y={0.5} width={gw - 1} height={gh - 1} rx={3} fill={chassisFill} className="hw-case" />
        <rect
          x={inset}
          y={inset}
          width={Math.max(6, gw - inset * 2)}
          height={Math.max(6, gh - inset * 2)}
          rx={1.5}
          fill={scrFill}
          className="hw-scr"
        />
        {!skeleton ? (
          <rect
            x={inset}
            y={inset}
            width={Math.max(6, gw - inset * 2)}
            height={Math.max(6, gh - inset * 2)}
            rx={1.5}
            fill="url(#hw-sheen)"
          />
        ) : null}
      </svg>
    );
  }

  /* ---- iPhone: Titanium enclosure + Action/Volume/Power buttons + Dynamic Island + OLED glass */
  if (form === 'phone') {
    const padX = 2;
    const vw = gw + padX * 2;
    const vh = gh;
    const rx = Math.max(4.5, Math.min(7, gw * 0.24));
    const inset = 1.9;
    const scrW = Math.max(6, gw - inset * 2);
    const scrH = Math.max(8, gh - inset * 2);
    const scrRx = Math.max(2.5, rx - inset + 0.4);
    const islandW = Math.max(5.5, Math.min(10, scrW * 0.42));
    const islandH = Math.max(1.9, Math.min(2.6, gh * 0.055));
    const islandX = padX + gw / 2 - islandW / 2;
    const islandY = inset + 2.1;
    const homeW = Math.max(5.5, scrW * 0.42);

    return (
      <svg
        width={vw}
        height={vh}
        viewBox={`0 0 ${vw} ${vh}`}
        className={`hw-svg${skeleton ? ' is-skel' : ''}`}
        aria-hidden="true"
      >
        {/* Left: Action button + Volume Up + Volume Down */}
        <rect x={0.7} y={gh * 0.17} width={1.3} height={Math.max(2.2, gh * 0.06)} rx={0.6} className="hw-btn" />
        <rect x={0.7} y={gh * 0.27} width={1.3} height={Math.max(3.8, gh * 0.11)} rx={0.6} className="hw-btn" />
        <rect x={0.7} y={gh * 0.41} width={1.3} height={Math.max(3.8, gh * 0.11)} rx={0.6} className="hw-btn" />
        {/* Right: Side / Power button */}
        <rect
          x={padX + gw}
          y={gh * 0.28}
          width={1.3}
          height={Math.max(5.5, gh * 0.16)}
          rx={0.6}
          className="hw-btn"
        />
        {/* Titanium chassis */}
        <rect
          x={padX}
          y={0.5}
          width={gw}
          height={gh - 1}
          rx={rx}
          fill={chassisFill}
          className="hw-case"
        />
        {/* Recessed OLED display */}
        <rect
          x={padX + inset}
          y={inset}
          width={scrW}
          height={scrH}
          rx={scrRx}
          fill={scrFill}
          className="hw-scr"
        />
        {!skeleton ? (
          <>
            <rect
              x={padX + inset}
              y={inset}
              width={scrW}
              height={scrH}
              rx={scrRx}
              fill="url(#hw-sheen)"
            />
            {/* Dynamic Island capsule */}
            <rect
              x={islandX}
              y={islandY}
              width={islandW}
              height={islandH}
              rx={islandH / 2}
              className="hw-island"
            />
            {awake ? (
              <>
                <circle
                  cx={islandX + islandW - islandH * 0.65}
                  cy={islandY + islandH / 2}
                  r={0.55}
                  fill="#6ea8ff"
                  fillOpacity={0.5}
                />
                <rect
                  x={padX + gw / 2 - homeW / 2}
                  y={gh - inset - 2.3}
                  width={homeW}
                  height={1.1}
                  rx={0.55}
                  fill="#ffffff"
                  fillOpacity={0.58}
                />
              </>
            ) : null}
          </>
        ) : null}
      </svg>
    );
  }

  /* ---- iPad / Duo / Window: flat-edge aluminum frame + uniform thin bezel + FaceTime camera */
  const padT = form === 'tablet' ? 1.5 : 0;
  const padR = form === 'tablet' ? 1.5 : 0;
  const vw = gw + padR;
  const vh = gh + padT;
  const rx = form === 'window' ? 3 : 4.2;
  const inset = form === 'tablet' ? 2.4 : 2;
  const scrW = Math.max(8, gw - inset * 2);
  const scrH = Math.max(8, gh - inset * 2);
  const scrRx = Math.max(1.5, rx - inset + 0.5);
  const homeW = Math.max(8, scrW * 0.34);

  return (
    <svg
      width={vw}
      height={vh}
      viewBox={`0 0 ${vw} ${vh}`}
      className={`hw-svg${skeleton ? ' is-skel' : ''}`}
      aria-hidden="true"
    >
      {form === 'tablet' ? (
        <>
          {/* Top-right Sleep/Wake button & upper-right Volume rockers */}
          <rect x={gw - 7.5} y={0.3} width={4.2} height={1.2} rx={0.6} className="hw-btn" />
          <rect x={gw} y={padT + 5.5} width={1.2} height={3.5} rx={0.6} className="hw-btn" />
          <rect x={gw} y={padT + 10} width={1.2} height={3.5} rx={0.6} className="hw-btn" />
        </>
      ) : null}
      <rect
        x={0.5}
        y={padT + 0.5}
        width={gw - 1}
        height={gh - 1}
        rx={rx}
        fill={chassisFill}
        className="hw-case"
      />
      <rect
        x={inset}
        y={padT + inset}
        width={scrW}
        height={scrH}
        rx={scrRx}
        fill={scrFill}
        className="hw-scr"
      />
      {!skeleton ? (
        <>
          <rect
            x={inset}
            y={padT + inset}
            width={scrW}
            height={scrH}
            rx={scrRx}
            fill="url(#hw-sheen)"
          />
          {form === 'tablet' ? (
            <circle cx={gw / 2} cy={padT + inset / 2 + 0.2} r={0.65} className="hw-cam" />
          ) : null}
          {form === 'duo' ? (
            <line
              x1={gw / 2}
              y1={padT + inset}
              x2={gw / 2}
              y2={padT + inset + scrH}
              stroke="#050608"
              strokeWidth={1.2}
            />
          ) : null}
          {awake && form === 'tablet' ? (
            <rect
              x={gw / 2 - homeW / 2}
              y={padT + gh - inset - 2.3}
              width={homeW}
              height={1.1}
              rx={0.55}
              fill="#ffffff"
              fillOpacity={0.55}
            />
          ) : null}
        </>
      ) : null}
    </svg>
  );
}

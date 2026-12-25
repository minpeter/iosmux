import {
  type CSSProperties,
  type KeyboardEvent,
  type MouseEvent,
  type PointerEvent,
  type ReactElement,
  type RefObject,
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { ActionButton, SafeLink } from '@/components/Controls';
import { Icon } from '@/components/SvgDefs';
import {
  clock,
  num,
  statusOf,
  streamActionForDevice,
  tidySummary,
  webUrl,
} from '@/lib/format';
import {
  computeImageRect,
  computePlace,
  computePointAt,
  formOf,
  frameMetrics,
  sizeOfDevice,
} from '@/lib/geometry';
import type { LayoutHint } from '@/lib/layoutHint';
import {
  FPS_CHOICES,
  type DeviceOverview,
  type FpsChoice,
  type FrameState,
  type LeaseOverview,
  type Point,
  type ToastMessage,
} from '@/types';

export interface PingItem {
  id: number;
  point: Point;
}

export function Stage({
  loaded,
  layoutHint,
  device,
  lease,
  dimsMap,
  frame,
  capturing,
  shotErr,
  live,
  liveConnecting,
  liveUrl,
  liveKey,
  liveImgRef,
  mjpegFps,
  cursor,
  spotPoint,
  pings,
  note,
  toast,
  busyKeys,
  onClear,
  onReadAx,
  onStartStream,
  onToggleLive,
  onChangeFps,
  onCapture,
  onLiveLoad,
  onLiveError,
  onCursorChange,
  onTapAt,
  onDismissToast,
}: {
  loaded: boolean;
  layoutHint: LayoutHint;
  device: DeviceOverview | null;
  lease: LeaseOverview | null;
  dimsMap: Record<string, [number, number]>;
  frame: FrameState | null;
  capturing: boolean;
  shotErr: string | null;
  live: boolean;
  liveConnecting: boolean;
  liveUrl: string | null;
  liveKey: number;
  liveImgRef: RefObject<HTMLImageElement | null>;
  mjpegFps: FpsChoice;
  cursor: Point | null;
  spotPoint: Point | null;
  pings: PingItem[];
  note: string | null;
  toast: ToastMessage | null;
  busyKeys: Set<string>;
  onClear: () => void;
  onReadAx: () => void;
  onStartStream: (backend: string, deviceId: string) => void;
  onToggleLive: () => void;
  onChangeFps: (fps: FpsChoice) => void;
  onCapture: () => void;
  onLiveLoad: (img: HTMLImageElement) => void;
  onLiveError: () => void;
  onCursorChange: (p: Point | null) => void;
  onTapAt: (p: Point) => void;
  onDismissToast: () => void;
}): ReactElement {
  const canvasRef = useRef<HTMLDivElement | null>(null);
  const screenRef = useRef<HTMLDivElement | null>(null);
  const lastPointerUpRef = useRef<{ clientX: number; clientY: number } | null>(null);

  const [canvasSize, setCanvasSize] = useState<{ width: number; height: number }>({
    width: 0,
    height: 0,
  });

  useLayoutEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const measure = () => {
      const r = el.getBoundingClientRect();
      const cs = window.getComputedStyle(el);
      const innerW = Math.max(
        0,
        r.width - (parseFloat(cs.paddingLeft) || 0) - (parseFloat(cs.paddingRight) || 0),
      );
      const innerH = Math.max(
        0,
        r.height - (parseFloat(cs.paddingTop) || 0) - (parseFloat(cs.paddingBottom) || 0),
      );
      setCanvasSize((prev) =>
        prev.width === innerW && prev.height === innerH
          ? prev
          : { width: innerW, height: innerH },
      );
    };
    measure();
    const ro = new ResizeObserver(() => {
      measure();
      onCursorChange(null);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [onCursorChange]);

  const isLoading = !loaded;

  const pointDims = useMemo<[number, number]>(() => {
    if (frame) return [frame.pw, frame.ph];
    if (device) return sizeOfDevice(device, dimsMap);
    return [layoutHint.selected.pw, layoutHint.selected.ph];
  }, [frame, device, dimsMap, layoutHint.selected.pw, layoutHint.selected.ph]);

  const activeKind = device?.kind ?? (isLoading ? layoutHint.selected.kind : undefined);

  const layout = useMemo(() => {
    if ((!device && !isLoading) || canvasSize.width <= 0 || canvasSize.height <= 0) return null;
    let [w, ht] = pointDims;
    if (frame && frame.nw > 0 && frame.nh > 0) {
      const ar = frame.nw / frame.nh;
      if (Math.abs(ar / (w / ht) - 1) > 0.08) {
        const long = Math.max(w, ht);
        [w, ht] = ar > 1 ? [long, long / ar] : [long * ar, long];
      }
    }
    const form = formOf(activeKind, w, ht);
    const metrics = frameMetrics(form, w, ht);
    const chromePx = metrics.bezel * 2 + 2;
    const availW = Math.max(40, canvasSize.width - chromePx);
    const availH = Math.max(40, canvasSize.height - chromePx);
    const k = Math.min(availW / w, availH / ht, metrics.maxScale);
    const screenW = Math.round(w * k);
    const screenH = Math.round(ht * k);
    const innerRadius = Math.max(4, Math.min(34, Math.round(metrics.innerRadiusPt * k)));
    const outerRadius = innerRadius + metrics.bezel;
    return {
      form,
      screenW,
      screenH,
      bezel: metrics.bezel,
      innerRadius,
      outerRadius,
    };
  }, [device, isLoading, activeKind, pointDims, frame, canvasSize]);

  const localImgRect = useMemo(
    () =>
      computeImageRect(
        {
          left: 0,
          top: 0,
          width: layout?.screenW ?? 0,
          height: layout?.screenH ?? 0,
        },
        frame,
      ),
    [layout, frame],
  );

  const getPointFromClient = useCallback(
    (clientX: number, clientY: number): Point | null => {
      const el = screenRef.current;
      if (!el) return null;
      const rect = el.getBoundingClientRect();
      const imgRect = computeImageRect(rect, frame);
      return computePointAt(clientX, clientY, imgRect, pointDims[0], pointDims[1]);
    },
    [frame, pointDims],
  );

  const handlePointerUp = (ev: PointerEvent<HTMLDivElement>) => {
    lastPointerUpRef.current = { clientX: ev.clientX, clientY: ev.clientY };
  };

  const handleScreenClick = (ev: MouseEvent<HTMLDivElement>) => {
    if (!device) return;
    const up = lastPointerUpRef.current;
    const at =
      up && Math.abs(up.clientX - ev.clientX) <= 1 && Math.abs(up.clientY - ev.clientY) <= 1
        ? up
        : ev;
    lastPointerUpRef.current = null;
    if (!frame) {
      if (!liveConnecting) onCapture();
      return;
    }
    const p = getPointFromClient(at.clientX, at.clientY);
    if (p) onTapAt(p);
  };

  const handlePointerMove = (ev: PointerEvent<HTMLDivElement>) => {
    if (frame) onCursorChange(getPointFromClient(ev.clientX, ev.clientY));
  };

  const handleScreenKeyDown = (ev: KeyboardEvent<HTMLDivElement>) => {
    if (!device || ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const go = ev.key === 'Enter' || ev.key === ' ';
    const stepMap: Record<string, [number, number]> = {
      ArrowLeft: [-1, 0],
      ArrowRight: [1, 0],
      ArrowUp: [0, -1],
      ArrowDown: [0, 1],
    };
    const step = stepMap[ev.key];
    if (!go && !(step && frame)) return;
    ev.preventDefault();
    if (!frame) {
      if (!liveConnecting) onCapture();
      return;
    }
    const [pw, ph] = pointDims;
    const at = cursor || { x: Math.round(pw / 2), y: Math.round(ph / 2) };
    const by = ev.shiftKey ? 1 : 10;
    if (go) {
      if (cursor) onTapAt(at);
      else onCursorChange(at);
      return;
    }
    if (step) {
      onCursorChange(
        cursor
          ? {
              x: Math.min(pw, Math.max(0, at.x + step[0] * by)),
              y: Math.min(ph, Math.max(0, at.y + step[1] * by)),
            }
          : at,
      );
    }
  };

  const streamAction = streamActionForDevice(device);
  const readAxBusy = device ? busyKeys.has(`read-ax:@${device.id}`) : false;
  const startStreamBusy =
    device && streamAction
      ? busyKeys.has(`start:${streamAction.backend}@${device.id}`)
      : false;

  const cursorPos = cursor ? computePlace(cursor, localImgRect, pointDims[0], pointDims[1]) : null;
  const spotPos = spotPoint
    ? computePlace(spotPoint, localImgRect, pointDims[0], pointDims[1])
    : null;

  const readoutText =
    note || (cursor ? `x ${num(cursor.x)}  y ${num(cursor.y)} pt` : '');

  const frameInfoText = live
    ? liveConnecting
      ? `Connecting MJPEG (${mjpegFps} fps)…`
      : frame
        ? `Live · ${mjpegFps} fps · ${num(frame.pw)} × ${num(frame.ph)} pt`
        : `Live · ${mjpegFps} fps`
    : frame
      ? `${clock(frame.at)} · ${num(frame.pw)} × ${num(frame.ph)} pt`
      : '';

  const frameStyle: CSSProperties | undefined = layout
    ? {
        padding: layout.bezel,
        borderRadius: layout.outerRadius,
      }
    : undefined;

  const screenStyle: CSSProperties | undefined = layout
    ? {
        width: layout.screenW,
        height: layout.screenH,
        borderRadius: layout.innerRadius,
      }
    : undefined;

  const screenAriaLabel = device
    ? frame
      ? live
        ? `Live MJPEG stream of ${device.id} at ${mjpegFps} fps. Click to tap. Arrow keys move the crosshair, Enter taps.`
        : `Live frame of ${device.id}. Click to tap. Arrow keys move the crosshair, Enter taps.`
      : `Capture a frame from ${device.id}`
    : undefined;

  const fallbackSize = sizeOfDevice(device, dimsMap);
  const summaryText = device?.summary ? tidySummary(device.summary) : '';

  return (
    <main className="stage" aria-label="Device stage" aria-busy={isLoading ? 'true' : undefined}>
      <div className="stage-bar">
        <div className="ident">
          {isLoading ? (
            <div className="ident-skel" data-skeleton="true" aria-hidden="true">
              <span className="skel skel-h2" data-skeleton="true" />
              <span className="skel skel-sub" data-skeleton="true" />
            </div>
          ) : (
            <>
              <div className="ident-row">
                <h2 id="st-name">{device ? device.id : 'No device selected'}</h2>
                {lease ? (
                  <span className="ident-lock" title={`Leased by ${lease.owner}`}>
                    <Icon name="lock" />
                  </span>
                ) : null}
              </div>
              <p id="st-sub" title={device?.summary || ''}>
                {device ? (
                  <>
                    {summaryText || statusOf(device)}
                    {device.host ? ` · ${device.host}` : ''}
                  </>
                ) : null}
              </p>
            </>
          )}
        </div>

        <div className="acts" id="acts">
          {isLoading ? (
            <div className="acts-skel" data-skeleton="true" aria-hidden="true">
              <span className="skel skel-btn" style={{ width: 76 }} data-skeleton="true" />
              {layoutHint.selected.hasStreamAction ? (
                <span className="skel skel-btn" style={{ width: 96 }} data-skeleton="true" />
              ) : null}
              <span className="skel skel-btn" style={{ width: 64 }} data-skeleton="true" />
              <span
                className="skel skel-btn is-primary-skel"
                style={{ width: 76 }}
                data-skeleton="true"
              />
            </div>
          ) : device ? (
            <>
              {!live && (frame || capturing) ? (
                <ActionButton
                  label={frame ? 'Clear' : 'Cancel'}
                  title="Clear frame (Esc)"
                  onClick={onClear}
                />
              ) : null}
              <ActionButton
                label="Elements"
                doing="Reading…"
                title="Read accessibility tree (E)"
                busy={readAxBusy}
                onClick={onReadAx}
              />
              {streamAction ? (
                <ActionButton
                  label={streamAction.label}
                  doing="Starting…"
                  title={`Start ${streamAction.backend} for ${device.id}`}
                  busy={startStreamBusy}
                  onClick={() => onStartStream(streamAction.backend, device.id)}
                />
              ) : null}
              <button
                type="button"
                className="btn live"
                data-act="toggle-live"
                data-gestalt-live-status="true"
                aria-pressed={live ? 'true' : 'false'}
                title={live ? 'Stop live MJPEG stream (L)' : 'Start live MJPEG stream (L)'}
                onClick={onToggleLive}
              >
                <i
                  className="live-dot"
                  data-gestalt-live-status="true"
                  aria-hidden="true"
                />
                Live
              </button>
              {live ? (
                <select
                  className="btn fps"
                  id="mjpeg-fps"
                  aria-label="Live stream frame rate"
                  title="Live stream frame rate"
                  value={mjpegFps}
                  onChange={(ev) => {
                    const next = Number(ev.target.value) as FpsChoice;
                    if (FPS_CHOICES.includes(next)) onChangeFps(next);
                  }}
                >
                  {FPS_CHOICES.map((f) => (
                    <option key={f} value={f}>
                      {f} fps
                    </option>
                  ))}
                </select>
              ) : null}
              <button
                type="button"
                className="btn primary"
                data-act="capture"
                title="Capture a frame (R)"
                aria-disabled={capturing ? 'true' : 'false'}
                onClick={() => {
                  if (!capturing) onCapture();
                }}
              >
                {capturing ? (
                  <>
                    <Icon name="sync" className="spin" />
                    Capturing…
                  </>
                ) : frame && !live ? (
                  'Recapture'
                ) : (
                  'Capture'
                )}
              </button>
            </>
          ) : null}
        </div>
      </div>

      <div className="canvas" id="canvas" ref={canvasRef}>
        <div
          className={`device-frame${isLoading ? ' is-loading' : ''}`}
          id="device"
          data-form={layout?.form}
          data-skeleton={isLoading ? 'true' : undefined}
          hidden={(!device && !isLoading) || !layout}
          style={frameStyle}
        >
          {/* Ultra-minimal machined Apple hardware side keys (zero impact on .screen rect) */}
          {layout?.form === 'phone' ? (
            <>
              <span className="hw-key hw-key-action" aria-hidden="true" />
              <span className="hw-key hw-key-vol-up" aria-hidden="true" />
              <span className="hw-key hw-key-vol-dn" aria-hidden="true" />
              <span className="hw-key hw-key-power" aria-hidden="true" />
            </>
          ) : layout?.form === 'watch' ? (
            <>
              <span className="hw-key hw-key-crown" aria-hidden="true" />
              <span className="hw-key hw-key-side" aria-hidden="true" />
            </>
          ) : null}

          <div
            className="screen"
            id="screen"
            ref={screenRef}
            tabIndex={device ? 0 : -1}
            role={device ? (frame ? 'application' : 'button') : undefined}
            aria-label={screenAriaLabel}
            aria-hidden={isLoading ? 'true' : undefined}
            data-live={frame ? '1' : '0'}
            style={screenStyle}
            onPointerUp={handlePointerUp}
            onClick={handleScreenClick}
            onPointerMove={handlePointerMove}
            onPointerLeave={() => onCursorChange(null)}
            onBlur={() => onCursorChange(null)}
            onKeyDown={handleScreenKeyDown}
          >
            {isLoading ? (
              <div className="off off-skel" data-skeleton="true">
                <span className="skel skel-screen-icon" data-skeleton="true" />
                <span className="skel skel-screen-line" data-skeleton="true" />
                <span className="skel skel-screen-meta" data-skeleton="true" />
              </div>
            ) : (
              <>
                {live && liveUrl ? (
                  <img
                    key={`live-${liveKey}`}
                    ref={liveImgRef}
                    src={liveUrl}
                    alt=""
                    draggable={false}
                    style={{ visibility: liveConnecting ? 'hidden' : 'visible' }}
                    onLoad={(ev) => onLiveLoad(ev.currentTarget)}
                    onError={onLiveError}
                  />
                ) : frame && !frame.live ? (
                  <img src={frame.src} alt="" draggable={false} />
                ) : null}

                <div className="off" id="off" hidden={Boolean(frame)}>
                  {!frame ? (
                    <>
                      <Icon name="frame" />
                      {liveConnecting ? (
                        <>
                          <b>Connecting live stream…</b>
                          <span>{mjpegFps} fps MJPEG</span>
                        </>
                      ) : capturing ? (
                        <b>Capturing…</b>
                      ) : shotErr ? (
                        <>
                          <b>Capture failed</b>
                          <span>{shotErr}</span>
                          <span>Click to try again</span>
                        </>
                      ) : (
                        <>
                          <b>Click to capture</b>
                          <span>{fallbackSize.map(num).join(' × ')} pt</span>
                        </>
                      )}
                    </>
                  ) : null}
                </div>

                <div className="cross" id="cross" hidden={!cursor || !cursorPos}>
                  {cursor && cursorPos ? (
                    <>
                      <i className="cx" style={{ left: cursorPos.left }} />
                      <i className="cy" style={{ top: cursorPos.top }} />
                      <output
                        style={{
                          left: cursorPos.left,
                          top: cursorPos.top,
                          transform: `translate(${cursor.x > pointDims[0] / 2 ? 'calc(-100% - 9px)' : '9px'}, ${cursor.y > pointDims[1] / 2 ? 'calc(-100% - 9px)' : '9px'})`,
                        }}
                      >
                        {`${num(cursor.x)}, ${num(cursor.y)}`}
                      </output>
                    </>
                  ) : null}
                </div>

                <div
                  className="spot"
                  id="spot"
                  hidden={!spotPos}
                  style={spotPos ? { left: spotPos.left, top: spotPos.top } : undefined}
                />

                {pings.map((ping) => {
                  const pos = computePlace(ping.point, localImgRect, pointDims[0], pointDims[1]);
                  return (
                    <span
                      key={ping.id}
                      className="ping"
                      style={{ left: pos.left, top: pos.top }}
                    />
                  );
                })}

                <div className="scan" id="scan" hidden={!(capturing || liveConnecting)} />
              </>
            )}
          </div>
        </div>
      </div>

      <div className="strip">
        <p id="readout" className={cursor && !note ? 'on' : undefined}>
          {readoutText}
        </p>
        <p id="frame-info">{frameInfoText}</p>
      </div>

      <div id="toasts" aria-live="polite">
        {toast ? (
          <div key={toast.id} className="toast" data-tone={toast.bad ? 'bad' : ''}>
            <p>
              {toast.msg}
              {toast.url && webUrl(toast.url) ? (
                <>
                  {' '}
                  <SafeLink url={toast.url} text="Open" />
                </>
              ) : null}
            </p>
            <button type="button" aria-label="Dismiss message" onClick={onDismissToast}>
              <Icon name="x" />
            </button>
          </div>
        ) : null}
      </div>
    </main>
  );
}

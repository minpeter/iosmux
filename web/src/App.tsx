import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  parseAsNumberLiteral,
  parseAsString,
  parseAsStringLiteral,
  useQueryState,
} from 'nuqs';
import {
  type KeyboardEvent,
  type ReactElement,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { DeviceTab } from '@/components/DeviceTab';
import { ElementsTab } from '@/components/ElementsTab';
import { PanelFooter, UtilBar } from '@/components/HeaderBars';
import { Lineup } from '@/components/Lineup';
import { SessionsTab } from '@/components/SessionsTab';
import { Stage, type PingItem } from '@/components/Stage';
import { SvgDefs } from '@/components/SvgDefs';
import { ToolchainTab } from '@/components/ToolchainTab';
import {
  BLANK_GIF,
  fetchAx,
  fetchOverview,
  fetchScreenFrame,
  mjpegUrlForDevice,
  releaseLease,
  startService,
  stopService,
  tapDevice,
} from '@/lib/api';
import { hostBusy, num, parseAx, reasonOf, toneOf } from '@/lib/format';
import { sizeOfDevice } from '@/lib/geometry';
import { readLayoutHint, saveLayoutHint } from '@/lib/layoutHint';
import {
  FPS_CHOICES,
  type AxCacheEntry,
  type FpsChoice,
  type FrameState,
  type Point,
  type TabId,
  type ThemeMode,
  type ToastMessage,
  type ToolFilter,
} from '@/types';

const POLL_MS = 15_000;
const RETAKE_MS = 380;

const TABS: readonly TabId[] = ['device', 'elements', 'sessions', 'tools'];
const TOOL_FILTERS: readonly ToolFilter[] = ['all', 'local', 'remote', 'missing'];

function readThemePref(): ThemeMode {
  try {
    const saved = window.localStorage.getItem('iosmux.theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // storage blocked
  }
  return 'auto';
}

function saveThemePref(theme: ThemeMode): void {
  try {
    window.localStorage.setItem('iosmux.theme', theme);
  } catch {
    // storage blocked
  }
}

export function App(): ReactElement {
  const queryClient = useQueryClient();

  // Shareable URL view/filter state via nuqs (omitting defaults cleanly from URL).
  const [urlDevice, setUrlDevice] = useQueryState(
    'device',
    parseAsString.withOptions({ history: 'replace' }),
  );
  const [tab, setTabParam] = useQueryState(
    'tab',
    parseAsStringLiteral(TABS).withDefault('device').withOptions({
      clearOnDefault: true,
      history: 'replace',
    }),
  );
  const [mjpegFps, setMjpegFpsParam] = useQueryState(
    'fps',
    parseAsNumberLiteral(FPS_CHOICES).withDefault(6).withOptions({
      clearOnDefault: true,
      history: 'replace',
    }),
  );
  const [toolSet, setToolSetParam] = useQueryState(
    'tools',
    parseAsStringLiteral(TOOL_FILTERS).withDefault('all').withOptions({
      clearOnDefault: true,
      history: 'replace',
    }),
  );
  const [toolFind, setToolFindParam] = useQueryState(
    'q',
    parseAsString.withDefault('').withOptions({
      clearOnDefault: true,
      history: 'replace',
    }),
  );
  const [axFind, setAxFindParam] = useQueryState(
    'ax',
    parseAsString.withDefault('').withOptions({
      clearOnDefault: true,
      history: 'replace',
    }),
  );

  // Machine-local theme preference (auto | light | dark).
  const [theme, setTheme] = useState<ThemeMode>(readThemePref);
  const [layoutHint] = useState(readLayoutHint);
  useEffect(() => {
    if (theme === 'auto') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
  }, [theme]);

  const cycleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === 'auto' ? 'light' : prev === 'light' ? 'dark' : 'auto';
      saveThemePref(next);
      return next;
    });
  }, []);

  // Overview polling via TanStack Query.
  const overviewQuery = useQuery({
    queryKey: ['overview'],
    queryFn: () => fetchOverview(false),
    refetchInterval: POLL_MS,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    retry: false,
  });

  const [manualRefreshing, setManualRefreshing] = useState(false);
  const [manualErr, setManualErr] = useState<string | null>(null);
  const [syncedAt, setSyncedAt] = useState<Date | null>(null);

  useEffect(() => {
    if (overviewQuery.dataUpdatedAt > 0) {
      setSyncedAt(new Date(overviewQuery.dataUpdatedAt));
    }
  }, [overviewQuery.dataUpdatedAt]);

  const data = overviewQuery.data ?? null;
  const devices = useMemo(() => data?.devices ?? [], [data]);
  const hostLocks = useMemo(() => data?.host_locks ?? [], [data]);
  const leases = useMemo(() => data?.leases ?? [], [data]);
  const services = useMemo(() => data?.services ?? [], [data]);

  const syncErr =
    manualErr ?? (overviewQuery.isError ? reasonOf(overviewQuery.error) : null);

  // Local fallback selection so initial auto-select doesn't dirty the root URL with ?device=...
  const [localSel, setLocalSel] = useState<string | null>(null);
  const selectedId = useMemo(() => {
    if (urlDevice && devices.some((d) => d.id === urlDevice)) return urlDevice;
    if (localSel && devices.some((d) => d.id === localSel)) return localSel;
    const first = devices.find((d) => toneOf(d) === 'ready') || devices[0];
    return first ? first.id : null;
  }, [urlDevice, localSel, devices]);

  const selectedDevice = useMemo(
    () => devices.find((d) => d.id === selectedId) ?? null,
    [devices, selectedId],
  );
  const selectedLease = useMemo(
    () => (selectedId ? leases.find((l) => l.device_id === selectedId) ?? null : null),
    [leases, selectedId],
  );

  useEffect(() => {
    document.title = selectedDevice ? `${selectedDevice.id} · iosmux` : 'iosmux';
  }, [selectedDevice]);

  // Mutable state for screen captures, live MJPEG, AX cache, and interactions.
  const [dimsMap, setDimsMap] = useState<Record<string, [number, number]>>({});

  useEffect(() => {
    if (data) saveLayoutHint(data, selectedDevice, dimsMap);
  }, [data, selectedDevice, dimsMap]);
  const [frame, setFrame] = useState<FrameState | null>(null);
  const [capturing, setCapturing] = useState(false);
  const [shotErr, setShotErr] = useState<string | null>(null);

  const [live, setLive] = useState(false);
  const [liveConnecting, setLiveConnecting] = useState(false);
  const [liveUrl, setLiveUrl] = useState<string | null>(null);
  const [liveKey, setLiveKey] = useState(0);

  const [cursor, setCursor] = useState<Point | null>(null);
  const [spotPoint, setSpotPoint] = useState<Point | null>(null);
  const [pings, setPings] = useState<PingItem[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  const [axMap, setAxMap] = useState<Record<string, AxCacheEntry>>({});
  const [busyKeys, setBusyKeys] = useState<Set<string>>(() => new Set());
  const [armedKey, setArmedKey] = useState<string | null>(null);

  // Refs for cancellation, timers, and imperative socket teardown.
  const liveImgRef = useRef<HTMLImageElement | null>(null);
  const frameRef = useRef<FrameState | null>(null);
  frameRef.current = frame;
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selectedId;
  const selectedDeviceRef = useRef(selectedDevice);
  selectedDeviceRef.current = selectedDevice;
  const dimsMapRef = useRef(dimsMap);
  dimsMapRef.current = dimsMap;
  const liveRef = useRef(live);
  liveRef.current = live;
  const livePausedRef = useRef(false);
  const liveSeqRef = useRef(0);
  const captureSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const retakeTimerRef = useRef<number>(0);
  const noteTimerRef = useRef<number>(0);
  const toastTimerRef = useRef<number>(0);
  const toastSeqRef = useRef(0);
  const pingSeqRef = useRef(0);
  const armTimerRef = useRef<number>(0);
  const armedKeyRef = useRef<string | null>(null);
  const busyKeysRef = useRef(busyKeys);
  busyKeysRef.current = busyKeys;
  const syncedAtRef = useRef(syncedAt);
  syncedAtRef.current = syncedAt;
  const mjpegFpsRef = useRef<FpsChoice>(mjpegFps);
  mjpegFpsRef.current = mjpegFps;

  const deviceBodyRef = useRef<HTMLDivElement | null>(null);
  const axBodyRef = useRef<HTMLDivElement | null>(null);
  const toolsBodyRef = useRef<HTMLDivElement | null>(null);
  const axFindRef = useRef<HTMLInputElement | null>(null);
  const toolFindRef = useRef<HTMLInputElement | null>(null);
  const tabBtnRefs = useRef<Record<TabId, HTMLButtonElement | null>>({
    device: null,
    elements: null,
    sessions: null,
    tools: null,
  });

  const showToast = useCallback((msg: string | null, opts?: { bad?: boolean; url?: string | null }) => {
    window.clearTimeout(toastTimerRef.current);
    if (!msg) {
      setToast(null);
      return;
    }
    const id = ++toastSeqRef.current;
    setToast({ id, msg, bad: opts?.bad, url: opts?.url });
    const ms = opts?.bad ? 12_000 : opts?.url ? 9_000 : 4_000;
    toastTimerRef.current = window.setTimeout(() => setToast(null), ms);
  }, []);

  const showNote = useCallback((msg: string | null) => {
    window.clearTimeout(noteTimerRef.current);
    setNote(msg);
    if (msg) {
      noteTimerRef.current = window.setTimeout(() => setNote(null), 1800);
    }
  }, []);

  const teardownLiveImg = useCallback(() => {
    const img = liveImgRef.current;
    if (img) {
      img.onload = null;
      img.onerror = null;
      img.src = BLANK_GIF;
    }
  }, []);

  const revokeFrame = useCallback((f: FrameState | null) => {
    if (f && f.objectUrl) {
      URL.revokeObjectURL(f.objectUrl);
    }
  }, []);

  const dropFrame = useCallback(() => {
    const cur = frameRef.current;
    if (!cur) return;
    if (cur.live) teardownLiveImg();
    else revokeFrame(cur);
    frameRef.current = null;
    setFrame(null);
  }, [teardownLiveImg, revokeFrame]);

  const stopLive = useCallback(
    (keepState = false) => {
      liveSeqRef.current += 1;
      if (!keepState) {
        liveRef.current = false;
        livePausedRef.current = false;
        setLive(false);
      }
      setLiveConnecting(false);
      teardownLiveImg();
      setLiveUrl(null);
      if (frameRef.current?.live) {
        frameRef.current = null;
        setFrame(null);
      }
      if (!frameRef.current) {
        setSpotPoint(null);
        setCursor(null);
      }
    },
    [teardownLiveImg],
  );

  const clearFrame = useCallback(() => {
    stopLive(false);
    captureSeqRef.current += 1;
    window.clearTimeout(retakeTimerRef.current);
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setCapturing(false);
    setShotErr(null);
    dropFrame();
    setSpotPoint(null);
    setCursor(null);
  }, [stopLive, dropFrame]);

  const startLive = useCallback(
    (overrideFps?: FpsChoice) => {
      const d = selectedDeviceRef.current;
      if (!d) return;
      const fps = overrideFps ?? mjpegFpsRef.current;
      captureSeqRef.current += 1;
      window.clearTimeout(retakeTimerRef.current);
      if (abortRef.current) {
        abortRef.current.abort();
        abortRef.current = null;
      }
      setCapturing(false);
      setShotErr(null);
      stopLive(false);

      const seq = ++liveSeqRef.current;
      liveRef.current = true;
      livePausedRef.current = false;
      setLive(true);
      setLiveConnecting(true);
      const url = mjpegUrlForDevice(d, fps, Date.now());
      setLiveUrl(url);
      setLiveKey(seq);
    },
    [stopLive],
  );

  const toggleLive = useCallback(() => {
    if (liveRef.current) {
      stopLive(false);
    } else {
      startLive();
    }
  }, [stopLive, startLive]);

  const handleLiveLoad = useCallback(
    (img: HTMLImageElement) => {
      if (!liveRef.current) {
        img.src = BLANK_GIF;
        return;
      }
      const curDev = selectedDeviceRef.current;
      const [pw, ph] = sizeOfDevice(curDev, dimsMapRef.current);
      const cur = frameRef.current;
      if (!cur || !cur.live) {
        revokeFrame(cur);
        const next: FrameState = {
          src: img.currentSrc || img.src,
          objectUrl: null,
          live: true,
          pw,
          ph,
          nw: img.naturalWidth,
          nh: img.naturalHeight,
          at: new Date(),
        };
        frameRef.current = next;
        setFrame(next);
        setLiveConnecting(false);
      } else if (cur.nw !== img.naturalWidth || cur.nh !== img.naturalHeight) {
        const next: FrameState = {
          ...cur,
          nw: img.naturalWidth,
          nh: img.naturalHeight,
        };
        frameRef.current = next;
        setFrame(next);
      }
    },
    [revokeFrame],
  );

  const handleLiveError = useCallback(() => {
    if (!liveRef.current) return;
    const id = selectedIdRef.current ?? 'device';
    stopLive(false);
    setShotErr('Live MJPEG stream disconnected or unavailable');
    showToast(`Live stream stopped on ${id}`, { bad: true });
  }, [stopLive, showToast]);

  const capture = useCallback(
    async (replace = false) => {
      const d = selectedDeviceRef.current;
      if (!d) return;
      if (abortRef.current && !replace) return;
      if (liveRef.current) stopLive(false);

      const id = d.id;
      const seq = ++captureSeqRef.current;
      const ctl = new AbortController();
      const isCurrent = () => captureSeqRef.current === seq && selectedIdRef.current === id;

      window.clearTimeout(retakeTimerRef.current);
      if (abortRef.current) abortRef.current.abort();
      abortRef.current = ctl;
      setCapturing(true);
      setShotErr(null);

      let objectUrl: string | null = null;
      try {
        const payload = await fetchScreenFrame(id, ctl.signal);
        if (!isCurrent()) return;
        objectUrl = URL.createObjectURL(payload.blob);
        const img = new Image();
        await new Promise<void>((resolve, reject) => {
          img.onload = () => resolve();
          img.onerror = () => reject(new Error('the image could not be decoded'));
          img.src = objectUrl!;
        });
        if (!isCurrent()) return;
        const [pw, ph] =
          payload.pointWidth > 0 && payload.pointHeight > 0
            ? [payload.pointWidth, payload.pointHeight]
            : sizeOfDevice(d, dimsMapRef.current);
        dropFrame();
        setDimsMap((prev) => ({ ...prev, [id]: [pw, ph] }));
        const next: FrameState = {
          src: objectUrl,
          objectUrl,
          live: false,
          pw,
          ph,
          nw: img.naturalWidth,
          nh: img.naturalHeight,
          at: new Date(),
        };
        objectUrl = null;
        frameRef.current = next;
        setFrame(next);
      } catch (e) {
        if (isCurrent()) {
          const msg = reasonOf(e);
          setShotErr(msg);
          if (frameRef.current) showToast(`Capture failed: ${msg}`, { bad: true });
        }
      } finally {
        if (objectUrl) URL.revokeObjectURL(objectUrl);
        if (isCurrent()) {
          setCapturing(false);
          abortRef.current = null;
        }
      }
    },
    [stopLive, dropFrame, showToast],
  );

  const showTab = useCallback(
    (next: TabId, focus = false) => {
      void setTabParam(next);
      setSpotPoint(null);
      const inTabs =
        document.activeElement && document.activeElement.getAttribute('role') === 'tab';
      if (focus || inTabs) {
        window.requestAnimationFrame(() => tabBtnRefs.current[next]?.focus());
      }
    },
    [setTabParam],
  );

  const selectDevice = useCallback(
    (id: string) => {
      if (!id || id === selectedIdRef.current || !devices.some((d) => d.id === id)) return;
      clearFrame();
      setLocalSel(id);
      void setUrlDevice(id);
      if (deviceBodyRef.current) deviceBodyRef.current.scrollTop = 0;
      if (axBodyRef.current) axBodyRef.current.scrollTop = 0;
    },
    [devices, clearFrame, setUrlDevice],
  );

  const handleRefresh = useCallback(async () => {
    if (manualRefreshing) return;
    setManualRefreshing(true);
    try {
      const fresh = await fetchOverview(true);
      queryClient.setQueryData(['overview'], fresh);
      setManualErr(null);
      setSyncedAt(new Date());
    } catch (e) {
      setManualErr(reasonOf(e));
    } finally {
      setManualRefreshing(false);
    }
  }, [manualRefreshing, queryClient]);

  const setBusy = useCallback((key: string, active: boolean) => {
    setBusyKeys((prev) => {
      const next = new Set(prev);
      if (active) next.add(key);
      else next.delete(key);
      return next;
    });
  }, []);

  const confirmArmed = useCallback((key: string): boolean => {
    window.clearTimeout(armTimerRef.current);
    if (armedKeyRef.current === key) {
      armedKeyRef.current = null;
      setArmedKey(null);
      return true;
    }
    armedKeyRef.current = key;
    setArmedKey(key);
    armTimerRef.current = window.setTimeout(() => {
      armedKeyRef.current = null;
      setArmedKey(null);
    }, 4000);
    return false;
  }, []);

  const runMutation = useCallback(
    async (
      btnKey: string,
      fn: () => Promise<{ ok?: boolean; service?: { url?: string | null } }>,
      doneMsg: string,
      failPrefix: string,
    ) => {
      if (busyKeysRef.current.has(btnKey)) return;
      setBusy(btnKey, true);
      try {
        const res = await fn();
        showToast(doneMsg, { url: res?.service?.url });
      } catch (e) {
        showToast(`${failPrefix}: ${reasonOf(e)}`, { bad: true });
      } finally {
        setBusy(btnKey, false);
        void queryClient.invalidateQueries({ queryKey: ['overview'] });
      }
    },
    [setBusy, showToast, queryClient],
  );

  const handleStartService = useCallback(
    (backend: string, deviceId?: string | null) => {
      const key = `start:${backend}${deviceId ? `@${deviceId}` : ''}`;
      void runMutation(
        key,
        () => startService(backend, deviceId),
        `${backend} started.`,
        `Couldn’t start ${backend}`,
      );
    },
    [runMutation],
  );

  const handleStopService = useCallback(
    (id: string) => {
      const key = `stop:${id}`;
      if (id === 'all' && !confirmArmed(key)) return;
      void runMutation(
        key,
        () => stopService(id),
        id === 'all' ? 'All services stopped.' : `${id} stopped.`,
        `Couldn’t stop ${id === 'all' ? 'services' : id}`,
      );
    },
    [confirmArmed, runMutation],
  );

  const handleReleaseLease = useCallback(
    (deviceId: string) => {
      const key = `release:${deviceId}`;
      if (!confirmArmed(key)) return;
      void runMutation(
        key,
        () => releaseLease(deviceId),
        `Lease on ${deviceId} released.`,
        `Couldn’t release ${deviceId}`,
      );
    },
    [confirmArmed, runMutation],
  );

  const handleReadAx = useCallback(async () => {
    const d = selectedDeviceRef.current;
    if (!d) return;
    const id = d.id;
    const btnKey = `read-ax:@${id}`;
    showTab('elements');
    if (busyKeysRef.current.has(btnKey)) return;
    setBusy(btnKey, true);
    try {
      const j = await fetchAx(id);
      const text = String(j.compact || '');
      const tree = parseAx(text);
      const count = j.node_count == null ? tree.rows.length : j.node_count;
      setAxMap((prev) => ({
        ...prev,
        [id]: { text, tree, at: new Date(), err: null, stale: false, count },
      }));
      if ((j.point_width ?? 0) > 0 && (j.point_height ?? 0) > 0) {
        const pw = j.point_width!;
        const ph = j.point_height!;
        setDimsMap((prev) => ({ ...prev, [id]: [pw, ph] }));
        if (frameRef.current && selectedIdRef.current === id) {
          const next = { ...frameRef.current, pw, ph };
          frameRef.current = next;
          setFrame(next);
        }
      }
    } catch (e) {
      const errMsg = reasonOf(e);
      setAxMap((prev) => ({
        ...prev,
        [id]: {
          text: prev[id]?.text ?? '',
          tree: prev[id]?.tree ?? null,
          at: prev[id]?.at ?? null,
          err: errMsg,
          stale: prev[id]?.stale ?? false,
          count: prev[id]?.count ?? 0,
        },
      }));
    } finally {
      setBusy(btnKey, false);
    }
  }, [showTab, setBusy]);

  const handleTapAt = useCallback(
    async (p: Point) => {
      const id = selectedIdRef.current;
      if (!id) return;
      const pingId = ++pingSeqRef.current;
      setPings((prev) => [...prev, { id: pingId, point: p }]);
      window.setTimeout(() => {
        setPings((prev) => prev.filter((item) => item.id !== pingId));
      }, 600);
      showNote(`Tapping ${num(p.x)}, ${num(p.y)}`);
      const seq = captureSeqRef.current;
      try {
        await tapDevice(id, p.x, p.y);
        setAxMap((prev) => (prev[id] ? { ...prev, [id]: { ...prev[id], stale: true } } : prev));
        if (selectedIdRef.current !== id) return;
        showNote(`Tapped ${num(p.x)}, ${num(p.y)}`);
        if (liveRef.current) return;
        if (captureSeqRef.current !== seq && !frameRef.current && !abortRef.current) return;
        window.clearTimeout(retakeTimerRef.current);
        retakeTimerRef.current = window.setTimeout(() => {
          if (selectedIdRef.current === id) void capture(true);
        }, RETAKE_MS);
      } catch (e) {
        showNote(null);
        showToast(`Tap on ${id} failed: ${reasonOf(e)}`, { bad: true });
      }
    },
    [showNote, showToast, capture],
  );

  const handleCopy = useCallback(
    async (text: string, what: string) => {
      let ok = false;
      try {
        await navigator.clipboard.writeText(text);
        ok = true;
      } catch {
        const t = document.createElement('textarea');
        const back = document.activeElement as HTMLElement | null;
        t.value = text;
        t.style.cssText = 'position:fixed;opacity:0';
        document.body.append(t);
        t.select();
        try {
          ok = document.execCommand('copy');
        } catch {
          ok = false;
        }
        t.remove();
        back?.focus({ preventScroll: true });
      }
      showToast(
        ok ? `Copied ${what}` : `Couldn’t copy ${what}: the browser blocked clipboard access`,
        { bad: !ok },
      );
    },
    [showToast],
  );

  const handleChangeFps = useCallback(
    (next: FpsChoice) => {
      if (next === mjpegFpsRef.current) return;
      mjpegFpsRef.current = next;
      void setMjpegFpsParam(next);
      if (liveRef.current) startLive(next);
    },
    [setMjpegFpsParam, startLive],
  );

  // Cleanly close MJPEG sockets on unload/pagehide and pause/resume on visibilitychange.
  useEffect(() => {
    const onBeforeUnload = () => stopLive(false);
    const onPageHide = (ev: PageTransitionEvent) => {
      stopLive(false);
      if (!ev.persisted) dropFrame();
    };
    const onVisibilityChange = () => {
      if (document.hidden) {
        if (liveRef.current && liveImgRef.current) {
          stopLive(true);
          livePausedRef.current = true;
        }
      } else {
        if (liveRef.current && livePausedRef.current) {
          startLive();
        }
        if (!syncedAtRef.current || Date.now() - syncedAtRef.current.getTime() > POLL_MS) {
          void queryClient.invalidateQueries({ queryKey: ['overview'] });
        }
      }
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    window.addEventListener('pagehide', onPageHide);
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      window.removeEventListener('beforeunload', onBeforeUnload);
      window.removeEventListener('pagehide', onPageHide);
      document.removeEventListener('visibilitychange', onVisibilityChange);
      stopLive(false);
      dropFrame();
    };
  }, [stopLive, dropFrame, startLive, queryClient]);

  // Global keyboard shortcuts (1-9, R, L, E, /, Esc).
  useEffect(() => {
    const onKeyDown = (ev: globalThis.KeyboardEvent) => {
      if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;
      const target = ev.target as HTMLElement | null;
      const inField = Boolean(
        target && (/^(INPUT|TEXTAREA|SELECT)$/.test(target.nodeName) || target.isContentEditable),
      );
      if (ev.key === 'Escape') {
        if (inField && target) {
          if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
            if (target.value) {
              ev.preventDefault();
              if (target.id === 'ax-find') void setAxFindParam('');
              else if (target.id === 'tool-find') void setToolFindParam('');
              return;
            }
          }
          target.blur();
          return;
        }
        if (toast) showToast(null);
        else if (frameRef.current || abortRef.current || liveRef.current) clearFrame();
        return;
      }
      if (inField) return;
      const k = ev.key.toLowerCase();
      if (k === 'r') void capture(false);
      else if (k === 'l') toggleLive();
      else if (k === 'e') void handleReadAx();
      else if (k === '/') {
        const input = tab === 'elements' ? axFindRef.current : tab === 'tools' ? toolFindRef.current : null;
        if (input && input.offsetParent) {
          ev.preventDefault();
          input.focus();
          input.select();
        }
      } else if (/^[1-9]$/.test(k)) {
        const cell = document.querySelector<HTMLButtonElement>(`.cell[data-n="${k}"]`);
        if (cell?.dataset.id) selectDevice(cell.dataset.id);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [
    toast,
    showToast,
    clearFrame,
    capture,
    toggleLive,
    handleReadAx,
    tab,
    selectDevice,
    setAxFindParam,
    setToolFindParam,
  ]);

  const handleTabListKeyDown = (ev: KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.indexOf(tab);
    const toMap: Record<string, number> = {
      ArrowRight: idx + 1,
      ArrowLeft: idx - 1,
      Home: 0,
      End: TABS.length - 1,
    };
    const to = toMap[ev.key];
    if (to == null) return;
    ev.preventDefault();
    const nextTab = TABS[(to + TABS.length) % TABS.length];
    showTab(nextTab, true);
  };

  const selectedAx = selectedId ? axMap[selectedId] ?? null : null;
  const activeSessionsCount =
    leases.length + services.filter((s) => s.alive).length + hostLocks.filter(hostBusy).length;

  return (
    <>
      <SvgDefs />
      <div className="app-shell">
        <Lineup
          loaded={Boolean(data)}
          syncErr={syncErr}
          layoutHint={layoutHint}
          devices={devices}
          hostLocks={hostLocks}
          leases={leases}
          dimsMap={dimsMap}
          selectedId={selectedId}
          onSelect={selectDevice}
        />

        <UtilBar
          loaded={Boolean(data)}
          refreshing={manualRefreshing}
          syncErr={syncErr}
          syncedAt={syncedAt}
          theme={theme}
          onRefresh={() => void handleRefresh()}
          onCycleTheme={cycleTheme}
        />

        <Stage
          loaded={Boolean(data)}
          layoutHint={layoutHint}
          device={selectedDevice}
          lease={selectedLease}
          dimsMap={dimsMap}
          frame={frame}
          capturing={capturing}
          shotErr={shotErr}
          live={live}
          liveConnecting={liveConnecting}
          liveUrl={liveUrl}
          liveKey={liveKey}
          liveImgRef={liveImgRef}
          mjpegFps={mjpegFps}
          cursor={cursor}
          spotPoint={spotPoint}
          pings={pings}
          note={note}
          toast={toast}
          busyKeys={busyKeys}
          onClear={clearFrame}
          onReadAx={() => void handleReadAx()}
          onStartStream={(backend, devId) => handleStartService(backend, devId)}
          onToggleLive={toggleLive}
          onChangeFps={handleChangeFps}
          onCapture={() => void capture(false)}
          onLiveLoad={handleLiveLoad}
          onLiveError={handleLiveError}
          onCursorChange={setCursor}
          onTapAt={(p) => void handleTapAt(p)}
          onDismissToast={() => showToast(null)}
        />

        <aside className="panel" aria-label="Inspector">
          <div
            className="tabs"
            role="tablist"
            aria-label="Inspector sections"
            onKeyDown={handleTabListKeyDown}
          >
            <button
              ref={(el) => {
                tabBtnRefs.current.device = el;
              }}
              type="button"
              role="tab"
              id="t-device"
              aria-controls="p-device"
              aria-selected={tab === 'device' ? 'true' : 'false'}
              tabIndex={tab === 'device' ? 0 : -1}
              onClick={() => showTab('device')}
            >
              Device
            </button>
            <button
              ref={(el) => {
                tabBtnRefs.current.elements = el;
              }}
              type="button"
              role="tab"
              id="t-elements"
              aria-controls="p-elements"
              aria-selected={tab === 'elements' ? 'true' : 'false'}
              tabIndex={tab === 'elements' ? 0 : -1}
              onClick={() => showTab('elements')}
            >
              Elements
              <span id="n-elements">{selectedAx?.tree ? selectedAx.count : ''}</span>
            </button>
            <button
              ref={(el) => {
                tabBtnRefs.current.sessions = el;
              }}
              type="button"
              role="tab"
              id="t-sessions"
              aria-controls="p-sessions"
              aria-selected={tab === 'sessions' ? 'true' : 'false'}
              tabIndex={tab === 'sessions' ? 0 : -1}
              onClick={() => showTab('sessions')}
            >
              Sessions
              <span id="n-sessions">{activeSessionsCount || ''}</span>
            </button>
            <button
              ref={(el) => {
                tabBtnRefs.current.tools = el;
              }}
              type="button"
              role="tab"
              id="t-tools"
              aria-controls="p-tools"
              aria-selected={tab === 'tools' ? 'true' : 'false'}
              tabIndex={tab === 'tools' ? 0 : -1}
              onClick={() => showTab('tools')}
            >
              Toolchain
            </button>
          </div>

          <section
            className="pane"
            id="p-device"
            role="tabpanel"
            aria-labelledby="t-device"
            hidden={tab !== 'device'}
          >
            <div className="body scroll" id="device-body" ref={deviceBodyRef}>
              <DeviceTab
                loaded={Boolean(data)}
                meterHintCount={layoutHint.selected.meterCount}
                device={selectedDevice}
                lease={selectedLease}
                dimsMap={dimsMap}
                busyKeys={busyKeys}
                armedKey={armedKey}
                onReleaseLease={handleReleaseLease}
                onCopy={(text, what) => void handleCopy(text, what)}
              />
            </div>
          </section>

          <section
            className="pane"
            id="p-elements"
            role="tabpanel"
            aria-labelledby="t-elements"
            hidden={tab !== 'elements'}
          >
            <ElementsTab
              loaded={Boolean(data)}
              device={selectedDevice}
              ax={selectedAx}
              dimsMap={dimsMap}
              axFind={axFind}
              axFindRef={axFindRef}
              axBodyRef={axBodyRef}
              busyKeys={busyKeys}
              onAxFindChange={(next) => void setAxFindParam(next)}
              onReadAx={() => void handleReadAx()}
              onTapAt={(p) => void handleTapAt(p)}
              onCopy={(text, what) => void handleCopy(text, what)}
              onSpotChange={setSpotPoint}
            />
          </section>

          <section
            className="pane"
            id="p-sessions"
            role="tabpanel"
            aria-labelledby="t-sessions"
            hidden={tab !== 'sessions'}
          >
            <div className="body scroll" id="sessions-body">
              <SessionsTab
                loaded={Boolean(data)}
                hostLocks={hostLocks}
                leases={leases}
                services={services}
                busyKeys={busyKeys}
                armedKey={armedKey}
                onStartService={(backend) => handleStartService(backend)}
                onStopService={handleStopService}
                onReleaseLease={handleReleaseLease}
              />
            </div>
          </section>

          <section
            className="pane"
            id="p-tools"
            role="tabpanel"
            aria-labelledby="t-tools"
            hidden={tab !== 'tools'}
          >
            <ToolchainTab
              loaded={Boolean(data)}
              ecosystem={data?.ecosystem}
              toolFind={toolFind}
              toolSet={toolSet}
              toolFindRef={toolFindRef}
              toolsBodyRef={toolsBodyRef}
              onToolFindChange={(next) => void setToolFindParam(next)}
              onToolSetChange={(next) => void setToolSetParam(next)}
            />
          </section>

          <PanelFooter
            version={data?.version ?? layoutHint.version}
            loaded={Boolean(data)}
          />
        </aside>
      </div>
    </>
  );
}

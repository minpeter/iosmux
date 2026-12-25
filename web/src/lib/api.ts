import type { AxResponse, DeviceOverview, FpsChoice, OverviewResponse, ServiceOverview } from '@/types';

export const BLANK_GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';

async function errorText(r: Response): Promise<string> {
  try {
    const j = (await r.json()) as { error?: unknown };
    if (j && j.error) return String(j.error);
  } catch {
    // non-JSON response
  }
  return `HTTP ${r.status}`;
}

export async function fetchOverview(force = false): Promise<OverviewResponse> {
  const r = await fetch(`/api/overview${force ? '?refresh=1' : ''}`);
  if (!r.ok) throw new Error(await errorText(r));
  return (await r.json()) as OverviewResponse;
}

export async function postJson<T = Record<string, unknown>>(
  path: string,
  body: Record<string, unknown>,
): Promise<T> {
  const r = await fetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(await errorText(r));
  return (await r.json().catch(() => ({}))) as T;
}

export async function fetchAx(deviceId: string): Promise<AxResponse> {
  const r = await fetch(`/api/devices/${encodeURIComponent(deviceId)}/ax`);
  if (!r.ok) throw new Error(await errorText(r));
  const j = (await r.json()) as AxResponse;
  if (j.error) throw new Error(j.error);
  return j;
}

export interface CapturedFramePayload {
  blob: Blob;
  pointWidth: number;
  pointHeight: number;
}

export async function fetchScreenFrame(
  deviceId: string,
  signal?: AbortSignal,
): Promise<CapturedFramePayload> {
  const r = await fetch(
    `/api/devices/${encodeURIComponent(deviceId)}/screen.jpg?t=${Date.now()}`,
    { signal },
  );
  if (!r.ok) throw new Error(await errorText(r));
  const hw = Number.parseFloat(r.headers.get('X-Screen-Point-Width') ?? '');
  const hh = Number.parseFloat(r.headers.get('X-Screen-Point-Height') ?? '');
  const blob = await r.blob();
  return {
    blob,
    pointWidth: Number.isFinite(hw) && hw > 0 ? hw : 0,
    pointHeight: Number.isFinite(hh) && hh > 0 ? hh : 0,
  };
}

export function mjpegUrlForDevice(
  d: Pick<DeviceOverview, 'id' | 'mjpeg_url'>,
  fps: FpsChoice,
  cacheBust = Date.now(),
): string {
  const base = d.mjpeg_url || `/api/devices/${encodeURIComponent(d.id)}/stream.mjpeg`;
  const sep = base.includes('?') ? '&' : '?';
  return `${base}${sep}fps=${fps}&quality=72&max_width=720&t=${cacheBust}`;
}

export function tapDevice(deviceId: string, x: number, y: number): Promise<{ ok?: boolean }> {
  return postJson(`/api/devices/${encodeURIComponent(deviceId)}/tap`, { x, y });
}

export function releaseLease(deviceId: string): Promise<{ ok?: boolean }> {
  return postJson('/api/leases/release', { device_id: deviceId });
}

export function startService(
  backend: string,
  deviceId?: string | null,
): Promise<{ ok?: boolean; service?: ServiceOverview }> {
  return postJson('/api/services/start', { backend, device_id: deviceId || null });
}

export function stopService(id: string): Promise<{ ok?: boolean }> {
  return postJson('/api/services/stop', { id });
}

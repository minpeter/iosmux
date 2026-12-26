import type {
  DetailEntry,
  DeviceOverview,
  DeviceTone,
  HostLockOverview,
  MeterSpec,
  ParsedAxRow,
  ParsedAxTree,
} from '@/types';

export const num = (v: number): string => String(Math.round(v * 10) / 10);

export const clock = (d: Date): string =>
  d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });

export const when = (iso?: string | null): string => {
  if (!iso) return '';
  const d = new Date(iso);
  return !Number.isNaN(d.getTime()) ? clock(d) : String(iso);
};

export const plural = (n: number, one: string, many?: string): string =>
  `${n} ${n === 1 ? one : many || `${one}s`}`;

export const statusOf = (d: DeviceOverview): string =>
  d.enabled === false ? 'Disabled' : d.status || 'Unknown';

export const toneOf = (d: DeviceOverview): DeviceTone => {
  const s = String(statusOf(d)).toLowerCase();
  if (s === 'ready' || s === 'parked' || s === 'degraded' || s === 'unavailable') {
    return s;
  }
  return 'unknown';
};

const STATES: Record<string, string> = {
  idle: 'Idle',
  phase_a_build: 'Building (phase A)',
  phase_b_crawl: 'Crawling (phase B)',
  uploading: 'Uploading',
};

export const stateName = (s?: string | null): string =>
  STATES[s || 'idle'] ||
  String(s)
    .replace(/_/g, ' ')
    .replace(/^./, (c) => c.toUpperCase());

export const isIdle = (s?: string | null): boolean => !s || s === 'idle';

export function tidySummary(s?: string | null): string {
  return String(s || '')
    .replace(/\s*\([0-9A-F]{8}-[0-9A-F-]{12,}\)/gi, '')
    .replace(/[0-9A-F]{8}-[0-9A-F-]{12,},?\s*/gi, '')
    .replace(/\s*\((Booted|Shutdown)\)/g, '')
    .replace(/\s+\)/g, ')')
    .trim();
}

export function webUrl(u?: string | null): string | null {
  if (!u) return null;
  try {
    const x = new URL(String(u));
    return x.protocol === 'http:' || x.protocol === 'https:' ? x.href : null;
  } catch {
    return null;
  }
}

export function slotsOf(l: HostLockOverview): { on: number[]; max: number } {
  const on = Array.isArray(l.active_crawl_slots) ? l.active_crawl_slots : [];
  const max = Math.max(Number(l.max_concurrent_sims) || 0, ...on.map((s) => s + 1), 0);
  return { on, max };
}

export function hostBusy(l: HostLockOverview): string {
  const s = [l.phase_state || l.lock_state, l.upload_state].find((x) => !isIdle(x));
  return s ? stateName(s) : isIdle(l.cold_boot_state) ? '' : 'Cold boot';
}

export interface StreamActionSpec {
  backend: string;
  label: string;
}

const STREAMS: Record<string, StreamActionSpec> = {
  sim: { backend: 'serve-sim', label: 'Start stream' },
  x86sim: { backend: 'x86sim-hub', label: 'Start hub stream' },
};

/**
 * Resolve optional companion stream launcher for a device.
 * Guards `serve-sim` strictly on `d.serve_sim_supported === true` so x86_64/Linux
 * hosts never offer an Apple-Silicon-only streamer.
 */
export function streamActionForDevice(d: DeviceOverview | null): StreamActionSpec | null {
  if (!d) return null;
  if (d.driver === 'sim') {
    return d.serve_sim_supported === true ? STREAMS.sim : null;
  }
  return STREAMS[d.driver] ?? null;
}

function splitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let buf = '';
  for (const c of s) {
    if ('([{'.includes(c)) depth += 1;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    if (c === ',' && !depth) {
      out.push(buf.trim());
      buf = '';
    } else {
      buf += c;
    }
  }
  out.push(buf.trim());
  return out.filter(Boolean);
}

/**
 * Driver details arrive as "key=value" lines, sometimes several to a line or nested ("tuning=a:1, b:2").
 */
export function parseDetail(line: string): DetailEntry[] {
  const KV = /^([A-Za-z][^=<>:,]*?)\s*(>=|<=|=)\s*([\s\S]*)$/;
  const pair = (s: string): DetailEntry | null => {
    const m = KV.exec(s);
    if (!m) return null;
    const prefix = m[2] === '=' ? '' : m[2] === '>=' ? '≥ ' : '≤ ';
    return { k: m[1], v: prefix + m[3] };
  };
  const text = String(line);
  const parts = splitTop(text);
  const first = pair(parts[0] || '');
  if (!first) return [{ k: '', v: text }];
  const rest = parts.slice(1);
  if (!rest.length) return [first];
  if (/^\w+[:=]\S/.test(first.v) && rest.every((p) => /^\w+[:=]/.test(p))) {
    const sub: DetailEntry[] = [first.v, ...rest].map((p) => {
      const m = /^(\w+)[:=]([\s\S]*)$/.exec(p);
      return m ? { k: m[1], v: m[2], sub: true } : { k: '', v: p, sub: true };
    });
    return [{ k: first.k, v: '' }, ...sub];
  }
  const more = rest.map(pair);
  if (more.every((item): item is DetailEntry => item !== null)) {
    return [first, ...more];
  }
  const whole = pair(text);
  return whole ? [whole] : [{ k: '', v: text }];
}

function formatDfSize(tok: string): { label: string; gib: number | null } {
  if (/^\d+$/.test(tok)) {
    const kib = Number(tok);
    const gib = kib / (1024 * 1024);
    if (gib >= 1) return { label: `${num(gib)} GiB`, gib };
    return { label: `${Math.round(kib / 1024)} MiB`, gib };
  }
  return { label: tok, gib: null };
}

export function meterOf(e: DetailEntry): MeterSpec | null {
  let m: RegExpExecArray | null;
  if (
    e.k === 'ram_free' &&
    (m = /^([\d.]+)%\s*\((\d+)\/(\d+) MiB(?:, gate>=([\d.]+)%)?/.exec(e.v))
  ) {
    const free = Number(m[1]);
    const gate = m[4] == null ? null : Number(m[4]);
    return {
      name: 'Memory',
      text: `${Number(m[2]).toLocaleString('en-US')} of ${Number(m[3]).toLocaleString('en-US')} MiB free`,
      used: 100 - free,
      mark: gate ? 100 - gate : null,
      hot: gate != null && free < gate,
      foot: gate
        ? `${num(free)}% free. Simulators boot only with at least ${num(gate)}% free.`
        : '',
    };
  }
  if (e.k === 'disk' && (m = /^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)%/.exec(e.v))) {
    const total = formatDfSize(m[2]);
    const avail = formatDfSize(m[4]);
    const used = Number(m[5]);
    return {
      name: 'Disk',
      text: `${avail.label} of ${total.label} free`,
      used,
      mark: null,
      hot: used >= 90 || (avail.gib != null && avail.gib < 5),
      foot: `${m[5]}% capacity used on ${m[1]}`,
    };
  }
  return null;
}

export function parseAx(text: string): ParsedAxTree {
  const NODE =
    /^(\S+) (\S+) "([\s\S]*?)"(?: val="([\s\S]*?)")?(?: id=("[^"]*"|\S+))?((?: \[[^\]]*\])*) \((-?\d+),(-?\d+)\)$/;
  const lines = String(text || '').split('\n');
  const rows: ParsedAxRow[] = [];
  let head = '';
  let buf: string[] = [];
  const flush = () => {
    buf.forEach((l) => {
      if (l.trim()) rows.push({ raw: l });
    });
    buf = [];
  };
  lines.forEach((l, i) => {
    if (i === 0 && /^screen \d/.test(l)) {
      head = l;
      return;
    }
    if (/^\.\.\. \(\d+ more/.test(l)) {
      flush();
      rows.push({ raw: l });
      return;
    }
    buf.push(l);
    if (!/\(-?\d+,-?\d+\)$/.test(l)) return;
    const joined = buf.join('\n');
    const m = NODE.exec(joined);
    if (m) {
      rows.push({
        raw: joined,
        ref: m[1],
        role: m[2],
        label: m[3],
        val: m[4],
        id: m[5] && m[5].replace(/^"|"$/g, ''),
        flags: m[6].trim(),
        x: Number(m[7]),
        y: Number(m[8]),
      });
      buf = [];
    } else {
      flush();
    }
  });
  flush();
  const front = /· front (\S+)/.exec(head);
  return { head, rows, front: front && front[1] !== '-' ? front[1] : '' };
}

export function reasonOf(err: unknown): string {
  if (err instanceof TypeError) return 'no response from the server';
  if (err instanceof Error && err.message) return err.message;
  return 'unknown error';
}

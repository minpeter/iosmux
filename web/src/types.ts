export type ThemeMode = 'auto' | 'light' | 'dark';
export type TabId = 'device' | 'elements' | 'sessions' | 'tools';
export type ToolFilter = 'all' | 'local' | 'remote' | 'missing';
export type DeviceTone = 'ready' | 'parked' | 'degraded' | 'unavailable' | 'unknown';
export type FormFactor = 'phone' | 'tablet' | 'watch' | 'vision' | 'tv' | 'window' | 'duo';

export const FPS_CHOICES = [3, 6, 10, 15] as const;
export type FpsChoice = (typeof FPS_CHOICES)[number];

export interface DeviceOverview {
  id: string;
  driver: string;
  kind: string;
  enabled?: boolean;
  host?: string | null;
  udid?: string | null;
  sim_backend?: string | null;
  point_width?: number;
  point_height?: number;
  mjpeg_url?: string;
  serve_sim_supported?: boolean;
  status?: string;
  summary?: string;
  details?: string[];
}

export interface HostLockHolder {
  lock_name: string;
  active_flock?: boolean;
  stale?: boolean;
  pid: number;
  host: string;
  op: string;
  phase?: string | null;
  slot?: number | null;
  acquired_at?: string;
  expires_at?: string;
}

export interface HostLockFile {
  lock_name: string;
  path: string;
  active_flock?: boolean;
  stale?: boolean;
}

export interface HostLockOverview {
  host: string;
  transport: string;
  ssh_target?: string | null;
  memory_budget_gb?: number | null;
  enforce_two_phase?: boolean;
  max_concurrent_sims?: number;
  remote_lock?: boolean;
  lock_state?: string;
  phase_state?: string;
  cold_boot_state?: string;
  upload_state?: string;
  active_crawl_slots?: number[];
  locks?: HostLockFile[];
  holders?: HostLockHolder[];
}

export interface LeaseOverview {
  device_id: string;
  owner: string;
  pid?: number;
  fencing_token?: number;
  acquired_at?: string;
  expires_at?: string;
  note?: string;
  purpose?: string;
}

export interface ServiceOverview {
  id: string;
  backend: string;
  alive?: boolean;
  url?: string | null;
  ssh_host?: string | null;
  started_at?: string | null;
}

export interface EcosystemTool {
  id: string;
  binary?: string;
  category?: string;
  summary?: string;
  iosmux_surface?: string;
  installed?: boolean;
  resolved_path?: string | null;
  remote_paths?: Record<string, string>;
  install_hint?: string | null;
  platforms?: string[];
  license?: string | null;
  upstream?: string | null;
}

export interface EcosystemReport {
  available_anywhere_count?: number;
  total?: number;
  probed_hosts?: string[];
  tools?: EcosystemTool[];
}

export interface OverviewResponse {
  version?: string;
  devices?: DeviceOverview[];
  host_locks?: HostLockOverview[];
  leases?: LeaseOverview[];
  services?: ServiceOverview[];
  ecosystem?: EcosystemReport | null;
}

export interface AxResponse {
  device_id?: string;
  point_width?: number;
  point_height?: number;
  node_count?: number;
  compact?: string;
  error?: string;
}

export interface ParsedAxRow {
  raw: string;
  ref?: string;
  role?: string;
  label?: string;
  val?: string;
  id?: string;
  flags?: string;
  x?: number;
  y?: number;
}

export interface ParsedAxTree {
  head: string;
  rows: ParsedAxRow[];
  front: string;
}

export interface AxCacheEntry {
  text: string;
  tree: ParsedAxTree | null;
  at: Date | null;
  err: string | null;
  stale: boolean;
  count: number;
}

export interface DetailEntry {
  k: string;
  v: string;
  sub?: boolean;
}

export interface MeterSpec {
  name: string;
  text: string;
  used: number;
  mark: number | null;
  hot: boolean;
  foot: string;
}

export interface Point {
  x: number;
  y: number;
}

export interface FrameState {
  src: string;
  objectUrl: string | null;
  live: boolean;
  pw: number;
  ph: number;
  nw: number;
  nh: number;
  at: Date;
}

export interface ToastMessage {
  id: number;
  msg: string;
  bad?: boolean;
  url?: string | null;
}

import type { DeviceOverview, FormFactor, Point } from '@/types';

export const VISOR_PATH =
  'M760 0H1240C1420 0 1520 110 1520 300V560C1520 780 1400 900 1200 900C1060 900 985 888 920 852C870 824 820 812 760 812C700 812 650 824 600 852C535 888 460 900 320 900C120 900 0 780 0 560V300C0 110 100 0 280 0Z';

export function formOf(kind: string | undefined, w: number, ht: number): FormFactor {
  const k = String(kind || '');
  const long = Math.max(w, ht);
  const short = Math.min(w, ht);
  const slim = short / long < 0.62;
  if (/watch/.test(k) && long / short < 1.6) return 'watch';
  if (/vision/.test(k) && w > ht) return 'vision';
  if (/tv/.test(k) && w > ht) return 'tv';
  if (/catalyst/.test(k)) return 'window';
  if (/duo/.test(k) && !slim) return 'duo';
  return slim ? 'phone' : 'tablet';
}

export function sizeOfDevice(
  d: DeviceOverview | null | undefined,
  dimsMap: Record<string, [number, number]>,
): [number, number] {
  const seen = d && dimsMap[d.id];
  if (seen) return seen;
  if (d && (d.point_width ?? 0) > 0 && (d.point_height ?? 0) > 0) {
    return [d.point_width!, d.point_height!];
  }
  return [402, 874];
}

export interface FrameMetrics {
  /** Uniform thin bezel thickness in CSS pixels */
  bezel: number;
  /** Inner screen corner radius in logical points (scaled by k, clamped to sensible px bounds) */
  innerRadiusPt: number;
  /** Maximum CSS-pixel scale factor so tiny watches don't blow up awkwardly */
  maxScale: number;
}

/**
 * Minimal concentric bezel geometry for each Apple form factor:
 * thin hairline border + proportional rounded corners, without heavy hardware skeuomorphism.
 */
export function frameMetrics(form: FormFactor, w: number, ht: number): FrameMetrics {
  const short = Math.min(w, ht);
  switch (form) {
    case 'watch':
      return { bezel: 7, innerRadiusPt: short * 0.24, maxScale: 1.9 };
    case 'phone':
      return { bezel: 8, innerRadiusPt: short * 0.115, maxScale: 1.25 };
    case 'duo':
      return { bezel: 8, innerRadiusPt: short * 0.06, maxScale: 1.2 };
    case 'tablet':
      return { bezel: 8, innerRadiusPt: short * 0.032, maxScale: 1.15 };
    case 'vision':
      return { bezel: 8, innerRadiusPt: short * 0.04, maxScale: 1.15 };
    case 'tv':
    case 'window':
      return { bezel: 5, innerRadiusPt: short * 0.01, maxScale: 1.15 };
  }
}

export interface ImageRect {
  left: number;
  top: number;
  x: number;
  y: number;
  w: number;
  h: number;
}

export function computeImageRect(
  screenRect: { left: number; top: number; width: number; height: number },
  frame: { nw: number; nh: number } | null,
): ImageRect {
  if (!frame || frame.nw <= 0 || frame.nh <= 0) {
    return {
      left: screenRect.left,
      top: screenRect.top,
      x: 0,
      y: 0,
      w: screenRect.width,
      h: screenRect.height,
    };
  }
  const k = Math.min(screenRect.width / frame.nw, screenRect.height / frame.nh);
  const w = frame.nw * k;
  const h = frame.nh * k;
  return {
    left: screenRect.left,
    top: screenRect.top,
    x: (screenRect.width - w) / 2,
    y: (screenRect.height - h) / 2,
    w,
    h,
  };
}

export function computePointAt(
  clientX: number,
  clientY: number,
  imgRect: ImageRect,
  pw: number,
  ph: number,
): Point | null {
  if (imgRect.w <= 0 || imgRect.h <= 0) return null;
  const u = (clientX - imgRect.left - imgRect.x) / imgRect.w;
  const v = (clientY - imgRect.top - imgRect.y) / imgRect.h;
  if (!(u >= 0 && v >= 0 && u <= 1 && v <= 1)) return null;
  return {
    x: Math.round(u * pw * 10) / 10,
    y: Math.round(v * ph * 10) / 10,
  };
}

export function computePlace(
  p: Point,
  imgRect: ImageRect,
  pw: number,
  ph: number,
): { left: number; top: number } {
  return {
    left: imgRect.x + (p.x / pw) * imgRect.w,
    top: imgRect.y + (p.y / ph) * imgRect.h,
  };
}

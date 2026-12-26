import { describe, expect, it } from 'vitest';
import { mjpegUrlForDevice } from '@/lib/api';
import {
  hostBusy,
  meterOf,
  parseAx,
  parseDetail,
  slotsOf,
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
} from '@/lib/geometry';
import { buildLayoutHint, DEFAULT_LAYOUT_HINT } from '@/lib/layoutHint';

describe('format helpers', () => {
  it('guards serve-sim strictly on serve_sim_supported === true', () => {
    expect(
      streamActionForDevice({
        id: 'sim-m4',
        driver: 'sim',
        kind: 'iphone_sim',
        serve_sim_supported: true,
      }),
    ).toEqual({ backend: 'serve-sim', label: 'Start stream' });

    expect(
      streamActionForDevice({
        id: 'sim-macbox',
        driver: 'sim',
        kind: 'iphone_sim',
        serve_sim_supported: false,
      }),
    ).toBeNull();

    expect(
      streamActionForDevice({
        id: 'sim-unknown',
        driver: 'sim',
        kind: 'iphone_sim',
      }),
    ).toBeNull();

    expect(
      streamActionForDevice({
        id: 'x86sim-1',
        driver: 'x86sim',
        kind: 'x86sim',
      }),
    ).toEqual({ backend: 'x86sim-hub', label: 'Start hub stream' });

    expect(
      streamActionForDevice({
        id: 'iphone-usb',
        driver: 'usb',
        kind: 'physical_iphone',
      }),
    ).toBeNull();
  });

  it('builds mjpeg URLs with custom mjpeg_url and fallback path encoding', () => {
    expect(
      mjpegUrlForDevice({ id: 'sim-1', mjpeg_url: '/api/devices/sim-1/stream.mjpeg' }, 10, 12345),
    ).toBe('/api/devices/sim-1/stream.mjpeg?fps=10&quality=72&max_width=720&t=12345');

    expect(
      mjpegUrlForDevice(
        { id: 'sim-1', mjpeg_url: '/api/devices/sim-1/stream.mjpeg?token=abc' },
        6,
        99,
      ),
    ).toBe('/api/devices/sim-1/stream.mjpeg?token=abc&fps=6&quality=72&max_width=720&t=99');

    expect(mjpegUrlForDevice({ id: 'sim iphone:1' }, 15, 7)).toBe(
      '/api/devices/sim%20iphone%3A1/stream.mjpeg?fps=15&quality=72&max_width=720&t=7',
    );
  });

  it('parses driver detail lines including multi-pair, comparisons, and nested entries', () => {
    expect(parseDetail('boot_state=Booted')).toEqual([{ k: 'boot_state', v: 'Booted' }]);
    expect(parseDetail('gate>=15%, max<=4')).toEqual([
      { k: 'gate', v: '≥ 15%' },
      { k: 'max', v: '≤ 4' },
    ]);
    expect(parseDetail('tuning=fps:6, quality:72')).toEqual([
      { k: 'tuning', v: '' },
      { k: 'fps', v: '6', sub: true },
      { k: 'quality', v: '72', sub: true },
    ]);
    expect(parseDetail('plain diagnostic message')).toEqual([
      { k: '', v: 'plain diagnostic message' },
    ]);
  });

  it('derives host memory and disk meters with hot thresholds', () => {
    const ramOk = meterOf({ k: 'ram_free', v: '42.5% (6800/16000 MiB, gate>=15%)' });
    expect(ramOk).toMatchObject({
      name: 'Memory',
      text: '6,800 of 16,000 MiB free',
      used: 57.5,
      mark: 85,
      hot: false,
    });

    const ramHot = meterOf({ k: 'ram_free', v: '10.0% (1600/16000 MiB, gate>=15%)' });
    expect(ramHot?.hot).toBe(true);

    const diskHot = meterOf({ k: 'disk', v: '/dev/disk3s1 460Gi 420Gi 40Gi 92% /' });
    expect(diskHot).toMatchObject({
      name: 'Disk',
      text: '40Gi of 460Gi free',
      used: 92,
      hot: true,
    });

    const diskPosixOk = meterOf({
      k: 'disk',
      v: '/dev/disk1s1 167772160 125829120 41943040 75% /System/Volumes/Data',
    });
    expect(diskPosixOk).toMatchObject({
      name: 'Disk',
      text: '40 GiB of 160 GiB free',
      used: 75,
      hot: false,
    });

    const diskPosixLow = meterOf({
      k: 'disk',
      v: '/dev/disk1s1 167772160 166700000 939008 99% /System/Volumes/Data',
    });
    expect(diskPosixLow).toMatchObject({
      name: 'Disk',
      text: '917 MiB of 160 GiB free',
      used: 99,
      hot: true,
    });
  });

  it('parses compact accessibility trees including multiline labels and truncation', () => {
    const sample = [
      'screen 402x874 · front com.apple.Preferences',
      'e1 Button "Wi-Fi" val="HomeNet" id="wifi_cell" [enabled] (201,180)',
      'e2 StaticText "Line 1',
      'Line 2" (100,240)',
      '... (12 more elements)',
    ].join('\n');

    const parsed = parseAx(sample);
    expect(parsed.front).toBe('com.apple.Preferences');
    expect(parsed.rows).toHaveLength(3);
    expect(parsed.rows[0]).toMatchObject({
      ref: 'e1',
      role: 'Button',
      label: 'Wi-Fi',
      val: 'HomeNet',
      id: 'wifi_cell',
      flags: '[enabled]',
      x: 201,
      y: 180,
    });
    expect(parsed.rows[1]).toMatchObject({
      ref: 'e2',
      role: 'StaticText',
      label: 'Line 1\nLine 2',
      x: 100,
      y: 240,
    });
    expect(parsed.rows[2]).toEqual({ raw: '... (12 more elements)' });
  });

  it('sanitizes summaries, URLs, and host lock summaries', () => {
    expect(
      tidySummary('iPhone 17 Pro (12345678-1234-1234-1234-1234567890AB) (Booted)'),
    ).toBe('iPhone 17 Pro');

    expect(webUrl('https://iosmux.minpeter.internal/')).toBe('https://iosmux.minpeter.internal/');
    expect(webUrl('javascript:alert(1)')).toBeNull();
    expect(webUrl('data:text/html,hi')).toBeNull();

    expect(
      slotsOf({
        host: 'macbox',
        transport: 'ssh',
        max_concurrent_sims: 2,
        active_crawl_slots: [0, 2],
      }),
    ).toEqual({ on: [0, 2], max: 3 });

    expect(
      hostBusy({ host: 'macbox', transport: 'ssh', phase_state: 'phase_b_crawl' }),
    ).toBe('Crawling (phase B)');
    expect(hostBusy({ host: 'macbox', transport: 'ssh', cold_boot_state: 'booting' })).toBe(
      'Cold boot',
    );
    expect(hostBusy({ host: 'macbox', transport: 'ssh', phase_state: 'idle' })).toBe('');
  });
});

describe('geometry helpers', () => {
  it('classifies device form factors and derives minimal bezel geometry', () => {
    expect(formOf('iphone_sim', 402, 874)).toBe('phone');
    expect(formOf('ipad_sim', 1032, 1376)).toBe('tablet');
    expect(formOf('x86sim_watch', 205, 251)).toBe('watch');
    expect(formOf('x86sim_vision', 1280, 720)).toBe('vision');
    expect(formOf('x86sim_tv', 1920, 1080)).toBe('tv');

    const portrait = frameMetrics('phone', 402, 874);
    const landscape = frameMetrics('phone', 874, 402);
    expect(portrait.bezel).toBe(8);
    expect(landscape.innerRadiusPt).toBeCloseTo(portrait.innerRadiusPt, 5);
    expect(frameMetrics('tv', 1920, 1080).bezel).toBeLessThan(portrait.bezel);
    expect(frameMetrics('watch', 205, 251).maxScale).toBeGreaterThan(portrait.maxScale);
  });

  it('maps screen clicks across object-fit: contain letterbox bars', () => {
    // 200x400 screen box showing a 100x100 square frame -> centered at y=100..300, h=200
    const imgRect = computeImageRect(
      { left: 50, top: 20, width: 200, height: 400 },
      { nw: 100, nh: 100 },
    );
    expect(imgRect).toEqual({ left: 50, top: 20, x: 0, y: 100, w: 200, h: 200 });

    // Click inside top letterbox bar returns null
    expect(computePointAt(150, 50, imgRect, 400, 400)).toBeNull();
    // Click at exact center of frame (left 50 + 100, top 20 + 100 + 100)
    expect(computePointAt(150, 220, imgRect, 400, 400)).toEqual({ x: 200, y: 200 });
    expect(computePlace({ x: 200, y: 200 }, imgRect, 400, 400)).toEqual({ left: 100, top: 200 });
  });
});

describe('layoutHint', () => {
  it('derives non-sensitive fleet skeleton geometry from overview payloads', () => {
    const hint = buildLayoutHint(
      {
        version: '0.15.0',
        devices: [
          {
            id: 'sim-iphone',
            driver: 'sim',
            kind: 'iphone_sim',
            host: 'macbox',
            point_width: 402,
            point_height: 874,
            serve_sim_supported: false,
          },
          {
            id: 'usb-iphone',
            driver: 'usb',
            kind: 'physical_iphone',
            point_width: 402,
            point_height: 874,
            details: ['ram_free=40% (6400/16000 MiB, gate>=15%)'],
          },
        ],
        host_locks: [{ host: 'macbox', transport: 'ssh', max_concurrent_sims: 2 }],
      },
      {
        id: 'usb-iphone',
        driver: 'usb',
        kind: 'physical_iphone',
        point_width: 402,
        point_height: 874,
        details: ['ram_free=40% (6400/16000 MiB, gate>=15%)'],
      },
      {},
    );
    expect(hint).not.toBeNull();
    expect(hint?.version).toBe('0.15.0');
    expect(hint?.racks).toHaveLength(2);
    expect(hint?.racks[0]).toMatchObject({ host: 'macbox', hasLock: true, slotCount: 2 });
    expect(hint?.racks[1].devices[0].selected).toBe(true);
    expect(hint?.selected).toMatchObject({
      kind: 'physical_iphone',
      pw: 402,
      ph: 874,
      hasStreamAction: false,
      meterCount: 1,
    });
    expect(DEFAULT_LAYOUT_HINT.racks).toHaveLength(2);
  });
});

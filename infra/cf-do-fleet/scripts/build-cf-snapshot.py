#!/usr/bin/env python3
# MIT License — Copyright (c) 2026 minpeter
#
# Automates the empirically proven 2-stage Cloudflare Container Snapshot build for
# `BurstSimulatorContainer`:
#
#   Stage 1 (Base Snapshot, ~8.96 GiB):
#     Boots a `standard-4` builder container with `enableInternet: false`, hydrates the zstd
#     SquashFS runtime + optional AOT from private R2 over internal `R2Gateway`, cleanly
#     unmounts loop/overlay, and captures Base Snapshot via `POST /admin/burst/:slot/snapshot`.
#
#   Stage 2 (EPYC 9684X Warm Snapshot v2, ~665 MB incremental delta):
#     Restores Base Snapshot on `standard-4`, boots real iOS to Home Screen (generating native
#     AMD EPYC 9684X AVX-512 JIT caches + completing first-boot device migration on `cf-warm`),
#     stops cleanly, prunes mismatched non-EPYC AOT files, unmounts SquashFS+OverlayFS, and
#     captures Warm Snapshot v2 (`parent_snapshot_id` = Base Snapshot).
#
# Guarantees `$0.00` idle cleanup by always calling `/admin/burst/:slot/sleep` in `finally:`.
# Requires `ALLOW_BURST_ADMIN="true"` on the target Worker and `FLEET_AGENT_TOKEN` in env.

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Refusing redirect to {newurl}", headers, fp
        )


OPENER = urllib.request.build_opener(NoRedirectHandler())


def api_json(
    base_url: str,
    token: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout_s: int = 360,
) -> tuple[int, dict[str, Any]]:
    headers = {
        "Authorization": f"Bearer {token}",
        "User-Agent": "iosmux-build-cf-snapshot/1.0",
    }
    data: bytes | None = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}", data=data, method=method, headers=headers
    )
    try:
        with OPENER.open(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return err.code, parsed


def sleep_slot(base_url: str, token: str, slot: str) -> None:
    try:
        code, res = api_json(
            base_url,
            token,
            "POST",
            f"/admin/burst/{urllib.parse.quote(slot, safe='')}/sleep",
            {"force": True},
            timeout_s=60,
        )
        print(f"[cleanup] sleep {slot} -> HTTP {code} ({res.get('ok')})", flush=True)
    except Exception as err:
        print(f"[cleanup] WARNING: failed sleeping {slot}: {err}", file=sys.stderr, flush=True)


def parse_instance(raw: str) -> Any:
    trimmed = raw.strip()
    if trimmed.startswith("{"):
        return json.loads(trimmed)
    return trimmed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build Base + EPYC-9684X Warm Snapshot v2 on Cloudflare Containers."
    )
    parser.add_argument(
        "--worker-url",
        required=True,
        help="Fleet Worker base URL (https://<your-worker>.workers.dev)",
    )
    parser.add_argument(
        "--base-snapshot-id",
        default=None,
        help="Existing Base Snapshot ID (skips Stage 1 R2 hydration if supplied)",
    )
    parser.add_argument(
        "--base-name",
        default="x86sim-ios-base",
        help="Snapshot name for Stage 1 Base Snapshot (default: x86sim-ios-base)",
    )
    parser.add_argument(
        "--warm-name",
        default="x86sim-ios-warm-epyc",
        help="Snapshot name for Stage 2 Warm Snapshot v2 (default: x86sim-ios-warm-epyc)",
    )
    parser.add_argument(
        "--builder-instance",
        default="standard-4",
        help="Instance preset or JSON spec for builder slots (default: standard-4)",
    )
    parser.add_argument(
        "--slot-prefix",
        default="snap-build",
        help="Prefix for ephemeral admin builder slots (default: snap-build)",
    )
    parser.add_argument(
        "--base-only",
        action="store_true",
        help="Stop after Stage 1 Base Snapshot without booting iOS for Warm Snapshot v2",
    )
    parser.add_argument(
        "--foreign-aot-hash",
        default="",
        help="Optional non-EPYC host AOT CPU hash to prune before Stage 2 snapshot",
    )
    parser.add_argument(
        "--aot-budget-mb",
        type=int,
        default=0,
        help="Optional native CPU AOT pre-translation disk budget in MiB during Stage 2 (e.g. 1800 for EPYC 9684X)",
    )
    parser.add_argument(
        "--ready-timeout-ms",
        type=int,
        default=300_000,
        help="Readiness timeout in ms for Stage 1 R2 hydration (default: 300000)",
    )
    parser.add_argument(
        "--wake-timeout-ms",
        type=int,
        default=360_000,
        help="Combined restore + iOS first-boot timeout in ms for Stage 2 (default: 360000)",
    )
    args = parser.parse_args()

    parsed_url = urllib.parse.urlparse(args.worker_url.strip())
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise SystemExit(f"Invalid --worker-url: {args.worker_url!r}")
    if parsed_url.scheme == "http" and (parsed_url.hostname or "") not in (
        "127.0.0.1",
        "localhost",
        "::1",
    ):
        raise SystemExit("Refusing non-loopback http:// --worker-url; use https://")

    token = os.environ.get("FLEET_AGENT_TOKEN", "").strip()
    if not token:
        raise SystemExit("FLEET_AGENT_TOKEN environment variable is required")

    instance = parse_instance(args.builder_instance)
    ts = int(time.time())
    base_snapshot_id = args.base_snapshot_id
    summary: dict[str, Any] = {"builder_instance": instance}

    # Stage 1: Hydrate from R2 + capture Base Snapshot
    if not base_snapshot_id:
        base_slot = f"{args.slot_prefix}-base-{ts}"
        try:
            print(
                f"[stage 1] Bootstrapping {base_slot} ({instance}) via internal R2 intercept...",
                flush=True,
            )
            code, res = api_json(
                args.worker_url,
                token,
                "POST",
                f"/admin/burst/{urllib.parse.quote(base_slot, safe='')}/bootstrap",
                {
                    "slotId": base_slot,
                    "instance": instance,
                    "readyTimeoutMs": args.ready_timeout_ms,
                },
                timeout_s=max(120, args.ready_timeout_ms // 1000 + 60),
            )
            if code != 200 or not res.get("ok"):
                raise RuntimeError(f"Stage 1 bootstrap failed (HTTP {code}): {res}")
            print(
                f"[stage 1] Hydrated & ready in {res.get('durationMs')}ms "
                f"(r2Intercepted={res.get('r2Intercepted')})",
                flush=True,
            )

            print(f"[stage 1] Capturing Base Snapshot '{args.base_name}'...", flush=True)
            code, snap_res = api_json(
                args.worker_url,
                token,
                "POST",
                f"/admin/burst/{urllib.parse.quote(base_slot, safe='')}/snapshot",
                {
                    "name": args.base_name,
                    "stopSimulators": False,
                    "unmountRuntime": True,
                },
                timeout_s=300,
            )
            if code != 200 or not snap_res.get("ok"):
                raise RuntimeError(f"Stage 1 snapshot failed (HTTP {code}): {snap_res}")
            snap = snap_res.get("snapshot") or {}
            base_snapshot_id = snap.get("id")
            if not base_snapshot_id:
                raise RuntimeError(f"Missing snapshot.id in response: {snap_res}")
            summary["base_snapshot"] = snap
            summary["base_snapshot_duration_ms"] = snap_res.get("durationMs")
            print(
                f"[stage 1] Base Snapshot ready: id={base_snapshot_id} size={snap.get('size')}",
                flush=True,
            )
        finally:
            sleep_slot(args.worker_url, token, base_slot)

    summary["base_snapshot_id"] = base_snapshot_id

    if args.base_only:
        print("\n=== STAGE 1 COMPLETE (--base-only) ===", flush=True)
        print(json.dumps(summary, indent=2), flush=True)
        print(f"X86SIM_SNAPSHOT_ID={base_snapshot_id}", flush=True)
        return 0

    # Stage 2: Restore Base Snapshot on standard-4, boot real iOS to warm EPYC 9684X JIT caches,
    # stop & prune foreign AOT, and capture incremental Warm Snapshot v2!
    warm_slot = f"{args.slot_prefix}-warm-{ts}"
    try:
        print(
            f"[stage 2] Waking {warm_slot} ({instance}) from Base Snapshot {base_snapshot_id} "
            "to warm EPYC 9684X JIT caches & complete first-boot migration...",
            flush=True,
        )
        code, wake_res = api_json(
            args.worker_url,
            token,
            "POST",
            f"/admin/burst/{urllib.parse.quote(warm_slot, safe='')}/wake",
            {
                "leaseId": f"warm-build-{ts}",
                "fenceToken": 1,
                "leaseExpiresAtMs": int((time.time() + 900) * 1000),
                "snapshotId": base_snapshot_id,
                "instance": instance,
                "wakeAction": "container_wake",
                "wakeTimeoutMs": args.wake_timeout_ms,
                "bootTimeoutMs": args.wake_timeout_ms,
            },
            timeout_s=max(180, args.wake_timeout_ms // 1000 + 60),
        )
        if code != 200 or not wake_res.get("ok"):
            raise RuntimeError(f"Stage 2 warm boot failed (HTTP {code}): {wake_res}")
        print("[stage 2] iOS Home Screen reached on EPYC builder!", flush=True)

        print(f"[stage 2] Capturing incremental Warm Snapshot v2 '{args.warm_name}'...", flush=True)
        snap_payload: dict[str, Any] = {
            "name": args.warm_name,
            "stopSimulators": True,
            "unmountRuntime": True,
            "pruneForeignAot": True,
        }
        if args.foreign_aot_hash:
            snap_payload["foreignAotHash"] = args.foreign_aot_hash
        if args.aot_budget_mb and args.aot_budget_mb > 0:
            snap_payload["aotBudgetMb"] = min(4096, args.aot_budget_mb)
        code, warm_snap_res = api_json(
            args.worker_url,
            token,
            "POST",
            f"/admin/burst/{urllib.parse.quote(warm_slot, safe='')}/snapshot",
            snap_payload,
            timeout_s=600 if args.aot_budget_mb > 0 else 300,
        )
        if code != 200 or not warm_snap_res.get("ok"):
            raise RuntimeError(
                f"Stage 2 warm snapshot failed (HTTP {code}): {warm_snap_res}"
            )
        warm_snap = warm_snap_res.get("snapshot") or {}
        warm_id = warm_snap.get("id")
        if not warm_id:
            raise RuntimeError(f"Missing warm snapshot id: {warm_snap_res}")
        summary["warm_snapshot"] = warm_snap
        summary["warm_snapshot_duration_ms"] = warm_snap_res.get("durationMs")

        print("\n=== WARM SNAPSHOT V2 READY ===", flush=True)
        print(json.dumps(summary, indent=2), flush=True)
        print(f"\nSet in worker/wrangler.jsonc (for standard-3 burst slots):", flush=True)
        print(f'  "X86SIM_SNAPSHOT_ID": "{warm_id}"', flush=True)
        print('  "ALLOW_BURST_ADMIN": "false"', flush=True)
    finally:
        sleep_slot(args.worker_url, token, warm_slot)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

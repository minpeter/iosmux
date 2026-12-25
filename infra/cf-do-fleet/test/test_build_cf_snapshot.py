#!/usr/bin/env python3
# MIT License — Copyright (c) 2026 minpeter
#
# Unit tests for `scripts/build-cf-snapshot.py`:
# - Doubled Cloudflare Containers builder limits (8 vCPU / 24576 MiB / 40000 MB, ratio-free)
# - 20 GB max snapshot payload ceiling enforcement & 85% warning threshold
# - 30-day Snapshot TTL audit (`healthy`, `expiring_soon`, `expired`, `last_restored_at` reset)
# - Parent snapshot chain protection & safe pruning order (children before parents)
# - Keep-alive snapshot restore + guaranteed `$0` sleep cleanup in `finally:`

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any


SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "build-cf-snapshot.py"
SPEC = importlib.util.spec_from_file_location("build_cf_snapshot", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestBuildCfSnapshot(unittest.TestCase):
    def test_resolve_builder_instance_defaults_and_limits(self) -> None:
        # Default upgrades from standard-4 to Cloudflare's doubled 8 vCPU / 24576 MiB / 40000 MB
        self.assertEqual(
            MOD.resolve_builder_instance(),
            {"vcpu": 8, "memoryMib": 24_576, "diskMb": 40_000},
        )

        # Presets remain backward-compatible
        self.assertEqual(MOD.resolve_builder_instance("standard-4"), "standard-4")
        self.assertEqual(MOD.resolve_builder_instance("standard-3"), "standard-3")

        # Disk-heavy custom profiles succeed (disk-to-RAM ratio cap removed 2026-12-21)
        self.assertEqual(
            MOD.resolve_builder_instance(
                '{"vcpu":2,"memoryMib":8192,"diskMb":24000}'
            ),
            {"vcpu": 2, "memoryMib": 8192, "diskMb": 24000},
        )
        self.assertEqual(
            MOD.resolve_builder_instance(vcpu=1, memory_mib=512, disk_mb=40_000),
            {"vcpu": 1, "memoryMib": 512, "diskMb": 40_000},
        )

        # Exceeding 8 vCPU / 24576 MiB / 40000 MB raises ValueError
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance(vcpu=9)
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance(memory_mib=24_577)
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance(disk_mb=40_001)
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance(memory_mib=128)
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance(disk_mb=500)
        # Combining preset name with individual overrides raises ValueError
        with self.assertRaises(ValueError):
            MOD.resolve_builder_instance("standard-4", vcpu=8)

    def test_validate_snapshot_size_20gb_ceiling(self) -> None:
        ok = MOD.validate_snapshot_size({"id": "snap-1", "size": 9_600_000_000})
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["utilization_pct"], 48.0)
        self.assertIsNone(ok["warning"])

        warn = MOD.validate_snapshot_size({"id": "snap-2", "size": 18_000_000_000})
        self.assertTrue(warn["ok"])
        self.assertEqual(warn["utilization_pct"], 90.0)
        self.assertIn("20 GB", warn["warning"])

        with self.assertRaises(RuntimeError):
            MOD.validate_snapshot_size({"id": "snap-too-big", "size": 20_000_000_001})

        with self.assertRaises(ValueError):
            MOD.validate_snapshot_size(
                {"id": "snap-1", "size": 1000}, max_bytes=25_000_000_000
            )

    def test_audit_snapshots_ttl_and_parent_chain_protection(self) -> None:
        now = dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=dt.timezone.utc)
        iso = lambda days_ago: (now - dt.timedelta(days=days_ago)).isoformat()

        snapshots = [
            # Active Warm Snapshot v2: created 45d ago, restored 3d ago -> healthy (TTL reset!)
            {
                "id": "snap-warm-active",
                "name": "x86sim-ios-warm-epyc",
                "parent_snapshot_id": "snap-base-active",
                "size": 665_000_000,
                "created_at": iso(45),
                "last_restored_at": iso(3),
            },
            # Base Snapshot parent of active warm snapshot: old (35d), MUST be protected!
            {
                "id": "snap-base-active",
                "name": "x86sim-ios-base",
                "size": 8_960_000_000,
                "created_at": iso(35),
            },
            # Expiring soon (22d idle >= 21d warn threshold)
            {
                "id": "snap-expiring",
                "name": "x86sim-old-warm",
                "size": 700_000_000,
                "created_at": iso(22),
            },
            # Expired child + expired parent (both unprotected -> child pruned before parent)
            {
                "id": "snap-stale-parent",
                "name": "stale-base",
                "size": 9_000_000_000,
                "created_at": iso(40),
            },
            {
                "id": "snap-stale-child",
                "name": "stale-warm",
                "parent_snapshot_id": "snap-stale-parent",
                "size": 600_000_000,
                "created_at": iso(32),
            },
            # Oversized snapshot (> 20 GB)
            {
                "id": "snap-oversized",
                "name": "bloated",
                "size": 21_000_000_000,
                "created_at": iso(2),
            },
        ]

        report = MOD.audit_snapshots(
            snapshots,
            now=now,
            ttl_days=30,
            ttl_warn_days=21,
            protected_ids={"snap-warm-active"},
        )
        self.assertEqual(
            report["protected_ids"], ["snap-base-active", "snap-warm-active"]
        )
        counts = report["counts"]
        self.assertEqual(counts["total"], 6)
        self.assertEqual(counts["healthy"], 2)  # snap-warm-active + snap-oversized
        self.assertEqual(counts["expiring_soon"], 1)  # snap-expiring
        self.assertEqual(counts["expired"], 3)  # snap-base-active + 2 stale
        self.assertEqual(counts["size_exceeds_cap"], 1)  # snap-oversized
        # snap-base-active is protected & expired -> protected_at_risk == 1
        self.assertEqual(counts["protected_at_risk"], 1)

        by_id = {e["id"]: e for e in report["snapshots"]}
        self.assertEqual(by_id["snap-warm-active"]["status"], "healthy")
        self.assertEqual(by_id["snap-warm-active"]["last_active_field"], "last_restored_at")
        self.assertEqual(by_id["snap-warm-active"]["age_days"], 3.0)
        self.assertEqual(by_id["snap-expiring"]["status"], "expiring_soon")
        self.assertEqual(by_id["snap-expiring"]["days_remaining"], 8.0)
        self.assertTrue(by_id["snap-oversized"]["size_exceeds_cap"])

        # Prune selection NEVER includes protected IDs or protected parent chain,
        # and orders child snapshots before their parent!
        prune_list = MOD.select_snapshots_to_prune(report, older_than_days=30)
        self.assertEqual(
            [c["id"] for c in prune_list],
            ["snap-stale-child", "snap-stale-parent"],
        )

        # With include_expiring_soon=True, also includes unprotected expiring snapshot
        prune_with_warn = MOD.select_snapshots_to_prune(
            report, older_than_days=30, include_expiring_soon=True
        )
        self.assertEqual(
            {c["id"] for c in prune_with_warn},
            {"snap-expiring", "snap-stale-child", "snap-stale-parent"},
        )

    def test_extract_json_payload_tolerates_cf_banner(self) -> None:
        raw = (
            "🍊☁️  cf · v1.2.0 · update available: v1.4.0\n"
            "────────────────────────────────────────────\n"
            '{"success": true, "result": [{"id": "snap-abc"}]}\n'
        )
        parsed = MOD.extract_json_payload(raw)
        items = MOD.normalize_snapshot_list_response(parsed)
        self.assertEqual(items, [{"id": "snap-abc"}])

    def test_keep_alive_snapshot_restores_and_always_sleeps(self) -> None:
        recorded: list[tuple[str, dict[str, Any]]] = []
        fail_bootstrap = False

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                recorded.append((self.path, body))
                if self.path.endswith("/bootstrap") and fail_bootstrap:
                    self.send_response(502)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok":false,"code":"BOOT_FAIL"}')
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true,"durationMs":1250}')

            def log_message(self, format: str, *args: Any) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Dry-run touches nothing
            dry = MOD.keep_alive_snapshot(
                f"http://127.0.0.1:{port}",
                "tok-test",
                "snap-warm-123",
                dry_run=True,
            )
            self.assertTrue(dry["dry_run"])
            self.assertEqual(len(recorded), 0)

            # Live keep-alive calls bootstrap(snapshotId) then sleep(force=True)
            res = MOD.keep_alive_snapshot(
                f"http://127.0.0.1:{port}",
                "tok-test",
                "snap-warm-123",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["ttl_reset_days"], 30)
            self.assertEqual(len(recorded), 2)
            self.assertTrue(recorded[0][0].endswith("/bootstrap"))
            self.assertEqual(recorded[0][1]["snapshotId"], "snap-warm-123")
            self.assertTrue(recorded[1][0].endswith("/sleep"))
            self.assertEqual(recorded[1][1], {"force": True})

            # Failed bootstrap STILL executes sleep cleanup in finally:
            recorded.clear()
            fail_bootstrap = True
            with self.assertRaises(RuntimeError):
                MOD.keep_alive_snapshot(
                    f"http://127.0.0.1:{port}",
                    "tok-test",
                    "snap-warm-123",
                )
            self.assertEqual(len(recorded), 2)
            self.assertTrue(recorded[1][0].endswith("/sleep"))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# MIT License — Copyright (c) 2026 minpeter
#
# Automates the empirically proven 2-stage Cloudflare Container Snapshot build AND 30-day
# Snapshot TTL audit / keep-alive / pruning lifecycle for `BurstSimulatorContainer`:
#
#   Stage 1 (Base Snapshot, ~8.96 GiB):
#     Boots a doubled-capacity builder container (default `{ vcpu: 8, memoryMib: 24576, diskMb: 40000 }`
#     under Cloudflare's 2026-12-21 limits) with `enableInternet: false`, hydrates the zstd
#     SquashFS runtime + optional AOT from private R2 over internal `R2Gateway`, cleanly
#     unmounts loop/overlay, enforces the 20 GB max snapshot payload cap, and captures
#     Base Snapshot via `POST /admin/burst/:slot/snapshot`.
#
#   Stage 2 (EPYC 9684X Warm Snapshot v2, ~665 MB incremental delta):
#     Restores Base Snapshot on the 8 vCPU / 24 GiB / 40 GB builder, boots real iOS to Home Screen
#     (generating native AMD EPYC 9684X AVX-512 JIT caches + completing first-boot device migration
#     on `cf-warm` for x86sim v0.20.0 codegen `0x58`), stops cleanly, prunes mismatched non-EPYC AOT
#     files, unmounts SquashFS+OverlayFS, enforces the 20 GB snapshot size ceiling, and captures
#     Warm Snapshot v2 (`parent_snapshot_id` = Base Snapshot).
#
#   30-Day Snapshot TTL Audit, Keep-Alive & Prune:
#     Cloudflare Container snapshots expire after 30 days of inactivity (TTL resets on restore).
#     Use `--audit-snapshots --ttl-warn-days 21` to inspect age/expiry/20 GB compliance via `cf` CLI
#     or Cloudflare REST API, `--keep-alive-snapshot <id>` to reset the TTL safely (`$0` cleanup in
#     `finally:`), and `--prune-old-snapshots` (with automatic `X86SIM_SNAPSHOT_ID` + parent chain
#     protection and `--dry-run` preview) to delete stale snapshots.
#
# Guarantees `$0.00` idle cleanup by always calling `/admin/burst/:slot/sleep` in `finally:`.
# Build/keep-alive routes require `ALLOW_BURST_ADMIN="true"` on the target Worker and
# `FLEET_AGENT_TOKEN` in env.

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable


# Cloudflare Containers platform limits (updated 2026-12-21, 2x previous caps;
# disk-to-RAM ratio cap removed).
CF_MAX_VCPU = 8.0
CF_MIN_MEMORY_MIB = 256
CF_MAX_MEMORY_MIB = 24_576  # 24 GiB
CF_MIN_DISK_MB = 1_000
CF_MAX_DISK_MB = 40_000  # 40 GB
CF_MAX_SNAPSHOT_BYTES = 20_000_000_000  # 20 GB max snapshot payload
CF_SNAPSHOT_TTL_DAYS = 30  # 30-day inactivity TTL (resets on restore)
CF_SNAPSHOT_WARN_RATIO = 0.85

DEFAULT_BUILDER_INSTANCE: dict[str, Any] = {
    "vcpu": 8,
    "memoryMib": 24_576,
    "diskMb": 40_000,
}

SAFE_INSTANCE_PRESET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SAFE_SNAPSHOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
CF_API_BASE = "https://api.cloudflare.com/client/v4"


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"Refusing redirect to {newurl}", headers, fp
        )


OPENER = urllib.request.build_opener(NoRedirectHandler())


def validate_worker_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid --worker-url: {raw_url!r}")
    if parsed.scheme == "http" and (parsed.hostname or "") not in (
        "127.0.0.1",
        "localhost",
        "::1",
    ):
        raise ValueError("Refusing non-loopback http:// --worker-url; use https://")
    return cleaned


def validate_instance_spec(spec: Any) -> Any:
    """Validate preset name or custom {vcpu, memoryMib, diskMb} against 2026-12-21 CF limits."""
    if isinstance(spec, str):
        trimmed = spec.strip()
        if not SAFE_INSTANCE_PRESET_RE.match(trimmed):
            raise ValueError(f"Invalid instance preset name: {spec!r}")
        return trimmed
    if isinstance(spec, dict):
        vcpu = spec.get("vcpu")
        memory_mib = spec.get("memoryMib")
        disk_mb = spec.get("diskMb")
        if (
            isinstance(vcpu, bool)
            or not isinstance(vcpu, (int, float))
            or vcpu <= 0
            or vcpu > CF_MAX_VCPU
        ):
            raise ValueError(
                f"Invalid builder vcpu={vcpu!r}: must be > 0 and <= {CF_MAX_VCPU} (CF 2026-12-21 cap)"
            )
        if (
            isinstance(memory_mib, bool)
            or not isinstance(memory_mib, (int, float))
            or memory_mib < CF_MIN_MEMORY_MIB
            or memory_mib > CF_MAX_MEMORY_MIB
        ):
            raise ValueError(
                f"Invalid builder memoryMib={memory_mib!r}: must be in "
                f"{CF_MIN_MEMORY_MIB}..{CF_MAX_MEMORY_MIB} MiB (24 GiB CF cap)"
            )
        if (
            isinstance(disk_mb, bool)
            or not isinstance(disk_mb, (int, float))
            or disk_mb < CF_MIN_DISK_MB
            or disk_mb > CF_MAX_DISK_MB
        ):
            raise ValueError(
                f"Invalid builder diskMb={disk_mb!r}: must be in "
                f"{CF_MIN_DISK_MB}..{CF_MAX_DISK_MB} MB (40 GB CF cap)"
            )
        # Note: Cloudflare removed the disk-to-RAM ratio cap on 2026-12-21; no ratio check applied.
        normalized_vcpu = int(vcpu) if float(vcpu).is_integer() else float(vcpu)
        return {
            "vcpu": normalized_vcpu,
            "memoryMib": int(memory_mib),
            "diskMb": int(disk_mb),
        }
    raise ValueError(f"Unsupported instance specification: {spec!r}")


def parse_instance(raw: str) -> Any:
    trimmed = raw.strip()
    if trimmed.startswith("{"):
        return validate_instance_spec(json.loads(trimmed))
    return validate_instance_spec(trimmed)


def resolve_builder_instance(
    instance_type: str | None = None,
    vcpu: float | None = None,
    memory_mib: int | None = None,
    disk_mb: int | None = None,
) -> Any:
    """Resolve builder instance from preset/JSON + individual resource flags.

    Defaults to Cloudflare's doubled 2026-12-21 maximum (`8 vCPU / 24576 MiB / 40000 MB`).
    """
    has_overrides = any(x is not None for x in (vcpu, memory_mib, disk_mb))
    if instance_type is not None and instance_type.strip():
        parsed = parse_instance(instance_type)
        if isinstance(parsed, str):
            if has_overrides:
                raise ValueError(
                    "Cannot combine a named --instance-type preset with "
                    "--builder-vcpu/--builder-memory-mib/--builder-disk-mb overrides"
                )
            return parsed
        base = dict(parsed)
    else:
        base = dict(DEFAULT_BUILDER_INSTANCE)

    if vcpu is not None:
        base["vcpu"] = vcpu
    if memory_mib is not None:
        base["memoryMib"] = memory_mib
    if disk_mb is not None:
        base["diskMb"] = disk_mb
    return validate_instance_spec(base)


def validate_snapshot_size(
    snapshot: dict[str, Any],
    max_bytes: int = CF_MAX_SNAPSHOT_BYTES,
) -> dict[str, Any]:
    """Enforce Cloudflare's 20 GB max snapshot payload ceiling."""
    if max_bytes <= 0 or max_bytes > CF_MAX_SNAPSHOT_BYTES:
        raise ValueError(
            f"max_bytes ({max_bytes}) must be between 1 and {CF_MAX_SNAPSHOT_BYTES} (20 GB)"
        )
    raw_size = snapshot.get("size")
    if raw_size is None:
        raw_size = snapshot.get("size_bytes")
    if raw_size is None:
        return {
            "ok": True,
            "size_bytes": None,
            "max_bytes": max_bytes,
            "utilization_pct": None,
            "warning": None,
        }
    size_bytes = int(raw_size)
    utilization_pct = round((size_bytes / max_bytes) * 100.0, 2)
    if size_bytes > max_bytes:
        raise RuntimeError(
            f"Snapshot '{snapshot.get('id', '<unknown>')}' size ({size_bytes:,} bytes) exceeds "
            f"Cloudflare Containers {max_bytes:,} byte (20 GB) snapshot ceiling!"
        )
    warning = None
    if size_bytes >= int(max_bytes * CF_SNAPSHOT_WARN_RATIO):
        warning = (
            f"Snapshot '{snapshot.get('id', '<unknown>')}' is at {utilization_pct}% of the "
            f"20 GB Cloudflare snapshot cap ({size_bytes:,} / {max_bytes:,} bytes)"
        )
    return {
        "ok": True,
        "size_bytes": size_bytes,
        "max_bytes": max_bytes,
        "utilization_pct": utilization_pct,
        "warning": warning,
    }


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
        "User-Agent": "iosmux-build-cf-snapshot/2.0",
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
        err.close()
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
        print(
            f"[cleanup] WARNING: failed sleeping {slot}: {err}",
            file=sys.stderr,
            flush=True,
        )


def parse_timestamp(value: Any) -> dt.datetime | None:
    """Parse ISO-8601 strings or Unix epoch seconds/milliseconds into UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        ts = float(value)
        if ts <= 0:
            return None
        if ts > 1e12:
            ts /= 1000.0
        return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            parsed = dt.datetime.fromisoformat(raw)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            return None
    return None


def extract_json_payload(stdout: str) -> Any:
    """Extract JSON object/array from `cf` CLI stdout (tolerating leading banner lines)."""
    stripped = stdout.strip()
    if not stripped:
        return {}
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        for idx, ch in enumerate(stripped):
            if ch in "{[":
                try:
                    return json.loads(stripped[idx:])
                except json.JSONDecodeError:
                    continue
        raise


def normalize_snapshot_list_response(payload: Any) -> list[dict[str, Any]]:
    """Normalize snapshot list shapes from `cf containers snapshots list` or Cloudflare REST API."""
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        result = payload.get("result")
        if isinstance(result, list):
            return [item for item in result if isinstance(item, dict)]
        if isinstance(result, dict):
            for key in ("snapshots", "items", "data"):
                if isinstance(result.get(key), list):
                    return [item for item in result[key] if isinstance(item, dict)]
        for key in ("snapshots", "items", "data"):
            if isinstance(payload.get(key), list):
                return [item for item in payload[key] if isinstance(item, dict)]
    return []


def compute_protected_snapshot_ids(
    snapshots: list[dict[str, Any]],
    seed_protected_ids: set[str],
) -> set[str]:
    """Protect requested snapshot IDs AND every ancestor in their `parent_snapshot_id` chain."""
    by_id: dict[str, dict[str, Any]] = {}
    for snap in snapshots:
        sid = str(snap.get("id") or "").strip()
        if sid:
            by_id[sid] = snap

    protected: set[str] = {sid.strip() for sid in seed_protected_ids if sid and sid.strip()}
    queue = list(protected)
    while queue:
        cur = queue.pop()
        snap = by_id.get(cur)
        if not snap:
            continue
        parent = (
            snap.get("parent_snapshot_id")
            or snap.get("parentSnapshotId")
            or snap.get("parent_id")
        )
        if isinstance(parent, str) and parent.strip() and parent.strip() not in protected:
            protected.add(parent.strip())
            queue.append(parent.strip())
    return protected


def audit_snapshots(
    snapshots: list[dict[str, Any]],
    *,
    now: dt.datetime | None = None,
    ttl_days: int = CF_SNAPSHOT_TTL_DAYS,
    ttl_warn_days: int = 21,
    max_snapshot_bytes: int = CF_MAX_SNAPSHOT_BYTES,
    protected_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Audit Cloudflare Container snapshots for 30-day inactivity TTL & 20 GB payload compliance."""
    if ttl_days <= 0:
        raise ValueError("ttl_days must be > 0")
    if ttl_warn_days < 0 or ttl_warn_days > ttl_days:
        raise ValueError(f"ttl_warn_days ({ttl_warn_days}) must be in 0..{ttl_days}")

    now_utc = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    resolved_protected = compute_protected_snapshot_ids(snapshots, protected_ids or set())

    entries: list[dict[str, Any]] = []
    counts = {
        "total": 0,
        "healthy": 0,
        "expiring_soon": 0,
        "expired": 0,
        "unknown_timestamp": 0,
        "size_exceeds_cap": 0,
        "protected_at_risk": 0,
    }

    for snap in snapshots:
        sid = str(snap.get("id") or "").strip()
        if not sid:
            continue
        counts["total"] += 1
        name = snap.get("name")
        parent_id = (
            snap.get("parent_snapshot_id")
            or snap.get("parentSnapshotId")
            or snap.get("parent_id")
        )
        raw_size = snap.get("size") if snap.get("size") is not None else snap.get("size_bytes")
        size_bytes = int(raw_size) if isinstance(raw_size, (int, float)) and not isinstance(raw_size, bool) else None
        size_exceeds_cap = size_bytes is not None and size_bytes > max_snapshot_bytes
        if size_exceeds_cap:
            counts["size_exceeds_cap"] += 1

        # Cloudflare's 30-day inactivity TTL resets whenever a snapshot is restored; pick the
        # freshest activity timestamp available on the record.
        ts_candidates: list[tuple[str, dt.datetime]] = []
        for field in (
            "last_restored_at",
            "lastRestoredAt",
            "last_used_at",
            "lastUsedAt",
            "last_accessed_at",
            "updated_at",
            "updatedAt",
            "created_at",
            "createdAt",
        ):
            parsed_ts = parse_timestamp(snap.get(field))
            if parsed_ts is not None:
                ts_candidates.append((field, parsed_ts))

        expires_at_explicit = parse_timestamp(
            snap.get("expires_at") or snap.get("expiresAt")
        )

        last_active_field: str | None = None
        last_active_dt: dt.datetime | None = None
        if ts_candidates:
            last_active_field, last_active_dt = max(ts_candidates, key=lambda item: item[1])

        age_days: float | None = None
        days_remaining: float | None = None
        if expires_at_explicit is not None:
            days_remaining = round((expires_at_explicit - now_utc).total_seconds() / 86400.0, 2)
            age_days = round(max(0.0, ttl_days - days_remaining), 2)
        elif last_active_dt is not None:
            age_days = round(max(0.0, (now_utc - last_active_dt).total_seconds() / 86400.0), 2)
            days_remaining = round(ttl_days - age_days, 2)

        if days_remaining is None or age_days is None:
            status = "unknown_timestamp"
            counts["unknown_timestamp"] += 1
        elif days_remaining <= 0:
            status = "expired"
            counts["expired"] += 1
        elif age_days >= ttl_warn_days:
            status = "expiring_soon"
            counts["expiring_soon"] += 1
        else:
            status = "healthy"
            counts["healthy"] += 1

        is_protected = sid in resolved_protected
        if is_protected and status in ("expired", "expiring_soon"):
            counts["protected_at_risk"] += 1

        entries.append(
            {
                "id": sid,
                "name": name,
                "parent_snapshot_id": parent_id,
                "size_bytes": size_bytes,
                "size_exceeds_cap": size_exceeds_cap,
                "protected": is_protected,
                "last_active_field": last_active_field,
                "last_active_at": last_active_dt.isoformat() if last_active_dt else None,
                "expires_at": expires_at_explicit.isoformat() if expires_at_explicit else None,
                "age_days": age_days,
                "days_remaining": days_remaining,
                "status": status,
            }
        )

    return {
        "audited_at": now_utc.isoformat(),
        "ttl_days": ttl_days,
        "ttl_warn_days": ttl_warn_days,
        "max_snapshot_bytes": max_snapshot_bytes,
        "protected_ids": sorted(resolved_protected),
        "counts": counts,
        "snapshots": entries,
    }


def select_snapshots_to_prune(
    audit_report: dict[str, Any],
    *,
    older_than_days: int = CF_SNAPSHOT_TTL_DAYS,
    include_expiring_soon: bool = False,
) -> list[dict[str, Any]]:
    """Select unprotected snapshots eligible for deletion (children ordered before parents)."""
    candidates: list[dict[str, Any]] = []
    for entry in audit_report.get("snapshots", []):
        if entry.get("protected"):
            continue
        status = entry.get("status")
        age_days = entry.get("age_days")
        if status == "expired":
            candidates.append(entry)
        elif include_expiring_soon and status == "expiring_soon":
            candidates.append(entry)
        elif isinstance(age_days, (int, float)) and age_days >= older_than_days:
            candidates.append(entry)

    # Delete child snapshots before any parent snapshots to avoid parent-in-use conflicts.
    candidate_ids = {c["id"] for c in candidates}
    parent_ids_in_set = {
        c["parent_snapshot_id"]
        for c in candidates
        if c.get("parent_snapshot_id") in candidate_ids
    }
    candidates.sort(key=lambda c: (1 if c["id"] in parent_ids_in_set else 0, c["id"]))
    return candidates


class CfSnapshotClient:
    """Thin client over `cf containers snapshots {list,get,delete}` or Cloudflare REST API."""

    def __init__(
        self,
        *,
        backend: str = "auto",
        account_id: str | None = None,
        api_token: str | None = None,
        cf_bin: str = "cf",
        cf_profile: str | None = None,
        jurisdiction: str | None = None,
        application_id: str | None = None,
    ) -> None:
        self.account_id = (account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
        self.api_token = (api_token or os.environ.get("CLOUDFLARE_API_TOKEN", "")).strip()
        self.cf_bin = cf_bin
        self.cf_profile = (cf_profile or "").strip() or None
        self.jurisdiction = (jurisdiction or "").strip() or None
        self.application_id = (application_id or "").strip() or None

        if backend not in ("auto", "cf-cli", "cf-api"):
            raise ValueError(f"Unsupported snapshot backend: {backend!r}")
        if backend == "auto":
            if shutil.which(self.cf_bin):
                self.backend = "cf-cli"
            elif self.api_token and self.account_id:
                self.backend = "cf-api"
            else:
                raise RuntimeError(
                    "Snapshot audit/prune requires either the `cf` CLI on PATH or "
                    "CLOUDFLARE_API_TOKEN + CLOUDFLARE_ACCOUNT_ID environment variables."
                )
        else:
            self.backend = backend

        if self.backend == "cf-api" and (not self.api_token or not self.account_id):
            raise RuntimeError(
                "cf-api backend requires CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID "
                "(or --cf-account-id)."
            )

    def _run_cf_cli(self, subargs: list[str]) -> Any:
        cmd = [self.cf_bin, "-q"]
        if self.cf_profile:
            cmd.extend(["--profile", self.cf_profile])
        cmd.extend(subargs)
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"cf CLI failed (exit {proc.returncode}): {' '.join(cmd)}\n"
                f"stderr: {proc.stderr.strip()}\nstdout: {proc.stdout.strip()}"
            )
        return extract_json_payload(proc.stdout)

    def _call_cf_api(
        self, method: str, path: str, query: dict[str, str] | None = None
    ) -> Any:
        url = f"{CF_API_BASE}{path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"
        req = urllib.request.Request(
            url,
            method=method,
            headers={
                "Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json",
                "User-Agent": "iosmux-build-cf-snapshot/2.0",
            },
        )
        try:
            with OPENER.open(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Cloudflare API {method} {path} failed (HTTP {err.code}): {raw}"
            ) from err

    def list_snapshots(self) -> list[dict[str, Any]]:
        if self.backend == "cf-cli":
            args = ["containers", "snapshots", "list"]
            if self.application_id:
                args.extend(["--application-id", self.application_id])
            if self.jurisdiction:
                args.extend(["--jurisdiction", self.jurisdiction])
            return normalize_snapshot_list_response(self._run_cf_cli(args))

        query: dict[str, str] = {"per_page": "100"}
        if self.application_id:
            query["application_id"] = self.application_id
        if self.jurisdiction:
            query["jurisdiction"] = self.jurisdiction
        snapshots: list[dict[str, Any]] = []
        page_token: str | None = None
        for _ in range(50):
            if page_token:
                query["page_token"] = page_token
            payload = self._call_cf_api(
                "GET",
                f"/accounts/{urllib.parse.quote(self.account_id, safe='')}/containers/snapshots",
                query,
            )
            snapshots.extend(normalize_snapshot_list_response(payload))
            result_info = payload.get("result_info") if isinstance(payload, dict) else None
            next_token = (
                result_info.get("next_page_token") or result_info.get("cursor")
                if isinstance(result_info, dict)
                else None
            )
            if not next_token:
                break
            page_token = str(next_token)
        return snapshots

    def get_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        if not SAFE_SNAPSHOT_ID_RE.match(snapshot_id):
            raise ValueError(f"Invalid snapshot_id: {snapshot_id!r}")
        if self.backend == "cf-cli":
            args = ["containers", "snapshots", "get", snapshot_id]
            if self.jurisdiction:
                args.extend(["--jurisdiction", self.jurisdiction])
            payload = self._run_cf_cli(args)
            if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
                return payload["result"]
            return payload if isinstance(payload, dict) else {}

        query: dict[str, str] = {}
        if self.jurisdiction:
            query["jurisdiction"] = self.jurisdiction
        payload = self._call_cf_api(
            "GET",
            f"/accounts/{urllib.parse.quote(self.account_id, safe='')}/containers/snapshots/"
            f"{urllib.parse.quote(snapshot_id, safe='')}",
            query or None,
        )
        if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
            return payload["result"]
        return payload if isinstance(payload, dict) else {}

    def delete_snapshot(self, snapshot_id: str) -> dict[str, Any]:
        if not SAFE_SNAPSHOT_ID_RE.match(snapshot_id):
            raise ValueError(f"Invalid snapshot_id: {snapshot_id!r}")
        if self.backend == "cf-cli":
            args = ["containers", "snapshots", "delete", snapshot_id]
            if self.jurisdiction:
                args.extend(["--jurisdiction", self.jurisdiction])
            payload = self._run_cf_cli(args)
            return payload if isinstance(payload, dict) else {"result": payload}

        query: dict[str, str] = {}
        if self.jurisdiction:
            query["jurisdiction"] = self.jurisdiction
        payload = self._call_cf_api(
            "DELETE",
            f"/accounts/{urllib.parse.quote(self.account_id, safe='')}/containers/snapshots/"
            f"{urllib.parse.quote(snapshot_id, safe='')}",
            query or None,
        )
        return payload if isinstance(payload, dict) else {"result": payload}


def keep_alive_snapshot(
    worker_url: str,
    token: str,
    snapshot_id: str,
    *,
    slot_prefix: str = "snap-keepalive",
    instance: Any = "standard-3",
    ready_timeout_ms: int = 90_000,
    dry_run: bool = False,
    api_fn: Callable[..., tuple[int, dict[str, Any]]] = api_json,
    sleep_fn: Callable[[str, str, str], None] = sleep_slot,
) -> dict[str, Any]:
    """Reset a Cloudflare Container snapshot's 30-day inactivity TTL via restore + immediate $0 sleep."""
    if not SAFE_SNAPSHOT_ID_RE.match(snapshot_id):
        raise ValueError(f"Invalid snapshot_id: {snapshot_id!r}")
    validated_url = validate_worker_url(worker_url)
    validated_instance = validate_instance_spec(instance)
    ts = int(time.time())
    slot = f"{slot_prefix}-{ts}"

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": "keep_alive",
            "snapshot_id": snapshot_id,
            "slot": slot,
            "instance": validated_instance,
            "worker_url": validated_url,
        }

    try:
        code, res = api_fn(
            validated_url,
            token,
            "POST",
            f"/admin/burst/{urllib.parse.quote(slot, safe='')}/bootstrap",
            {
                "slotId": slot,
                "snapshotId": snapshot_id,
                "instance": validated_instance,
                "readyTimeoutMs": ready_timeout_ms,
            },
            timeout_s=max(90, ready_timeout_ms // 1000 + 30),
        )
        if code != 200 or not res.get("ok"):
            raise RuntimeError(
                f"Snapshot keep-alive bootstrap failed for {snapshot_id} (HTTP {code}): {res}"
            )
        return {
            "ok": True,
            "dry_run": False,
            "action": "keep_alive",
            "snapshot_id": snapshot_id,
            "slot": slot,
            "instance": validated_instance,
            "duration_ms": res.get("durationMs"),
            "ttl_reset_days": CF_SNAPSHOT_TTL_DAYS,
        }
    finally:
        sleep_fn(validated_url, token, slot)


def parse_protected_ids(raw_values: list[str] | None) -> set[str]:
    protected: set[str] = set()
    env_active = os.environ.get("X86SIM_SNAPSHOT_ID", "").strip()
    if env_active:
        protected.add(env_active)
    for item in raw_values or []:
        for part in item.split(","):
            cleaned = part.strip()
            if cleaned:
                protected.add(cleaned)
    return protected


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Build Base + EPYC-9684X Warm Snapshot v2 on Cloudflare Containers "
            "(default 8 vCPU / 24576 MiB / 40000 MB builder, 20 GB snapshot cap) "
            "and audit / keep-alive / prune 30-day Snapshot TTL."
        )
    )
    parser.add_argument(
        "--worker-url",
        default=None,
        help="Fleet Worker base URL (https://<your-worker>.workers.dev); required for build or --keep-alive-snapshot",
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
        "--instance-type",
        "--builder-instance",
        dest="instance_type",
        default=None,
        help=(
            "Builder instance preset (e.g. standard-4) or JSON spec "
            '(default: {"vcpu":8,"memoryMib":24576,"diskMb":40000})'
        ),
    )
    parser.add_argument(
        "--builder-vcpu",
        type=float,
        default=None,
        help=f"Custom builder vCPU override (0 < vcpu <= {int(CF_MAX_VCPU)}, default: 8)",
    )
    parser.add_argument(
        "--builder-memory-mib",
        type=int,
        default=None,
        help=(
            f"Custom builder RAM override in MiB "
            f"({CF_MIN_MEMORY_MIB}..{CF_MAX_MEMORY_MIB}, default: 24576)"
        ),
    )
    parser.add_argument(
        "--builder-disk-mb",
        type=int,
        default=None,
        help=(
            f"Custom builder disk override in MB "
            f"({CF_MIN_DISK_MB}..{CF_MAX_DISK_MB}, default: 40000; no disk:RAM ratio cap)"
        ),
    )
    parser.add_argument(
        "--max-snapshot-bytes",
        type=int,
        default=CF_MAX_SNAPSHOT_BYTES,
        help=f"Max allowed snapshot payload in bytes (default & ceiling: {CF_MAX_SNAPSHOT_BYTES} = 20 GB)",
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

    # 30-day Snapshot TTL audit / keep-alive / prune flags
    ttl_group = parser.add_argument_group(
        "30-day Snapshot TTL audit, keep-alive & pruning"
    )
    ttl_group.add_argument(
        "--audit-snapshots",
        action="store_true",
        help="Audit Cloudflare Container snapshots for 30-day TTL expiration risk and 20 GB cap compliance",
    )
    ttl_group.add_argument(
        "--prune-old-snapshots",
        action="store_true",
        help="Delete expired/stale unprotected snapshots (always preserves protected IDs + parent_snapshot_id chains)",
    )
    ttl_group.add_argument(
        "--keep-alive-snapshot",
        default=None,
        help="Reset 30-day inactivity TTL for a snapshot ID via minimal Worker bootstrap + immediate $0 sleep",
    )
    ttl_group.add_argument(
        "--ttl-warn-days",
        type=int,
        default=21,
        help="Flag snapshots with age >= N days as expiring_soon (default: 21; 9 days left of 30-day TTL)",
    )
    ttl_group.add_argument(
        "--ttl-days",
        type=int,
        default=CF_SNAPSHOT_TTL_DAYS,
        help=f"Cloudflare snapshot inactivity TTL window in days (default: {CF_SNAPSHOT_TTL_DAYS})",
    )
    ttl_group.add_argument(
        "--prune-older-than-days",
        type=int,
        default=CF_SNAPSHOT_TTL_DAYS,
        help="Delete unprotected snapshots with age >= N days when --prune-old-snapshots is set (default: 30)",
    )
    ttl_group.add_argument(
        "--include-expiring-soon",
        action="store_true",
        help="When pruning, also delete unprotected snapshots in expiring_soon state",
    )
    ttl_group.add_argument(
        "--protect-snapshot-id",
        action="append",
        default=[],
        help="Snapshot ID(s) to protect from pruning (repeatable or comma-separated; X86SIM_SNAPSHOT_ID env is auto-protected)",
    )
    ttl_group.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview --prune-old-snapshots or --keep-alive-snapshot without mutating Cloudflare resources",
    )
    ttl_group.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Exit with code 2 from --audit-snapshots if ANY snapshot is expiring_soon or expired",
    )
    ttl_group.add_argument(
        "--snapshot-backend",
        choices=("auto", "cf-cli", "cf-api"),
        default="auto",
        help="Backend for snapshot list/get/delete: auto (cf CLI if present, else CF REST API), cf-cli, or cf-api",
    )
    ttl_group.add_argument(
        "--cf-account-id",
        default=None,
        help="Cloudflare account ID for cf-api backend (defaults to CLOUDFLARE_ACCOUNT_ID env)",
    )
    ttl_group.add_argument(
        "--cf-profile",
        default=None,
        help="Optional `cf` CLI auth profile name",
    )
    ttl_group.add_argument(
        "--jurisdiction",
        default=None,
        help="Optional Cloudflare Containers jurisdiction query parameter",
    )
    ttl_group.add_argument(
        "--application-id",
        default=None,
        help="Optional Cloudflare Containers application_id filter for snapshot listing",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.max_snapshot_bytes <= 0 or args.max_snapshot_bytes > CF_MAX_SNAPSHOT_BYTES:
        raise SystemExit(
            f"--max-snapshot-bytes must be between 1 and {CF_MAX_SNAPSHOT_BYTES} (20 GB CF cap)"
        )

    is_ttl_mode = bool(
        args.audit_snapshots or args.prune_old_snapshots or args.keep_alive_snapshot
    )

    if is_ttl_mode:
        exit_code = 0
        output: dict[str, Any] = {}

        if args.keep_alive_snapshot:
            if not args.worker_url:
                raise SystemExit("--worker-url is required for --keep-alive-snapshot")
            token = os.environ.get("FLEET_AGENT_TOKEN", "").strip()
            if not token and not args.dry_run:
                raise SystemExit(
                    "FLEET_AGENT_TOKEN environment variable is required for --keep-alive-snapshot"
                )
            keep_alive_instance = (
                resolve_builder_instance(
                    args.instance_type,
                    args.builder_vcpu,
                    args.builder_memory_mib,
                    args.builder_disk_mb,
                )
                if any(
                    x is not None
                    for x in (
                        args.instance_type,
                        args.builder_vcpu,
                        args.builder_memory_mib,
                        args.builder_disk_mb,
                    )
                )
                else "standard-3"
            )
            output["keep_alive"] = keep_alive_snapshot(
                args.worker_url,
                token,
                args.keep_alive_snapshot,
                instance=keep_alive_instance,
                ready_timeout_ms=min(args.ready_timeout_ms, 120_000),
                dry_run=args.dry_run,
            )

        if args.audit_snapshots or args.prune_old_snapshots:
            client = CfSnapshotClient(
                backend=args.snapshot_backend,
                account_id=args.cf_account_id,
                cf_profile=args.cf_profile,
                jurisdiction=args.jurisdiction,
                application_id=args.application_id,
            )
            raw_snapshots = client.list_snapshots()
            protected_ids = parse_protected_ids(args.protect_snapshot_id)
            if args.keep_alive_snapshot:
                protected_ids.add(args.keep_alive_snapshot)

            report = audit_snapshots(
                raw_snapshots,
                ttl_days=args.ttl_days,
                ttl_warn_days=args.ttl_warn_days,
                max_snapshot_bytes=args.max_snapshot_bytes,
                protected_ids=protected_ids,
            )
            report["backend"] = client.backend
            output["audit"] = report

            if args.prune_old_snapshots:
                candidates = select_snapshots_to_prune(
                    report,
                    older_than_days=args.prune_older_than_days,
                    include_expiring_soon=args.include_expiring_soon,
                )
                pruned: list[dict[str, Any]] = []
                for cand in candidates:
                    if args.dry_run:
                        pruned.append(
                            {
                                "id": cand["id"],
                                "name": cand.get("name"),
                                "age_days": cand.get("age_days"),
                                "deleted": False,
                                "dry_run": True,
                            }
                        )
                    else:
                        client.delete_snapshot(cand["id"])
                        pruned.append(
                            {
                                "id": cand["id"],
                                "name": cand.get("name"),
                                "age_days": cand.get("age_days"),
                                "deleted": True,
                                "dry_run": False,
                            }
                        )
                output["prune"] = {
                    "dry_run": args.dry_run,
                    "older_than_days": args.prune_older_than_days,
                    "candidate_count": len(candidates),
                    "items": pruned,
                }

            counts = report["counts"]
            if counts["protected_at_risk"] > 0 or counts["size_exceeds_cap"] > 0:
                exit_code = 2
            elif args.fail_on_warn and (
                counts["expired"] > 0 or counts["expiring_soon"] > 0
            ):
                exit_code = 2

        print(json.dumps(output, indent=2), flush=True)
        return exit_code

    # Default mode: 2-stage Cloudflare Container Snapshot build
    if not args.worker_url:
        raise SystemExit(
            "--worker-url is required for snapshot builds "
            "(or pass --audit-snapshots / --prune-old-snapshots)"
        )
    try:
        worker_url = validate_worker_url(args.worker_url)
        instance = resolve_builder_instance(
            args.instance_type,
            args.builder_vcpu,
            args.builder_memory_mib,
            args.builder_disk_mb,
        )
    except ValueError as err:
        raise SystemExit(str(err)) from err

    token = os.environ.get("FLEET_AGENT_TOKEN", "").strip()
    if not token:
        raise SystemExit("FLEET_AGENT_TOKEN environment variable is required")

    ts = int(time.time())
    base_snapshot_id = args.base_snapshot_id
    summary: dict[str, Any] = {
        "builder_instance": instance,
        "max_snapshot_bytes": args.max_snapshot_bytes,
        "snapshot_ttl_days": CF_SNAPSHOT_TTL_DAYS,
    }

    # Stage 1: Hydrate from R2 + capture Base Snapshot
    if not base_snapshot_id:
        base_slot = f"{args.slot_prefix}-base-{ts}"
        try:
            print(
                f"[stage 1] Bootstrapping {base_slot} ({instance}) via internal R2 intercept...",
                flush=True,
            )
            code, res = api_json(
                worker_url,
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
                worker_url,
                token,
                "POST",
                f"/admin/burst/{urllib.parse.quote(base_slot, safe='')}/snapshot",
                {
                    "name": args.base_name,
                    "stopSimulators": False,
                    "unmountRuntime": True,
                    "maxSnapshotBytes": args.max_snapshot_bytes,
                },
                timeout_s=300,
            )
            if code != 200 or not snap_res.get("ok"):
                raise RuntimeError(f"Stage 1 snapshot failed (HTTP {code}): {snap_res}")
            snap = snap_res.get("snapshot") or {}
            base_snapshot_id = snap.get("id")
            if not base_snapshot_id:
                raise RuntimeError(f"Missing snapshot.id in response: {snap_res}")
            size_check = validate_snapshot_size(snap, args.max_snapshot_bytes)
            if size_check.get("warning"):
                print(f"[stage 1] WARNING: {size_check['warning']}", file=sys.stderr, flush=True)
            summary["base_snapshot"] = snap
            summary["base_snapshot_size_check"] = size_check
            summary["base_snapshot_duration_ms"] = snap_res.get("durationMs")
            print(
                f"[stage 1] Base Snapshot ready: id={base_snapshot_id} size={snap.get('size')}",
                flush=True,
            )
        finally:
            sleep_slot(worker_url, token, base_slot)

    summary["base_snapshot_id"] = base_snapshot_id

    if args.base_only:
        print("\n=== STAGE 1 COMPLETE (--base-only) ===", flush=True)
        print(json.dumps(summary, indent=2), flush=True)
        print(f"X86SIM_SNAPSHOT_ID={base_snapshot_id}", flush=True)
        return 0

    # Stage 2: Restore Base Snapshot on doubled builder (default 8 vCPU / 24 GiB / 40 GB),
    # boot real iOS to warm EPYC 9684X JIT caches (x86sim v0.20.0 codegen 0x58), stop & prune
    # foreign AOT, enforce 20 GB snapshot cap, and capture incremental Warm Snapshot v2!
    warm_slot = f"{args.slot_prefix}-warm-{ts}"
    try:
        print(
            f"[stage 2] Waking {warm_slot} ({instance}) from Base Snapshot {base_snapshot_id} "
            "to warm EPYC 9684X JIT caches & complete first-boot migration...",
            flush=True,
        )
        code, wake_res = api_json(
            worker_url,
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

        print(
            f"[stage 2] Capturing incremental Warm Snapshot v2 '{args.warm_name}'...",
            flush=True,
        )
        snap_payload: dict[str, Any] = {
            "name": args.warm_name,
            "stopSimulators": True,
            "unmountRuntime": True,
            "pruneForeignAot": True,
            "maxSnapshotBytes": args.max_snapshot_bytes,
        }
        if args.foreign_aot_hash:
            snap_payload["foreignAotHash"] = args.foreign_aot_hash
        if args.aot_budget_mb and args.aot_budget_mb > 0:
            snap_payload["aotBudgetMb"] = min(8192, args.aot_budget_mb)
        code, warm_snap_res = api_json(
            worker_url,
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
        warm_size_check = validate_snapshot_size(warm_snap, args.max_snapshot_bytes)
        if warm_size_check.get("warning"):
            print(
                f"[stage 2] WARNING: {warm_size_check['warning']}",
                file=sys.stderr,
                flush=True,
            )
        summary["warm_snapshot"] = warm_snap
        summary["warm_snapshot_size_check"] = warm_size_check
        summary["warm_snapshot_duration_ms"] = warm_snap_res.get("durationMs")

        print("\n=== WARM SNAPSHOT V2 READY ===", flush=True)
        print(json.dumps(summary, indent=2), flush=True)
        print(
            "\nSet in worker/wrangler.jsonc (for standard-3 or custom burst slots):",
            flush=True,
        )
        print(f'  "X86SIM_SNAPSHOT_ID": "{warm_id}"', flush=True)
        print('  "ALLOW_BURST_ADMIN": "false"', flush=True)
        print(
            "\nREMINDER: Cloudflare Container snapshots expire after 30 days of inactivity "
            "(resets on restore). Schedule `--audit-snapshots --ttl-warn-days 21` during quiet months.",
            flush=True,
        )
    finally:
        sleep_slot(worker_url, token, warm_slot)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

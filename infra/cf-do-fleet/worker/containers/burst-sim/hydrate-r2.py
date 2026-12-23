#!/usr/bin/env python3
# MIT License — Copyright (c) 2026 minpeter
#
# 1.0x disk-peak streaming R2 / HTTP runtime hydrator for Cloudflare Containers burst workers.
#
# Features:
# - Parallel `os.pwrite` directly to SquashFS byte offsets (1.0x disk peak; fits 16 GB standard-3)
# - Streaming ordered-prefetch pipe straight into `tar --zstd -xf -` for AOT & optional app archives
# - Fail-closed SHA-256 verification (manifest, per-part, and/or full-artifact digests)
# - Enforces HTTPS for external URLs; permits HTTP only for internal CF outbound intercept
#   hosts (`*.r2`, `*.internal`) or loopback test servers (`127.0.0.1`, `[::1]`, `localhost`)

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from typing import Any

SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
SAFE_KEY_SEGMENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def validate_base_url(raw_url: str) -> str:
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid X86SIM_RUNTIME_R2_URL: {raw_url!r}")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "http":
        is_internal = (
            host == "localhost"
            or host == "127.0.0.1"
            or host == "::1"
            or host.endswith(".r2")
            or host.endswith(".internal")
        )
        if not is_internal:
            raise ValueError(
                f"Refusing insecure HTTP hydration URL for external host {host!r}; "
                "use internal outbound intercept (http://runtime.r2) or HTTPS."
            )
    return raw_url.rstrip("/")


def validate_object_key(key: str) -> str:
    cleaned = key.lstrip("/")
    if not cleaned or len(cleaned) > 512 or "\\" in cleaned:
        raise ValueError(f"Unsafe manifest object key: {key!r}")
    segments = cleaned.split("/")
    for seg in segments:
        if not seg or seg in (".", "..") or not SAFE_KEY_SEGMENT_RE.match(seg):
            raise ValueError(f"Unsafe manifest object key segment in {key!r}")
    return cleaned


def validate_sha256_hex(digest: str, label: str) -> str:
    cleaned = digest.strip().lower()
    if not SHA256_RE.match(cleaned):
        raise ValueError(f"{label} must be a 64-char hex SHA-256 digest, got {digest!r}")
    return cleaned


def normalize_parts(raw_parts: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_parts, list) or not raw_parts:
        raise ValueError("Manifest section 'parts' must be a non-empty list")
    normalized: list[dict[str, Any]] = []
    for i, entry in enumerate(raw_parts):
        if isinstance(entry, str):
            normalized.append({"key": validate_object_key(entry), "sha256": None, "size": None})
        elif isinstance(entry, dict) and isinstance(entry.get("key"), str):
            sha = entry.get("sha256")
            if sha is not None:
                sha = validate_sha256_hex(str(sha), f"parts[{i}].sha256")
            size = entry.get("size")
            if size is not None:
                if not isinstance(size, int) or size < 0:
                    raise ValueError(f"Invalid size in parts[{i}]")
            normalized.append(
                {
                    "key": validate_object_key(entry["key"]),
                    "sha256": sha,
                    "size": size,
                }
            )
        else:
            raise ValueError(f"Invalid manifest part entry at index {i}")
    return normalized


_THREAD_LOCAL = threading.local()
_SSL_CONTEXT = ssl.create_default_context()


def _get_thread_conn(
    scheme: str, host: str, port: int, timeout_s: int
) -> http.client.HTTPConnection:
    cache: dict[tuple[str, str, int], http.client.HTTPConnection] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if cache is None:
        cache = {}
        _THREAD_LOCAL.conns = cache
    key = (scheme, host, port)
    conn = cache.get(key)
    if conn is not None:
        return conn
    if scheme == "https":
        conn = http.client.HTTPSConnection(
            host, port, timeout=timeout_s, context=_SSL_CONTEXT
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
    cache[key] = conn
    return conn


def _reset_thread_conn(scheme: str, host: str, port: int) -> None:
    cache: dict[tuple[str, str, int], http.client.HTTPConnection] | None = getattr(
        _THREAD_LOCAL, "conns", None
    )
    if not cache:
        return
    conn = cache.pop((scheme, host, port), None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def fetch_bytes(base_url: str, key: str, auth_token: str | None = None, timeout_s: int = 120) -> bytes:
    safe_key = validate_object_key(key)
    parsed = urllib.parse.urlparse(base_url)
    scheme = parsed.scheme
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    req_path = f"{base_path}/{safe_key}" if base_path else f"/{safe_key}"
    headers = {
        "User-Agent": "iosmux-burst-hydrator/1.0",
        "Connection": "keep-alive",
    }
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    for attempt in range(1, 5):
        try:
            conn = _get_thread_conn(scheme, host, port, timeout_s)
            conn.request("GET", req_path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if 300 <= resp.status < 400:
                loc = resp.getheader("Location", "")
                _reset_thread_conn(scheme, host, port)
                raise RuntimeError(
                    f"Redirects disabled during hydration (HTTP {resp.status} -> {loc})"
                )
            if resp.status != 200:
                if resp.status >= 500 or resp.will_close:
                    _reset_thread_conn(scheme, host, port)
                raise RuntimeError(f"HTTP {resp.status} for {safe_key}")
            if resp.will_close:
                _reset_thread_conn(scheme, host, port)
            return body
        except Exception as err:
            _reset_thread_conn(scheme, host, port)
            # Fail fast on disallowed redirects (do not retry redirect loops)
            if "Redirects disabled" in str(err):
                raise
            if attempt == 4:
                raise
            time.sleep(attempt)
    raise RuntimeError(f"Unreachable retry exit for {safe_key}")


def verify_file_sha256(path: str, expected_hex: str) -> None:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    actual = hasher.hexdigest()
    if actual != expected_hex:
        raise ValueError(
            f"SHA-256 mismatch for {path}: expected {expected_hex}, got {actual}"
        )


def hydrate_pwrite_file(
    base_url: str,
    section: dict[str, Any],
    dest_path: str,
    require_integrity: bool,
    auth_token: str | None,
    max_workers: int = 12,
) -> dict[str, Any]:
    parts = normalize_parts(section.get("parts"))
    total_bytes = int(section["total_bytes"])
    chunk_size = int(section["chunk_size"])
    if total_bytes <= 0 or chunk_size <= 0:
        raise ValueError("total_bytes and chunk_size must be positive integers")

    expected_full_sha = section.get("sha256")
    if expected_full_sha is not None:
        expected_full_sha = validate_sha256_hex(str(expected_full_sha), "section.sha256")

    all_parts_hashed = all(p["sha256"] is not None for p in parts)
    if require_integrity and not expected_full_sha and not all_parts_hashed:
        raise ValueError(
            f"Refusing unverified hydration for {dest_path}: supply manifest SHA-256, "
            "per-part sha256, or section sha256 (or set ALLOW_UNVERIFIED_RUNTIME_TARBALL=true)"
        )

    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    tmp_path = f"{dest_path}.hydrating.{os.getpid()}"
    t0 = time.time()
    print(
        f"[hydrate] pwrite {len(parts)} parts ({total_bytes / (1024**3):.2f} GiB) -> {dest_path}",
        file=sys.stderr,
        flush=True,
    )

    fd = os.open(tmp_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
    # Pre-allocate contiguous extents upfront so parallel out-of-order pwrite avoids fragmentation.
    try:
        if hasattr(os, "posix_fallocate"):
            os.posix_fallocate(fd, 0, total_bytes)
        else:
            os.ftruncate(fd, total_bytes)
    except OSError:
        try:
            os.ftruncate(fd, total_bytes)
        except OSError:
            pass
    done_bytes = 0
    done_count = 0

    def dl_and_write(idx_part: tuple[int, dict[str, Any]]) -> int:
        idx, part = idx_part
        data = fetch_bytes(base_url, part["key"], auth_token=auth_token)
        if part["size"] is not None and len(data) != part["size"]:
            raise ValueError(
                f"Part size mismatch for {part['key']}: expected {part['size']}, got {len(data)}"
            )
        if part["sha256"] is not None:
            actual = hashlib.sha256(data).hexdigest()
            if actual != part["sha256"]:
                raise ValueError(
                    f"Part SHA-256 mismatch for {part['key']}: expected {part['sha256']}, got {actual}"
                )
        offset = idx * chunk_size
        written = 0
        view = memoryview(data)
        while written < len(data):
            n = os.pwrite(fd, view[written:], offset + written)
            if n <= 0:
                raise OSError(f"Short pwrite on {tmp_path}")
            written += n
        return len(data)

    try:
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
                futs = [ex.submit(dl_and_write, (i, p)) for i, p in enumerate(parts)]
                for fut in concurrent.futures.as_completed(futs):
                    done_bytes += fut.result()
                    done_count += 1
                    if done_count % 25 == 0 or done_count == len(parts):
                        dt = max(time.time() - t0, 0.1)
                        mbps = (done_bytes / (1024 * 1024)) / dt
                        print(
                            f"[hydrate] {os.path.basename(dest_path)}: {done_count}/{len(parts)} "
                            f"({done_bytes / (1024**3):.2f} GiB, {mbps:.1f} MiB/s)",
                            file=sys.stderr,
                            flush=True,
                        )
        finally:
            os.close(fd)

        actual_size = os.path.getsize(tmp_path)
        if actual_size != total_bytes:
            raise ValueError(
                f"Size mismatch for {dest_path}: expected {total_bytes}, got {actual_size}"
            )
        if expected_full_sha:
            verify_file_sha256(tmp_path, expected_full_sha)
        os.replace(tmp_path, dest_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    return {
        "dest": dest_path,
        "bytes": actual_size,
        "parts": len(parts),
        "duration_s": round(time.time() - t0, 2),
    }


def hydrate_streaming_tar_zst(
    base_url: str,
    section: dict[str, Any],
    dest_dir: str,
    require_integrity: bool,
    auth_token: str | None,
    prefetch: int = 4,
) -> dict[str, Any]:
    parts = normalize_parts(section.get("parts"))
    total_bytes = int(section["total_bytes"])
    if total_bytes <= 0:
        raise ValueError("tar.zst total_bytes must be positive")

    expected_full_sha = section.get("sha256")
    if expected_full_sha is not None:
        expected_full_sha = validate_sha256_hex(str(expected_full_sha), "tar.zst sha256")

    all_parts_hashed = all(p["sha256"] is not None for p in parts)
    if require_integrity and not expected_full_sha and not all_parts_hashed:
        raise ValueError(
            f"Refusing unverified tar.zst stream for {dest_dir}: supply manifest SHA-256, "
            "per-part sha256, or section sha256 (or set ALLOW_UNVERIFIED_RUNTIME_TARBALL=true)"
        )

    os.makedirs(dest_dir, exist_ok=True)
    t0 = time.time()
    print(
        f"[hydrate] stream tar.zst {len(parts)} parts ({total_bytes / (1024**2):.1f} MiB) -> {dest_dir}",
        file=sys.stderr,
        flush=True,
    )

    proc = subprocess.Popen(
        ["tar", "--zstd", "-xf", "-", "-C", dest_dir],
        stdin=subprocess.PIPE,
    )
    stream_hasher = hashlib.sha256() if expected_full_sha else None
    streamed_bytes = 0

    try:
        assert proc.stdin is not None
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(2, prefetch + 2)) as ex:
            pending: dict[int, concurrent.futures.Future[bytes]] = {}
            next_submit = 0
            for i in range(len(parts)):
                while next_submit < len(parts) and len(pending) < prefetch:
                    pending[next_submit] = ex.submit(
                        fetch_bytes, base_url, parts[next_submit]["key"], auth_token
                    )
                    next_submit += 1
                data = pending.pop(i).result()
                part = parts[i]
                if part["size"] is not None and len(data) != part["size"]:
                    raise ValueError(
                        f"Part size mismatch for {part['key']}: expected {part['size']}, got {len(data)}"
                    )
                if part["sha256"] is not None:
                    actual = hashlib.sha256(data).hexdigest()
                    if actual != part["sha256"]:
                        raise ValueError(
                            f"Part SHA-256 mismatch for {part['key']}: expected {part['sha256']}, got {actual}"
                        )
                if stream_hasher is not None:
                    stream_hasher.update(data)
                streamed_bytes += len(data)
                proc.stdin.write(data)
        proc.stdin.close()
        rc = proc.wait()
        if rc != 0:
            raise RuntimeError(f"tar --zstd extraction into {dest_dir} failed with rc={rc}")
    except Exception:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        proc.kill()
        proc.wait()
        raise

    if streamed_bytes != total_bytes:
        raise ValueError(
            f"Streamed byte count mismatch for {dest_dir}: expected {total_bytes}, got {streamed_bytes}"
        )
    if expected_full_sha and stream_hasher is not None:
        actual = stream_hasher.hexdigest()
        if actual != expected_full_sha:
            raise ValueError(
                f"Stream SHA-256 mismatch for {dest_dir}: expected {expected_full_sha}, got {actual}"
            )

    return {
        "dest": dest_dir,
        "bytes": streamed_bytes,
        "parts": len(parts),
        "duration_s": round(time.time() - t0, 2),
    }


def hydrate_from_manifest(
    base_url: str,
    manifest_path: str,
    assets_dir: str,
    x86sim_root: str,
    x86sim_scratch: str,
    expected_manifest_sha256: str | None = None,
    allow_unverified: bool = False,
    auth_token: str | None = None,
) -> dict[str, Any]:
    validated_base = validate_base_url(base_url)
    t_all = time.time()
    manifest_raw = fetch_bytes(validated_base, manifest_path, auth_token=auth_token)
    manifest_verified = False

    if expected_manifest_sha256:
        expected = validate_sha256_hex(expected_manifest_sha256, "X86SIM_RUNTIME_MANIFEST_SHA256")
        actual = hashlib.sha256(manifest_raw).hexdigest()
        if actual != expected:
            raise ValueError(
                f"manifest.json SHA-256 mismatch: expected {expected}, got {actual}"
            )
        manifest_verified = True

    manifest = json.loads(manifest_raw.decode("utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json must be a JSON object")

    # If the manifest itself was pinned by SHA-256, its listed sections are trusted even if
    # individual parts rely on manifest integrity; otherwise require part/section SHA-256
    # unless ALLOW_UNVERIFIED_RUNTIME_TARBALL=true.
    require_section_integrity = (not allow_unverified) and (not manifest_verified)

    runtime_id = str(manifest.get("runtime_id") or os.environ.get("X86SIM_RUNTIME_ID") or "").strip()
    if runtime_id and not SAFE_ID_RE.match(runtime_id):
        raise ValueError(f"Invalid runtime_id in manifest: {runtime_id!r}")

    os.makedirs(assets_dir, exist_ok=True)
    results: dict[str, Any] = {"runtime_id": runtime_id or None, "sections": {}}

    rt_section = manifest.get("runtime_sqfs")
    if isinstance(rt_section, dict):
        sqfs_name = str(rt_section.get("filename") or "").strip()
        if not sqfs_name:
            sqfs_name = f"{runtime_id or 'ios-runtime'}-extracted.sqfs"
        if "/" in sqfs_name or "\\" in sqfs_name or not SAFE_ID_RE.match(sqfs_name):
            raise ValueError(f"Unsafe runtime_sqfs filename: {sqfs_name!r}")
        sqfs_dest = os.path.join(assets_dir, sqfs_name)
        results["sections"]["runtime_sqfs"] = hydrate_pwrite_file(
            validated_base,
            rt_section,
            sqfs_dest,
            require_integrity=require_section_integrity,
            auth_token=auth_token,
        )
        if runtime_id:
            with open(os.path.join(assets_dir, "runtime-id.txt"), "w", encoding="utf-8") as f:
                f.write(runtime_id + "\n")

    aot_section = manifest.get("aot_tar_zst")
    if isinstance(aot_section, dict):
        aot_dir_name = str(manifest.get("aot_dir_name") or "").strip()
        if aot_dir_name:
            if not SAFE_ID_RE.match(aot_dir_name):
                raise ValueError(f"Unsafe aot_dir_name: {aot_dir_name!r}")
            aot_dest = os.path.join(x86sim_scratch, aot_dir_name)
        else:
            aot_dest = x86sim_scratch
        results["sections"]["aot_tar_zst"] = hydrate_streaming_tar_zst(
            validated_base,
            aot_section,
            aot_dest,
            require_integrity=require_section_integrity,
            auth_token=auth_token,
        )

    app_section = manifest.get("x86sim_app_tar_zst")
    if isinstance(app_section, dict):
        results["sections"]["x86sim_app_tar_zst"] = hydrate_streaming_tar_zst(
            validated_base,
            app_section,
            x86sim_root,
            require_integrity=require_section_integrity,
            auth_token=auth_token,
        )

    results["total_duration_s"] = round(time.time() - t_all, 2)
    return results


def main() -> int:
    base_url = os.environ.get("X86SIM_RUNTIME_R2_URL", "").strip()
    if not base_url:
        print("[hydrate] ERROR: X86SIM_RUNTIME_R2_URL is required", file=sys.stderr)
        return 1
    manifest_path = os.environ.get("X86SIM_RUNTIME_MANIFEST_PATH", "manifest.json").strip() or "manifest.json"
    assets_dir = os.environ.get("X86SIM_ASSETS_DIR", "/var/lib/x86sim-assets").strip()
    x86sim_root = os.environ.get("X86SIM_ROOT", "/home/iosmux/.local/share/x86sim").strip()
    x86sim_scratch = os.environ.get("X86SIM_SCRATCH", "/home/iosmux/.cache/x86sim").strip()
    expected_manifest_sha256 = os.environ.get("X86SIM_RUNTIME_MANIFEST_SHA256", "").strip() or None
    allow_unverified = os.environ.get("ALLOW_UNVERIFIED_RUNTIME_TARBALL", "false").lower() == "true"
    auth_token = os.environ.get("X86SIM_RUNTIME_AUTH_TOKEN", "").strip() or None

    summary = hydrate_from_manifest(
        base_url=base_url,
        manifest_path=manifest_path,
        assets_dir=assets_dir,
        x86sim_root=x86sim_root,
        x86sim_scratch=x86sim_scratch,
        expected_manifest_sha256=expected_manifest_sha256,
        allow_unverified=allow_unverified,
        auth_token=auth_token,
    )
    print(json.dumps(summary), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

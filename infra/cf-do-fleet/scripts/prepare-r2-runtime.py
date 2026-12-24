#!/usr/bin/env python3
# MIT License — Copyright (c) 2026 minpeter
#
# Packages a local extracted iOS Simulator runtime (and optional AOT cache / x86sim app dir)
# into a zstd SquashFS image + 64 MiB SHA-256-verified chunks + `manifest.json`, then writes
# them either to a local staging directory (`--output-dir`) or uploads them resumably to your
# Fleet Worker's authenticated `/admin/r2/*` endpoint (`--worker-url` + `FLEET_AGENT_TOKEN`).
#
# MIT Boundary: Operates strictly on user-supplied local runtime paths; contains zero Apple
# binaries, account IDs, domains, or credentials.

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from typing import Any

DEFAULT_CHUNK_SIZE = 64 * 1024 * 1024  # 64 MiB (< 100 MiB Workers Paid body limit)
SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
ALLOWED_SQFS_COMPS = ("zstd", "lz4")
ALLOWED_SQFS_BLOCKS = ("32K", "64K", "128K", "256K", "512K", "1M")


def build_squashfs(
    runtime_dir: str,
    out_sqfs: str,
    level: int = 15,
    comp: str = "zstd",
    block_size: str = "128K",
) -> str:
    if not shutil.which("mksquashfs"):
        raise RuntimeError("mksquashfs not found in PATH (install squashfs-tools)")
    if comp not in ALLOWED_SQFS_COMPS:
        raise ValueError(f"Unsupported SquashFS codec {comp!r}; choose from {ALLOWED_SQFS_COMPS}")
    if block_size not in ALLOWED_SQFS_BLOCKS:
        raise ValueError(
            f"Unsupported SquashFS block size {block_size!r}; choose from {ALLOWED_SQFS_BLOCKS}"
        )
    os.makedirs(os.path.dirname(os.path.abspath(out_sqfs)), exist_ok=True)
    cmd = ["mksquashfs", runtime_dir, out_sqfs, "-comp", comp]
    if comp == "zstd":
        cmd.extend(["-Xcompression-level", str(level)])
    elif comp == "lz4":
        cmd.append("-Xhc")
    cmd.extend(["-b", block_size, "-no-fragments", "-noappend"])
    print(f"[prepare] running: {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    return out_sqfs


def pack_tar_zst(src_dir: str, out_archive: str, level: int = 6) -> str:
    if not shutil.which("tar") or not shutil.which("zstd"):
        raise RuntimeError("tar and zstd are required in PATH")
    os.makedirs(os.path.dirname(os.path.abspath(out_archive)), exist_ok=True)
    cmd = [
        "tar",
        f"--use-compress-program=zstd -{level} -T0",
        "-cf",
        out_archive,
        "-C",
        src_dir,
        ".",
    ]
    print(f"[prepare] running: {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    return out_archive


class StagingSink:
    def head_size(self, key: str) -> int | None:
        raise NotImplementedError

    def put_bytes(self, key: str, data: bytes) -> None:
        raise NotImplementedError


class LocalDirSink(StagingSink):
    def __init__(self, root: str) -> None:
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)

    def _path(self, key: str) -> str:
        full = os.path.abspath(os.path.join(self.root, key))
        if not full.startswith(self.root + os.sep):
            raise ValueError(f"Unsafe staging key: {key!r}")
        return full

    def head_size(self, key: str) -> int | None:
        p = self._path(key)
        return os.path.getsize(p) if os.path.isfile(p) else None

    def put_bytes(self, key: str, data: bytes) -> None:
        p = self._path(key)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = f"{p}.tmp.{os.getpid()}"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, p)


class WorkerR2Sink(StagingSink):
    def __init__(self, worker_url: str, token: str) -> None:
        parsed = urllib.parse.urlparse(worker_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Invalid --worker-url: {worker_url!r}")
        if parsed.scheme == "http" and (parsed.hostname or "") not in (
            "127.0.0.1",
            "localhost",
            "::1",
        ):
            raise ValueError("Refusing non-loopback http:// --worker-url; use https://")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/") + "/admin/r2"
        self.ssl_ctx = ssl.create_default_context() if self.scheme == "https" else None
        self.local = threading.local()
        self.headers_base = {
            "Authorization": f"Bearer {token}",
            "User-Agent": "iosmux-prepare-r2-runtime/1.0",
            "Connection": "keep-alive",
        }

    def _get_conn(self, timeout_s: int) -> http.client.HTTPConnection:
        conn: http.client.HTTPConnection | None = getattr(self.local, "conn", None)
        if conn is None:
            if self.scheme == "https":
                conn = http.client.HTTPSConnection(
                    self.host, self.port, timeout=timeout_s, context=self.ssl_ctx
                )
            else:
                conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout_s)
            self.local.conn = conn
        else:
            conn.timeout = timeout_s
        return conn

    def _reset_conn(self) -> None:
        conn: http.client.HTTPConnection | None = getattr(self.local, "conn", None)
        self.local.conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def head_size(self, key: str) -> int | None:
        for attempt in range(1, 3):
            try:
                conn = self._get_conn(30)
                conn.request("HEAD", f"{self.base_path}/{key}", headers=self.headers_base)
                resp = conn.getresponse()
                resp.read()
                if 300 <= resp.status < 400:
                    self._reset_conn()
                    raise RuntimeError(
                        f"Refusing redirect HTTP {resp.status} for HEAD {key}"
                    )
                if resp.status == 404:
                    if resp.will_close:
                        self._reset_conn()
                    return None
                if resp.status != 200:
                    self._reset_conn()
                    raise RuntimeError(f"HTTP {resp.status} on HEAD {key}")
                val = int(resp.getheader("content-length") or "-1")
                if resp.will_close:
                    self._reset_conn()
                return val
            except Exception as err:
                self._reset_conn()
                if "Refusing redirect" in str(err) or attempt == 2:
                    raise
        return None

    def put_bytes(self, key: str, data: bytes) -> None:
        for attempt in range(1, 6):
            try:
                headers = dict(self.headers_base)
                headers["Content-Type"] = "application/octet-stream"
                headers["Content-Length"] = str(len(data))
                conn = self._get_conn(180)
                conn.request("PUT", f"{self.base_path}/{key}", body=data, headers=headers)
                resp = conn.getresponse()
                resp.read()
                if 300 <= resp.status < 400:
                    self._reset_conn()
                    raise RuntimeError(
                        f"Refusing redirect HTTP {resp.status} for PUT {key}"
                    )
                if resp.status == 200:
                    if resp.will_close:
                        self._reset_conn()
                    return
                self._reset_conn()
                raise RuntimeError(f"HTTP {resp.status}")
            except Exception as err:
                self._reset_conn()
                if "Refusing redirect" in str(err):
                    raise
                if attempt == 5:
                    raise RuntimeError(
                        f"Failed uploading {key} after 5 attempts: {err}"
                    ) from err
                time.sleep(attempt * 2)


def chunk_and_stage_file(
    file_path: str,
    prefix: str,
    sink: StagingSink,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    workers: int = 8,
    skip_existing: bool = True,
) -> dict[str, Any]:
    total = os.path.getsize(file_path)
    if total <= 0:
        raise ValueError(f"Cannot stage empty file: {file_path}")

    worker_count = max(1, workers)
    num_parts = (total + chunk_size - 1) // chunk_size

    print(
        f"[stage] {os.path.basename(file_path)}: {total / (1024**3):.2f} GiB -> "
        f"{num_parts} parts ({prefix}/part-*)",
        flush=True,
    )

    # Single-pass sequential stream: hash full file + per-chunk SHA-256 once in memory and
    # dispatch uploads bounded by a semaphore (`workers * 2`) so peak RAM stays bounded
    # without a second multi-GiB disk read.
    full_hasher = hashlib.sha256()
    parts_meta: list[dict[str, Any]] = []
    sem = threading.BoundedSemaphore(worker_count * 2)

    def upload_chunk(i: int, ln: int, key: str, data: bytes) -> tuple[int, int, bool]:
        try:
            if skip_existing:
                existing = sink.head_size(key)
                if existing == ln:
                    return (i, ln, True)
            sink.put_bytes(key, data)
            return (i, ln, False)
        finally:
            sem.release()

    t0 = time.time()
    done_bytes = 0
    done_count = 0

    def record_done(fut: concurrent.futures.Future[tuple[int, int, bool]]) -> None:
        nonlocal done_bytes, done_count
        _i, ln, _skipped = fut.result()
        done_bytes += ln
        done_count += 1
        if done_count % 15 == 0 or done_count == num_parts:
            dt = max(time.time() - t0, 0.1)
            mbps = (done_bytes / (1024 * 1024)) / dt
            print(
                f"[stage] {prefix}: {done_count}/{num_parts} "
                f"({done_bytes / (1024**3):.2f}/{total / (1024**3):.2f} GiB, {mbps:.1f} MiB/s)",
                flush=True,
            )

    pending: set[concurrent.futures.Future[tuple[int, int, bool]]] = set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as ex:
        with open(file_path, "rb") as f:
            offset = 0
            idx = 0
            while offset < total:
                ln = min(chunk_size, total - offset)
                key = f"{prefix}/part-{idx:04d}"

                # Reap any completed futures to release references and fail fast on upload errors.
                for done_fut in [fut for fut in pending if fut.done()]:
                    pending.remove(done_fut)
                    record_done(done_fut)

                sem.acquire()
                try:
                    chunks: list[bytes] = []
                    remaining = ln
                    while remaining > 0:
                        buf = f.read(min(4 * 1024 * 1024, remaining))
                        if not buf:
                            raise EOFError(f"Unexpected EOF reading {file_path}")
                        chunks.append(buf)
                        remaining -= len(buf)
                    data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
                    if len(data) != ln:
                        raise OSError(f"Short read for {key}: {len(data)} != {ln}")

                    full_hasher.update(data)
                    part_sha = hashlib.sha256(data).hexdigest()
                    parts_meta.append({"key": key, "size": ln, "sha256": part_sha})
                    fut = ex.submit(upload_chunk, idx, ln, key, data)
                except BaseException:
                    sem.release()
                    raise

                pending.add(fut)
                offset += ln
                idx += 1

        for fut in concurrent.futures.as_completed(pending):
            record_done(fut)

    return {
        "filename": os.path.basename(file_path),
        "total_bytes": total,
        "chunk_size": chunk_size,
        "sha256": full_hasher.hexdigest(),
        "parts": parts_meta,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build zstd SquashFS + SHA-256 chunks + manifest.json and stage to R2 or local dir."
    )
    parser.add_argument(
        "--runtime-id",
        required=True,
        help="Runtime directory ID (e.g. ios-27.2-24B8117-arm64)",
    )
    rt_group = parser.add_mutually_exclusive_group(required=True)
    rt_group.add_argument(
        "--runtime-dir",
        help="Path to extracted iOS runtime tree (will be compressed via mksquashfs -comp zstd)",
    )
    rt_group.add_argument(
        "--sqfs",
        help="Path to a pre-built zstd SquashFS runtime file",
    )
    parser.add_argument(
        "--aot-dir",
        help="Optional local AOT / JIT cache directory to pack as aot_tar_zst",
    )
    parser.add_argument(
        "--aot-dir-name",
        help="Target subdirectory name under $X86SIM_SCRATCH (e.g. jc-24B8117)",
    )
    parser.add_argument(
        "--x86sim-app-dir",
        help="Optional x86sim root dir (containing app/<ver> built for glibc <= 2.39) to pack as x86sim_app_tar_zst",
    )
    parser.add_argument(
        "--chunk-mib",
        type=int,
        default=64,
        help="Chunk size in MiB (default: 64, must be < 100 MiB for Workers PUT)",
    )
    parser.add_argument(
        "--comp",
        choices=ALLOWED_SQFS_COMPS,
        default="zstd",
        help="mksquashfs compression codec: zstd (smallest) or lz4 (30x lower random fault cost; default: zstd)",
    )
    parser.add_argument(
        "--block-size",
        choices=ALLOWED_SQFS_BLOCKS,
        default="128K",
        help="mksquashfs block size (default: 128K — 7.2x lower random dyld page-fault cost than 1M with smaller size)",
    )
    parser.add_argument(
        "--zstd-level",
        type=int,
        default=15,
        help="mksquashfs zstd compression level (default: 15)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Parallel upload/write worker threads (default: 8)",
    )
    sink_group = parser.add_mutually_exclusive_group(required=True)
    sink_group.add_argument(
        "--worker-url",
        help="Fleet Worker base URL (uploads to /admin/r2/* using FLEET_AGENT_TOKEN env var)",
    )
    sink_group.add_argument(
        "--output-dir",
        help="Local staging directory (dry-run / manual R2 upload)",
    )
    args = parser.parse_args()

    if not SAFE_ID_RE.match(args.runtime_id):
        raise SystemExit(f"Invalid --runtime-id: {args.runtime_id!r}")
    if args.chunk_mib <= 0 or args.chunk_mib >= 100:
        raise SystemExit("--chunk-mib must be between 1 and 99")

    if args.worker_url:
        token = os.environ.get("FLEET_AGENT_TOKEN", "").strip()
        if not token:
            raise SystemExit("FLEET_AGENT_TOKEN environment variable is required with --worker-url")
        sink: StagingSink = WorkerR2Sink(args.worker_url, token)
    else:
        sink = LocalDirSink(args.output_dir)

    chunk_size = args.chunk_mib * 1024 * 1024
    with tempfile.TemporaryDirectory(prefix="iosmux-r2-prep-") as tmpdir:
        sqfs_path = args.sqfs
        if not sqfs_path:
            sqfs_path = os.path.join(tmpdir, f"{args.runtime_id}-extracted.sqfs")
            build_squashfs(
                args.runtime_dir,
                sqfs_path,
                level=args.zstd_level,
                comp=args.comp,
                block_size=args.block_size,
            )

        manifest: dict[str, Any] = {
            "version": 1,
            "runtime_id": args.runtime_id,
            "runtime_sqfs": chunk_and_stage_file(
                sqfs_path, "runtime", sink, chunk_size=chunk_size, workers=args.workers
            ),
        }

        if args.aot_dir:
            aot_name = args.aot_dir_name or os.path.basename(os.path.abspath(args.aot_dir))
            if not SAFE_ID_RE.match(aot_name):
                raise SystemExit(f"Invalid --aot-dir-name: {aot_name!r}")
            aot_tar = os.path.join(tmpdir, f"{aot_name}.tar.zst")
            pack_tar_zst(args.aot_dir, aot_tar)
            manifest["aot_dir_name"] = aot_name
            manifest["aot_tar_zst"] = chunk_and_stage_file(
                aot_tar, "aot", sink, chunk_size=chunk_size, workers=args.workers
            )

        if args.x86sim_app_dir:
            app_tar = os.path.join(tmpdir, "x86sim-app.tar.zst")
            pack_tar_zst(args.x86sim_app_dir, app_tar)
            manifest["x86sim_app_tar_zst"] = chunk_and_stage_file(
                app_tar, "x86sim-app", sink, chunk_size=chunk_size, workers=args.workers
            )

        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        sink.put_bytes("manifest.json", manifest_bytes)

        print("\n=== R2 RUNTIME STAGING COMPLETE ===", flush=True)
        print(f"runtime_id                   : {args.runtime_id}", flush=True)
        print(f"X86SIM_RUNTIME_MANIFEST_SHA256={manifest_sha256}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

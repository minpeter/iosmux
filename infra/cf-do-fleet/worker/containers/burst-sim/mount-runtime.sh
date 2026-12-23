#!/usr/bin/env bash
# MIT License — Copyright (c) 2026 minpeter
#
# Mounts or unmounts a zstd SquashFS iOS simulator runtime with an OverlayFS rw copy-up
# layer inside a Cloudflare Containers microVM (fits comfortably on 16 GB standard-3 disks).
#
# Usage:
#   mount-runtime.sh [--mount]    Mount SquashFS (loop,ro) + OverlayFS (rw) + RuntimeRoot symlink
#   mount-runtime.sh --unmount    Cleanly unmount OverlayFS + SquashFS loop before snapshotting

set -euo pipefail

MODE="mount"
if [[ "${1:-}" == "--unmount" || "${1:-}" == "unmount" ]]; then
  MODE="unmount"
elif [[ "${1:-}" == "--mount" || "${1:-}" == "mount" || -z "${1:-}" ]]; then
  MODE="mount"
else
  echo "[mount-runtime] Usage: $0 [--mount|--unmount]" >&2
  exit 2
fi

ASSETS_DIR="${X86SIM_ASSETS_DIR:-/var/lib/x86sim-assets}"
X86SIM_ROOT_DIR="${X86SIM_ROOT:-/home/iosmux/.local/share/x86sim}"
RUNTIME_UID="${X86SIM_RUNTIME_UID:-10001}"
RUNTIME_GID="${X86SIM_RUNTIME_GID:-10001}"

resolve_runtime_id() {
  if [[ -n "${X86SIM_RUNTIME_ID:-}" ]]; then
    echo "${X86SIM_RUNTIME_ID}"
    return 0
  fi
  if [[ -f "${ASSETS_DIR}/runtime-id.txt" ]]; then
    local saved
    saved="$(tr -d '[:space:]' < "${ASSETS_DIR}/runtime-id.txt")"
    if [[ -n "${saved}" ]]; then
      echo "${saved}"
      return 0
    fi
  fi
  local sqfs_candidate
  for sqfs_candidate in "${ASSETS_DIR}"/*.sqfs; do
    if [[ -f "${sqfs_candidate}" ]]; then
      local base
      base="$(basename "${sqfs_candidate}" .sqfs)"
      base="${base%-extracted}"
      if [[ "${base}" != *-arm64 && "${base}" != *-x86_64 ]]; then
        base="${base}-arm64"
      fi
      echo "${base}"
      return 0
    fi
  done
  return 1
}

resolve_sqfs_path() {
  if [[ -n "${X86SIM_RUNTIME_SQFS:-}" && -f "${X86SIM_RUNTIME_SQFS}" ]]; then
    echo "${X86SIM_RUNTIME_SQFS}"
    return 0
  fi
  local candidate
  for candidate in "${ASSETS_DIR}"/*.sqfs; do
    if [[ -f "${candidate}" ]]; then
      echo "${candidate}"
      return 0
    fi
  done
  return 1
}

LOWER="${ASSETS_DIR}/rt-lower"
UPPER="${ASSETS_DIR}/rt-upper"
WORK="${ASSETS_DIR}/rt-work"

if [[ "${MODE}" == "unmount" ]]; then
  if RUNTIME_ID="$(resolve_runtime_id 2>/dev/null || true)" && [[ -n "${RUNTIME_ID}" ]]; then
    MERGED="${X86SIM_ROOT_DIR}/runtimes/${RUNTIME_ID}/extracted"
    if mountpoint -q "${MERGED}" 2>/dev/null; then
      umount "${MERGED}"
    fi
  fi
  # Also unmount any other runtime overlay mountpoints under runtimes/*/extracted
  for merged_candidate in "${X86SIM_ROOT_DIR}"/runtimes/*/extracted; do
    if [[ -d "${merged_candidate}" ]] && mountpoint -q "${merged_candidate}" 2>/dev/null; then
      umount "${merged_candidate}"
    fi
  done
  if [[ -d "${LOWER}" ]] && mountpoint -q "${LOWER}" 2>/dev/null; then
    umount "${LOWER}"
  fi
  sync
  echo "[mount-runtime] unmounted runtime overlay and squashfs cleanly" >&2
  exit 0
fi

SQFS="$(resolve_sqfs_path || true)"
if [[ -z "${SQFS}" || ! -f "${SQFS}" ]]; then
  echo "[mount-runtime] ERROR: no .sqfs runtime image found under ${ASSETS_DIR}" >&2
  exit 1
fi

RUNTIME_ID="$(resolve_runtime_id || true)"
if [[ -z "${RUNTIME_ID}" ]]; then
  echo "[mount-runtime] ERROR: unable to determine runtime ID" >&2
  exit 1
fi
if [[ ! "${RUNTIME_ID}" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ ]]; then
  echo "[mount-runtime] ERROR: invalid runtime ID '${RUNTIME_ID}'" >&2
  exit 1
fi

RT_BASE="${X86SIM_ROOT_DIR}/runtimes/${RUNTIME_ID}"
MERGED="${RT_BASE}/extracted"

mkdir -p "${LOWER}" "${UPPER}" "${WORK}" "${MERGED}"

if ! mountpoint -q "${LOWER}" 2>/dev/null; then
  # Enable per-CPU parallel SquashFS decompression threads on Linux 6.2+ (prevents
  # multi-vCPU dyld_shared_cache page faults from serializing behind 1 decompressor lock).
  if ! mount -t squashfs -o loop,ro,threads=multi-percpu "${SQFS}" "${LOWER}" 2>/dev/null; then
    mount -t squashfs -o loop,ro "${SQFS}" "${LOWER}"
  fi
  # Align loop device readahead to 128 KiB (256 sectors) to avoid read-amplification on random page faults.
  if command -v findmnt >/dev/null 2>&1 && command -v blockdev >/dev/null 2>&1; then
    LOOP_DEV="$(findmnt -n -o SOURCE "${LOWER}" 2>/dev/null || true)"
    if [[ "${LOOP_DEV}" == /dev/loop* ]]; then
      blockdev --setra 256 "${LOOP_DEV}" 2>/dev/null || true
    fi
  fi
fi

if ! mountpoint -q "${MERGED}" 2>/dev/null; then
  mount -t overlay overlay -o "lowerdir=${LOWER},upperdir=${UPPER},workdir=${WORK}" "${MERGED}"
fi

# Locate RuntimeRoot inside the mounted simruntime tree (works across iOS 18/26/27+).
RUNTIME_ROOT_REL=""
for rr in "${MERGED}"/Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot; do
  if [[ -d "${rr}" ]]; then
    RUNTIME_ROOT_REL="extracted/${rr#${MERGED}/}"
    break
  fi
done

if [[ -z "${RUNTIME_ROOT_REL}" ]]; then
  echo "[mount-runtime] ERROR: RuntimeRoot not found inside ${MERGED}" >&2
  exit 1
fi

ln -sfn "${RUNTIME_ROOT_REL}" "${RT_BASE}/RuntimeRoot"
chown -h "${RUNTIME_UID}:${RUNTIME_GID}" "${RT_BASE}/RuntimeRoot" 2>/dev/null || true
chown "${RUNTIME_UID}:${RUNTIME_GID}" "${RT_BASE}" 2>/dev/null || true

# Ensure LaunchAngels copy-up directory is writable by non-root uid 10001 (required by x86sim).
LA_DIR="${RT_BASE}/RuntimeRoot/System/Library/LaunchAngels"
if [[ -d "${LA_DIR}" ]]; then
  chmod 0777 "${LA_DIR}" || true
fi

DYLD_COUNT=0
if [[ -d "${RT_BASE}/RuntimeRoot/System/Library/Caches/com.apple.dyld" ]]; then
  DYLD_COUNT="$(ls -1 "${RT_BASE}/RuntimeRoot/System/Library/Caches/com.apple.dyld" | wc -l)"
fi
echo "[mount-runtime] mounted ${RUNTIME_ID} (${SQFS} -> ${MERGED}, dyld_files=${DYLD_COUNT})" >&2

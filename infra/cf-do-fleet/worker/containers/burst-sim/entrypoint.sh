#!/usr/bin/env bash
# MIT License — Copyright (c) 2026 minpeter
#
# Entrypoint for Cloudflare Containers Priority-2 `BurstSimulatorContainer` worker.
#
# Boot flow inside CF Containers microVM (Cloud Hypervisor + Linux 6.18 + AMD EPYC):
# 1. Root bootstrap (when UID 0):
#    - Fix `/dev/fuse` (`0666`) & `/dev/shm` (`1024m`) & `vm.max_map_count=524288` & KSM
#    - Resolve cgroup v2 no-internal-process constraint (move PID 1 -> `/sys/fs/cgroup/init`,
#      enable `+cpu +memory +pids` on both root and `/sys/fs/cgroup/x86sim-fleet`, chown to 10001)
#    - Prepare `/tmp/xdg-10001` (`0700` owned by 10001)
#    - Mount existing SquashFS+OverlayFS immediately (snapshot restore fast path, <0.2s),
#      OR stream-hydrate from internal R2 intercept (`X86SIM_RUNTIME_R2_URL=http://runtime.r2`,
#      1.0x peak disk via `hydrate-r2.py`) and mount,
#      OR hydrate legacy HTTPS `.tar.xz` bundle with required `X86SIM_RUNTIME_SHA256`
#    - Probe Darling execution mode (`userns` vs `system` setuid fallback)
# 2. Export full `x86sim` AppRun environment (`X86SIM_ROOT`, `X86SIM_SCRATCH`, `X86SIM_APP`,
#    `X86SIM_VERSION`, `X86SIM_DARLING_MODE`, `X86SIM_DARLING_ID`, `A64_PREFIX_HEAL=0`, `PATH`)
# 3. Drop privileges cleanly to `iosmux` (uid 10001:10001) via `setpriv` and `exec` `node-agent`

set -euo pipefail

if [[ -z "${FLEET_AGENT_TOKEN:-}" ]]; then
  echo "[burst-sim] ERROR: FLEET_AGENT_TOKEN must be injected at runtime" >&2
  exit 1
fi

export HOME="${HOME:-/home/iosmux}"
export XDG_DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-${HOME}/.cache}"
export X86SIM_ROOT="${X86SIM_ROOT:-${XDG_DATA_HOME}/x86sim}"
export X86SIM_SCRATCH="${X86SIM_SCRATCH:-${XDG_CACHE_HOME}/x86sim}"
export X86SIM_ASSETS_DIR="${X86SIM_ASSETS_DIR:-/var/lib/x86sim-assets}"

mkdir -p "${X86SIM_ROOT}" "${X86SIM_SCRATCH}" "${X86SIM_ASSETS_DIR}"

has_squashfs_asset() {
  local f
  for f in "${X86SIM_ASSETS_DIR}"/*.sqfs; do
    if [[ -f "${f}" ]]; then
      return 0
    fi
  done
  return 1
}

find_latest_app_dir() {
  local best=""
  local d
  if [[ -d "${X86SIM_ROOT}/app" ]]; then
    while IFS= read -r d; do
      if [[ -x "${d}/tools/launcher/target/release/x86sim" || -x "${d}/x86sim" ]]; then
        best="${d}"
      fi
    done < <(find "${X86SIM_ROOT}/app" -mindepth 1 -maxdepth 1 -type d | sort -V)
  fi
  if [[ -n "${best}" ]]; then
    echo "${best}"
    return 0
  fi
  return 1
}

if [[ "$(id -u)" == "0" ]]; then
  # 1. Fix /dev/fuse permissions for non-root uid 10001
  if [[ -e /dev/fuse ]]; then
    chmod 0666 /dev/fuse 2>/dev/null || true
  fi

  # 2. Enlarge /dev/shm (CF default 64 MiB is tight for iOS framebuffers / IOSurface)
  mount -o remount,size=1024m /dev/shm 2>/dev/null || true

  # 3. Raise vm.max_map_count for Darling / iOS dyld shared cache mappings
  sysctl -w vm.max_map_count=524288 >/dev/null 2>&1 || true

  # 4. Delegate cgroup v2 controllers (+cpu +memory +pids) to uid 10001 for x86sim cgroups
  if [[ -f /sys/fs/cgroup/cgroup.controllers && -w /sys/fs/cgroup/cgroup.procs ]]; then
    mkdir -p /sys/fs/cgroup/init /sys/fs/cgroup/x86sim-fleet 2>/dev/null || true
    for p in $(cat /sys/fs/cgroup/cgroup.procs 2>/dev/null || true); do
      echo "${p}" > /sys/fs/cgroup/init/cgroup.procs 2>/dev/null || true
    done
    echo "+cpu +memory +pids" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
    echo "+cpu +memory +pids" > /sys/fs/cgroup/x86sim-fleet/cgroup.subtree_control 2>/dev/null || true
    chown -R 10001:10001 /sys/fs/cgroup/x86sim-fleet 2>/dev/null || true
  fi

  # 5. Prepare XDG_RUNTIME_DIR for uid 10001
  mkdir -p /tmp/xdg-10001
  chown 10001:10001 /tmp/xdg-10001
  chmod 0700 /tmp/xdg-10001
  export XDG_RUNTIME_DIR="/tmp/xdg-10001"

  # 6. Enable KSM if writable inside microVM
  if [[ -w /sys/kernel/mm/ksm/run ]]; then
    echo 1 > /sys/kernel/mm/ksm/run 2>/dev/null || true
  fi
else
  export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/xdg-$(id -u)}"
  mkdir -p "${XDG_RUNTIME_DIR}"
  chmod 0700 "${XDG_RUNTIME_DIR}" 2>/dev/null || true
fi

# 7. Runtime hydration & SquashFS+OverlayFS mounting
if has_squashfs_asset; then
  # Fast path: restored from a Cloudflare Container Snapshot or pre-mounted assets volume!
  echo "[burst-sim] Found SquashFS runtime asset under ${X86SIM_ASSETS_DIR}; mounting..." >&2
  /opt/iosmux-fleet/mount-runtime.sh --mount
elif [[ -n "${X86SIM_RUNTIME_R2_URL:-}" ]]; then
  # 1.0x disk-peak streaming hydration over internal CF R2 outbound intercept (enableInternet: false)
  echo "[burst-sim] Hydrating runtime manifest from ${X86SIM_RUNTIME_R2_URL}..." >&2
  python3 /opt/iosmux-fleet/hydrate-r2.py
  if [[ "$(id -u)" == "0" ]]; then
    chown -R 10001:10001 "${X86SIM_ROOT}" "${X86SIM_SCRATCH}" 2>/dev/null || true
  fi
  if has_squashfs_asset; then
    /opt/iosmux-fleet/mount-runtime.sh --mount
  fi
elif [[ ( -n "${X86SIM_RUNTIME_BUCKET_URL:-}" || -n "${X86SIM_RUNTIME_ARCHIVE_URL:-}" ) && ! -d "${X86SIM_ROOT}/runtimes" ]]; then
  # Legacy external HTTPS `.tar.xz` hydration path (requires SHA-256 verification by default)
  ARCHIVE_URL="${X86SIM_RUNTIME_ARCHIVE_URL:-${X86SIM_RUNTIME_BUCKET_URL%/}/x86sim-runtime-bundle.tar.xz}"
  if [[ -z "${X86SIM_RUNTIME_SHA256:-}" && "${ALLOW_UNVERIFIED_RUNTIME_TARBALL:-false}" != "true" ]]; then
    echo "[burst-sim] ERROR: X86SIM_RUNTIME_SHA256 is required when hydrating external runtime tarballs (set ALLOW_UNVERIFIED_RUNTIME_TARBALL=true only for local dev)" >&2
    exit 1
  fi
  if [[ -n "${X86SIM_RUNTIME_SHA256:-}" && ! "${X86SIM_RUNTIME_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "[burst-sim] ERROR: X86SIM_RUNTIME_SHA256 must be a 64-character hex SHA-256 digest" >&2
    exit 1
  fi
  TMP_ARCHIVE="$(mktemp /tmp/x86sim-runtime.XXXXXX.tar.xz)"
  trap 'rm -f "${TMP_ARCHIVE}"' EXIT
  echo "[burst-sim] Hydrating x86sim runtime bundle from ${ARCHIVE_URL}..." >&2
  curl -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' --max-redirs 5 --retry 3 --retry-delay 2 -o "${TMP_ARCHIVE}" -- "${ARCHIVE_URL}"
  if [[ -n "${X86SIM_RUNTIME_SHA256:-}" ]]; then
    echo "${X86SIM_RUNTIME_SHA256}  ${TMP_ARCHIVE}" | sha256sum -c -
  fi
  tar -xJf "${TMP_ARCHIVE}" -C "${X86SIM_ROOT}"
  rm -f "${TMP_ARCHIVE}"
  trap - EXIT
  if [[ "$(id -u)" == "0" ]]; then
    chown -R 10001:10001 "${X86SIM_ROOT}" "${X86SIM_SCRATCH}" 2>/dev/null || true
  fi
fi

# 8. Export complete x86sim AppRun environment + probe Darling mode (userns vs system setuid).
# Note: x86sim >= v0.19.0 auto-discovers its data dir (#812) and auto-picks bundled lavapipe on
# GPU-less microVMs (#775); exporting X86SIM_ROOT/X86SIM_APP/X86SIM_VERSION keeps `< v0.19.0`
# compatibility and ensures deterministic AppRun parity across versions.
APP_DIR="$(find_latest_app_dir || true)"
if [[ -n "${APP_DIR}" ]]; then
  export X86SIM_APP="${APP_DIR}"
  export X86SIM_VERSION="$(basename "${APP_DIR}")"
  if [[ -f "${APP_DIR}/DARLING_ID" ]]; then
    export X86SIM_DARLING_ID="$(cat "${APP_DIR}/DARLING_ID")"
  fi
  if [[ -d "${APP_DIR}/bin" ]]; then
    export PATH="${APP_DIR}/bin:${PATH}"
  fi
  export A64_PREFIX_HEAL="${A64_PREFIX_HEAL:-0}"

  if [[ "$(id -u)" == "0" ]]; then
    if setpriv --reuid=10001 --regid=10001 --init-groups unshare -r -m -p -f --mount-proc true 2>/dev/null; then
      export X86SIM_DARLING_MODE="${X86SIM_DARLING_MODE:-userns}"
      if [[ -d "${APP_DIR}/darling" ]]; then
        chmod -R u-s,g-s "${APP_DIR}/darling" 2>/dev/null || true
      fi
    elif [[ -d "${APP_DIR}/darling" ]]; then
      export X86SIM_DARLING_MODE="system"
      mkdir -p /opt/x86sim
      ln -sfn "${APP_DIR}/darling" /opt/x86sim/darling
      chown root:root "${APP_DIR}/darling/bin/darling" 2>/dev/null || true
      chmod 4755 "${APP_DIR}/darling/bin/darling" 2>/dev/null || true
      if [[ -f "${APP_DIR}/DARLING_ID" ]]; then
        cat "${APP_DIR}/DARLING_ID" > "${APP_DIR}/darling/.x86sim-complete"
      fi
      ln -sfn /opt/x86sim/darling "${X86SIM_ROOT}/darling-prefix"
    fi
    chown -R 10001:10001 "${HOME}/.local" "${HOME}/.cache" "${HOME}/.config" 2>/dev/null || true
  else
    export X86SIM_DARLING_MODE="${X86SIM_DARLING_MODE:-userns}"
  fi
fi

has_x86sim_binary() {
  if [[ -n "${X86SIM_BIN:-}" && -x "${X86SIM_BIN}" ]]; then
    return 0
  fi
  local candidate
  for candidate in "${X86SIM_ROOT}"/app/*/tools/launcher/target/release/x86sim "${X86SIM_ROOT}"/app/*/x86sim; do
    if [[ -x "${candidate}" ]]; then
      return 0
    fi
  done
  if command -v x86sim >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

# Fail fast at startup in live mode rather than accepting wakes that fail with ENOENT.
if [[ "${FLEET_DRY_RUN:-0}" != "1" && "${FLEET_DRY_RUN:-false}" != "true" ]]; then
  if ! has_x86sim_binary; then
    echo "[burst-sim] ERROR: x86sim binary not found under ${X86SIM_ROOT}/app or PATH." >&2
    echo "[burst-sim] Restore a snapshot, configure X86SIM_RUNTIME_R2_URL / X86SIM_RUNTIME_BUCKET_URL, mount an x86sim volume, or set FLEET_DRY_RUN=1 for testing." >&2
    exit 1
  fi
fi

# 9. Drop privileges cleanly to non-root user `iosmux` (uid 10001:10001) before running node-agent.
if [[ "$(id -u)" == "0" ]]; then
  exec setpriv --reuid=10001 --regid=10001 --init-groups node /opt/iosmux-fleet/node-agent/src/agent.ts
fi

exec node /opt/iosmux-fleet/node-agent/src/agent.ts

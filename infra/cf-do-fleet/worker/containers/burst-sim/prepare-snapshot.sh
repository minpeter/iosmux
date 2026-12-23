#!/usr/bin/env bash
# MIT License — Copyright (c) 2026 minpeter
#
# Prepares a running Cloudflare Containers burst microVM for `container.snapshotContainer()`:
# 1. Stops active `x86sim` simulators cleanly (without killing `node-agent` so HTTP/health stays up)
# 2. Optionally prunes foreign-CPU AOT cache files so incremental warm snapshots stay slim
# 3. Unmounts OverlayFS + SquashFS loop mount cleanly (`mount-runtime.sh --unmount`)
# 4. Clears ephemeral `/tmp/xdg-10001` sockets and syncs filesystem buffers

set -euo pipefail

X86SIM_ROOT_DIR="${X86SIM_ROOT:-/home/iosmux/.local/share/x86sim}"
X86SIM_SCRATCH_DIR="${X86SIM_SCRATCH:-/home/iosmux/.cache/x86sim}"
PRUNE_FOREIGN_AOT="${PRUNE_FOREIGN_AOT:-0}"
FOREIGN_AOT_HASH="${FOREIGN_AOT_HASH:-}"
AOT_UPDATE_BUDGET_MB="${AOT_UPDATE_BUDGET_MB:-0}"
STOP_SIMULATORS="${STOP_SIMULATORS:-1}"
UNMOUNT_RUNTIME="${UNMOUNT_RUNTIME:-1}"

find_latest_app_dir() {
  local best=""
  local d
  if [[ -d "${X86SIM_ROOT_DIR}/app" ]]; then
    while IFS= read -r d; do
      if [[ -x "${d}/tools/launcher/target/release/x86sim" || -x "${d}/x86sim" ]]; then
        best="${d}"
      fi
    done < <(find "${X86SIM_ROOT_DIR}/app" -mindepth 1 -maxdepth 1 -type d | sort -V)
  fi
  if [[ -n "${best}" ]]; then
    echo "${best}"
    return 0
  fi
  return 1
}

if [[ "${STOP_SIMULATORS}" == "1" ]]; then
  APP_DIR="$(find_latest_app_dir || true)"
  X86SIM_EXE=""
  if [[ -n "${X86SIM_BIN:-}" && -x "${X86SIM_BIN}" ]]; then
    X86SIM_EXE="${X86SIM_BIN}"
  elif [[ -n "${APP_DIR}" && -x "${APP_DIR}/tools/launcher/target/release/x86sim" ]]; then
    X86SIM_EXE="${APP_DIR}/tools/launcher/target/release/x86sim"
  elif [[ -n "${APP_DIR}" && -x "${APP_DIR}/x86sim" ]]; then
    X86SIM_EXE="${APP_DIR}/x86sim"
  else
    X86SIM_EXE="$(command -v x86sim 2>/dev/null || true)"
  fi
  if [[ -n "${X86SIM_EXE}" ]]; then
    APP_VER="${APP_DIR:+$(basename "${APP_DIR}")}"
    DARLING_ID=""
    if [[ -n "${APP_DIR}" && -f "${APP_DIR}/DARLING_ID" ]]; then
      DARLING_ID="$(cat "${APP_DIR}/DARLING_ID")"
    fi
    run_as_iosmux() {
      if [[ "$(id -u)" == "0" ]]; then
        setpriv --reuid=10001 --regid=10001 --init-groups env \
          HOME=/home/iosmux \
          XDG_RUNTIME_DIR=/tmp/xdg-10001 \
          X86SIM_ROOT="${X86SIM_ROOT_DIR}" \
          X86SIM_SCRATCH="${X86SIM_SCRATCH_DIR}" \
          X86SIM_APP="${APP_DIR}" \
          X86SIM_VERSION="${APP_VER}" \
          X86SIM_DARLING_MODE="${X86SIM_DARLING_MODE:-userns}" \
          X86SIM_DARLING_ID="${DARLING_ID}" \
          A64_PREFIX_HEAL=0 \
          PATH="${APP_DIR}/bin:/usr/local/bin:/usr/bin:/bin" \
          "$@"
      else
        "$@"
      fi
    }

    # Stop every discovered device cleanly first so all RAM/vCPUs are free before optional AOT compilation.
    for dev_dir in "${X86SIM_ROOT_DIR}"/var/device-a64-*; do
      if [[ -d "${dev_dir}" ]]; then
        dev_name="$(basename "${dev_dir}")"
        dev_name="${dev_name#device-a64-}"
        run_as_iosmux "${X86SIM_EXE}" stop "${dev_name}" 2>/dev/null || true
      fi
    done
    sleep 1

    # Terminate lingering simulator helper daemons without touching node-agent (PID 1 / node).
    for proc_name in darlingserver mtlvk simfb metalhostd; do
      pkill -u 10001 -TERM -x "${proc_name}" 2>/dev/null || true
    done
    sleep 1
    for proc_name in darlingserver mtlvk simfb metalhostd; do
      pkill -u 10001 -KILL -x "${proc_name}" 2>/dev/null || true
    done

    # Optional Stage-2 native CPU AOT pre-translation (e.g. AMD EPYC 9684X AVX-512)
    # bounded by `--budget <MB>` while SquashFS runtime is still mounted.
    # Note: x86sim >= v0.19.1 (#850) packs ~1,718 libraries (~2.9 GB default vs ~2.5 GB / 115 libs
    # in v0.19.0) into the first AOT image, so `--budget` cleanly bounds disk footprint on 16 GB
    # `standard-3` microVMs while capturing the fuller library set.
    if [[ "${AOT_UPDATE_BUDGET_MB}" =~ ^[1-9][0-9]*$ ]]; then
      AOT_WORKERS="$(nproc 2>/dev/null || echo 4)"
      echo "[prepare-snapshot] running native x86sim aot update --budget ${AOT_UPDATE_BUDGET_MB} --workers ${AOT_WORKERS}..." >&2
      run_as_iosmux "${X86SIM_EXE}" aot update --budget "${AOT_UPDATE_BUDGET_MB}" --workers "${AOT_WORKERS}" 2>&1 || true
    fi
  else
    for proc_name in darlingserver mtlvk simfb metalhostd; do
      pkill -u 10001 -TERM -x "${proc_name}" 2>/dev/null || true
    done
    sleep 1
    for proc_name in darlingserver mtlvk simfb metalhostd; do
      pkill -u 10001 -KILL -x "${proc_name}" 2>/dev/null || true
    done
  fi
fi

if [[ "${PRUNE_FOREIGN_AOT}" == "1" ]]; then
  if [[ -n "${FOREIGN_AOT_HASH}" && "${FOREIGN_AOT_HASH}" =~ ^[0-9a-fA-F]{8,16}$ ]]; then
    find "${X86SIM_SCRATCH_DIR}" -maxdepth 2 -type f -name "*${FOREIGN_AOT_HASH}*" -delete 2>/dev/null || true
  else
    # Keep the newest CPU feature hash present in each jc-* directory; prune stale foreign hashes.
    for jc_dir in "${X86SIM_SCRATCH_DIR}"/jc-*; do
      if [[ -d "${jc_dir}" ]]; then
        NEWEST_FILE="$(ls -1t "${jc_dir}" 2>/dev/null | head -n 1 || true)"
        if [[ "${NEWEST_FILE}" =~ ([0-9a-fA-F]{16}) ]]; then
          KEEP_HASH="${BASH_REMATCH[1]}"
          find "${jc_dir}" -maxdepth 1 -type f ! -name "*${KEEP_HASH}*" -delete 2>/dev/null || true
        fi
      fi
    done
  fi
fi

if [[ "${UNMOUNT_RUNTIME}" == "1" && -x /opt/iosmux-fleet/mount-runtime.sh ]]; then
  /opt/iosmux-fleet/mount-runtime.sh --unmount
fi

if [[ -d /tmp/xdg-10001 ]]; then
  find /tmp/xdg-10001 -mindepth 1 -maxdepth 2 -name 'x86sim-*' -exec rm -rf {} + 2>/dev/null || true
fi

sync
echo "[prepare-snapshot] container ready for snapshotContainer()" >&2

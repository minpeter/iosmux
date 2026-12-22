#!/usr/bin/env bash
# MIT License — Copyright (c) 2026 minpeter
# Entrypoint for Cloudflare Containers Priority-2 `BurstSimulatorContainer` worker.

set -euo pipefail

if [[ -z "${FLEET_AGENT_TOKEN:-}" ]]; then
  echo "[burst-sim] ERROR: FLEET_AGENT_TOKEN must be injected at runtime" >&2
  exit 1
fi

X86SIM_ROOT_DIR="${X86SIM_ROOT:-${HOME}/.local/share/x86sim}"
mkdir -p "${X86SIM_ROOT_DIR}" "${X86SIM_SCRATCH:-${HOME}/.cache/x86sim}"

# Hydrate private x86sim bundle/runtime tarball from object storage (e.g. Cloudflare R2)
# when running in ephemeral burst containers without a persistent volume mount.
if [[ ( -n "${X86SIM_RUNTIME_BUCKET_URL:-}" || -n "${X86SIM_RUNTIME_ARCHIVE_URL:-}" ) && ! -d "${X86SIM_ROOT_DIR}/runtimes" ]]; then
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
  tar -xJf "${TMP_ARCHIVE}" -C "${X86SIM_ROOT_DIR}"
  rm -f "${TMP_ARCHIVE}"
  trap - EXIT
fi

has_x86sim_binary() {
  if [[ -n "${X86SIM_BIN:-}" && -x "${X86SIM_BIN}" ]]; then
    return 0
  fi
  local candidate
  for candidate in "${X86SIM_ROOT_DIR}"/app/*/tools/launcher/target/release/x86sim "${X86SIM_ROOT_DIR}"/app/*/x86sim; do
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
    echo "[burst-sim] ERROR: x86sim binary not found under ${X86SIM_ROOT_DIR}/app or PATH." >&2
    echo "[burst-sim] Mount an x86sim runtime volume, configure X86SIM_RUNTIME_BUCKET_URL, or set FLEET_DRY_RUN=1 for testing." >&2
    exit 1
  fi
fi

exec node /opt/iosmux-fleet/node-agent/src/agent.ts

#!/usr/bin/env bash
# MIT License — Copyright (c) 2026 minpeter
#
# Non-destructive reference provisioning script for a bare-metal Linux x86_64
# `x86sim` fleet worker node (e.g., Hetzner AX102 / AX162 or OVH Scale Ubuntu 24.04+).
#
# Configures:
#   1. Copy-on-Write simulator pool storage layout (XFS reflink / Btrfs reflink / SquashFS+OverlayFS)
#   2. zram-only zstd swap (zero disk swap to prevent swap LRU inversion)
#   3. Kernel Same-page Merging (KSM) tuned for idle `x86sim` page deduplication
#   4. /dev/udmabuf zero-copy framebuffer udev permissions
#   5. systemd unit `iosmux-node-agent.service` (per-slot <24h rotation handled natively inside node-agent)
#   6. Optional Cloudflare Tunnel (`cloudflared`) zero-inbound-port NAT traversal (non-root service)
#
# Safe by default: runs in --dry-run mode unless `--apply` is explicitly passed.
# Never formats disks or touches existing user data.

set -euo pipefail

APPLY=0
POOL_ROOT="/var/lib/iosmux/x86sim-pool"
STORAGE_BACKEND="reflink" # reflink | overlayfs
AGENT_USER="${SUDO_USER:-iosmux}"
AGENT_DIR="/opt/iosmux/infra/cf-do-fleet"
ZRAM_SIZE_MB="32768"
TUNNEL_HOSTNAME=""
TUNNEL_ID="REPLACE_WITH_TUNNEL_UUID"

usage() {
  cat <<'EOF'
Usage: setup-baremetal-node.sh [OPTIONS]

Non-destructive reference setup for a bare-metal Linux x86sim fleet node.
Runs in DRY-RUN mode by default; pass --apply as root to write config files.

Options:
  --apply                        Apply system configs (requires root)
  --dry-run                      Print planned actions without writing (default)
  --pool-root <path>             Pool storage mount/directory (default: /var/lib/iosmux/x86sim-pool)
  --storage <reflink|overlayfs>  CoW storage strategy (default: reflink)
  --agent-user <user>            Linux service account (default: $SUDO_USER or iosmux)
  --agent-dir <path>             Checkout path of infra/cf-do-fleet (default: /opt/iosmux/infra/cf-do-fleet)
  --zram-mb <MiB>                Max zram0 size in MiB (default: 32768)
  --tunnel-hostname <fqdn>       Enable Cloudflare Tunnel ingress (binds node-agent to 127.0.0.1 only)
  --tunnel-id <uuid>             Cloudflare Tunnel UUID (used with --tunnel-hostname)
  -h, --help                     Show this help
EOF
}

require_value_arg() {
  local flag="$1"
  local remaining="$2"
  if [[ "$remaining" -lt 2 ]]; then
    echo "Error: ${flag} requires a value argument." >&2
    usage >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --dry-run) APPLY=0; shift ;;
    --pool-root) require_value_arg "$1" "$#"; POOL_ROOT="$2"; shift 2 ;;
    --storage) require_value_arg "$1" "$#"; STORAGE_BACKEND="$2"; shift 2 ;;
    --agent-user) require_value_arg "$1" "$#"; AGENT_USER="$2"; shift 2 ;;
    --agent-dir) require_value_arg "$1" "$#"; AGENT_DIR="$2"; shift 2 ;;
    --zram-mb) require_value_arg "$1" "$#"; ZRAM_SIZE_MB="$2"; shift 2 ;;
    --tunnel-hostname) require_value_arg "$1" "$#"; TUNNEL_HOSTNAME="$2"; shift 2 ;;
    --tunnel-id) require_value_arg "$1" "$#"; TUNNEL_ID="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Strict input validation before interpolating into systemd units or YAML files.
if [[ ! "$ZRAM_SIZE_MB" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --zram-mb must be a positive integer (got: ${ZRAM_SIZE_MB})" >&2
  exit 2
fi

if [[ ! "$AGENT_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "Error: --agent-user must be a valid Linux username (got: ${AGENT_USER})" >&2
  exit 2
fi

validate_abs_path() {
  local label="$1"
  local val="$2"
  if [[ ! "$val" =~ ^/[a-zA-Z0-9._/-]+$ || "$val" == *".."* ]]; then
    echo "Error: ${label} must match ^/[a-zA-Z0-9._/-]+$ without '..' segments (got: ${val})" >&2
    exit 2
  fi
}

validate_abs_path "--pool-root" "$POOL_ROOT"
validate_abs_path "--agent-dir" "$AGENT_DIR"

if [[ -n "$TUNNEL_HOSTNAME" ]]; then
  if [[ ! "$TUNNEL_HOSTNAME" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]]; then
    echo "Error: --tunnel-hostname must be a valid FQDN (got: ${TUNNEL_HOSTNAME})" >&2
    exit 2
  fi
  if [[ "$TUNNEL_ID" != "REPLACE_WITH_TUNNEL_UUID" && ! "$TUNNEL_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
    echo "Error: --tunnel-id must be a valid UUID (got: ${TUNNEL_ID})" >&2
    exit 2
  fi
fi

log() {
  printf '[setup-baremetal-node] %s\n' "$*"
}

write_file() {
  local target="$1"
  local mode="$2"
  if [[ "$APPLY" -eq 0 ]]; then
    log "[dry-run] would write ${target} (mode ${mode}):"
    sed 's/^/    /'
  else
    install -d -m 0755 "$(dirname "$target")"
    cat > "$target"
    chmod "$mode" "$target"
    log "wrote ${target} (mode ${mode})"
  fi
}

run_cmd() {
  if [[ "$APPLY" -eq 0 ]]; then
    log "[dry-run] $*"
  else
    log "exec: $*"
    "$@"
  fi
}

if [[ "$APPLY" -eq 1 && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Error: --apply requires root privileges (use sudo)." >&2
  exit 1
fi

log "Mode: $([[ "$APPLY" -eq 1 ]] && echo APPLY || echo DRY-RUN)"
log "Storage backend: ${STORAGE_BACKEND} at ${POOL_ROOT}"

# -----------------------------------------------------------------------------
# 1. Copy-on-Write Pool Storage Verification (Never Formats Disks Automatically)
# -----------------------------------------------------------------------------
if [[ "$STORAGE_BACKEND" == "reflink" ]]; then
  log "Checking XFS/Btrfs reflink capability for ${POOL_ROOT}..."
  if [[ -d "$POOL_ROOT" ]]; then
    FS_TYPE="$(df -PT "$POOL_ROOT" 2>/dev/null | awk 'NR==2 {print $2}')"
    log "Detected filesystem at ${POOL_ROOT}: ${FS_TYPE:-unknown}"
    if [[ "$FS_TYPE" != "xfs" && "$FS_TYPE" != "btrfs" ]]; then
      log "NOTE: For zero-copy CoW slot cloning, mount an XFS (-m reflink=1,crc=1) or Btrfs volume at ${POOL_ROOT}."
    fi
  else
    log "Reference (manual, destructive step — NEVER run automatically):"
    log "  mkfs.xfs -m reflink=1,crc=1 /dev/<nvme-pool-partition>"
    log "  mount -o noatime,nodiratime /dev/<nvme-pool-partition> ${POOL_ROOT}"
  fi
  run_cmd install -d -m 0755 "${POOL_ROOT}/base" "${POOL_ROOT}/slots"
elif [[ "$STORAGE_BACKEND" == "overlayfs" ]]; then
  log "Configuring SquashFS + OverlayFS directory skeleton under ${POOL_ROOT}..."
  run_cmd install -d -m 0755 \
    "${POOL_ROOT}/lower-squashfs" \
    "${POOL_ROOT}/upper" \
    "${POOL_ROOT}/work" \
    "${POOL_ROOT}/merged"
  log "Reference per-slot OverlayFS mount:"
  log "  mount -t overlay overlay -o lowerdir=${POOL_ROOT}/lower-squashfs,upperdir=${POOL_ROOT}/upper/<slot>,workdir=${POOL_ROOT}/work/<slot> ${POOL_ROOT}/merged/<slot>"
else
  echo "Unsupported --storage value: ${STORAGE_BACKEND} (expected reflink or overlayfs)" >&2
  exit 2
fi

# -----------------------------------------------------------------------------
# 2. Memory Hygiene: zram-only zstd swap (zero disk swap, prevents LRU inversion)
# -----------------------------------------------------------------------------
log "Checking active swap devices..."
if command -v swapon >/dev/null 2>&1; then
  swapon --show || true
fi
log "Ensure any disk /swapfile or disk swap partition is removed from /etc/fstab (swapoff /swapfile)."

write_file /etc/systemd/zram-generator.conf 0644 <<EOF
[zram0]
zram-size = min(ram / 2, ${ZRAM_SIZE_MB})
compression-algorithm = zstd
swap-priority = 100
EOF

write_file /etc/sysctl.d/90-iosmux-x86sim.conf 0644 <<'EOF'
# Prefer keeping active dyld shared caches in RAM; compress gently into zram only under pressure.
vm.swappiness = 10
vm.page-cluster = 0
vm.vfs_cache_pressure = 50
# Allow high mmap counts across 50+ concurrent x86sim slots.
vm.max_map_count = 1048576
EOF

# -----------------------------------------------------------------------------
# 3. Kernel Same-page Merging (KSM) for idle shared iOS runtime deduplication
# -----------------------------------------------------------------------------
write_file /etc/tmpfiles.d/iosmux-ksm.conf 0644 <<'EOF'
# Enable KSM with conservative background scan cadence (pairs with `x86sim ksm idle`).
w /sys/kernel/mm/ksm/run - - - - 1
w /sys/kernel/mm/ksm/pages_to_scan - - - - 1000
w /sys/kernel/mm/ksm/sleep_millisecs - - - - 200
w /sys/kernel/mm/ksm/merge_across_nodes - - - - 1
EOF

# -----------------------------------------------------------------------------
# 4. Zero-Copy Framebuffer (/dev/udmabuf) Permissions
# -----------------------------------------------------------------------------
write_file /etc/modules-load.d/iosmux-udmabuf.conf 0644 <<'EOF'
udmabuf
EOF

write_file /etc/udev/rules.d/99-iosmux-udmabuf.rules 0644 <<'EOF'
KERNEL=="udmabuf", GROUP="render", MODE="0660"
EOF

# -----------------------------------------------------------------------------
# 5. Node Agent Environment Template & Systemd Unit
# -----------------------------------------------------------------------------
AGENT_BIND_HOST="0.0.0.0"
DEFAULT_ENDPOINT_URL="https://bm-node01.internal.example:8788"
if [[ -n "$TUNNEL_HOSTNAME" ]]; then
  AGENT_BIND_HOST="127.0.0.1"
  DEFAULT_ENDPOINT_URL="https://${TUNNEL_HOSTNAME}"
fi

# Match dry-run check identically to --apply: never claim to overwrite an existing secret file.
if [[ ! -f /etc/iosmux/node-agent.env ]]; then
  write_file /etc/iosmux/node-agent.env 0600 <<EOF
# Populate FLEET_AGENT_TOKEN and FLEET_COORDINATOR_URL before enabling the service.
FLEET_NODE_ID=bm-$(hostname -s 2>/dev/null || echo node01)
FLEET_REGION=eu-central
FLEET_AGENT_HOST=${AGENT_BIND_HOST}
FLEET_AGENT_PORT=8788
FLEET_NODE_ENDPOINT_URL=${DEFAULT_ENDPOINT_URL}
FLEET_COORDINATOR_URL=http://127.0.0.1:8787
FLEET_AGENT_TOKEN=REPLACE_WITH_RANDOM_32_BYTE_SECRET
FLEET_MAX_ACTIVE_SLOTS=50
FLEET_MAX_WARM_SLOTS=50
FLEET_MIN_FREE_RAM_PCT=15
FLEET_HOURLY_COST_USD=0.002
FLEET_HEARTBEAT_INTERVAL_MS=15000
FLEET_DARLING_MAX_MEM_MB=256
# Native per-slot <24h rotation ceiling (72000s = 20h, mitigates x86sim#763 without restarting the daemon).
FLEET_MAX_SLOT_UPTIME_SEC=72000
FLEET_DRY_RUN=0

# Verified Linux x86sim performance tuning (docs/LINUX-X86_64-TUNING.md & JETSAM-PROFILING-AND-PATCH.md)
SIMFB_MAX_INFLIGHT=1
DARLING_RPC_SPIN=256
SIMFB_SURFACE_LOCK=0
# Legacy (< x86sim v0.20.0 only; removed in v0.20.0 #896 single ring copy — node-agent auto-injects for < 0.20.0):
# SIMFB_COPY_THREADS=4
X86SIM_IO_BOOT_MAX=400M
X86SIM_IO_TEST_MAX=400M
EOF
else
  log "Preserving existing /etc/iosmux/node-agent.env (not overwriting secrets)."
fi

write_file /etc/systemd/system/iosmux-node-agent.service 0644 <<EOF
[Unit]
Description=iosmux Bare-Metal x86sim Fleet Node Agent
Documentation=https://github.com/minpeter/iosmux
After=network-online.target systemd-tmpfiles-setup.service
Wants=network-online.target

[Service]
Type=simple
User=${AGENT_USER}
Group=render
WorkingDirectory=${AGENT_DIR}
EnvironmentFile=/etc/iosmux/node-agent.env
ExecStart=/usr/bin/env node "${AGENT_DIR}/node-agent/src/agent.ts"
Restart=always
RestartSec=3s
LimitNOFILE=1048576
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# -----------------------------------------------------------------------------
# 6. Optional Cloudflare Tunnel (`cloudflared`) Zero-Inbound-Port NAT Traversal
# -----------------------------------------------------------------------------
if [[ -n "$TUNNEL_HOSTNAME" ]]; then
  CLOUDFLARED_BIN="$(command -v cloudflared 2>/dev/null || echo /usr/bin/cloudflared)"
  log "Configuring Cloudflare Tunnel ingress for https://${TUNNEL_HOSTNAME} -> http://127.0.0.1:8788 (bin=${CLOUDFLARED_BIN})"
  write_file /etc/cloudflared/iosmux-node-agent.yml 0640 <<EOF
tunnel: ${TUNNEL_ID}
credentials-file: /etc/cloudflared/${TUNNEL_ID}.json

ingress:
  - hostname: ${TUNNEL_HOSTNAME}
    service: http://127.0.0.1:8788
    originRequest:
      connectTimeout: 10s
      keepAliveConnections: 64
      keepAliveTimeout: 90s
  - service: http_status:404
EOF

  write_file /etc/systemd/system/cloudflared-iosmux.service 0644 <<EOF
[Unit]
Description=Cloudflare Tunnel for iosmux Bare-Metal Node Agent
After=network-online.target iosmux-node-agent.service
Wants=network-online.target

[Service]
Type=notify
User=${AGENT_USER}
ExecStart=${CLOUDFLARED_BIN} --no-autoupdate --config /etc/cloudflared/iosmux-node-agent.yml tunnel run
Restart=always
RestartSec=5s
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
fi

if [[ "$APPLY" -eq 1 ]]; then
  run_cmd modprobe udmabuf || true
  run_cmd sysctl --system
  run_cmd systemd-tmpfiles --create /etc/tmpfiles.d/iosmux-ksm.conf || true
  run_cmd udevadm control --reload-rules
  run_cmd udevadm trigger --name-match=udmabuf || true
  run_cmd systemctl daemon-reload
  log "Done. Review /etc/iosmux/node-agent.env, then run:"
  log "  sudo systemctl enable --now iosmux-node-agent.service"
  if [[ -n "$TUNNEL_HOSTNAME" ]]; then
    log "  sudo chown ${AGENT_USER}: /etc/cloudflared/iosmux-node-agent.yml /etc/cloudflared/${TUNNEL_ID}.json"
    log "  sudo systemctl enable --now cloudflared-iosmux.service"
  fi
else
  log "Dry-run complete. Re-run with --apply (as root) on a bare-metal Ubuntu host to write configs."
fi

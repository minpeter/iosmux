# MIT License — Copyright (c) 2026 minpeter
#
# Cloudflare Containers Priority-2 Burst Worker Image:
# - Runtime burst slots: `standard-3` (2 vCPU, 8 GiB RAM, 16 GB disk) or custom profiles up to
#   Cloudflare's 2026-12-21 doubled limits (8 vCPU, 24576 MiB RAM, 40000 MB disk; no disk:RAM ratio cap)
#   with Warm Snapshot v2
# - Snapshot / EPYC AOT builder slots: `{ vcpu: 8, memoryMib: 24576, diskMb: 40000 }` (or `standard-4`)
#
# Keeps the base image 100% MIT-clean and small: does NOT bake proprietary Apple IPSWs or
# simulator runtimes into OCI layers. Runtime assets are hydrated at container start via
# private R2 internal outbound intercept (`http://runtime.r2`, `enableInternet: false`),
# restored from a Cloudflare Container Snapshot (`X86SIM_SNAPSHOT_ID`, 20 GB max / 30-day TTL),
# or mounted locally.
#
# NOTE on `x86sim` binary compatibility & v0.20.0 defaults:
#   - Recommended/default staged runtime version: `v0.20.0` (includes `#910` LLVM-23 bundled
#     lavapipe fixing Ubuntu 24.04 SwiftUI path fills on GPU-less microVMs, `#895` default live
#     app JIT skipping the 4.5 GB AOT rewrite on app install, `#900`/`#907` -27% boot CPU, `#909`
#     iOS 27.3 `24C64` support, `darlingserver#17` OOM fix, plus v0.19.1 `#844`/`#851` cross-PID-ns
#     O_EXCL temp files and `#850` fuller AOT image; note codegen ABI `0x58` requires rebuilding
#     Stage-2 Warm Snapshot v2 once when upgrading from v0.19.1).
#   - Ubuntu 24.04 ships glibc 2.39. Any staged `x86sim` launcher binary (via an operator
#     overlay Dockerfile or `x86sim_app_tar_zst` manifest section) MUST target glibc <= 2.39.
#
# Build context: `infra/cf-do-fleet/` (matches `build_context: ".."` in `worker/wrangler.jsonc`)
#   docker build -f worker/containers/burst-sim/Dockerfile -t iosmux-burst-sim:local .

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ARG TARGETARCH
ARG X86SIM_DEFAULT_VERSION=v0.20.0
ARG NODE_VERSION=22.18.0
ARG NODE_SHA256_X64=c1bfeecf1d7404fa74728f9db72e697decbd8119ccc6f5a294d795756dfcfca7
ARG NODE_SHA256_ARM64=04fca1b9afecf375f26b41d65d52aa1703a621abea5a8948c7d1e351e85edade

LABEL org.iosmux.x86sim.default-version="${X86SIM_DEFAULT_VERSION}"

# Notes on runtime env defaults:
# - `X86SIM_IO_BOOT_MAX=400M` / `X86SIM_IO_TEST_MAX=400M`: matches upstream v0.19.0+ default (#825),
#   retained here for < v0.19.0 compatibility.
# - `X86SIM_A64_JITCACHE_AUTOSAVE` / `X86SIM_A64_AOT_LIVE`: intentionally unset here; single-slot
#   burst containers train natively, and multi-slot hosts auto-guard `< 0.19.1` while allowing
#   live autosave on `>= 0.19.1` (#844 + dynarmic#19 / #851).
# - `SIMFB_COPY_THREADS` was removed in x86sim v0.20.0 (#896, single ring copy) and is omitted
#   here (`node-agent` injects it only as a legacy fallback when detected `x86sim < 0.20.0`).
ENV DEBIAN_FRONTEND=noninteractive \
    X86SIM_RECOMMENDED_VERSION=${X86SIM_DEFAULT_VERSION} \
    FLEET_AGENT_HOST=0.0.0.0 \
    FLEET_AGENT_PORT=8788 \
    FLEET_MAX_ACTIVE_SLOTS=1 \
    FLEET_MAX_WARM_SLOTS=1 \
    FLEET_MIN_FREE_RAM_PCT=0 \
    X86SIM_JETSAM=0 \
    X86SIM_MIN_FREE_MEM=1G \
    X86SIM_MAX_LOAD=24 \
    A64_PREFIX_HEAL=0 \
    SIMFB_MAX_INFLIGHT=1 \
    DARLING_RPC_SPIN=256 \
    SIMFB_SURFACE_LOCK=0 \
    X86SIM_IO_BOOT_MAX=400M \
    X86SIM_IO_TEST_MAX=400M

# Empirically verified Ubuntu 24.04 runtime packages for x86sim + Darling + SquashFS/OverlayFS + Vulkan.
# Note: x86sim >= v0.19.0 (#775) auto-selects bundled lavapipe in `mtlvk` when no hardware GPU is
# present; `libvulkan1` + `mesa-vulkan-drivers` remain installed for the Vulkan loader and `< v0.19.0`
# system `llvmpipe` ICD fallback.
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash \
    ca-certificates \
    coreutils \
    curl \
    findutils \
    fuse3 \
    iproute2 \
    libcrypto++8t64 \
    libdrm2 \
    libfuse2t64 \
    libgcc-s1 \
    libssl3t64 \
    libstdc++6 \
    libudev1 \
    libvulkan1 \
    libzstd1 \
    mesa-vulkan-drivers \
    mount \
    procps \
    psmisc \
    python3 \
    tar \
    util-linux \
    zstd \
    && rm -rf /var/lib/apt/lists/*

# Install Node 22 LTS with pinned SHA-256 checksum verification (zero npm runtime deps).
# Install `xz-utils` ephemerally for `.tar.xz` extraction and purge in the same layer.
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends xz-utils; \
    case "${TARGETARCH:-amd64}" in \
      amd64) NODE_ARCH="x64"; EXPECTED_SHA="${NODE_SHA256_X64}" ;; \
      arm64) NODE_ARCH="arm64"; EXPECTED_SHA="${NODE_SHA256_ARM64}" ;; \
      *) echo "Unsupported TARGETARCH=${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    TARBALL="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz"; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/${TARBALL}" -o "/tmp/${TARBALL}"; \
    echo "${EXPECTED_SHA}  /tmp/${TARBALL}" | sha256sum -c -; \
    tar -xJf "/tmp/${TARBALL}" -C /usr/local --strip-components=1; \
    rm -f "/tmp/${TARBALL}"; \
    apt-get purge -y --auto-remove xz-utils; \
    rm -rf /var/lib/apt/lists/*; \
    node -v

# Create dedicated non-root runtime user `iosmux` (uid 10001).
# Note: `entrypoint.sh` starts as root inside the CF Containers microVM ONLY to perform
# kernel/mount/cgroup v2 delegation (`/dev/fuse`, `/dev/shm`, `vm.max_map_count`,
# cgroup v2 subtree_control, SquashFS+OverlayFS mount), and then immediately drops privileges
# to `iosmux` (10001:10001) via `setpriv` before `exec`ing `node-agent` and `x86sim`.
RUN useradd --create-home --shell /bin/bash --uid 10001 iosmux \
    && mkdir -p \
      /opt/iosmux-fleet/node-agent/src \
      /opt/x86sim \
      /var/lib/x86sim-assets \
      /home/iosmux/.local/share/x86sim/app \
      /home/iosmux/.local/share/x86sim/runtimes \
      /home/iosmux/.local/share/x86sim/var \
      /home/iosmux/.cache/x86sim \
      /home/iosmux/.config/x86sim \
    && chown -R iosmux:iosmux /opt/iosmux-fleet /home/iosmux/.local /home/iosmux/.cache /home/iosmux/.config

WORKDIR /opt/iosmux-fleet
COPY --chown=iosmux:iosmux node-agent/src/ ./node-agent/src/
COPY worker/containers/burst-sim/entrypoint.sh ./entrypoint.sh
COPY worker/containers/burst-sim/mount-runtime.sh ./mount-runtime.sh
COPY worker/containers/burst-sim/hydrate-r2.py ./hydrate-r2.py
COPY worker/containers/burst-sim/prepare-snapshot.sh ./prepare-snapshot.sh
RUN chmod 0755 ./entrypoint.sh ./mount-runtime.sh ./hydrate-r2.py ./prepare-snapshot.sh

ENV HOME=/home/iosmux \
    XDG_DATA_HOME=/home/iosmux/.local/share \
    XDG_CACHE_HOME=/home/iosmux/.cache \
    X86SIM_ROOT=/home/iosmux/.local/share/x86sim \
    X86SIM_SCRATCH=/home/iosmux/.cache/x86sim \
    X86SIM_ASSETS_DIR=/var/lib/x86sim-assets

EXPOSE 8788

ENTRYPOINT ["/opt/iosmux-fleet/entrypoint.sh"]

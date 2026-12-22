# MIT License — Copyright (c) 2026 minpeter
#
# Cloudflare Containers Priority-2 Burst Worker Image (`standard-3`: 4 vCPU, 12 GiB RAM).
# Keeps the image 100% MIT-clean and small: does NOT bake proprietary Apple IPSWs or
# simulator runtimes into the OCI layers. Supply `X86SIM_RUNTIME_BUCKET_URL` (with required
# `X86SIM_RUNTIME_SHA256`) or a mounted runtime volume at container start.
#
# Build context: `infra/cf-do-fleet/` (matches `image_build_context: ".."` in `worker/wrangler.jsonc`)
#   docker build -f worker/containers/burst-sim/Dockerfile -t iosmux-burst-sim:local .

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ARG TARGETARCH
ARG NODE_VERSION=22.18.0
ARG NODE_SHA256_X64=c1bfeecf1d7404fa74728f9db72e697decbd8119ccc6f5a294d795756dfcfca7
ARG NODE_SHA256_ARM64=04fca1b9afecf375f26b41d65d52aa1703a621abea5a8948c7d1e351e85edade

ENV DEBIAN_FRONTEND=noninteractive \
    FLEET_AGENT_HOST=0.0.0.0 \
    FLEET_AGENT_PORT=8788 \
    FLEET_MAX_ACTIVE_SLOTS=1 \
    FLEET_MAX_WARM_SLOTS=1 \
    FLEET_MIN_FREE_RAM_PCT=0 \
    X86SIM_JETSAM=0 \
    SIMFB_MAX_INFLIGHT=1 \
    DARLING_RPC_SPIN=256 \
    SIMFB_SURFACE_LOCK=0 \
    SIMFB_COPY_THREADS=4 \
    X86SIM_IO_BOOT_MAX=400M \
    X86SIM_IO_TEST_MAX=400M

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    xz-utils \
    libfuse2t64 \
    libvulkan1 \
    mesa-vulkan-drivers \
    && rm -rf /var/lib/apt/lists/*

# Install Node 22 LTS with pinned SHA-256 checksum verification (zero npm runtime deps).
RUN set -eux; \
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
    node -v

# Run strictly as a non-root service account.
RUN useradd --create-home --shell /bin/bash --uid 10001 iosmux \
    && mkdir -p /opt/iosmux-fleet/node-agent/src /home/iosmux/.local/share/x86sim /home/iosmux/.cache/x86sim \
    && chown -R iosmux:iosmux /opt/iosmux-fleet /home/iosmux/.local /home/iosmux/.cache

WORKDIR /opt/iosmux-fleet
COPY --chown=iosmux:iosmux node-agent/src/agent.ts ./node-agent/src/agent.ts
COPY --chown=iosmux:iosmux worker/containers/burst-sim/entrypoint.sh ./entrypoint.sh
RUN chmod 0755 ./entrypoint.sh

ENV HOME=/home/iosmux \
    XDG_DATA_HOME=/home/iosmux/.local/share \
    XDG_CACHE_HOME=/home/iosmux/.cache \
    X86SIM_ROOT=/home/iosmux/.local/share/x86sim \
    X86SIM_SCRATCH=/home/iosmux/.cache/x86sim

USER iosmux

EXPOSE 8788

ENTRYPOINT ["/opt/iosmux-fleet/entrypoint.sh"]

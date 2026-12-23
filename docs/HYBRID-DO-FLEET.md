# Hybrid Cloudflare Durable Objects Fleet + Bare-Metal Linux `x86sim` + Containers Burst

Production-hardened, MIT-licensed architecture and `$0` local-first implementation ([infra/cf-do-fleet/](../infra/cf-do-fleet)) for orchestrating up to **300 parallel iOS Simulator slots** across low-cost bare-metal Linux x86_64 `x86sim` nodes with seamless overflow onto **Cloudflare Containers (`standard-3`)** that scale to **$0 when sleeping**.

> **MIT License Boundary:** Every component in `infra/cf-do-fleet/` is MIT-licensed and interacts with `x86sim` and `iosmux` strictly out-of-process (via `child_process.execFile` and HTTP/WebSocket IPC). No GPL-3.0 code is statically or dynamically linked, and no proprietary Apple IPSWs/runtimes are baked into container images.

---

## 1. Architecture Overview

```mermaid
flowchart TD
    Clients["AI Agents / CI Runners / iosmux Clients"]
    Edge["Cloudflare Worker Edge<br/>Fail-Closed Auth + ALLOWED_FLEET_IDS Guard"]
    DO["FleetCoordinatorDO<br/>SQLite DO (O(1) row writes + Interleaving/Failover Guard)"]
    Alarms["DO Alarms<br/>TTL & Cold-Boot Reaper (freeze / stop / sleep)"]

    subgraph Tier1["Tier 1 — Priority 1: Bare-Metal Linux x86sim Pool (~$0.001–$0.004/sim-hr)"]
        Tunnel["Cloudflare Tunnel (cloudflared)<br/>HTTPS + WebSocket, zero inbound ports"]
        BM1["Bare-Metal Node 1..4<br/>node-agent (Node 22+, 0 npm deps, 127.0.0.1:8788)"]
        X86["x86sim v0.19.1 raw launcher (-453ms bypass, #812 fallback)<br/>cgroup freeze (0% CPU, ~140-265ms thaw), version-aware #843 guard<br/>per-slot darlingserver & symlink-safe jetsam GC"]
        Tunnel --> BM1 --> X86
    end

    subgraph Tier2["Tier 2 — Priority 2: Cloudflare Containers Burst ($0.220/sim-hr active, $0 sleep)"]
        CF1["BurstSimulatorContainer DO<br/>SQLite-persisted standard-3 overflow (up to 100 slots)<br/>start() + /health readiness poll + /boot / destroy() -> $0"]
    end

    Clients -->|"POST /leases/acquire (Idempotency-Key)<br/>/renew, /release, GET /fleet/status<br/>Slot-Scoped HTTP + WS ALL /proxy/:leaseId/*"| Edge
    Edge --> DO
    Alarms -->|"alarm() expiry reap"| DO
    DO -->|"1. Bare-metal first + warm bundleId affinity<br/>2. minFreeRamPct >= 15% + circuit breaker<br/>3. Rollback & auto-failover on dispatch error"| Tunnel
    DO -.->|"4. Overflow or failover when bare-metal full,<br/>RAM-gated, or circuit-broken"| CF1
    BM1 -->|"POST /nodes/heartbeat (FLEET_AGENT_TOKEN)<br/>/proc/meminfo + per-slot darlingserver Pss+SwapPss"| DO
```

### Transactional Lease, Interleaving Guard & Failover Flow

```mermaid
sequenceDiagram
    participant Client as Agent / CI Job
    participant DO as FleetCoordinatorDO (SQLite O(1))
    participant BM as Bare-Metal node-agent (via cloudflared)
    participant Burst as BurstSimulatorContainer DO

    BM->>DO: POST /nodes/heartbeat (FLEET_AGENT_TOKEN, freeRamPct, slots, darling mem)
    Client->>DO: POST /leases/acquire (Idempotency-Key, FLEET_API_TOKEN) { owner, bundleId, ttlMs }
    DO->>DO: Reap & park expired leases -> allocate `provisioning` lease -> O(1) SQLite write + syncAlarm() BEFORE fetch
    DO->>BM: POST /slots/:id/thaw (15s timeout) or /boot (180s timeout)
    alt Bare-metal succeeds (200)
        DO->>DO: Re-verify lease post-await -> activateProvisionedLease() -> syncAlarm()
        DO-->>Client: 201 { lease, wakeAction, proxyUrl: "/proxy/:leaseId" }
    else Bare-metal fails (timeout / 5xx / network)
        DO->>DO: Atomic rollbackFailedAcquire() + advance node circuit breaker
        DO->>Burst: Failover -> POST /slots/:id/wake (start() -> /health readiness poll -> /boot)
        DO-->>Client: 201 { lease, tier: "cf-container", failoverHistory }
    end

    Client->>DO: Slot-scoped HTTP (/slot/:slotId/*) or WS (/ws/slot/:slotId) via /proxy/:leaseId/*
    DO->>BM: Streamed body / WS Upgrade (incoming Authorization stripped; FLEET_AGENT_TOKEN injected)

    Note over DO: Lease released OR DO alarm() fires on TTL expiry
    DO->>BM: POST /slots/:id/freeze (closes slot WS + stops all excess LRU-evicted slots)
    DO->>Burst: POST /slots/:id/sleep -> container.destroy() ($0.00/hr)
```

---

## 2. Production Hardening Features

| Component | Hardening Implemented |
| :--- | :--- |
| **Fail-Closed Auth & Fleet Allowlist** ([index.ts](../infra/cf-do-fleet/worker/src/index.ts), [burst-container.ts](../infra/cf-do-fleet/worker/src/burst-container.ts)) | Fails closed (`503 AUTH_NOT_CONFIGURED`) when secrets are unset unless `ALLOW_INSECURE_NO_AUTH="true"`. Strict token separation (`FLEET_AGENT_TOKEN` vs `FLEET_API_TOKEN`, zero fallback). Outer Worker authenticates and validates `ALLOWED_FLEET_IDS` **before** calling `idFromName()` or hydrating SQLite. |
| **DO Concurrency & Interleaving Safety** ([scheduler.ts](../infra/cf-do-fleet/worker/src/scheduler.ts), [index.ts](../infra/cf-do-fleet/worker/src/index.ts)) | Syncs DO alarm **before** external `fetch()`, scopes & coalesces concurrent `Idempotency-Key` requests by `owner` + `bundleId` (`<=128` chars, `409 IDEMPOTENCY_KEY_CONFLICT` on mismatch), uses two-phase `provisioning` leases with `provisioningDeadlineMs` + cold-hydration orphan recovery (excluding live `activeProvisioningLeaseIds` across SQLite rollbacks, stopping unbooted `cold_boot` leases to `"sleeping"`), fences parks with synchronous pre-`syncAlarm` `parkingSlotKeys` + monotonic per-slot `fenceToken`/`leaseId` so racing parks never kill a newer tenant, and flushes ALL reaped transitions across `acquire`/`renew`/`status`/`alarm`/`proxy`. |
| **O(1) SQLite Persistence & Failover** ([scheduler.ts](../infra/cf-do-fleet/worker/src/scheduler.ts), [index.ts](../infra/cf-do-fleet/worker/src/index.ts)) | Row-level dirty-set delta tracking (`peekMutations()` / `commitMutations()`) executes `<= 4` SQLite writes on acquire and `<= 2` on renew/release at 300 slots, and invalidates hydration if SQLite rolls back so memory never diverges. Failed dispatches (`401`/`403`/`408`/`429`/`5xx`/timeouts as node-level; only `404`/`409`/`410` as slot-level) roll back atomically (with fenced compensation `sleep` on ambiguous `cf-container` wake timeouts), open a circuit breaker (cleared ONLY on dispatch success), and fail over to bare-metal peers or `BURST_CONTAINER`. Cold boots wire `COLD_BOOT_TIMEOUT_MS` >= `COLD_BOOT_DISPATCH_TIMEOUT_MS` (`180s`). |
| **Slot-Scoped Proxy Isolation & Streaming** ([index.ts](../infra/cf-do-fleet/worker/src/index.ts), [burst-container.ts](../infra/cf-do-fleet/worker/src/burst-container.ts)) | `canonicalizeAndAuthorizeProxyPath()` rejects traversal (`..`, `%2e`, `%2f`, `%5c`, double-encoded `%252e`, `\\`), restricts `/proxy/:leaseId/*` strictly to `/slot/<leasedSlotId>/*` and `/ws/slot/<leasedSlotId>`, blocks `/slots/*` & `/_container/*` control escalation (`403`), enforces `redirect: "manual"` on ALL outbound `fetch()` calls (preventing 3xx SSRF & same-origin redirect privilege escalation), binds upstream HTTP & WebSocket requests to active `x-fleet-lease-id` + `x-fleet-fence-token` (preventing delayed cross-tenant hijacks), restricts `Upgrade: websocket` strictly to `GET /ws/slot/*`, strips incoming `authorization`/`cookie`/`content-length`, and streams `request.body` without buffering into `ArrayBuffer`. |
| **Hardened SSRF Guard** ([index.ts](../infra/cf-do-fleet/worker/src/index.ts)) | Parses IPv4 & IPv6 numerically (including `::ffff:0:0/96`, `::ffff:0:0:0/96`, `64:ff9b::/96` NAT64, `::/96` IPv4-compatible, `2002::/16` 6to4, `2001::/32` Teredo, `fec0::/10`, `64:ff9b:1::/48`, `198.18.0.0/15`, `192.0.0.0/24`), strips trailing FQDN dots (`metadata.google.internal.`), disables HTTP redirects (`redirect: "manual"`), blocks link-local/metadata/unspecified always, blocks loopback/RFC1918/ULA/CGNAT/`.internal` when `REQUIRE_HTTPS_ENDPOINTS=true`, and enforces optional `ALLOWED_ENDPOINT_HOST_SUFFIXES`. |
| **SQLite-Persisted CF Containers Burst** ([burst-container.ts](../infra/cf-do-fleet/worker/src/burst-container.ts), [r2-gateway.ts](../infra/cf-do-fleet/worker/src/r2-gateway.ts), [worker-entry.ts](../infra/cf-do-fleet/worker/src/worker-entry.ts), [Dockerfile](../infra/cf-do-fleet/worker/containers/burst-sim/Dockerfile), [entrypoint.sh](../infra/cf-do-fleet/worker/containers/burst-sim/entrypoint.sh)) | Persists container slot, lease, `fenceToken` (permanently tombstoned to `fenceToken + 1` on `sleep`/`alarm`), `leaseExpiresAtMs`, and `lastSnapshot` in SQLite across DO evictions (`SELECT name FROM pragma_table_info(...)`). Supports `scheduling_policy: "durable_object"` with mutually exclusive `container.images.base` vs `containerSnapshot: { id }`, strict post-`start()` call ordering (`interceptOutboundHttp("runtime.r2", ctx.exports.R2Gateway)` + `setInactivityTimeout` synced on lease renewal), `enableInternet: false` zero-egress R2 SquashFS+OverlayFS hydration (`hydrate-r2.py`, 1.0x disk peak, SHA-256 fail-closed), root microVM bootstrap (`/dev/fuse`, `/dev/shm` 1 GiB, `vm.max_map_count`, cgroup v2 `+cpu +memory +pids` delegation) followed by `setpriv` privilege drop to `iosmux` (`10001`), `/_container/bootstrap` & `/_container/snapshot` incremental Warm Snapshot v2 orchestration, and unified wake timeout budgets (`195s` local/volume, `240s` warm snapshot, `360s` cold R2 hydration). |
| **Hardened Bare-Metal `node-agent`** ([agent.ts](../infra/cf-do-fleet/node-agent/src/agent.ts), [setup-baremetal-node.sh](../infra/cf-do-fleet/node-agent/deploy/setup-baremetal-node.sh)) | Discovers existing `x86sim` slots on startup (`device list --json`), honors `X86SIM_ROOT` before `XDG_DATA_HOME` (keeping `< v0.19.0` fallback alongside `#812`), applies a version-aware `#843` shared JIT/AOT autosave guard (`< 0.19.1` guarded on multi-slot; `>= 0.19.1` live autosave allowed via `#844` + `dynarmic#19`/`#851`), rotates idle bloated/`>=20h` slots on a decoupled non-overlapping background timer (1 slot/sweep + immediate `"rotating"` heartbeat so heartbeats never stall), returns fast `409 SLOT_ROTATING` on `thaw`/`boot` during rotation and aborts wake-only actions if client disconnected while queued (never skipping queued parks), cleans up failed `boot`/`thaw`/`freeze`/`stop`/`rotate` (never leaves phantom slots or wedged `"rotating"` state), enforces monotonic `fenceToken`/`leaseId` tombstones (blocking delayed out-of-order wakes after cancellation) and binds proxied HTTP/WS requests to active `x-fleet-lease-id`/`x-fleet-fence-token`, uses `lstat` symlink-safe jetsam mark pruning under `withSlotLock` (still needed on `v0.19.1`), and enforces strict RFC 6455 WS framing (`GET`-only, masked-only, 256 KiB cap, fragment reassembly, graceful close-frame flush with 250ms destroy fallback). |

---

## 3. API Contract

### A. `FleetCoordinatorDO` ([worker/src/index.ts](../infra/cf-do-fleet/worker/src/index.ts))

| Method & Path | Auth Scope | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Worker edge health check (no DO instantiation) |
| `POST /nodes/heartbeat` | `FLEET_AGENT_TOKEN` | Registers/updates node telemetry, validates SSRF/suffix rules, reconciles unleased `"active"` slot drift |
| `POST /nodes/:nodeId/slots/:slotId/boot-complete` | `FLEET_AGENT_TOKEN` | Releases per-node cold-boot semaphore |
| `POST /leases/acquire` | `FLEET_API_TOKEN` | Atomic placement + in-flight `Idempotency-Key` coalescing + rollback & cross-tier failover (`201` / `200` replay / `409` / `429` / `502` / `503`) |
| `POST /leases/:id/renew` | `FLEET_API_TOKEN` | Extends lease TTL with O(1) SQLite update, flushes expired-lease parks, and dispatches `POST /slots/:id/keepalive` to `BurstSimulatorContainer` (`200` / `404` / `409` / `410` / `502`) |
| `POST /leases/:id/release` | `FLEET_API_TOKEN` | Releases lease, parks slot (`freeze`/`stop`/`sleep` + stops all LRU-evicted warm slots) |
| `GET /fleet/status` | `FLEET_API_TOKEN` | Live slot utilization (incl. `rotatingSlots` & `rotationRecommendedSlots`), circuit states, and cost telemetry |
| `ALL /proxy/:leaseId/*` | `FLEET_API_TOKEN` | Slot-scoped streaming HTTP & WebSocket Upgrade proxy (strictly `/slot/<slotId>/*` and `/ws/slot/<slotId>`) |

### B. Bare-Metal Linux `node-agent` ([node-agent/src/agent.ts](../infra/cf-do-fleet/node-agent/src/agent.ts))

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Control-plane telemetry: `/proc/meminfo`, per-slot `darlingserver` `Pss+SwapPss` attribution, raw `x86sim` resolution, slot list |
| `GET /slots` | Lists managed slots and rotation counts |
| `GET /x86sim/limits` | Read-only live `x86sim limits --json` probe via raw launcher env |
| `GET /slot/:id/status` | Data-plane slot-scoped status endpoint (safe for `/proxy/:leaseId/slot/:id/status`) |
| `GET /slot/:id/(ax\|screenshot\|logs)` | Lease-bound data-plane AX snapshot, PNG screenshot, and bounded app logs |
| `POST /slot/:id/(open\|terminate\|install\|tap\|type\|key\|scroll\|appearance\|open-url\|wait-still\|recover)` | Lease-bound (`x-fleet-lease-id` + `x-fleet-fence-token`), `withSlotLock`-serialized `x86sim` actions (streaming `<=100 MiB` `.ipa`/`.app.zip` install, stdin secret typing with redaction) |
| `POST /slots/:id/thaw` | `x86sim resume <id>` (or cold boot when `wakeAction` is `"cold_boot"` / `"container_wake"`) |
| `POST /slots/:id/boot` | `x86sim start <id> --wait 45` + `x86sim --phone <id> wait home 120` |
| `POST /slots/:id/freeze` | Teardown slot WebSockets + `x86sim pause <id>` (`0%` CPU) |
| `POST /slots/:id/stop` | Teardown slot WebSockets + `x86sim stop <id>` (sleeping / LRU eviction) |
| `POST /slots/:id/rotate` | Teardown slot WS → `stop <id>` → symlink-safe jetsam mark GC → optional re-boot & `pause` (safe `try/catch` recovery to `sleeping`) |
| `POST /slots/:id/prune-marks` | Track 2 zero-mod symlink-safe stale `x86sim-{jetsam,suspended}` PID mark cleanup (requires `sleeping` slot under `withSlotLock`) |
| `WS /ws/slot/:id` | Strict RFC 6455 WebSocket channel per slot (masked-only, bounded 256 KiB cap, fragment reassembly, auto-closed on park) |

### C. `iosmux` Native Client Driver (`driver = "fleet"`, [crates/iosmux-driver-fleet/](../crates/iosmux-driver-fleet))

Configure any remote `FleetCoordinatorDO` pool directly inside `iosmux.toml`:

```toml
[[devices]]
id = "fleet-1"
driver = "fleet"
kind = "x86sim"
fleet_url = "https://fleet.example.workers.dev"   # non-loopback http:// fails closed
fleet_id = "global-fleet"                         # sent via x-fleet-id header
fleet_token_env = "FLEET_API_TOKEN"               # bearer token (never stored in lease state files)
fleet_owner = "ci-runner"
fleet_ttl_secs = 300                              # 30..=3600s, auto-renewed & flock-persisted
fleet_prefer_tier = "bare-metal"                  # optional: "bare-metal" | "cf-container"
```

Every standard `iosmux` CLI and MCP command (`doctor`, `prepare`, `install`, `open`, `ax`, `shot`, `tap`, `type`, `key`, `scroll`, `appearance`, `open-url`, `wait-still`, `logs`, `recover`, `park`, `stop`) automatically acquires/reuses a lease (`flock`-synchronized across CLI invocations, `0o700`/`0o600` state files) and proxies slot-scoped actions through `/proxy/:leaseId/slot/:slotId/*`.

---

## 4. `$0` Local-Only Verification Quickstart

```bash
# 1. Run full test suite (zero npm installs, uses Node 22+/26+ built-in TS + node:sqlite)
cd infra/cf-do-fleet && npm test

# 2. Preview bare-metal + Cloudflare Tunnel setup (non-destructive dry-run)
bash infra/cf-do-fleet/node-agent/deploy/setup-baremetal-node.sh \
  --dry-run --tunnel-hostname bm-node01.fleet.example.com

# 3. Validate local wrangler bundle/dev without deploying ($0)
wrangler deploy --dry-run --config infra/cf-do-fleet/worker/wrangler.jsonc
```

---

## 5. Live-Verified Cloudflare Containers `x86sim` Architecture (SquashFS + R2 + Incremental Snapshots)

Verified end-to-end on real Cloudflare Containers microVMs (`Cloud Hypervisor`, `Linux 6.18.66-cloudflare-microvm`, **AMD EPYC 9684X**, btrfs `compress=zstd:1`, `/dev/loop0..7`, `unshare -r -m -p -f --mount-proc`, `llvmpipe` Vulkan 1.4) booting **iOS 27.2 (`iPhone 17 Pro`)** to SpringBoard Home Screen + full Accessibility tree.

### Key Architectural Discoveries Incorporated into `infra/cf-do-fleet/`

1. **SquashFS + OverlayFS fits 18 GB iOS runtimes on 16 GB `standard-3` disks**:
   - Unpacking an 18 GB iOS runtime directly overflows `standard-3` (`2 vCPU / 8 GiB RAM / 16 GB disk`).
   - Compressing the runtime to zstd SquashFS (`7.86 GiB`) and mounting it read-only via loop + OverlayFS copy-up (`mount-runtime.sh`, with `chmod 0777` on `LaunchAngels`) uses **9.7 / 15 GB** disk and **3.47 / 8.48 GiB** RAM at Home Screen.
2. **1.0× disk-peak streaming hydration over private R2 (`enableInternet: false`)**:
   - `R2Gateway` (`worker/src/worker-entry.ts` -> `worker/src/r2-gateway.ts`) exposes a read-only `WorkerEntrypoint` bound to `container.interceptOutboundHttp("runtime.r2", this.ctx.exports.R2Gateway)`.
   - `hydrate-r2.py` downloads 64 MiB chunks in parallel and writes directly to byte offsets via `os.pwrite` (no 2× temporary file peak), verifies per-chunk + full-file + manifest SHA-256 digests fail-closed, and streams `.tar.zst` chunks directly into `tar --zstd -xf -`.
   - **Critical runtime ordering**: `container.start(...)` MUST be called *before* `interceptOutboundHttp(...)` and `setInactivityTimeout(...)`, and `containerSnapshot` vs `image` are mutually exclusive.
3. **Root bootstrap -> non-root `iosmux` (`10001`) privilege drop**:
   - Inside CF Containers microVMs, `/dev/fuse` defaults to `0600 root:root`, `/dev/shm` is `64 MiB`, `vm.max_map_count` is `65530`, and cgroup v2 root PID 1 blocks `+memory` subtree delegation.
   - `entrypoint.sh` starts as root to apply those fixes, enable `+cpu +memory +pids` on both `/sys/fs/cgroup/cgroup.subtree_control` and `/sys/fs/cgroup/x86sim-fleet/cgroup.subtree_control`, mount SquashFS+OverlayFS, export full `x86sim` AppRun env vars, and then immediately drops privileges via `setpriv --reuid=10001 --regid=10001 --init-groups` before `exec`ing `node-agent`.
   - Note: Ubuntu 24.04 ships `glibc 2.39`; any staged `x86sim` launcher binary must be built against `glibc <= 2.39`.
4. **EPYC 9684X AVX-512 AOT & 2-Stage Incremental Snapshots (`parent_snapshot_id`)**:
   - Cloudflare Containers run on AMD EPYC 9684X (AVX-512), producing a distinct JIT/AOT CPU feature hash (`708c4b840006004d`) that misses caches built on non-AVX-512 hosts.
   - **Recommended runtime (`x86sim v0.19.1`):** `v0.19.0+` (`#775`) automatically selects its bundled lavapipe Vulkan ICD when no host GPU is present (`libvulkan1` + `mesa-vulkan-drivers` remain in `Dockerfile` for loader compatibility and `< v0.19.0` fallback), and `v0.19.1` (`#850`) packs ~1,718 libraries (~2.9 GB) into the first AOT image — keep `prepare-snapshot.sh --budget` tuned for 16 GB `standard-3` disks and rebuild snapshots after bumping from `v0.18.0` to `v0.19.1`.
   - **Stage 1 (Base Snapshot)**: `standard-4` (`4 vCPU / 12 GiB / 20 GB`) hydrates R2 in **~86.7s** (`>100 MiB/s`), unmounts SquashFS+OverlayFS cleanly (`prepare-snapshot.sh`), and snapshots (`~8.96 GiB` in **53.3s**, restores in **1.0–1.6s**).
   - **Stage 2 (Warm Snapshot v2)**: `standard-4` restores Base Snapshot, boots `cf-warm` (`preset lean`, `wallpaper off`, `widgets off`, `fidelity fast`) once to Home Screen (**~184–206s** cold live-JIT), prunes foreign AOT files, stops cleanly, and captures an incremental snapshot (**665 MB delta** in **12.2s**).
   - **Production Burst Slots (`standard-3`)**: Restore Warm Snapshot v2 (`X86SIM_SNAPSHOT_ID`) + auto-mount SquashFS in `<0.2s` + boot `cf-warm` (`X86SIM_SINGLE_DEVICE_NAME=cf-warm`) to Home Screen in **~111–115s**, dropping to **$0.00/hr** immediately on `container.destroy()`.

### Operator Snapshot Build Workflow

```bash
# 1. Stage zstd SquashFS + SHA-256 chunk manifest to your private R2 bucket
#    (temporarily set ALLOW_BURST_ADMIN="true" in worker/wrangler.jsonc during build)
FLEET_AGENT_TOKEN="$FLEET_AGENT_TOKEN" python3 infra/cf-do-fleet/scripts/prepare-r2-runtime.py \
  --runtime-id ios-27.2-24B8117-arm64 \
  --runtime-dir /path/to/extracted-simruntime \
  --worker-url https://<your-worker>.workers.dev

# 2. Build Stage 1 (Base Snapshot) + Stage 2 (EPYC 9684X Warm Snapshot v2) on standard-4
#    Always destroys builder containers in finally: ($0 idle)
FLEET_AGENT_TOKEN="$FLEET_AGENT_TOKEN" python3 infra/cf-do-fleet/scripts/build-cf-snapshot.py \
  --worker-url https://<your-worker>.workers.dev

# 3. Paste the emitted X86SIM_SNAPSHOT_ID into worker/wrangler.jsonc, reset ALLOW_BURST_ADMIN="false", and deploy.
```

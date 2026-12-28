// MIT License — Copyright (c) 2026 minpeter
//
// Integration & unit tests for the zero-dependency Bare-Metal Linux `x86sim` Node Agent:
// - Real local HTTP server test of GET /health & slot-scoped GET /slot/:id/status
// - Real `x86sim v0.18.0` CLI alignment (`resume`, `pause`, `stop`, `start --wait 45` + `wait home 120`)
//   including `container_wake` -> cold boot & `X86SIM_ROOT`/`X86SIM_SCRATCH`/`PATH` env injection
// - Semver-ordered raw launcher resolution (`0.18.0` > `0.12.9` > `0.9.0`)
// - Per-slot `darlingserver` PSS+SwapPss attribution, startup discovery (`device list --json`),
//   background idle-slot rotation, `rotate` failure recovery & `withSlotLock` serialization
// - Symlink-safe (`lstat`) stale `x86sim-jetsam` mark pruner
// - Clean rejection (`426 Upgrade Required`) of stray WebSocket upgrades (no hanging socket)
// - Screen geometry & fidelity scale alignment (`pointWidth`, `pointHeight`, `scale` + `X-Screen-*` headers)
// - Heartbeat loop with timeout & clean shutdown + optional live read-only `x86sim limits --json`

import assert from "node:assert/strict";
import {
  chmod,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  stat,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";

import {
  buildX86SimSpawnEnv,
  compareVersionNames,
  createNodeAgentServer,
  detectX86SimVersion,
  FIDELITY_DEFAULT_SCALE,
  hasPidnsJitCacheTmpFix,
  hasRemovedSimfbCopyThreads,
  inspectDarlingProcesses,
  LEGACY_X86SIM_ENV_PRE_0_20,
  parseEnvFloat,
  parseEnvInt,
  parseX86SimVersion,
  resolveFidelityScale,
  shouldDisableSharedJitCacheAutosave,
  shouldInjectLegacySimfbCopyThreads,
  parseProcMeminfo,
  pruneStaleJetsamMarks,
  resolveRawX86SimBinary,
  streamRequestToFile,
  TUNED_X86SIM_ENV,
} from "../node-agent/src/agent.ts";

import {
  DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES,
  InflightUploadBudget,
} from "../node-agent/src/routes.ts";

describe("Bare-Metal Linux Node Agent — CLI alignment, resilience, symlink safety & screen geometry", () => {
  it("serves authenticated /health, slot-scoped /slot/:id/status, and executes exact x86sim v0.18.0 commands", async () => {
    // Reject invalid CRLF nodeId on startup!
    assert.throws(() =>
      createNodeAgentServer({
        nodeId: "bm-bad\r\nX-Injected: 1",
        authToken: "tok",
      }),
    );

    const token = "test-fleet-agent-token-123";
    const agent = createNodeAgentServer({
      nodeId: "bm-integration-test",
      host: "127.0.0.1",
      port: 0,
      authToken: token,
      dryRun: true,
      maxActiveSlots: 50,
      maxWarmSlots: 50,
      minFreeRamPct: 15,
      initialSlots: [
        {
          slotId: "sim-01",
          state: "frozen",
          installedBundleIds: ["com.acme.starter"],
        },
      ],
    });

    await new Promise<void>((resolve) =>
      agent.server.listen(0, "127.0.0.1", resolve),
    );
    const baseUrl = agent.getAddressUrl();

    try {
      const unauth = await fetch(`${baseUrl}/health`);
      assert.equal(unauth.status, 401);

      const healthRes = await fetch(`${baseUrl}/health`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(healthRes.status, 200);
      const health = (await healthRes.json()) as {
        ok: boolean;
        memory: { source: string; totalMb: number; freeRamPct: number };
        tunedEnv: Record<string, string>;
      };
      assert.equal(health.ok, true);
      assert.equal(health.memory.source, "linux:/proc/meminfo");
      assert.ok(health.memory.totalMb > 0);
      assert.equal(health.tunedEnv.SIMFB_MAX_INFLIGHT, "1");

      // Slot-scoped data-plane status route returns ONLY sim-01!
      const slotStatusRes = await fetch(`${baseUrl}/slot/sim-01/status`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(slotStatusRes.status, 200);
      const slotStatus = (await slotStatusRes.json()) as {
        ok: boolean;
        slot: { slotId: string; state: string };
      };
      assert.equal(slotStatus.slot.slotId, "sim-01");
      assert.equal(slotStatus.slot.state, "frozen");

      // POST /slots/sim-01/thaw -> positional `resume sim-01`
      const thawRes = await fetch(`${baseUrl}/slots/sim-01/thaw`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ bundleId: "com.acme.checkout" }),
      });
      assert.equal(thawRes.status, 200);
      const thaw = (await thawRes.json()) as {
        slot: { state: string; installedBundleIds: string[] };
        command: string[];
      };
      assert.equal(thaw.slot.state, "active");
      assert.deepEqual(thaw.command.slice(-2), ["resume", "sim-01"]);

      // POST /slots/sim-01/thaw with `wakeAction: "container_wake"` -> cold boots (`start` + `wait home`)!
      const containerWakeRes = await fetch(`${baseUrl}/slots/sim-01/thaw`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ wakeAction: "container_wake" }),
      });
      assert.equal(containerWakeRes.status, 200);
      const cw = (await containerWakeRes.json()) as {
        wakeAction: string;
        commands: string[][];
      };
      assert.equal(cw.wakeAction, "container_wake");
      assert.deepEqual(cw.commands[0].slice(-4), ["start", "sim-01", "--wait", "45"]);
      assert.deepEqual(cw.commands[1].slice(-5), [
        "--phone",
        "sim-01",
        "wait",
        "home",
        "120",
      ]);

      // POST /slots/sim-01/freeze -> `pause sim-01`
      const freezeRes = await fetch(`${baseUrl}/slots/sim-01/freeze`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({}),
      });
      assert.equal(freezeRes.status, 200);
      assert.deepEqual(
        ((await freezeRes.json()) as { command: string[] }).command.slice(-2),
        ["pause", "sim-01"],
      );

      // POST /slots/sim-01/stop -> `stop sim-01`
      const stopRes = await fetch(`${baseUrl}/slots/sim-01/stop`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({}),
      });
      assert.equal(stopRes.status, 200);
      assert.deepEqual(
        ((await stopRes.json()) as { command: string[] }).command.slice(-2),
        ["stop", "sim-01"],
      );

      // POST /slots/sim-01/rotate (park frozen)
      const rotateRes = await fetch(`${baseUrl}/slots/sim-01/rotate`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ parkState: "frozen" }),
      });
      assert.equal(rotateRes.status, 200);
      const rotate = (await rotateRes.json()) as {
        slot: { state: string; rotationCount: number };
        commands: string[][];
      };
      assert.equal(rotate.slot.state, "frozen");
      assert.equal(rotate.slot.rotationCount, 1);
      assert.equal(rotate.commands.length, 4);

      // Invalid percent-encoding returns 400 (never 500)!
      const badPct = await fetch(`${baseUrl}/slots/%ZZ/thaw`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(badPct.status, 400);

      // Oversized body -> 413
      const tooBig = await fetch(`${baseUrl}/slots/sim-01/thaw`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ bundleId: "a".repeat(1_200_000) }),
      });
      assert.equal(tooBig.status, 413);
    } finally {
      await agent.close();
    }
  });

  it("recovers cleanly from rotate failure (never wedges in 'rotating'), serializes withSlotLock, discovers slots & auto-rotates bloated idle slots", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-rotate-fail-"));
    try {
      const logFile = join(tmpRoot, "calls.log");
      const mockBin = join(tmpRoot, "mock-x86sim.sh");
      // Mock x86sim:
      // - `device list --json`: returns 2 existing simulators
      // - `--phone sim-fail wait home ...`: exits 1 (simulating boot failure mid-rotate!)
      // - all other commands: log & exit 0
      await writeFile(
        mockBin,
        `#!/bin/sh
echo "$@" >> "${logFile}"
if [ "$1" = "device" ] && [ "$2" = "list" ]; then
  echo '{"schema":1,"phones":[{"name":"discovered-paused","state":"paused","uptime_ms":12000},{"name":"discovered-off","state":"off","uptime_ms":null}]}'
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$2" = "sim-fail" ] && [ "$3" = "wait" ]; then
  echo "SpringBoard timed out" >&2
  exit 1
fi
exit 0
`,
      );
      await chmod(mockBin, 0o755);

      // Fake /proc with a bloated `darlingserver` for `discovered-paused` (400 MiB > 256 MiB)
      const fakeProc = join(tmpRoot, "proc");
      const pDir = join(fakeProc, "5555");
      await mkdir(pDir, { recursive: true });
      await writeFile(join(pDir, "comm"), "darlingserver\n");
      await writeFile(
        join(pDir, "cmdline"),
        "/opt/darlingserver\0--prefix\0/tmp/a64prefix-discovered-paused\0",
      );
      await writeFile(join(pDir, "status"), "VmRSS:\t 4096 kB\nVmSwap:\t 409600 kB\n");
      await writeFile(
        join(pDir, "smaps_rollup"),
        "Rss:\t4096 kB\nPss:\t4096 kB\nSwapPss:\t409600 kB\n",
      );

      const token = "rotate-test-tok";
      const agent = createNodeAgentServer({
        nodeId: "bm-resilience",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        envX86SimBin: mockBin,
        procDir: fakeProc,
        x86simScratch: join(tmpRoot, "scratch"),
        maxDarlingMemMb: 256,
        initialSlots: [{ slotId: "sim-fail", state: "frozen" }],
      });
      await new Promise<void>((resolve) =>
        agent.server.listen(0, "127.0.0.1", resolve),
      );
      const baseUrl = agent.getAddressUrl();

      try {
        // 1. Startup discovery via `x86sim device list --json`!
        const discovered = await agent.discoverExistingSlots();
        const discPaused = discovered.find((s) => s.slotId === "discovered-paused");
        const discOff = discovered.find((s) => s.slotId === "discovered-off");
        assert.equal(discPaused?.state, "frozen");
        assert.equal(discOff?.state, "sleeping");

        // 2. Failing rotate MUST run best-effort `stop`, transition to `"sleeping"`, and NOT poison `withSlotLock`!
        const failRot = await fetch(`${baseUrl}/slots/sim-fail/rotate`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ parkState: "frozen" }),
        });
        assert.equal(failRot.status, 500);

        const afterFailStatus = (await (
          await fetch(`${baseUrl}/slot/sim-fail/status`, {
            headers: { authorization: `Bearer ${token}` },
          })
        ).json()) as { slot: { state: string } };
        assert.equal(afterFailStatus.slot.state, "sleeping");

        // Lock was NOT poisoned: subsequent `thaw` + `freeze` serialize cleanly!
        const [r1, r2] = await Promise.all([
          fetch(`${baseUrl}/slots/sim-fail/thaw`, {
            method: "POST",
            headers: { authorization: `Bearer ${token}` },
          }),
          fetch(`${baseUrl}/slots/sim-fail/freeze`, {
            method: "POST",
            headers: { authorization: `Bearer ${token}` },
          }),
        ]);
        assert.equal(r1.status, 200);
        assert.equal(r2.status, 200);

        // 3. `rotateIdleSlotsIfNeeded()` automatically rotates bloated idle `discovered-paused`!
        const rotated = await agent.rotateIdleSlotsIfNeeded();
        assert.deepEqual(rotated, ["discovered-paused"]);

        // 4. Heartbeat payload includes real `darlingPssMb`, `darlingRssMb`, and `rotationRecommendedSlots`!
        const hb = (await agent.buildHeartbeatPayload()) as {
          rotationRecommendedSlots: string[];
          slots: Array<{
            slotId: string;
            darlingPssMb?: number;
            darlingSwapPssMb?: number;
            rotationRecommended?: boolean;
          }>;
        };
        assert.ok(hb.rotationRecommendedSlots.includes("discovered-paused"));
        const pausedReport = hb.slots.find((s) => s.slotId === "discovered-paused");
        assert.equal(pausedReport?.darlingPssMb, 4);
        assert.equal(pausedReport?.darlingSwapPssMb, 400);
        assert.equal(pausedReport?.rotationRecommended, true);
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("resolves highest semver raw launcher (0.18.0 > 0.12.9 > 0.9.0) and respects explicit scratch precedence", async () => {
    assert.ok(compareVersionNames("0.18.0", "0.9.0") > 0);
    assert.ok(compareVersionNames("0.18.0", "0.12.9") > 0);

    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-rawbin-test-"));
    try {
      const fakeHome = join(tmpRoot, "home");
      for (const ver of ["0.9.0", "0.12.9", "0.18.0"]) {
        const launcherDir = join(
          fakeHome,
          ".local",
          "share",
          "x86sim",
          "app",
          ver,
          "tools",
          "launcher",
          "target",
          "release",
        );
        const binDir = join(
          fakeHome,
          ".local",
          "share",
          "x86sim",
          "app",
          ver,
          "bin",
        );
        await mkdir(launcherDir, { recursive: true });
        await mkdir(binDir, { recursive: true });
        const bin = join(launcherDir, "x86sim");
        await writeFile(bin, "#!/bin/sh\nexit 0\n");
        await chmod(bin, 0o755);
      }

      const resolved = await resolveRawX86SimBinary({ homeDir: fakeHome });
      assert.equal(resolved.appImageBypassed, true);
      assert.equal(resolved.source, "raw-extracted-app");
      assert.equal(resolved.context?.version, "0.18.0");

      // Explicit `xdgCacheHome` overrides ambient `X86SIM_SCRATCH` in baseEnv!
      const { injected } = await buildX86SimSpawnEnv(resolved, {
        baseEnv: { PATH: "/usr/bin:/bin", X86SIM_SCRATCH: "/ambient/ignored" },
        homeDir: fakeHome,
        xdgCacheHome: join(tmpRoot, "custom-cache"),
      });
      assert.equal(
        injected.X86SIM_SCRATCH,
        join(tmpRoot, "custom-cache", "x86sim"),
      );
      assert.ok(
        injected.PATH?.startsWith(
          `${join(fakeHome, ".local", "share", "x86sim", "app", "0.18.0", "bin")}:`,
        ),
      );
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("attributes darlingserver bloat per-slot and skips symlinks safely in pruneStaleJetsamMarks", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-darling-jetsam-"));
    try {
      const fakeProc = join(tmpRoot, "proc");
      const p1 = join(fakeProc, "4242");
      await mkdir(p1, { recursive: true });
      await writeFile(join(p1, "comm"), "darlingserver\n");
      await writeFile(
        join(p1, "cmdline"),
        "/opt/darlingserver\0--prefix\0/home/u/.cache/x86sim/a64prefix-sim-bloated\0",
      );
      await writeFile(join(p1, "status"), "VmRSS:\t 5120 kB\nVmSwap:\t 556032 kB\n");
      await writeFile(
        join(p1, "smaps_rollup"),
        "Rss:\t5120 kB\nPss:\t4608 kB\nSwapPss:\t555520 kB\n",
      );

      const report = await inspectDarlingProcesses({
        procDir: fakeProc,
        maxMemMb: 256,
      });
      assert.deepEqual(report.bloatedSlots, ["sim-bloated"]);
      assert.equal(report.bySlot["sim-bloated"]?.totalMemMb, 547);

      // Symlink safety test:
      // - `1001` is a real stale mark file -> deleted
      // - `1002` is a fresh real mark file -> preserved
      // - `1003` is a symlink pointing to a victim file outside scratch -> MUST BE SKIPPED!
      // - `x86sim-suspended` is a directory symlink pointing to `victimDir` -> MUST BE SKIPPED!
      const fakeScratch = join(tmpRoot, "scratch");
      const victimDir = join(tmpRoot, "victim-dir");
      await mkdir(victimDir, { recursive: true });
      const victimFile = join(victimDir, "9999");
      await writeFile(victimFile, "precious-host-data\n");

      const runBase = join(
        fakeScratch,
        "a64prefix-sim-bloated",
        "private",
        "var",
        "run",
      );
      const jetsamDir = join(runBase, "x86sim-jetsam");
      await mkdir(jetsamDir, { recursive: true });
      await symlink(victimDir, join(runBase, "x86sim-suspended"));

      const oldMark = join(jetsamDir, "1001");
      const freshMark = join(jetsamDir, "1002");
      const symMark = join(jetsamDir, "1003");
      await writeFile(oldMark, "0 0 0 0 0\n");
      await writeFile(freshMark, "0 0 0 0 0\n");
      await symlink(victimFile, symMark);

      const nowMs = Date.now();
      const oldSec = (nowMs - 600_000) / 1000;
      await utimes(oldMark, oldSec, oldSec);
      await utimes(victimFile, oldSec, oldSec);

      const liveRes = await pruneStaleJetsamMarks({
        slotId: "sim-bloated",
        scratchDir: fakeScratch,
        minAgeMs: 120_000,
        nowMs,
        dryRun: false,
      });
      assert.equal(liveRes.prunedFiles, 1);
      assert.equal(liveRes.skippedSymlinks, 2); // 1 symlinked dir + 1 symlinked mark file
      await assert.rejects(() => stat(oldMark));
      assert.ok((await stat(freshMark)).isFile());
      assert.ok((await stat(victimFile)).isFile()); // Victim file completely untouched!
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("cleanly rejects WebSocket upgrade requests with 426 Upgrade Required and closes socket immediately", async () => {
    const token = "ws-reject-token";
    const agent = createNodeAgentServer({
      nodeId: "bm-ws-reject-test",
      host: "127.0.0.1",
      port: 0,
      authToken: token,
      dryRun: true,
      initialSlots: [{ slotId: "sim-ws-01", state: "active" }],
    });
    await new Promise<void>((resolve) =>
      agent.server.listen(0, "127.0.0.1", resolve),
    );
    const addr = agent.server.address();
    assert.ok(addr && typeof addr === "object");

    const sendRawUpgrade = (method: string, path: string) =>
      new Promise<{ response: string; closedCleanly: boolean }>((resolve, reject) => {
        const sock = connect(addr.port, "127.0.0.1", () => {
          sock.write(
            [
              `${method} ${path} HTTP/1.1`,
              `Host: 127.0.0.1:${addr.port}`,
              `Authorization: Bearer ${token}`,
              "Upgrade: websocket",
              "Connection: Upgrade",
              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
              "Sec-WebSocket-Version: 13",
              "",
              "",
            ].join("\r\n"),
          );
        });
        let raw = "";
        let settled = false;
        const finish = (closedCleanly: boolean) => {
          if (settled) return;
          settled = true;
          resolve({ response: raw, closedCleanly });
        };
        sock.setTimeout(2000, () => {
          sock.destroy();
          reject(new Error(`WebSocket upgrade socket hung on ${method} ${path}`));
        });
        sock.on("data", (c) => {
          raw += c.toString("utf8");
        });
        sock.on("end", () => finish(true));
        sock.on("close", () => finish(true));
        sock.on("error", reject);
      });

    try {
      for (const [method, path] of [
        ["GET", "/ws/slot/sim-ws-01"],
        ["POST", "/ws/slot/sim-ws-01"],
        ["GET", "/ws/slot/%ZZ"],
      ] as const) {
        const { response, closedCleanly } = await sendRawUpgrade(method, path);
        assert.equal(closedCleanly, true);
        assert.ok(
          response.startsWith("HTTP/1.1 426 Upgrade Required"),
          `Expected 426 Upgrade Required for ${method} ${path}, got: ${response.slice(0, 80)}`,
        );
        assert.ok(response.includes("WebSocket upgrades are not supported"));
      }
    } finally {
      await agent.close();
    }
  });

  it("recovers startHeartbeatLoop() from timed-out coordinator requests and validates env parsers", async () => {
    assert.equal(parseEnvInt("not-a-number", 50, 1), 50);
    assert.equal(parseEnvInt("-5", 50, 1), 50);
    assert.equal(parseEnvInt("42", 50, 1), 42);
    assert.equal(parseEnvFloat("NaN", 15, 0), 15);
    assert.equal(parseEnvFloat("0.004", 0.002, 0), 0.004);

    let attempts = 0;
    const flakyFetch: typeof fetch = async (_input, init) => {
      attempts += 1;
      if (attempts === 1) {
        // Hang until AbortSignal.timeout fires!
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () =>
            reject(new Error("aborted-by-timeout")),
          );
        });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const emptyProcDir = await mkdtemp(join(tmpdir(), "iosmux-hb-proc-"));
    const agent = createNodeAgentServer({
      nodeId: "bm-hb-loop",
      host: "127.0.0.1",
      port: 0,
      authToken: "hb-tok",
      dryRun: true,
      autoRotateIdleSlots: false,
      procDir: emptyProcDir,
      coordinatorUrl: "https://coord.local",
      heartbeatIntervalMs: 25,
      heartbeatTimeoutMs: 40,
      fetchImpl: flakyFetch,
    });

    try {
      agent.startHeartbeatLoop();
      // Wait for attempt 1 (timeout @ 40ms) + attempt 2 (succeeds @ ~65ms), with generous load margin.
      const deadline = Date.now() + 8_000;
      while (attempts < 2 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 20));
      }
      assert.ok(
        attempts >= 2,
        `Expected heartbeat loop to recover after timeout, got ${attempts} attempts`,
      );
    } finally {
      await agent.close();
      await rm(emptyProcDir, { recursive: true, force: true });
    }
  });

  it("parses /proc/meminfo accurately (MemAvailable and fallback formula)", () => {
    const withAvail = parseProcMeminfo(`
MemTotal:       131072000 kB
MemFree:         10000000 kB
MemAvailable:    65536000 kB
SwapTotal:       32768000 kB
SwapFree:        32000000 kB
`);
    assert.ok(withAvail);
    assert.equal(withAvail.freeRamPct, 50);
    assert.equal(withAvail.totalMb, 128000);
    assert.equal(withAvail.availableMb, 64000);

    const fallbackOnly = parseProcMeminfo(`
MemTotal:       10000000 kB
MemFree:         1000000 kB
Buffers:          500000 kB
Cached:          1000000 kB
`);
    assert.ok(fallbackOnly);
    assert.equal(fallbackOnly.freeRamPct, 25);
  });

  it("executes real read-only `x86sim limits --json` via raw launcher when installed on host", async () => {
    const resolved = await resolveRawX86SimBinary();
    if (!resolved.appImageBypassed || !resolved.context) {
      return;
    }

    const token = "live-readonly-token";
    const agent = createNodeAgentServer({
      nodeId: "bm-live-readonly",
      host: "127.0.0.1",
      port: 0,
      authToken: token,
      dryRun: false,
    });
    await new Promise<void>((resolve) =>
      agent.server.listen(0, "127.0.0.1", resolve),
    );

    try {
      const res = await fetch(`${agent.getAddressUrl()}/x86sim/limits`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as {
        ok: boolean;
        dryRun: boolean;
        binary: { appImageBypassed: boolean };
        env: { X86SIM_ROOT?: string };
        limits: { usage?: { devices?: number } };
      };
      assert.equal(body.ok, true);
      assert.equal(body.dryRun, false);
      assert.equal(body.binary.appImageBypassed, true);
      assert.ok(body.env.X86SIM_ROOT);
      assert.equal(typeof body.limits?.usage?.devices, "number");
    } finally {
      await agent.close();
    }
  });

  it("decouples idle rotation from heartbeats, cleans up failed boot (no phantom frozen slot), enforces fenceToken on parks & honors X86SIM_ROOT", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-agent-r3-"));
    try {
      // LOW #5: resolveRawX86SimBinary honors envX86SimRoot before xdgDataHome!
      const customRoot = join(tmpRoot, "custom-root");
      const customBin = join(
        customRoot,
        "app",
        "0.19.0",
        "tools",
        "launcher",
        "target",
        "release",
        "x86sim",
      );
      await mkdir(join(customRoot, "app", "0.19.0", "tools", "launcher", "target", "release"), {
        recursive: true,
      });
      await writeFile(customBin, "#!/bin/sh\nexit 0\n");
      await chmod(customBin, 0o755);

      const resolvedRoot = await resolveRawX86SimBinary({
        homeDir: tmpRoot,
        xdgDataHome: join(tmpRoot, "empty-xdg"),
        envX86SimRoot: customRoot,
      });
      assert.equal(resolvedRoot.path, customBin);
      assert.equal(resolvedRoot.appImageBypassed, true);

      const logFile = join(tmpRoot, "calls.log");
      const mockBin = join(tmpRoot, "mock-x86sim-r3.sh");
      await writeFile(
        mockBin,
        `#!/bin/sh
echo "$@" >> "${logFile}"
if [ "$1" = "--phone" ] && [ "$2" = "boot-fail-slot" ] && [ "$3" = "wait" ]; then
  echo "boot wait failed" >&2
  exit 1
fi
if [ "$1" = "start" ] && [ "$2" = "slow-rotate-slot" ]; then
  sleep 0.55
fi
exit 0
`,
      );
      await chmod(mockBin, 0o755);

      const token = "r3-agent-token";
      const observedHeartbeats: Array<{
        ts: number;
        slots: Array<{ slotId: string; state: string }>;
      }> = [];

      const emptyProcDir = join(tmpRoot, "empty-proc");
      await mkdir(emptyProcDir, { recursive: true });
      const fakeMeminfo = join(tmpRoot, "meminfo");
      await writeFile(
        fakeMeminfo,
        "MemTotal:       65536000 kB\nMemAvailable:   32768000 kB\nSwapTotal:       8192000 kB\nSwapFree:        8192000 kB\n",
      );

      const agent = createNodeAgentServer({
        nodeId: "bm-r3-test",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        meminfoPath: fakeMeminfo,
        procDir: emptyProcDir,
        envX86SimBin: mockBin,
        autoRotateIdleSlots: true,
        maxSlotUptimeSec: 0, // immediately eligible for idle rotation
        heartbeatIntervalMs: 70,
        idleRotationIntervalMs: 40,
        maxRotationsPerSweep: 1,
        initialSlots: [
          { slotId: "slow-rotate-slot", state: "frozen" },
          { slotId: "fenced-slot", state: "frozen" },
        ],
        fetchImpl: async (_url, init) => {
          const parsed = JSON.parse(String(init?.body ?? "{}")) as {
            slots?: Array<{ slotId: string; state: string }>;
          };
          observedHeartbeats.push({
            ts: Date.now(),
            slots: parsed.slots ?? [],
          });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      });
      await new Promise<void>((resolve) =>
        agent.server.listen(0, "127.0.0.1", resolve),
      );

      try {
        const baseUrl = agent.getAddressUrl();

        // HIGH #5: Failed `boot` on brand-new slot cleans up with `stop` and leaves ZERO phantom frozen slot!
        const bootFailRes = await fetch(`${baseUrl}/slots/boot-fail-slot/boot`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-boot-fail", fenceToken: 1 }),
        });
        assert.equal(bootFailRes.status, 500);

        const slotsAfterFail = (await (
          await fetch(`${baseUrl}/slots`, {
            headers: { authorization: `Bearer ${token}` },
          })
        ).json()) as { slots: Array<{ slotId: string; state: string }> };
        assert.equal(
          slotsAfterFail.slots.find((s) => s.slotId === "boot-fail-slot"),
          undefined,
          "Failed brand-new boot must not leave a phantom frozen slot",
        );

        const callsLog = await readFile(logFile, "utf8");
        assert.ok(
          callsLog.includes("stop boot-fail-slot"),
          "Failed boot must execute best-effort `x86sim stop` cleanup",
        );

        // CRITICAL #1: Monotonic `fenceToken` + `leaseId` prevents stale freeze/stop from killing active slot!
        const thawNew = await fetch(`${baseUrl}/slots/fenced-slot/thaw`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-new", fenceToken: 7 }),
        });
        assert.equal(thawNew.status, 200);

        const staleFreeze = await fetch(`${baseUrl}/slots/fenced-slot/freeze`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-old", fenceToken: 6 }),
        });
        assert.equal(staleFreeze.status, 200);
        const staleFreezeBody = (await staleFreeze.json()) as {
          ignored: boolean;
          reason: string;
          slot: { state: string };
        };
        assert.equal(staleFreezeBody.ignored, true);
        assert.equal(staleFreezeBody.reason, "stale_fence");
        assert.equal(staleFreezeBody.slot.state, "active");

        const staleThaw = await fetch(`${baseUrl}/slots/fenced-slot/thaw`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-older", fenceToken: 5 }),
        });
        assert.equal(staleThaw.status, 409);

        // Heartbeat loop continues firing while a 550ms idle rotation runs in background,
        //          and announces `state: "rotating"` across multiple ticks before rotation finishes!
        agent.startHeartbeatLoop("https://coord.test");
        const hbWaitDeadline = Date.now() + 4000;
        let rotatingHbCount = 0;
        while (Date.now() < hbWaitDeadline) {
          rotatingHbCount = observedHeartbeats.filter((hb) =>
            hb.slots.some(
              (s) => s.slotId === "slow-rotate-slot" && s.state === "rotating",
            ),
          ).length;
          if (observedHeartbeats.length >= 4 && rotatingHbCount >= 2) {
            break;
          }
          await new Promise((r) => setTimeout(r, 40));
        }
        agent.stopHeartbeatLoop();

        assert.ok(
          observedHeartbeats.length >= 4,
          `Expected decoupled heartbeats (>=4) during slow rotation, got ${observedHeartbeats.length}`,
        );
        assert.ok(
          rotatingHbCount >= 2,
          `Expected >=2 heartbeats announcing slow-rotate-slot in 'rotating' state during slow rotation, got ${rotatingHbCount}`,
        );

        // Round 4 MEDIUM #4: `POST /slots/:id/thaw` during active rotation returns fast 409 SLOT_ROTATING!
        // And LOW #4: failed warm `thaw` on unknown slot does NOT leave a phantom `"sleeping"` entry!
        let rotationFinished = false;
        const rotatingPromise = fetch(`${baseUrl}/slots/slow-rotate-slot/rotate`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ parkState: "frozen" }),
        }).finally(() => {
          rotationFinished = true;
        });
        // Poll until slow-rotate-slot enters `"rotating"` (while mock `sleep 0.55` runs).
        let sawRotatingSlot = false;
        for (let i = 0; i < 80; i += 1) {
          const st = (await (
            await fetch(`${baseUrl}/slot/slow-rotate-slot/status`, {
              headers: { authorization: `Bearer ${token}` },
            })
          ).json()) as { slot?: { state?: string } };
          if (st.slot?.state === "rotating") {
            sawRotatingSlot = true;
            break;
          }
          await new Promise((r) => setTimeout(r, 25));
        }
        assert.equal(sawRotatingSlot, true, "Expected slow-rotate-slot to be rotating");

        const fast409 = await fetch(`${baseUrl}/slots/slow-rotate-slot/thaw`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-rot-race", fenceToken: 20 }),
        });
        assert.equal(fast409.status, 409);
        const fast409Body = (await fast409.json()) as { code: string };
        assert.equal(fast409Body.code, "SLOT_ROTATING");
        assert.equal(
          rotationFinished,
          false,
          "Expected fast 409 SLOT_ROTATING to return before 550ms rotation finishes",
        );
        const rotDone = await rotatingPromise;
        assert.equal(rotDone.status, 200);

        // LOW #4: Failed warm thaw on brand-new unknown slot must NOT leave a phantom entry!
        // Make mock fail on `resume phantom-thaw-slot`.
        await writeFile(
          mockBin,
          `#!/bin/sh
echo "$@" >> "${logFile}"
if [ "$1" = "resume" ] && [ "$2" = "phantom-thaw-slot" ]; then
  echo "no such simulator" >&2
  exit 1
fi
exit 0
`,
        );
        await chmod(mockBin, 0o755);
        const failedWarmThaw = await fetch(
          `${baseUrl}/slots/phantom-thaw-slot/thaw`,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ leaseId: "L-phantom", fenceToken: 1 }),
          },
        );
        assert.equal(failedWarmThaw.status, 500);
        const slotsAfterWarmFail = (await (
          await fetch(`${baseUrl}/slots`, {
            headers: { authorization: `Bearer ${token}` },
          })
        ).json()) as { slots: Array<{ slotId: string }> };
        assert.equal(
          slotsAfterWarmFail.slots.find((s) => s.slotId === "phantom-thaw-slot"),
          undefined,
          "Failed warm thaw on unknown slot must not leave a phantom sleeping entry",
        );

        // Round 5 MEDIUM #1 & LOW #2:
        // - Queued `freeze` park command STILL runs `x86sim pause` even if the client disconnects
        //   while queued behind a slow `rotate` (never leaks an active simulator)!
        // - Failed `freeze`/`stop`/`rotate` on an unknown slot does NOT leave a phantom `"sleeping"` entry!
        await writeFile(
          mockBin,
          `#!/bin/sh
echo "$@" >> "${logFile}"
if [ "$1" = "start" ] && [ "$2" = "slow-rotate-slot" ]; then
  sleep 0.25
fi
if [ "$2" = "phantom-park-slot" ]; then
  echo "no such simulator" >&2
  exit 1
fi
exit 0
`,
        );
        await chmod(mockBin, 0o755);

        // Start a 350ms rotate holding withSlotLock("slow-rotate-slot"), wait until it is
        // actively rotating, then issue a `freeze` whose HTTP client aborts while queued ->
        // freeze MUST still execute `pause slow-rotate-slot` after rotate finishes!
        const countPauses = async () =>
          (await readFile(logFile, "utf8"))
            .split("\n")
            .filter((l) => l.trim() === "pause slow-rotate-slot").length;
        const pausesBefore = await countPauses();

        const slowRot2 = fetch(`${baseUrl}/slots/slow-rotate-slot/rotate`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ parkState: "frozen" }),
        });
        for (let i = 0; i < 80; i += 1) {
          const st = (await (
            await fetch(`${baseUrl}/slot/slow-rotate-slot/status`, {
              headers: { authorization: `Bearer ${token}` },
            })
          ).json()) as { slot?: { state?: string } };
          if (st.slot?.state === "rotating") break;
          await new Promise((r) => setTimeout(r, 20));
        }
        const freezeAbort = new AbortController();
        const abortedFreeze = fetch(`${baseUrl}/slots/slow-rotate-slot/freeze`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ force: true }),
          signal: freezeAbort.signal,
        }).catch(() => {});
        await new Promise((r) => setTimeout(r, 40));
        freezeAbort.abort();
        await abortedFreeze;
        assert.equal((await slowRot2).status, 200);
        // Poll until queued `freeze` completes its `pause slow-rotate-slot` after `rotate` releases lock.
        let pausesAfter = await countPauses();
        const pauseDeadline = Date.now() + 3000;
        while (pausesAfter < pausesBefore + 2 && Date.now() < pauseDeadline) {
          await new Promise((r) => setTimeout(r, 30));
          pausesAfter = await countPauses();
        }
        assert.ok(
          pausesAfter >= pausesBefore + 2,
          `Expected queued freeze after client abort to execute an additional 'pause slow-rotate-slot' (before=${pausesBefore}, after=${pausesAfter})`,
        );

        // LOW #2: Failed freeze/stop/rotate on unknown slot leaves ZERO phantom entry in /slots!
        for (const action of ["freeze", "stop", "rotate"] as const) {
          const failPark = await fetch(
            `${baseUrl}/slots/phantom-park-slot/${action}`,
            {
              method: "POST",
              headers: {
                "content-type": "application/json",
                authorization: `Bearer ${token}`,
              },
              body: JSON.stringify({ force: true }),
            },
          );
          assert.equal(failPark.status, 500);
        }
        const slotsAfterParkFails = (await (
          await fetch(`${baseUrl}/slots`, {
            headers: { authorization: `Bearer ${token}` },
          })
        ).json()) as { slots: Array<{ slotId: string }> };
        assert.equal(
          slotsAfterParkFails.slots.find(
            (s) => s.slotId === "phantom-park-slot",
          ),
          undefined,
          "Failed freeze/stop/rotate on unknown slot must not leave a phantom sleeping entry",
        );

        // Round 6 HIGH #1: Out-of-order cancellation `stop` on unknown slot (even if `x86sim stop` fails!)
        // tombstones `fenceToken` to `6` WITHOUT leaving a phantom slot, rejecting delayed `boot(fence=5)`
        // with 409 STALE_FENCE_TOKEN while allowing `boot(fence=6)`!
        const oooStop = await fetch(`${baseUrl}/slots/phantom-park-slot/stop`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-cancelled", fenceToken: 5 }),
        });
        assert.equal(oooStop.status, 500);
        const delayedBoot = await fetch(
          `${baseUrl}/slots/phantom-park-slot/boot`,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ leaseId: "L-cancelled", fenceToken: 5 }),
          },
        );
        assert.equal(delayedBoot.status, 409);

        // Round 6 MEDIUM #2: Cross-tenant delayed HTTP (`GET /slot/:id/status`) and WebSocket
        // (`WS /ws/slot/:id`) carrying Tenant 1's stale `x-fleet-lease-id` are REJECTED (409)!
        const thawT2 = await fetch(`${baseUrl}/slots/fenced-slot/thaw`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ leaseId: "L-tenant-2", fenceToken: 15 }),
        });
        assert.equal(thawT2.status, 200);

        const staleHttpStatus = await fetch(
          `${baseUrl}/slot/fenced-slot/status`,
          {
            headers: {
              authorization: `Bearer ${token}`,
              "x-fleet-lease-id": "L-tenant-1",
              "x-fleet-fence-token": "14",
            },
          },
        );
        assert.equal(staleHttpStatus.status, 409);

        const okHttpStatus = await fetch(
          `${baseUrl}/slot/fenced-slot/status`,
          {
            headers: {
              authorization: `Bearer ${token}`,
              "x-fleet-lease-id": "L-tenant-2",
              "x-fleet-fence-token": "15",
            },
          },
        );
        assert.equal(okHttpStatus.status, 200);

        // Freeze completes cleanly for active Tenant 2 lease.
        const freezeT2 = await fetch(
          `${baseUrl}/slots/fenced-slot/freeze`,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ leaseId: "L-tenant-2", fenceToken: 15 }),
          },
        );
        assert.equal(freezeT2.status, 200);

        // HIGH #1: `sendHeartbeatOnce` enforces `redirect: "manual"`.
        let observedHbRedirect: string | undefined;
        const hbRedirectAgent = createNodeAgentServer({
          nodeId: "bm-hb-redir",
          host: "127.0.0.1",
          port: 0,
          authToken: token,
          dryRun: true,
          procDir: emptyProcDir,
          fetchImpl: async (_url, init) => {
            observedHbRedirect = init?.redirect;
            return new Response(JSON.stringify({ ok: true }), { status: 200 });
          },
        });
        await hbRedirectAgent.sendHeartbeatOnce("https://coord.test");
        assert.equal(observedHbRedirect, "manual");
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("executes lease-bound slot data-plane actions (/slot/:id/*) with secret redaction and strict validation", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-agent-dp-"));
    try {
      const mockBin = join(tmpRoot, "mock-x86sim");
      const logFile = join(tmpRoot, "calls.log");
      const stdinLog = join(tmpRoot, "stdin.log");
      const emptyProcDir = join(tmpRoot, "empty-proc");
      await mkdir(emptyProcDir, { recursive: true });
      await writeFile(
        mockBin,
        `#!/bin/sh
echo "$@" >> "${logFile}"
if [ "$1" = "--phone" ] && [ "$3" = "snapshot" ]; then
  printf 'screen 393x852\\n@e1 [button] "Continue" (24,700,345,52)\\n'
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$3" = "screenshot" ]; then
  printf '\\211PNG\\r\\n\\032\\n\\000\\000\\000\\rIHDR\\000\\000\\000\\001\\000\\000\\000\\001\\010\\006\\000\\000\\000\\037\\025\\304\\211\\000\\000\\000\\nIDATx\\234c\\000\\001\\000\\000\\005\\000\\001\\r\\n-\\264\\000\\000\\000\\000IEND\\256B\\140\\202' > "$4"
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$3" = "type" ]; then
  cat > "${stdinLog}"
  if grep -q "FAIL_SECRET" "${stdinLog}"; then
    echo "error typing FAIL_SECRET_VALUE" >&2
    exit 1
  fi
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$3" = "install" ]; then
  echo "x86sim 0.18.0: Installing DemoApp.ipa..."
  echo "Installed com.example.remote"
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$3" = "logs" ]; then
  echo "line1\\nline2"
  exit 0
fi
if [ "$1" = "--phone" ] && [ "$3" = "wait" ] && [ "$4" = "still" ]; then
  echo "settled after 120ms"
  exit 0
fi
exit 0
`,
      );
      await chmod(mockBin, 0o755);

      const token = "dp-secret-token";
      const agent = createNodeAgentServer({
        nodeId: "bm-dp-1",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        envX86SimBin: mockBin,
        procDir: emptyProcDir,
        initialSlots: [{ slotId: "dp-slot-1", state: "frozen" }],
      });
      await new Promise<void>((resolve) =>
        agent.server.listen(0, "127.0.0.1", resolve),
      );
      try {
        const addr = agent.server.address() as { port: number };
        const baseUrl = `http://127.0.0.1:${addr.port}`;
        const auth = {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        };

        // Frozen slot MUST reject data-plane actions with 410 LEASE_NOT_ACTIVE.
        const frozenAx = await fetch(`${baseUrl}/slot/dp-slot-1/ax`, {
          headers: { authorization: `Bearer ${token}` },
        });
        assert.equal(frozenAx.status, 410);

        // Thaw slot under lease L-dp-1 / fenceToken 7
        const thawResp = await fetch(`${baseUrl}/slots/dp-slot-1/thaw`, {
          method: "POST",
          headers: auth,
          body: JSON.stringify({ leaseId: "L-dp-1", fenceToken: 7 }),
        });
        assert.equal(thawResp.status, 200);

        const boundHeaders = {
          authorization: `Bearer ${token}`,
          "x-fleet-lease-id": "L-dp-1",
          "x-fleet-fence-token": "7",
        };
        const boundJsonHeaders = {
          ...boundHeaders,
          "content-type": "application/json",
        };

        // Wrong leaseId or stale fenceToken MUST be rejected with 409.
        const wrongLease = await fetch(`${baseUrl}/slot/dp-slot-1/tap`, {
          method: "POST",
          headers: {
            ...boundJsonHeaders,
            "x-fleet-lease-id": "L-other",
          },
          body: JSON.stringify({ x: 10, y: 20 }),
        });
        assert.equal(wrongLease.status, 409);

        // Flag injection in tap target / bundleId / open-url / filename MUST be rejected with 400.
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/tap`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ target: "--evil-flag" }),
            })
          ).status,
          400,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/open`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ bundleId: "--bad" }),
            })
          ).status,
          400,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/install`, {
              method: "POST",
              headers: {
                ...boundHeaders,
                "content-type": "application/octet-stream",
                "x-iosmux-filename": "../evil.ipa",
              },
              body: new Uint8Array([1, 2, 3]),
            })
          ).status,
          400,
        );

        // Execute full happy-path data-plane actions.
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/open`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ bundleId: "com.apple.Preferences" }),
            })
          ).status,
          200,
        );
        const axResp = await fetch(`${baseUrl}/slot/dp-slot-1/ax`, {
          headers: boundHeaders,
        });
        assert.equal(axResp.status, 200);
        const axBody = (await axResp.json()) as { raw: string };
        assert.ok(axBody.raw.includes("Continue"));

        const shotResp = await fetch(`${baseUrl}/slot/dp-slot-1/screenshot`, {
          headers: boundHeaders,
        });
        assert.equal(shotResp.status, 200);
        assert.equal(shotResp.headers.get("content-type"), "image/png");
        const pngBytes = new Uint8Array(await shotResp.arrayBuffer());
        assert.equal(pngBytes[0], 0x89);
        assert.equal(pngBytes[1], 0x50);

        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/tap`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ x: 100.4, y: 200.6 }),
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/type`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ text: "hello@example.com", secret: false }),
            })
          ).status,
          200,
        );
        assert.equal((await readFile(stdinLog, "utf8")).trim(), "hello@example.com");

        // Secret type error MUST redact secret text from 500 error message!
        const secretFailResp = await fetch(`${baseUrl}/slot/dp-slot-1/type`, {
          method: "POST",
          headers: boundJsonHeaders,
          body: JSON.stringify({ text: "FAIL_SECRET_VALUE", secret: true }),
        });
        assert.equal(secretFailResp.status, 500);
        const secretFailText = await secretFailResp.text();
        assert.ok(!secretFailText.includes("FAIL_SECRET_VALUE"));
        assert.ok(secretFailText.includes("[REDACTED]"));

        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/key`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ key: "home" }),
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/scroll`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ direction: "down", distanceRatio: 0.65 }),
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/appearance`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ mode: "dark" }),
            })
          ).status,
          200,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/open-url`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ url: "myapp://profile/42" }),
            })
          ).status,
          200,
        );
        const stillResp = await fetch(`${baseUrl}/slot/dp-slot-1/wait-still`, {
          method: "POST",
          headers: boundJsonHeaders,
          body: JSON.stringify({ timeoutSecs: 3 }),
        });
        assert.equal(stillResp.status, 200);
        assert.ok(((await stillResp.json()) as { raw: string }).raw.includes("settled"));

        const logsResp = await fetch(
          `${baseUrl}/slot/dp-slot-1/logs?bundleId=com.example.remote&lines=50`,
          { headers: boundHeaders },
        );
        assert.equal(logsResp.status, 200);
        assert.ok(((await logsResp.json()) as { logs: string }).logs.includes("line1"));

        const installResp = await fetch(`${baseUrl}/slot/dp-slot-1/install`, {
          method: "POST",
          headers: {
            ...boundHeaders,
            "content-type": "application/octet-stream",
            "x-iosmux-filename": "DemoApp.ipa",
          },
          body: new Uint8Array([0x50, 0x4b, 0x03, 0x04]),
        });
        assert.equal(installResp.status, 200);
        const installBody = (await installResp.json()) as { bundleId: string };
        // Must ignore version numbers (`0.18.0`) and filenames (`DemoApp.ipa`) in stdout (H7).
        assert.equal(installBody.bundleId, "com.example.remote");

        // open-url MUST reject `file:` URIs and ASCII control chars (L5).
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/open-url`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ url: "file:///etc/passwd" }),
            })
          ).status,
          400,
        );
        assert.equal(
          (
            await fetch(`${baseUrl}/slot/dp-slot-1/open-url`, {
              method: "POST",
              headers: boundJsonHeaders,
              body: JSON.stringify({ url: "myapp://test\x07bell" }),
            })
          ).status,
          400,
        );

        // prune-marks on an active slot MUST fail closed with 409 SLOT_NOT_STOPPED (H5/H6).
        const activePrune = await fetch(`${baseUrl}/slots/dp-slot-1/prune-marks`, {
          method: "POST",
          headers: auth,
          body: JSON.stringify({ minAgeMs: 0 }),
        });
        assert.equal(activePrune.status, 409);

        // Direct programmatic traversal to pruneStaleJetsamMarks MUST fail closed (L1).
        const badPrune = await pruneStaleJetsamMarks({
          slotId: "../escape",
          scratchDir: tmpRoot,
          procDir: emptyProcDir,
          minAgeMs: 0,
        });
        assert.equal(badPrune.prunedFiles, 0);
        assert.equal(badPrune.skippedReason, "INVALID_SLOT_ID");

        // Running `.init.pid` with missing cgroup v2 MUST fail closed and delete 0 marks (H5/H6).
        const liveSlotScratch = join(
          tmpRoot,
          "a64prefix-live-sim",
          "private",
          "var",
          "run",
          "x86sim-jetsam",
        );
        await mkdir(liveSlotScratch, { recursive: true });
        await writeFile(join(tmpRoot, "a64prefix-live-sim", ".init.pid"), "7777\n");
        await mkdir(join(emptyProcDir, "7777"), { recursive: true });
        await writeFile(join(emptyProcDir, "7777", "cgroup"), "1:name=systemd:/foo\n");
        const liveMark = join(liveSlotScratch, "42");
        await writeFile(liveMark, "0 0 0 0\n");
        const livePrune = await pruneStaleJetsamMarks({
          slotId: "live-sim",
          scratchDir: tmpRoot,
          procDir: emptyProcDir,
          minAgeMs: 0,
        });
        assert.equal(livePrune.prunedFiles, 0);
        assert.ok(livePrune.skippedReason?.startsWith("PID_STATE_UNKNOWN:"));
        assert.equal((await readFile(liveMark, "utf8")).trim(), "0 0 0 0");

        // streamRequestToFile MUST reject on open/write failure (not resolve via ws.end) AND
        // handle many backpressure drain pauses cleanly without leaking error listeners (Round 2 #1/#2).
        const missingDest = join(tmpRoot, "does-not-exist-dir", "app.ipa");
        async function* tinyChunks(): AsyncGenerator<Buffer> {
          yield Buffer.from("small-payload");
        }
        await assert.rejects(
          streamRequestToFile(tinyChunks(), missingDest, 1024 * 1024),
        );

        const bigDest = join(tmpRoot, "backpressure-ok.ipa");
        async function* manyChunks(): AsyncGenerator<Buffer> {
          const piece = Buffer.alloc(32 * 1024, 0x41);
          for (let i = 0; i < 40; i++) {
            yield piece;
          }
        }
        const bigRes = await streamRequestToFile(
          manyChunks(),
          bigDest,
          4 * 1024 * 1024,
        );
        assert.equal(bigRes.ok, true);
        if (bigRes.ok) {
          assert.equal(bigRes.totalBytes, 40 * 32 * 1024);
        }
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("serves zero-copy SIMFB SHM PNG screenshots and wait-still without spawning x86sim CLI", async () => {
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-simfb-shm-"));
    try {
      const simfbDir = join(tmpRoot, "shm");
      const emptyProcDir = join(tmpRoot, "proc");
      await mkdir(simfbDir, { recursive: true });
      await mkdir(emptyProcDir, { recursive: true });

      // Synthesize a valid SIMFB v3 ring file for phone `shm-slot-1` (64x64 BGRA solid teal pixel: B=0x30, G=0x90, R=0x20, A=0xff).
      const width = 64;
      const height = 64;
      const stride = width * 4;
      const slotBytes = height * stride;
      const nslots = 2;
      const ringBuf = Buffer.alloc(4096 + nslots * slotBytes, 0);
      ringBuf.write("SFBR", 0, 4, "ascii");
      ringBuf[4] = 3; // version = 3 (u32 LE)
      ringBuf[8] = nslots; // nslots = 2
      // slot_bytes at offset 12 (u32 LE)
      ringBuf[12] = slotBytes & 0xff;
      ringBuf[13] = (slotBytes >> 8) & 0xff;
      ringBuf[14] = (slotBytes >> 16) & 0xff;
      ringBuf[15] = (slotBytes >> 24) & 0xff;
      // latest = 0 (u64 LE @ 40)
      ringBuf.writeBigUInt64LE(0n, 40);
      // slot 0 header @ 64: seq=7, time_ns=1000, w=64, h=64, stride=256
      ringBuf.writeBigUInt64LE(7n, 64);
      ringBuf.writeBigUInt64LE(1000n, 72);
      ringBuf[64 + 16] = width;
      ringBuf[64 + 20] = height;
      ringBuf[64 + 24] = stride & 0xff;
      ringBuf[64 + 25] = (stride >> 8) & 0xff;
      for (let i = 0; i < width * height; i += 1) {
        const p = 4096 + i * 4;
        ringBuf[p] = 0x30; // B
        ringBuf[p + 1] = 0x90; // G
        ringBuf[p + 2] = 0x20; // R
        ringBuf[p + 3] = 0xff; // A
      }
      await writeFile(join(simfbDir, "x86sim-a64-shm-slot-1-simfb.ring"), ringBuf);

      // Provide a failing stub x86sim binary: if SHM fast path didn't run, both calls would fail!
      const stubBin = join(tmpRoot, "fail-x86sim.sh");
      await writeFile(stubBin, "#!/usr/bin/env bash\necho 'CLI SHOULD NOT RUN' >&2\nexit 99\n");
      await chmod(stubBin, 0o755);

      const token = "simfb-shm-test-token";
      const agent = createNodeAgentServer({
        nodeId: "bm-simfb-test",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        envX86SimBin: stubBin,
        procDir: emptyProcDir,
        simfbDirs: [simfbDir],
        initialSlots: [{ slotId: "shm-slot-1", state: "active", installedBundleIds: [] }],
      });
      await new Promise<void>((r) => agent.server.listen(0, "127.0.0.1", r));
      const baseUrl = agent.getAddressUrl();
      const auth = { authorization: `Bearer ${token}` };

      try {
        // 1. Direct zero-copy SHM PNG screenshot (must NEVER invoke fail-x86sim.sh!)
        const shotResp = await fetch(`${baseUrl}/slot/shm-slot-1/screenshot`, {
          headers: auth,
        });
        assert.equal(shotResp.status, 200);
        assert.equal(shotResp.headers.get("content-type"), "image/png");
        assert.equal(shotResp.headers.get("x-iosmux-capture-source"), "simfb-shm");
        // Verify screen geometry headers derived from 64x64 frame at default burst/high scale
        const expectedScale = resolveFidelityScale("high");
        const expectedPtW = Math.round((width / expectedScale) * 100) / 100;
        const expectedPtH = Math.round((height / expectedScale) * 100) / 100;
        assert.equal(shotResp.headers.get("x-screen-scale"), String(expectedScale));
        assert.equal(
          shotResp.headers.get("x-screen-point-width"),
          String(expectedPtW),
        );
        assert.equal(
          shotResp.headers.get("x-screen-point-height"),
          String(expectedPtH),
        );
        const pngBuf = Buffer.from(await shotResp.arrayBuffer());
        assert.equal(pngBuf.subarray(0, 8).toString("hex"), "89504e470d0a1a0a");
        // Verify IHDR width & height (big-endian u32 at offsets 16 and 20)
        assert.equal(pngBuf[19], width);
        assert.equal(pngBuf[23], height);
        assert.equal(
          pngBuf.subarray(pngBuf.length - 8, pngBuf.length - 4).toString("ascii"),
          "IEND",
        );

        // 2. Direct zero-copy SHM wait-still (must settle cleanly without invoking fail-x86sim.sh!)
        const stillResp = await fetch(`${baseUrl}/slot/shm-slot-1/wait-still`, {
          method: "POST",
          headers: { ...auth, "content-type": "application/json" },
          body: JSON.stringify({ timeoutSecs: 2 }),
        });
        assert.equal(stillResp.status, 200);
        const stillJson = (await stillResp.json()) as {
          ok: boolean;
          source: string;
          settled: boolean;
          durationMs: number;
          raw: string;
        };
        assert.equal(stillJson.ok, true);
        assert.equal(stillJson.source, "simfb-shm");
        assert.equal(stillJson.settled, true);
        assert.ok(stillJson.raw.includes("simfb_shm_quiet"));
        assert.ok(stillJson.durationMs >= 200 && stillJson.durationMs < 1500);
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("applies version-aware shared JIT cache autosave guard (<0.19.1 vs >=0.19.1), respects explicit overrides, and preserves single-slot training", async () => {
    // 1. Version parser unit coverage (0.18.0, 0.19.0, 0.19.1, 0.19.1-rc1, 0.19.1-dirty, 0.20.0, unparseable)
    const v18 = parseX86SimVersion(
      "x86Sim 0.18.0 (Darling 57010625717bcd4a, userns mode)\ndata /home/u/.local/share/x86sim\n",
    );
    assert.deepEqual(v18, { major: 0, minor: 18, patch: 0, prerelease: null });
    assert.equal(hasPidnsJitCacheTmpFix(v18), false);

    const v190 = parseX86SimVersion("x86Sim 0.19.0 (Darling abc, userns mode)");
    assert.deepEqual(v190, { major: 0, minor: 19, patch: 0, prerelease: null });
    assert.equal(hasPidnsJitCacheTmpFix(v190), false);

    const v191Rc = parseX86SimVersion("x86Sim 0.19.1-rc1 (Darling abc, userns mode)");
    assert.deepEqual(v191Rc, {
      major: 0,
      minor: 19,
      patch: 1,
      prerelease: "rc1",
    });
    assert.equal(hasPidnsJitCacheTmpFix(v191Rc), false);

    const v191 = parseX86SimVersion("x86Sim 0.19.1 (Darling abc, userns mode)");
    assert.deepEqual(v191, { major: 0, minor: 19, patch: 1, prerelease: null });
    assert.equal(hasPidnsJitCacheTmpFix(v191), true);

    const v191Dirty = parseX86SimVersion("x86Sim 0.19.1-dirty (checkout)");
    assert.equal(hasPidnsJitCacheTmpFix(v191Dirty), true);

    const v200 = parseX86SimVersion("v0.20.0");
    assert.deepEqual(v200, { major: 0, minor: 20, patch: 0, prerelease: null });
    assert.equal(hasPidnsJitCacheTmpFix(v200), true);

    for (const bad of [
      "",
      "x86Sim dev (checkout)",
      "0.19",
      "data /home/u/.local/share/x86sim/app/0.19.1/x86sim",
      "error: unknown flag",
    ]) {
      assert.equal(parseX86SimVersion(bad), null, `expected null for ${bad}`);
    }
    assert.equal(hasPidnsJitCacheTmpFix(null), false);

    // Semver ordering keeps stable release ahead of prerelease
    assert.ok(compareVersionNames("0.19.1", "0.19.1-rc1") > 0);
    assert.ok(compareVersionNames("0.19.1-rc1", "0.19.0") > 0);

    // 2. Policy override precedence: explicit true/false > auto (single-slot vs multi-slot version check)
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: true, maxActiveSlots: 1, version: v200 }),
      true,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: false, maxActiveSlots: 50, version: v18 }),
      false,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: false, maxActiveSlots: 50, version: null }),
      false,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 1, version: v18 }),
      false,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: v18 }),
      true,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: v190 }),
      true,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: v191Rc }),
      true,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: null }),
      true,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: v191 }),
      false,
    );
    assert.equal(
      shouldDisableSharedJitCacheAutosave({ explicit: undefined, maxActiveSlots: 16, version: v200 }),
      false,
    );

    const fakeBinary = {
      path: "/usr/local/bin/x86sim",
      appImageBypassed: false,
      estimatedOverheadSavedMs: 0,
      source: "path-fallback" as const,
      context: null,
    };

    // 3. buildX86SimSpawnEnv explicit & version-aware checks
    const protectedEnv = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      disableSharedJitCacheAutosave: true,
    });
    assert.equal(protectedEnv.injected.X86SIM_A64_JITCACHE_AUTOSAVE, "0");
    assert.equal(protectedEnv.injected.X86SIM_A64_AOT_LIVE, "0");
    assert.equal(protectedEnv.fullEnv.X86SIM_A64_JITCACHE_AUTOSAVE, "0");
    assert.equal(protectedEnv.fullEnv.X86SIM_A64_AOT_LIVE, "0");

    const autoPreFix = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      detectedVersion: v190,
      maxActiveSlots: 16,
    });
    assert.equal(autoPreFix.injected.X86SIM_A64_JITCACHE_AUTOSAVE, "0");
    assert.equal(autoPreFix.injected.X86SIM_A64_AOT_LIVE, "0");

    const autoUnknown = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      detectedVersion: null,
      maxActiveSlots: 16,
    });
    assert.equal(autoUnknown.injected.X86SIM_A64_JITCACHE_AUTOSAVE, "0");
    assert.equal(autoUnknown.injected.X86SIM_A64_AOT_LIVE, "0");

    const autoFixed = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      detectedVersion: v191,
      maxActiveSlots: 16,
    });
    assert.equal(autoFixed.injected.X86SIM_A64_JITCACHE_AUTOSAVE, undefined);
    assert.equal(autoFixed.injected.X86SIM_A64_AOT_LIVE, undefined);

    // Explicit caller override in baseEnv is respected
    const overridden = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: { X86SIM_A64_JITCACHE_AUTOSAVE: "1", X86SIM_A64_AOT_LIVE: "1" },
      homeDir: "/tmp",
      disableSharedJitCacheAutosave: true,
    });
    assert.equal(overridden.injected.X86SIM_A64_JITCACHE_AUTOSAVE, undefined);
    assert.equal(overridden.injected.X86SIM_A64_AOT_LIVE, undefined);
    assert.equal(overridden.fullEnv.X86SIM_A64_JITCACHE_AUTOSAVE, "1");
    assert.equal(overridden.fullEnv.X86SIM_A64_AOT_LIVE, "1");

    // 4. Live end-to-end `--version` detection via node-agent HTTP server
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-jit-ver-"));
    try {
      const makeFakeBin = async (name: string, versionBanner: string) => {
        const p = join(tmpRoot, name);
        await writeFile(
          p,
          `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "${versionBanner}"
  exit 0
fi
printf '{"autosave":"%s","aot_live":"%s"}\\n' "\${X86SIM_A64_JITCACHE_AUTOSAVE:-unset}" "\${X86SIM_A64_AOT_LIVE:-unset}"
`,
        );
        await chmod(p, 0o755);
        return p;
      };

      const bin0190 = await makeFakeBin(
        "x86sim-0190",
        "x86Sim 0.19.0 (Darling abc, userns mode)",
      );
      const bin0191 = await makeFakeBin(
        "x86sim-0191",
        "x86Sim 0.19.1 (Darling abc, userns mode)",
      );
      const binUnparseable = await makeFakeBin(
        "x86sim-bad",
        "x86Sim custom-dev-build",
      );

      assert.deepEqual(
        await detectX86SimVersion({ ...fakeBinary, path: bin0191 }),
        v191,
      );
      assert.equal(
        await detectX86SimVersion({ ...fakeBinary, path: binUnparseable }),
        null,
      );

      const probeGuardEnv = async (opts: {
        envX86SimBin: string;
        maxActiveSlots: number;
        disableSharedJitCacheAutosave?: boolean;
      }) => {
        const agent = createNodeAgentServer({
          nodeId: "bm-ver-probe",
          host: "127.0.0.1",
          port: 0,
          authToken: "tok",
          dryRun: false,
          ...opts,
        });
        await new Promise<void>((res) => agent.server.listen(0, "127.0.0.1", res));
        try {
          const resp = await fetch(`${agent.getAddressUrl()}/x86sim/limits`, {
            headers: { authorization: "Bearer tok" },
          });
          assert.equal(resp.status, 200);
          const body = (await resp.json()) as {
            limits: { autosave: string; aot_live: string };
          };
          return body.limits;
        } finally {
          await agent.close();
        }
      };

      // Auto + multi-slot on 0.19.0 -> guarded
      assert.deepEqual(
        await probeGuardEnv({ envX86SimBin: bin0190, maxActiveSlots: 16 }),
        { autosave: "0", aot_live: "0" },
      );
      // Auto + multi-slot on unparseable -> fail-safe guarded
      assert.deepEqual(
        await probeGuardEnv({ envX86SimBin: binUnparseable, maxActiveSlots: 16 }),
        { autosave: "0", aot_live: "0" },
      );
      // Auto + multi-slot on 0.19.1 -> live autosave allowed
      assert.deepEqual(
        await probeGuardEnv({ envX86SimBin: bin0191, maxActiveSlots: 16 }),
        { autosave: "unset", aot_live: "unset" },
      );
      // Auto + single-slot burst on 0.19.0 -> live training allowed
      assert.deepEqual(
        await probeGuardEnv({ envX86SimBin: bin0190, maxActiveSlots: 1 }),
        { autosave: "unset", aot_live: "unset" },
      );
      // Explicit true on 0.19.1 -> guarded
      assert.deepEqual(
        await probeGuardEnv({
          envX86SimBin: bin0191,
          maxActiveSlots: 16,
          disableSharedJitCacheAutosave: true,
        }),
        { autosave: "0", aot_live: "0" },
      );
      // Explicit false on 0.19.0 -> unguarded
      assert.deepEqual(
        await probeGuardEnv({
          envX86SimBin: bin0190,
          maxActiveSlots: 16,
          disableSharedJitCacheAutosave: false,
        }),
        { autosave: "unset", aot_live: "unset" },
      );
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("reports screen geometry & fidelity scale (fast->2, high->3) in /slot/:id/status and X-Screen-* screenshot headers", async () => {
    assert.deepEqual(FIDELITY_DEFAULT_SCALE, { fast: 2, high: 3 });
    assert.equal(resolveFidelityScale("fast"), 2);
    assert.equal(resolveFidelityScale("high"), 3);

    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-screen-geom-"));
    try {
      const simfbDir = join(tmpRoot, "shm");
      const emptyProcDir = join(tmpRoot, "proc");
      await mkdir(simfbDir, { recursive: true });
      await mkdir(emptyProcDir, { recursive: true });

      // Synthesize a 120x240 SIMFB v3 ring file for a `fast` slot -> 60x120 @ 2x
      // and a 120x240 SIMFB v3 ring file for a `high` slot -> 40x80 @ 3x.
      const writeRing = async (slotId: string, w: number, h: number) => {
        const stride = w * 4;
        const slotBytes = h * stride;
        const buf = Buffer.alloc(4096 + slotBytes, 0);
        buf.write("SFBR", 0, 4, "ascii");
        buf.writeUInt32LE(3, 4);
        buf.writeUInt32LE(1, 8);
        buf.writeUInt32LE(slotBytes, 12);
        buf.writeBigUInt64LE(0n, 40);
        buf.writeBigUInt64LE(1n, 64);
        buf.writeBigUInt64LE(1000n, 72);
        buf.writeUInt32LE(w, 64 + 16);
        buf.writeUInt32LE(h, 64 + 20);
        buf.writeUInt32LE(stride, 64 + 24);
        await writeFile(join(simfbDir, `x86sim-a64-${slotId}-simfb.ring`), buf);
      };

      await writeRing("fast-slot", 120, 240);
      await writeRing("high-slot", 120, 240);

      const token = "geom-token";
      const agent = createNodeAgentServer({
        nodeId: "bm-geom-test",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        procDir: emptyProcDir,
        simfbDirs: [simfbDir],
        initialSlots: [
          { slotId: "fast-slot", state: "active", fidelity: "fast" },
          { slotId: "high-slot", state: "active", fidelity: "high" },
        ],
      });
      await new Promise<void>((r) => agent.server.listen(0, "127.0.0.1", r));
      const baseUrl = agent.getAddressUrl();
      const auth = { authorization: `Bearer ${token}` };

      try {
        // Initial /slot/:id/status exposes default point geometry & fidelity scale
        const fastStatus0 = (await (
          await fetch(`${baseUrl}/slot/fast-slot/status`, { headers: auth })
        ).json()) as {
          pointWidth: number;
          pointHeight: number;
          scale: number;
          slot: { pointWidth: number; pointHeight: number; scale: number; fidelity: string };
        };
        assert.equal(fastStatus0.scale, 2);
        assert.equal(fastStatus0.pointWidth, 393);
        assert.equal(fastStatus0.pointHeight, 852);
        assert.equal(fastStatus0.slot.scale, 2);
        assert.equal(fastStatus0.slot.fidelity, "fast");

        const highStatus0 = (await (
          await fetch(`${baseUrl}/slot/high-slot/status`, { headers: auth })
        ).json()) as {
          pointWidth: number;
          pointHeight: number;
          scale: number;
          slot: { scale: number; fidelity: string };
        };
        assert.equal(highStatus0.scale, 3);
        assert.equal(highStatus0.slot.scale, 3);
        assert.equal(highStatus0.slot.fidelity, "high");

        // Screenshot returns exact X-Screen-* headers matching captured frame / fidelity
        const fastShot = await fetch(`${baseUrl}/slot/fast-slot/screenshot`, {
          headers: auth,
        });
        assert.equal(fastShot.status, 200);
        assert.equal(fastShot.headers.get("x-screen-point-width"), "60");
        assert.equal(fastShot.headers.get("x-screen-point-height"), "120");
        assert.equal(fastShot.headers.get("x-screen-scale"), "2");

        const highShot = await fetch(`${baseUrl}/slot/high-slot/screenshot`, {
          headers: auth,
        });
        assert.equal(highShot.status, 200);
        assert.equal(highShot.headers.get("x-screen-point-width"), "40");
        assert.equal(highShot.headers.get("x-screen-point-height"), "80");
        assert.equal(highShot.headers.get("x-screen-scale"), "3");

        // Subsequent /slot/:id/status reflects updated captured point geometry
        const fastStatus1 = (await (
          await fetch(`${baseUrl}/slot/fast-slot/status`, { headers: auth })
        ).json()) as { pointWidth: number; pointHeight: number; scale: number };
        assert.equal(fastStatus1.pointWidth, 60);
        assert.equal(fastStatus1.pointHeight, 120);
        assert.equal(fastStatus1.scale, 2);

        const highStatus1 = (await (
          await fetch(`${baseUrl}/slot/high-slot/status`, { headers: auth })
        ).json()) as { pointWidth: number; pointHeight: number; scale: number };
        assert.equal(highStatus1.pointWidth, 40);
        assert.equal(highStatus1.pointHeight, 80);
        assert.equal(highStatus1.scale, 3);
      } finally {
        await agent.close();
      }
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("treats SIMFB_COPY_THREADS as legacy (<0.20.0 only) and omits it on x86sim >= 0.20.0 (#896)", async () => {
    assert.equal(TUNED_X86SIM_ENV.SIMFB_COPY_THREADS, undefined);
    assert.equal(LEGACY_X86SIM_ENV_PRE_0_20.SIMFB_COPY_THREADS, "4");

    const v191 = parseX86SimVersion("x86Sim 0.19.1 (Darling abc, userns mode)");
    const v200Rc = parseX86SimVersion("x86Sim 0.20.0-rc1 (Darling abc, userns mode)");
    const v200 = parseX86SimVersion("x86Sim 0.20.0 (Darling abc, userns mode)");
    const v200Dirty = parseX86SimVersion("x86Sim 0.20.0-dirty (checkout)");
    const v201 = parseX86SimVersion("v0.20.1");

    assert.equal(hasRemovedSimfbCopyThreads(v191), false);
    assert.equal(hasRemovedSimfbCopyThreads(v200Rc), false);
    assert.equal(hasRemovedSimfbCopyThreads(v200), true);
    assert.equal(hasRemovedSimfbCopyThreads(v200Dirty), true);
    assert.equal(hasRemovedSimfbCopyThreads(v201), true);
    assert.equal(hasRemovedSimfbCopyThreads(null), false);

    assert.equal(shouldInjectLegacySimfbCopyThreads(v191), true);
    assert.equal(shouldInjectLegacySimfbCopyThreads(v200Rc), true);
    assert.equal(shouldInjectLegacySimfbCopyThreads(v200), false);
    assert.equal(shouldInjectLegacySimfbCopyThreads(v200Dirty), false);
    assert.equal(shouldInjectLegacySimfbCopyThreads(v201), false);
    assert.equal(shouldInjectLegacySimfbCopyThreads(null), false);

    const fakeBinary = {
      path: "/usr/local/bin/x86sim",
      appImageBypassed: false,
      estimatedOverheadSavedMs: 0,
      source: "path-fallback" as const,
      context: null,
    };

    const envLegacy = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      detectedVersion: v191,
    });
    assert.equal(envLegacy.injected.SIMFB_COPY_THREADS, "4");
    assert.equal(envLegacy.fullEnv.SIMFB_COPY_THREADS, "4");

    const envV200 = await buildX86SimSpawnEnv(fakeBinary, {
      baseEnv: {},
      homeDir: "/tmp",
      detectedVersion: v200,
    });
    assert.equal(envV200.injected.SIMFB_COPY_THREADS, undefined);
    assert.equal(envV200.fullEnv.SIMFB_COPY_THREADS, undefined);

    // End-to-end live `--version` probe on single-slot burst agent (`maxActiveSlots: 1`)
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-simfb-copy-"));
    try {
      const makeFakeBin = async (name: string, banner: string) => {
        const p = join(tmpRoot, name);
        await writeFile(
          p,
          `#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "${banner}"
  exit 0
fi
printf '{"simfb_copy_threads":"%s"}\\n' "\${SIMFB_COPY_THREADS:-unset}"
`,
        );
        await chmod(p, 0o755);
        return p;
      };
      const bin0191 = await makeFakeBin("x86sim-0191", "x86Sim 0.19.1 (Darling abc)");
      const bin0200 = await makeFakeBin("x86sim-0200", "x86Sim 0.20.0 (Darling def)");

      const probe = async (binPath: string) => {
        const agent = createNodeAgentServer({
          nodeId: "bm-simfb-probe",
          host: "127.0.0.1",
          port: 0,
          authToken: "tok",
          dryRun: false,
          maxActiveSlots: 1,
          envX86SimBin: binPath,
        });
        await new Promise<void>((r) => agent.server.listen(0, "127.0.0.1", r));
        try {
          const resp = await fetch(`${agent.getAddressUrl()}/x86sim/limits`, {
            headers: { authorization: "Bearer tok" },
          });
          assert.equal(resp.status, 200);
          return ((await resp.json()) as { limits: { simfb_copy_threads: string } }).limits;
        } finally {
          await agent.close();
        }
      };

      assert.deepEqual(await probe(bin0191), { simfb_copy_threads: "4" });
      assert.deepEqual(await probe(bin0200), { simfb_copy_threads: "unset" });
    } finally {
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });

  it("enforces in-flight .ipa upload byte admission cap before writing to temp disk and releases capacity in finally", async () => {
    // 1. Direct unit tests on InflightUploadBudget
    assert.equal(DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES, 256 * 1024 * 1024);
    const budget = new InflightUploadBudget(1000);
    assert.equal(budget.tryReserve(600), true);
    assert.equal(budget.inFlightBytes, 600);
    assert.equal(budget.tryReserve(500), false);
    assert.equal(budget.inFlightBytes, 600);
    assert.equal(budget.shrinkReservation(600, 400), 400);
    assert.equal(budget.inFlightBytes, 400);
    assert.equal(budget.tryReserve(500), true);
    budget.release(400);
    budget.release(500);
    assert.equal(budget.inFlightBytes, 0);

    // 2. End-to-end HTTP server test: concurrent upload burst exceeding cap returns 503 UPLOAD_CAPACITY_EXCEEDED
    //    and releases capacity in finally so subsequent uploads succeed.
    const tmpRoot = await mkdtemp(join(tmpdir(), "iosmux-upload-cap-"));
    const prevCapEnv = process.env.FLEET_MAX_INFLIGHT_UPLOAD_BYTES;
    try {
      const releaseFlag = join(tmpRoot, "release.flag");
      const startedFlag = join(tmpRoot, "started.flag");
      const slowBin = join(tmpRoot, "slow-x86sim.sh");
      await writeFile(
        slowBin,
        `#!/bin/sh
if [ "$3" = "install" ]; then
  touch "${startedFlag}"
  i=0
  while [ ! -f "${releaseFlag}" ] && [ "$i" -lt 200 ]; do
    sleep 0.02
    i=$((i + 1))
  done
  echo "Installed com.example.demo"
  exit 0
fi
exit 0
`,
      );
      await chmod(slowBin, 0o755);

      process.env.FLEET_MAX_INFLIGHT_UPLOAD_BYTES = "1024";
      const token = "upload-cap-token";
      const agent = createNodeAgentServer({
        nodeId: "bm-upload-cap",
        host: "127.0.0.1",
        port: 0,
        authToken: token,
        dryRun: false,
        envX86SimBin: slowBin,
        initialSlots: [
          { slotId: "sim-u1", state: "active" },
          { slotId: "sim-u2", state: "active" },
        ],
      });
      await new Promise<void>((r) => agent.server.listen(0, "127.0.0.1", r));
      const baseUrl = agent.getAddressUrl();

      try {
        const payload = new Uint8Array(700).fill(0x41);

        // Start upload 1 (700 bytes <= 1024 cap) — holds 700 bytes while slow install runs.
        const req1Promise = fetch(`${baseUrl}/slot/sim-u1/install`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "x-iosmux-filename": "demo.ipa",
            "content-type": "application/octet-stream",
            "content-length": String(payload.length),
          },
          body: payload,
        });

        // Wait until upload 1 has staged its temp file and entered x86sim install.
        for (let i = 0; i < 100; i += 1) {
          try {
            await stat(startedFlag);
            break;
          } catch {
            await new Promise((r) => setTimeout(r, 20));
          }
        }

        // Start upload 2 on another slot (700 + 700 = 1400 > 1024) -> rejected immediately with 503!
        const res2 = await fetch(`${baseUrl}/slot/sim-u2/install`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "x-iosmux-filename": "demo2.ipa",
            "content-type": "application/octet-stream",
            "content-length": String(payload.length),
          },
          body: payload,
        });
        assert.equal(res2.status, 503);
        const body2 = (await res2.json()) as { code: string; maxInflightUploadBytes: number };
        assert.equal(body2.code, "UPLOAD_CAPACITY_EXCEEDED");
        assert.equal(body2.maxInflightUploadBytes, 1024);

        // Unblock upload 1 -> completes cleanly and releases its 700-byte reservation in finally.
        await writeFile(releaseFlag, "go");
        const res1 = await req1Promise;
        assert.equal(res1.status, 200);

        // Upload 3 now succeeds because upload 1 released its byte reservation!
        const res3 = await fetch(`${baseUrl}/slot/sim-u2/install`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "x-iosmux-filename": "demo3.ipa",
            "content-type": "application/octet-stream",
            "content-length": String(payload.length),
          },
          body: payload,
        });
        assert.equal(res3.status, 200);

        // Single upload whose Content-Length exceeds uploadBudget.limitBytes (1024) must
        // return 413 PAYLOAD_TOO_LARGE immediately rather than 503 UPLOAD_CAPACITY_EXCEEDED forever!
        const oversizedPayload = new Uint8Array(2048).fill(0x42);
        const resTooLarge = await fetch(`${baseUrl}/slot/sim-u2/install`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "x-iosmux-filename": "huge.ipa",
            "content-type": "application/octet-stream",
            "content-length": String(oversizedPayload.length),
          },
          body: oversizedPayload,
        });
        assert.equal(resTooLarge.status, 413);
        const bodyTooLarge = (await resTooLarge.json()) as { code: string };
        assert.equal(bodyTooLarge.code, "PAYLOAD_TOO_LARGE");

        // Chunked upload (no Content-Length) exceeding uploadBudget.limitBytes (1024) must
        // also fail with 413 PAYLOAD_TOO_LARGE and release its reservation cleanly!
        const chunkedRaw = await new Promise<string>((resolveReq, rejectReq) => {
          const url = new URL(`${baseUrl}/slot/sim-u2/install`);
          const chunkHex = (600).toString(16);
          const chunkBody = "C".repeat(600);
          const rawHttp = [
            `POST ${url.pathname} HTTP/1.1`,
            `Host: ${url.host}`,
            `Authorization: Bearer ${token}`,
            "x-iosmux-filename: chunked-huge.ipa",
            "Content-Type: application/octet-stream",
            "Transfer-Encoding: chunked",
            "Connection: close",
            "",
            `${chunkHex}\r\n${chunkBody}\r\n${chunkHex}\r\n${chunkBody}\r\n0\r\n\r\n`,
          ].join("\r\n");
          const sock = connect(Number(url.port), url.hostname, () => {
            sock.write(rawHttp);
          });
          let resp = "";
          let settled = false;
          const done = () => {
            if (settled) return;
            settled = true;
            resolveReq(resp);
          };
          sock.setTimeout(2000, () => {
            sock.destroy();
            rejectReq(new Error("chunked oversized upload timed out"));
          });
          sock.on("data", (c) => {
            resp += c.toString("utf8");
          });
          sock.on("end", done);
          sock.on("close", done);
          sock.on("error", (err) => {
            if (resp.includes("HTTP/1.1 413")) {
              done();
            } else {
              rejectReq(err);
            }
          });
        });
        assert.ok(
          chunkedRaw.startsWith("HTTP/1.1 413"),
          `expected HTTP 413 for chunked upload > limitBytes, got: ${chunkedRaw}`,
        );
        assert.ok(chunkedRaw.includes("PAYLOAD_TOO_LARGE"));

        // Confirm budget was released after 413 rejections by succeeding with a valid 700-byte upload.
        const resAfter413 = await fetch(`${baseUrl}/slot/sim-u2/install`, {
          method: "POST",
          headers: {
            authorization: `Bearer ${token}`,
            "x-iosmux-filename": "after-413.ipa",
            "content-type": "application/octet-stream",
            "content-length": String(payload.length),
          },
          body: payload,
        });
        assert.equal(resAfter413.status, 200);
      } finally {
        await agent.close();
      }
    } finally {
      if (prevCapEnv === undefined) {
        delete process.env.FLEET_MAX_INFLIGHT_UPLOAD_BYTES;
      } else {
        process.env.FLEET_MAX_INFLIGHT_UPLOAD_BYTES = prevCapEnv;
      }
      await rm(tmpRoot, { recursive: true, force: true });
    }
  });
});

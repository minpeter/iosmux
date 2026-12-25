// MIT License — Copyright (c) 2026 minpeter
//
// `x86sim` out-of-process CLI binary resolution, version probing, tuned spawn environment,
// and lean burst preset / command builders for `node-agent` (never links GPL code).

import { execFile } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, readdir, readFile, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";

export const TUNED_X86SIM_ENV: Readonly<Record<string, string>> = Object.freeze({
  SIMFB_MAX_INFLIGHT: "1",
  DARLING_RPC_SPIN: "256",
  SIMFB_SURFACE_LOCK: "0",
  X86SIM_IO_BOOT_MAX: "400M",
  X86SIM_IO_TEST_MAX: "400M",
});

/**
 * Legacy tuning variables injected ONLY when `x86sim < 0.20.0` is detected.
 * `SIMFB_COPY_THREADS` was removed in `x86sim v0.20.0` (`#896`, replaced by a single ring copy).
 */
export const LEGACY_X86SIM_ENV_PRE_0_20: Readonly<Record<string, string>> =
  Object.freeze({
    SIMFB_COPY_THREADS: "4",
  });

export const SLOT_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
export const BUNDLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;

export interface RawLauncherContext {
  x86simRoot: string;
  appVersionDir: string;
  appBinDir: string;
  version: string;
}

export interface X86SimBinaryResolution {
  path: string;
  appImageBypassed: boolean;
  estimatedOverheadSavedMs: number;
  source: "raw-extracted-app" | "env-override" | "path-fallback";
  context: RawLauncherContext | null;
}

export interface X86SimVersion {
  major: number;
  minor: number;
  patch: number;
  prerelease: string | null;
}

export interface X86SimCommandResult {
  binary: X86SimBinaryResolution;
  command: string[];
  env: Record<string, string>;
  stdout: string;
  stderr: string;
  durationMs: number;
}

/** First `x86sim` release containing `#844` + `x86sim/dynarmic#19` / `#851` (closes `#843`). */
export const PIDNS_JITCACHE_FIX_MIN_VERSION: Readonly<X86SimVersion> = Object.freeze({
  major: 0,
  minor: 19,
  patch: 1,
  prerelease: null,
});

/** First `x86sim` release where `SIMFB_COPY_THREADS` was removed (`#896`, single ring copy). */
export const SIMFB_COPY_THREADS_REMOVED_MIN_VERSION: Readonly<X86SimVersion> =
  Object.freeze({
    major: 0,
    minor: 20,
    patch: 0,
    prerelease: null,
  });

export function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

export function parseEnvInt(
  raw: string | undefined,
  fallback: number,
  min = 0,
): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback;
}

export function parseEnvFloat(
  raw: string | undefined,
  fallback: number,
  min = 0,
): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const parsed = Number.parseFloat(raw.trim());
  return Number.isFinite(parsed) && parsed >= min ? parsed : fallback;
}

/**
 * Parse an `x86sim --version` banner or version token (e.g. `x86Sim 0.19.1 (Darling ...)` or `v0.20.0`).
 * Returns `null` when the string does not start with a valid `MAJOR.MINOR.PATCH` version.
 */
export function parseX86SimVersion(raw: string): X86SimVersion | null {
  const firstLine = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return null;

  const strippedPrefix = firstLine.replace(/^x86sim\s+/i, "");
  const token = strippedPrefix
    .split(/\s+/)[0]
    ?.replace(/^v/i, "")
    .replace(/[,;)]+$/, "");
  if (!token) return null;

  const match =
    /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
      token,
    );
  if (!match) return null;

  const major = Number.parseInt(match[1], 10);
  const minor = Number.parseInt(match[2], 10);
  const patch = Number.parseInt(match[3], 10);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }

  return {
    major,
    minor,
    patch,
    prerelease: match[4] ?? null,
  };
}

function isVersionAtLeast(
  version: X86SimVersion | null | undefined,
  min: Readonly<X86SimVersion>,
): boolean {
  if (!version) return false;
  if (version.major !== min.major) return version.major > min.major;
  if (version.minor !== min.minor) return version.minor > min.minor;
  if (version.patch !== min.patch) return version.patch > min.patch;
  return version.prerelease === null || version.prerelease.toLowerCase() === "dirty";
}

/**
 * Returns `true` iff `version` includes the cross-PID-namespace `O_EXCL` random-suffix JIT/AOT
 * cache temp-file fix (`x86sim >= 0.19.1`, upstream `#844` + `dynarmic#19` / `#851`).
 */
export function hasPidnsJitCacheTmpFix(
  version: X86SimVersion | null | undefined,
): boolean {
  return isVersionAtLeast(version, PIDNS_JITCACHE_FIX_MIN_VERSION);
}

/**
 * Returns `true` iff `version` has removed `SIMFB_COPY_THREADS` (`x86sim >= 0.20.0`, upstream `#896`).
 */
export function hasRemovedSimfbCopyThreads(
  version: X86SimVersion | null | undefined,
): boolean {
  return isVersionAtLeast(version, SIMFB_COPY_THREADS_REMOVED_MIN_VERSION);
}

/**
 * Returns `true` iff legacy `SIMFB_COPY_THREADS=4` should be injected (`x86sim < 0.20.0` only).
 * Omitted when `x86sim >= 0.20.0` or when version is unknown (`v0.20.0+` is the default target).
 */
export function shouldInjectLegacySimfbCopyThreads(
  version: X86SimVersion | null | undefined,
): boolean {
  if (!version) return false;
  return !hasRemovedSimfbCopyThreads(version);
}

/**
 * Resolve whether `X86SIM_A64_JITCACHE_AUTOSAVE=0` / `X86SIM_A64_AOT_LIVE=0` should be injected.
 * Explicit `true`/`false` overrides always win; otherwise single-slot nodes (`maxActiveSlots <= 1`)
 * allow live JIT training and multi-slot nodes guard only `< 0.19.1` (or unknown versions).
 */
export function shouldDisableSharedJitCacheAutosave(options: {
  explicit?: boolean;
  maxActiveSlots?: number;
  version?: X86SimVersion | null;
}): boolean {
  if (typeof options.explicit === "boolean") {
    return options.explicit;
  }
  if ((options.maxActiveSlots ?? 1) <= 1) {
    return false;
  }
  return !hasPidnsJitCacheTmpFix(options.version ?? null);
}

export function execFileAsync(
  bin: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  timeoutMs = 30_000,
  options?: { stdinText?: string; redactSecret?: boolean },
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolvePromise, reject) => {
    const child = execFile(
      bin,
      args,
      { env, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const secret = options?.redactSecret ? options.stdinText : undefined;
        const sanitize = (text: string) =>
          secret && secret.length > 0
            ? text.split(secret).join("[REDACTED]")
            : text;
        if (err) {
          const safeStderr = sanitize(stderr).trim();
          const safeMsg = sanitize(err.message);
          reject(
            new Error(
              `Command failed (${bin} ${args.join(" ")}): ${safeMsg}${safeStderr ? ` | stderr: ${safeStderr}` : ""}`,
            ),
          );
          return;
        }
        resolvePromise({ stdout: sanitize(stdout), stderr: sanitize(stderr) });
      },
    );
    if (options?.stdinText !== undefined && child.stdin) {
      child.stdin.on("error", () => {
        // Ignore EPIPE when child exits before consuming stdin.
      });
      child.stdin.end(options.stdinText);
    }
  });
}

/**
 * Probe the installed `x86sim` binary version via `x86sim --version` (bounded timeout, fail-safe `null`).
 */
export async function detectX86SimVersion(
  binary: X86SimBinaryResolution,
  options?: { baseEnv?: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<X86SimVersion | null> {
  const env: NodeJS.ProcessEnv = { ...(options?.baseEnv ?? process.env) };
  if (binary.context) {
    if (!env.X86SIM_ROOT) env.X86SIM_ROOT = binary.context.x86simRoot;
    if (!env.X86SIM_APP) env.X86SIM_APP = binary.context.appVersionDir;
    if (!env.X86SIM_VERSION) env.X86SIM_VERSION = binary.context.version;
  }
  try {
    const out = await execFileAsync(
      binary.path,
      ["--version"],
      env,
      options?.timeoutMs ?? 3_000,
    );
    return parseX86SimVersion(out.stdout) ?? parseX86SimVersion(out.stderr);
  } catch {
    return null;
  }
}

/**
 * Compare version directory names numerically (e.g. `0.19.1` > `0.19.1-rc1` > `0.19.0` > `0.18.0`),
 * falling back to lexicographic order.
 */
export function compareVersionNames(a: string, b: string): number {
  const parseParts = (
    raw: string,
  ): { nums: number[]; prerelease: string | null } | null => {
    const stripped = raw.replace(/^v/i, "");
    const dashIdx = stripped.indexOf("-");
    const core = dashIdx === -1 ? stripped : stripped.slice(0, dashIdx);
    const prerelease = dashIdx === -1 ? null : stripped.slice(dashIdx + 1);
    const parts = core.split(".");
    if (parts.length === 0) return null;
    const nums: number[] = [];
    for (const p of parts) {
      if (!/^\d+$/.test(p)) return null;
      nums.push(Number.parseInt(p, 10));
    }
    return { nums, prerelease };
  };

  const pa = parseParts(a);
  const pb = parseParts(b);
  if (pa && pb) {
    const len = Math.max(pa.nums.length, pb.nums.length);
    for (let i = 0; i < len; i += 1) {
      const va = pa.nums[i] ?? 0;
      const vb = pb.nums[i] ?? 0;
      if (va !== vb) return va - vb;
    }
    if (pa.prerelease === null && pb.prerelease !== null) return 1;
    if (pa.prerelease !== null && pb.prerelease === null) return -1;
    if (pa.prerelease !== null && pb.prerelease !== null) {
      return pa.prerelease.localeCompare(pb.prerelease);
    }
    return 0;
  }
  return a.localeCompare(b);
}

/**
 * Extract `<x86simRoot>`, `<appVersionDir>`, and `<appVersionDir>/bin` from a raw launcher path
 * matching `<x86simRoot>/app/<version>/tools/launcher/target/release/x86sim`.
 */
export function extractRawLauncherContext(
  binPath: string,
): RawLauncherContext | null {
  if (basename(binPath) !== "x86sim") return null;
  const releaseDir = dirname(binPath);
  if (basename(releaseDir) !== "release") return null;
  const targetDir = dirname(releaseDir);
  if (basename(targetDir) !== "target") return null;
  const launcherDir = dirname(targetDir);
  if (basename(launcherDir) !== "launcher") return null;
  const toolsDir = dirname(launcherDir);
  if (basename(toolsDir) !== "tools") return null;
  const appVersionDir = dirname(toolsDir);
  const appDir = dirname(appVersionDir);
  if (basename(appDir) !== "app") return null;
  const x86simRoot = dirname(appDir);
  return {
    x86simRoot,
    appVersionDir,
    appBinDir: join(appVersionDir, "bin"),
    version: basename(appVersionDir),
  };
}

export async function isExecutableFile(candidate: string): Promise<boolean> {
  try {
    await access(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export async function isDirectory(candidate: string): Promise<boolean> {
  try {
    return (await stat(candidate)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Locate the highest-semver extracted raw `x86sim` binary inside
 * `<XDG_DATA_HOME or $HOME/.local/share>/x86sim/app/<version>/tools/launcher/target/release/x86sim`
 * (or legacy `<version>/x86sim`), bypassing the ~453–719 ms AppImage FUSE wrapper. Strictly read-only.
 */
export async function resolveRawX86SimBinary(options?: {
  homeDir?: string;
  xdgDataHome?: string;
  envX86SimRoot?: string;
  envBin?: string;
}): Promise<X86SimBinaryResolution> {
  if (options?.envBin?.trim()) {
    const bin = options.envBin.trim();
    const ctx = extractRawLauncherContext(bin);
    const looksExtracted =
      ctx !== null || bin.includes("/.local/share/x86sim/app/");
    return {
      path: bin,
      appImageBypassed: looksExtracted,
      estimatedOverheadSavedMs: looksExtracted ? 453 : 0,
      source: "env-override",
      context: ctx,
    };
  }

  const home = options?.homeDir ?? homedir();
  const dataHome = options?.xdgDataHome?.trim() || join(home, ".local", "share");
  const explicitRoot =
    options?.envX86SimRoot?.trim() ||
    (options?.homeDir === undefined && options?.xdgDataHome === undefined
      ? process.env.X86SIM_ROOT?.trim()
      : undefined);

  const appRoots: string[] = [];
  if (explicitRoot) {
    appRoots.push(join(explicitRoot, "app"));
  }
  const defaultAppRoot = join(dataHome, "x86sim", "app");
  if (!appRoots.includes(defaultAppRoot)) {
    appRoots.push(defaultAppRoot);
  }

  for (const appRoot of appRoots) {
    try {
      const entries = await readdir(appRoot, { withFileTypes: true });
      const candidates: Array<{ version: string; path: string }> = [];

      for (const entry of entries) {
        if (!entry.isDirectory()) continue;
        const versionDir = join(appRoot, entry.name);
        const canonicalLauncher = join(
          versionDir,
          "tools",
          "launcher",
          "target",
          "release",
          "x86sim",
        );
        if (await isExecutableFile(canonicalLauncher)) {
          candidates.push({ version: entry.name, path: canonicalLauncher });
          continue;
        }
        const directLauncher = join(versionDir, "x86sim");
        if (await isExecutableFile(directLauncher)) {
          candidates.push({ version: entry.name, path: directLauncher });
        }
      }

      if (candidates.length > 0) {
        candidates.sort((a, b) => compareVersionNames(a.version, b.version));
        const best = candidates[candidates.length - 1];
        return {
          path: best.path,
          appImageBypassed: true,
          estimatedOverheadSavedMs: 453,
          source: "raw-extracted-app",
          context: extractRawLauncherContext(best.path),
        };
      }
    } catch {
      // appRoot does not exist or is unreadable; try next candidate root.
    }
  }

  return {
    path: "x86sim",
    appImageBypassed: false,
    estimatedOverheadSavedMs: 0,
    source: "path-fallback",
    context: null,
  };
}

/**
 * Build the execution environment for raw `x86sim` invocations so `check`/`limits`/`start`/
 * `pause`/`resume` produce byte-identical behavior to the AppImage wrapper.
 * Note: `x86sim >= v0.19.0` (#812) auto-discovers its data dir when run directly, while keeping
 * `X86SIM_ROOT`/`X86SIM_APP`/`X86SIM_VERSION`/`X86SIM_SCRATCH` here preserves `< 0.19.0` support.
 */
export async function buildX86SimSpawnEnv(
  binary: X86SimBinaryResolution,
  options: {
    baseEnv?: NodeJS.ProcessEnv;
    homeDir: string;
    xdgCacheHome?: string;
    x86simScratch?: string;
    disableSharedJitCacheAutosave?: boolean;
    detectedVersion?: X86SimVersion | null;
    maxActiveSlots?: number;
  },
): Promise<{ fullEnv: NodeJS.ProcessEnv; injected: Record<string, string> }> {
  const baseEnv = options.baseEnv ?? process.env;
  const injected: Record<string, string> = { ...TUNED_X86SIM_ENV };
  const effectiveVersion =
    options.detectedVersion !== undefined
      ? options.detectedVersion
      : binary.context?.version
        ? parseX86SimVersion(binary.context.version)
        : null;

  if (shouldInjectLegacySimfbCopyThreads(effectiveVersion)) {
    for (const [key, val] of Object.entries(LEGACY_X86SIM_ENV_PRE_0_20)) {
      if (baseEnv[key] === undefined) {
        injected[key] = val;
      }
    }
  }

  const shouldDisableAutosave = shouldDisableSharedJitCacheAutosave({
    explicit: options.disableSharedJitCacheAutosave,
    maxActiveSlots: options.maxActiveSlots,
    version: options.detectedVersion,
  });

  if (shouldDisableAutosave) {
    if (baseEnv.X86SIM_A64_JITCACHE_AUTOSAVE === undefined) {
      injected.X86SIM_A64_JITCACHE_AUTOSAVE = "0";
    }
    if (baseEnv.X86SIM_A64_AOT_LIVE === undefined) {
      injected.X86SIM_A64_AOT_LIVE = "0";
    }
  }

  if (binary.context) {
    if (!baseEnv.X86SIM_ROOT) {
      injected.X86SIM_ROOT = binary.context.x86simRoot;
    }
    if (!baseEnv.X86SIM_APP) {
      injected.X86SIM_APP = binary.context.appVersionDir;
    }
    if (!baseEnv.X86SIM_VERSION) {
      injected.X86SIM_VERSION = binary.context.version;
    }
    if (!baseEnv.A64_PREFIX_HEAL) {
      injected.A64_PREFIX_HEAL = "0";
    }
    if (!baseEnv.X86SIM_DARLING_ID) {
      try {
        const darlingId = (
          await readFile(join(binary.context.appVersionDir, "DARLING_ID"), "utf8")
        ).trim();
        if (darlingId) {
          injected.X86SIM_DARLING_ID = darlingId;
        }
      } catch {
        // Optional file; ignore if absent.
      }
    }
    if (options.x86simScratch?.trim()) {
      injected.X86SIM_SCRATCH = options.x86simScratch.trim();
    } else if (options.xdgCacheHome?.trim()) {
      injected.X86SIM_SCRATCH = join(options.xdgCacheHome.trim(), "x86sim");
    } else if (!baseEnv.X86SIM_SCRATCH) {
      injected.X86SIM_SCRATCH = join(options.homeDir, ".cache", "x86sim");
    }
    if (await isDirectory(binary.context.appBinDir)) {
      const currentPath = baseEnv.PATH ?? "";
      const parts = currentPath.split(":").filter(Boolean);
      if (!parts.includes(binary.context.appBinDir)) {
        injected.PATH = currentPath
          ? `${binary.context.appBinDir}:${currentPath}`
          : binary.context.appBinDir;
      }
    }
  } else if (options.x86simScratch?.trim()) {
    injected.X86SIM_SCRATCH = options.x86simScratch.trim();
  }

  return {
    fullEnv: {
      ...baseEnv,
      ...injected,
    },
    injected,
  };
}

/** Build the 2-vCPU lean burst tuning CLI calls for auto-created burst devices. */
export function buildBurstTuningCommands(phoneName: string): string[][] {
  return [
    ["aot", "--device", phoneName, "features", "preset", "lean"],
    ["aot", "--device", phoneName, "features", "set", "wallpaper", "off"],
    ["aot", "--device", phoneName, "features", "set", "widgets", "off"],
    ["--phone", phoneName, "fidelity", "fast"],
  ];
}

export function mapX86SimDeviceState(
  rawState: string,
): "sleeping" | "frozen" | "active" {
  const lower = rawState.trim().toLowerCase();
  if (lower === "paused" || lower === "frozen") return "frozen";
  if (lower === "running" || lower === "starting" || lower === "booted") {
    return "active";
  }
  return "sleeping";
}

const IGNORED_BUNDLE_EXTENSIONS = [
  ".app",
  ".ipa",
  ".zip",
  ".plist",
  ".xcarchive",
  ".png",
  ".tar",
  ".gz",
  ".tgz",
];

function isProbableBundleId(token: string): boolean {
  if (
    token.length < 3 ||
    token.includes("/") ||
    token.includes("\\") ||
    token.includes("=") ||
    !BUNDLE_ID_RE.test(token)
  ) {
    return false;
  }
  const lower = token.toLowerCase();
  if (IGNORED_BUNDLE_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
    return false;
  }
  const parts = token.split(".");
  if (parts.length < 2) return false;
  const first = parts[0];
  if (!first || !/^[A-Za-z-]+$/.test(first)) return false;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (!p || !/^[A-Za-z0-9_-]+$/.test(p)) return false;
  }
  return true;
}

export function extractBundleIdFromInstallOutput(stdout: string): string | null {
  const trimmed = stdout.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed) as Record<string, unknown>;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      for (const key of ["bundle_id", "bundleId", "CFBundleIdentifier"]) {
        const val = parsed[key];
        if (typeof val === "string") {
          const clean = val.trim();
          if (clean && isProbableBundleId(clean)) return clean;
        }
      }
    }
  } catch {
    // Plain-text stdout; scan bottom-up below.
  }

  const lines = trimmed.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (!line) continue;
    const eqMatch = /(?:bundle_id=|bundle id:\s*)([^\s"',()]+)/i.exec(line);
    if (eqMatch) {
      const candidate = eqMatch[1].replace(/^["',()[\]:;]+|["',()[\]:;]+$/g, "");
      if (isProbableBundleId(candidate)) return candidate;
    }
    const tokens = line.split(/\s+/);
    for (let j = tokens.length - 1; j >= 0; j--) {
      const clean = tokens[j].replace(/^["',()[\]:;]+|["',()[\]:;]+$/g, "");
      if (isProbableBundleId(clean)) return clean;
    }
  }
  return null;
}

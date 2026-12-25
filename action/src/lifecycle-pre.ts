import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { basename, dirname, join, resolve, sep } from "node:path";
import {
  detectLinuxTarget,
  ensureScopedTempDir,
  locateOrInstallXrayWithMeta,
} from "./binary";
import {
  assertHttpsUrl,
  loadConfig,
  resolveStateDir,
} from "./config";
import * as core from "./core";
import { runFallbackPre } from "./fallback";
import {
  buildMinimalToolEnv,
  type LifecycleOverrides,
  readLinuxProcStartTime,
} from "./lifecycle-shared";
import {
  type PlacementHintsPayload,
  probeCloudImds,
} from "./placement";

function writePlacementHints(
  stateDir: string,
  payload: PlacementHintsPayload,
): void {
  if (
    !payload.imds &&
    !payload.cdn_cf_colo &&
    !payload.cdn_asn &&
    !payload.cdn_country &&
    !payload.passive_rtts?.length
  ) {
    return;
  }
  const outPath = join(stateDir, "placement-hints.json");
  writeFileSync(outPath, JSON.stringify(payload), {
    encoding: "utf8",
    mode: 0o600,
  });
}

export async function runPre(overrides: LifecycleOverrides = {}): Promise<void> {
  try {
    const config = loadConfig();
    const stateDir = resolveStateDir();
    const platform = overrides.platform ?? process.platform;
    const arch = overrides.arch ?? process.arch;
    const wantPlacement =
      config.detectCloudMetadata && config.enabledGroups.includes("placement");
    const wantNetwork = config.enabledGroups.includes("network");

    const imdsPromise = wantPlacement
      ? probeCloudImds({
          dmiHint: overrides.imdsDmiHint,
          timeoutMs: overrides.imdsTimeoutMs,
          fetchImpl: overrides.fetchImpl,
        })
      : Promise.resolve(null);

    if (!detectLinuxTarget(platform, arch)) {
      const imds = await imdsPromise;
      const fb = runFallbackPre(stateDir, platform, arch);
      if (imds) {
        writePlacementHints(stateDir, { imds });
      }
      core.saveState("xray_mode", "fallback");
      core.saveState("xray_state_dir", stateDir);
      core.saveState("xray_groups", config.enabledGroups.join(","));
      core.saveState("xray_pre_started_at_ms", String(fb.preStartedAtMs));
      core.info(
        `xray: non-Linux runner (${platform}/${arch}); using basic hardware fallback`,
      );
      return;
    }

    mkdirSync(stateDir, { recursive: true });
    const [located, imds] = await Promise.all([
      locateOrInstallXrayWithMeta({
        explicitPath: config.xrayPath || undefined,
        version: config.xrayVersion,
        binaryCdnUrl: config.binaryCdnUrl,
        githubReleasesBaseUrl: overrides.githubReleasesBaseUrl,
        toolCacheDir: overrides.toolCacheDir,
        skipLocalDiscovery: overrides.skipLocalDiscovery,
        platform,
        arch,
      }),
      imdsPromise,
    ]);
    const xrayBin = located.binPath;

    const hints: PlacementHintsPayload = {};
    if (imds) hints.imds = imds;
    if (located.cdnCfColo) hints.cdn_cf_colo = located.cdnCfColo;
    if (located.cdnAsn) hints.cdn_asn = located.cdnAsn;
    if (located.cdnCountry) hints.cdn_country = located.cdnCountry;
    if (wantNetwork && located.downloadRttMs !== undefined) {
      hints.passive_rtts = [
        {
          target: "releases_cdn",
          ttfb_ms: located.downloadRttMs,
          total_ms: located.downloadRttMs,
        },
      ];
    }
    writePlacementHints(stateDir, hints);

    const initArgs = [
      "init",
      "--state-dir",
      stateDir,
      "--telemetry-level",
      config.telemetryLevel,
    ];
    if (config.collect.trim()) {
      initArgs.push("--collect", config.collect.trim());
    }
    const workspace = process.env["GITHUB_WORKSPACE"]?.trim();
    if (workspace) {
      initArgs.push("--workspace", workspace);
    }
    const toolEnv = buildMinimalToolEnv();
    execFileSync(xrayBin, initArgs, {
      timeout: 2000,
      env: toolEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const sampleArgs = [
      "sample",
      "--state-dir",
      stateDir,
      "--interval-ms",
      String(config.sampleIntervalMs),
      "--telemetry-level",
      config.telemetryLevel,
    ];
    if (config.collect.trim()) {
      sampleArgs.push("--collect", config.collect.trim());
    }
    const child = spawn(xrayBin, sampleArgs, {
      detached: true,
      env: {},
      stdio: "ignore",
    });
    const daemonPid = child.pid ?? 0;
    const daemonStartTime = readLinuxProcStartTime(daemonPid) ?? "";
    child.unref();

    core.exportVariable(
      "XRAY_MARKER_FILE",
      join(stateDir, "markers.jsonl"),
    );
    core.exportVariable(
      "XRAY_ANNOTATIONS_FILE",
      join(stateDir, "annotations.jsonl"),
    );
    core.exportVariable("WARMSTASH_XRAY_BIN", xrayBin);
    // Only add the private managed xray tool-cache directory to PATH (never workspace target/*).
    const managedCacheRoot = resolve(
      overrides.toolCacheDir?.trim() ||
        process.env["RUNNER_TOOL_CACHE"]?.trim() ||
        ensureScopedTempDir("warmstash-xray-cache"),
    );
    const binDir = resolve(dirname(xrayBin));
    if (
      basename(xrayBin) === "xray" &&
      binDir.startsWith(`${managedCacheRoot}${sep}`)
    ) {
      core.addPath(binDir);
    }

    const pinnedApiBase = (
      overrides.apiBaseUrl ||
      process.env["GITHUB_API_URL"] ||
      "https://api.github.com"
    ).replace(/\/+$/, "");
    let safePinnedApiBase = "";
    try {
      safePinnedApiBase = assertHttpsUrl(pinnedApiBase, "GITHUB_API_URL")
        .toString()
        .replace(/\/+$/, "");
    } catch {
      safePinnedApiBase = "";
    }

    core.saveState("xray_mode", "linux");
    core.saveState("xray_bin", xrayBin);
    core.saveState("xray_state_dir", stateDir);
    core.saveState("xray_groups", config.enabledGroups.join(","));
    core.saveState("xray_daemon_pid", String(daemonPid));
    core.saveState("xray_daemon_start_time", daemonStartTime);
    if (safePinnedApiBase) {
      core.saveState("xray_github_api_url", safePinnedApiBase);
    }
    core.saveState("xray_pre_started_at_ms", String(Date.now()));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: pre failed open (${msg})`);
    core.saveState("xray_disabled", "true");
  }
}

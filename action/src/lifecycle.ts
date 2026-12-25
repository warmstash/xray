import { execFile, execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fetchJobSteps } from "./api";
import { uploadReportArtifact } from "./artifact";
import { assertHttpsUrl, detectLinuxTarget, ensureScopedTempDir, locateOrInstallXray } from "./binary";
import { isTelemetryDisabled, mintOidcToken, uploadXrayReport } from "./upload";
import { loadConfig, resolveOutputPaths, resolveStateDir } from "./config";
import * as core from "./core";
import {
  emitHardwareOutputs,
  type HardwareOutputs,
  runFallbackMain,
  runFallbackPost,
  runFallbackPre,
} from "./fallback";

export interface LifecycleOverrides {
  platform?: NodeJS.Platform;
  arch?: string;
  skipLocalDiscovery?: boolean;
  githubReleasesBaseUrl?: string | null;
  toolCacheDir?: string;
  apiBaseUrl?: string;
  apiTimeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function readInitOutputs(stateDir: string): HardwareOutputs | null {
  try {
    const raw = JSON.parse(
      fs.readFileSync(path.join(stateDir, "init.json"), "utf8"),
    ) as {
      hardware?: {
        cpu_model?: string;
        cpu_sku_key?: string | null;
        cpu_sku_tier?: string | null;
        logical_cpus?: number;
        kernel_release?: string;
      };
      storage?: {
        mounts?: Array<{
          path?: string;
          parent_block_dev?: string | null;
          transport?: string;
          is_ephemeral?: boolean;
        }>;
      };
    };
    const mounts = raw.storage?.mounts ?? [];
    const rootMount = mounts.find((m) => m.path === "/");
    return {
      cpuModel: raw.hardware?.cpu_model ?? "unknown",
      cpuCores: raw.hardware?.logical_cpus ?? 1,
      rootDisk: rootMount?.parent_block_dev ?? "unknown",
      kernelVersion: raw.hardware?.kernel_release ?? "unknown",
      cpuSkuKey: raw.hardware?.cpu_sku_key ?? "unknown",
      cpuSkuTier: raw.hardware?.cpu_sku_tier ?? "unknown",
      rootDiskTransport: rootMount?.transport ?? "unknown",
      hasEphemeralMnt: mounts.some((m) => m.path === "/mnt" && m.is_ephemeral === true),
    };
  } catch {
    return null;
  }
}

const PROVIDER_MARKER_ENV_KEYS = [
  "BLACKSMITH_ENV",
  "BLACKSMITH_REGION",
  "STICKYDISK_MOUNT",
  "NSC_CACHE_PATH",
  "NSC_RUNNER_ID",
  "RUNS_ON_RUNNER_NAME",
  "RUNS_ON_INSTANCE_TYPE",
  "RUNS_ON_AWS_REGION",
  "WARPBUILD_RUNNER_VER",
  "WARPBUILD_RUNNER_ID",
  "WARP_CACHE_URL",
  "UBICLOUD_RUNNER_ID",
  "UBICLOUD_PROJECT",
  "DEPOT_RUNNER_ID",
  "DEPOT_BUILD_ID",
  "TENKI_RUNNER_ID",
  "BUILDJET_RUNNER_ID",
  "CIRRUS_RUNNER_ID",
] as const;

export function buildMinimalToolEnv(
  env: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const allow = new Set([
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "GITHUB_WORKSPACE",
    "GITHUB_REPOSITORY",
    "GITHUB_WORKFLOW",
    "GITHUB_JOB",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_EVENT_NAME",
    "GITHUB_REF",
    "RUNNER_NAME",
    "RUNNER_TEMP",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "RUNNER_ENVIRONMENT",
    "ImageOS",
    "ImageVersion",
  ]);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && (allow.has(k) || k.startsWith("LC_"))) {
      out[k] = v;
    }
  }
  for (const k of PROVIDER_MARKER_ENV_KEYS) {
    if (env[k] !== undefined) {
      out[k] = "1";
    }
  }
  return out;
}

function readLinuxProcStartTime(pid: number): string | null {
  if (!Number.isFinite(pid) || pid <= 0) return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const closeIdx = stat.lastIndexOf(")");
    if (closeIdx === -1) return null;
    const fields = stat.slice(closeIdx + 2).trim().split(/\s+/);
    // field 22 in 1-based /proc/<pid>/stat is index 19 after ') '
    return fields[19] ?? null;
  } catch {
    return null;
  }
}

function readLinuxProcComm(pid: number): string | null {
  if (!Number.isFinite(pid) || pid <= 0) return null;
  try {
    return fs.readFileSync(`/proc/${pid}/comm`, "utf8").trim();
  } catch {
    return null;
  }
}

export async function runPre(overrides: LifecycleOverrides = {}): Promise<void> {
  try {
    const config = loadConfig();
    const stateDir = resolveStateDir();
    const platform = overrides.platform ?? process.platform;
    const arch = overrides.arch ?? process.arch;

    if (!detectLinuxTarget(platform, arch)) {
      const fb = runFallbackPre(stateDir, platform, arch);
      core.saveState("xray_mode", "fallback");
      core.saveState("xray_state_dir", stateDir);
      core.saveState("xray_pre_started_at_ms", String(fb.preStartedAtMs));
      core.info(
        `xray: non-Linux runner (${platform}/${arch}); using basic hardware fallback`,
      );
      return;
    }

    fs.mkdirSync(stateDir, { recursive: true });
    const xrayBin = await locateOrInstallXray({
      explicitPath: config.xrayPath || undefined,
      version: config.xrayVersion,
      binaryCdnUrl: config.binaryCdnUrl,
      githubReleasesBaseUrl: overrides.githubReleasesBaseUrl,
      toolCacheDir: overrides.toolCacheDir,
      skipLocalDiscovery: overrides.skipLocalDiscovery,
      platform,
      arch,
    });

    const initArgs = ["init", "--state-dir", stateDir, "--telemetry-level", config.telemetryLevel];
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
    const child = spawn(xrayBin, sampleArgs, {
      detached: true,
      env: {},
      stdio: "ignore",
    });
    const daemonPid = child.pid ?? 0;
    const daemonStartTime = readLinuxProcStartTime(daemonPid) ?? "";
    child.unref();

    core.exportVariable("XRAY_MARKER_FILE", path.join(stateDir, "markers.jsonl"));
    core.exportVariable("XRAY_ANNOTATIONS_FILE", path.join(stateDir, "annotations.jsonl"));
    core.exportVariable("WARMSTASH_XRAY_BIN", xrayBin);
    // Only add the private managed xray tool-cache directory to PATH (never workspace target/*).
    const managedCacheRoot = path.resolve(
      overrides.toolCacheDir?.trim() ||
        process.env["RUNNER_TOOL_CACHE"]?.trim() ||
        ensureScopedTempDir("warmstash-xray-cache"),
    );
    const binDir = path.resolve(path.dirname(xrayBin));
    if (
      path.basename(xrayBin) === "xray" &&
      binDir.startsWith(`${managedCacheRoot}${path.sep}`)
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

export function runMain(): void {
  try {
    if (core.getState("xray_disabled") === "true") {
      return;
    }
    const stateDir = core.getState("xray_state_dir");
    if (!stateDir) {
      return;
    }
    if (core.getState("xray_mode") === "fallback") {
      runFallbackMain(stateDir);
      return;
    }
    const init = readInitOutputs(stateDir);
    if (!init) {
      return;
    }
    emitHardwareOutputs(init);
    core.info(
      `xray: ${init.cpuModel} (${init.cpuCores} vCPU, ${init.cpuSkuKey}) · / on ${init.rootDisk} (${init.rootDiskTransport}) · kernel ${init.kernelVersion}`,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: main failed open (${msg})`);
  }
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function stopSamplerDaemon(
  _stateDir: string,
  spawnedPid: number,
  expectedStartTime: string,
): Promise<void> {
  // Never trust untrusted sampler.pid on disk; verify spawned PID identity via /proc before signaling.
  const pid = spawnedPid;
  if (!Number.isFinite(pid) || pid <= 0 || !isPidAlive(pid)) {
    return;
  }
  if (process.platform === "linux") {
    const comm = readLinuxProcComm(pid);
    if (!comm || comm !== "xray") {
      core.info(`xray: refusing to signal PID ${pid} (unexpected or unreadable comm="${comm}")`);
      return;
    }
    if (expectedStartTime) {
      const actualStartTime = readLinuxProcStartTime(pid);
      if (!actualStartTime || actualStartTime !== expectedStartTime) {
        core.info(
          `xray: refusing to signal PID ${pid} (start time mismatch; PID reused)`,
        );
        return;
      }
    }
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (!isPidAlive(pid)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  if (process.platform === "linux") {
    const comm = readLinuxProcComm(pid);
    const actualStartTime = readLinuxProcStartTime(pid);
    if (
      !comm ||
      comm !== "xray" ||
      (expectedStartTime && (!actualStartTime || actualStartTime !== expectedStartTime))
    ) {
      return;
    }
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // Already exited.
  }
}

function execFileAsync(
  file: string,
  args: string[],
  opts: { timeout: number; env: Record<string, string> },
): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      args,
      {
        timeout: opts.timeout,
        env: opts.env,
        stdio: ["ignore", "pipe", "pipe"],
      } as unknown as Parameters<typeof execFile>[2],
      (err) => {
        if (err) reject(err);
        else resolve();
      },
    );
  });
}

export async function runPost(overrides: LifecycleOverrides = {}): Promise<void> {
  try {
    if (core.getState("xray_disabled") === "true") {
      return;
    }
    const config = loadConfig();
    const stateDir = core.getState("xray_state_dir");
    if (!stateDir) {
      return;
    }
    if (core.getState("xray_mode") === "fallback") {
      const files = runFallbackPost(stateDir, config);
      const tasks: Array<Promise<unknown>> = [];
      if (config.artifactName && files.length > 0) {
        tasks.push(
          maybeUploadArtifact(
            config.artifactName,
            config.artifactRetentionDays,
            files,
            overrides.fetchImpl,
          ),
        );
      }
      if (config.uploadReport && files[0]) {
        tasks.push(
          uploadXrayReport({
            reportJsonPath: files[0],
            serverUrl: config.serverUrl,
            oidcAudience: config.oidcAudience,
            fetchImpl: overrides.fetchImpl,
          }),
        );
      }
      if (tasks.length > 0) {
        await Promise.all(tasks);
      }
      return;
    }

    const xrayBin = core.getState("xray_bin");
    if (!xrayBin || !fs.existsSync(xrayBin)) {
      core.info("xray: post skipped (binary unavailable)");
      return;
    }

    const daemonPid = Number.parseInt(core.getState("xray_daemon_pid") || "0", 10);
    const daemonStartTime = core.getState("xray_daemon_start_time") || "";
    const toolEnv = buildMinimalToolEnv();

    // Phase 1: overlap sampler stop, workspace forensics, Jobs API step overlay, and OIDC mint.
    const workspace = process.env["GITHUB_WORKSPACE"]?.trim();
    const forensicsArgs = [
      "forensics",
      "--state-dir",
      stateDir,
      "--telemetry-level",
      config.telemetryLevel,
    ];
    if (workspace) {
      forensicsArgs.push("--workspace", workspace);
    }

    const forensicsTask = execFileAsync(xrayBin, forensicsArgs, {
      timeout: 500,
      env: toolEnv,
    }).catch((err) => {
      core.info(
        `xray: forensics skipped (${err instanceof Error ? err.message : String(err)})`,
      );
    });

    const apiStepsTask = (async (): Promise<string | undefined> => {
      if (
        config.telemetryLevel !== "minimal" &&
        config.fetchStepNames &&
        config.githubToken
      ) {
        const preMs = Number.parseInt(
          core.getState("xray_pre_started_at_ms") || "0",
          10,
        );
        const pinnedApiBase =
          overrides.apiBaseUrl ||
          core.getState("xray_github_api_url") ||
          "https://api.github.com";
        const apiSteps = await fetchJobSteps({
          token: config.githubToken,
          repository: process.env["GITHUB_REPOSITORY"] || "",
          runId: process.env["GITHUB_RUN_ID"] || "",
          runAttempt: process.env["GITHUB_RUN_ATTEMPT"] || undefined,
          runnerName: process.env["RUNNER_NAME"] || undefined,
          preStartedAtMs: preMs > 0 ? preMs : undefined,
          apiBaseUrl: pinnedApiBase,
          timeoutMs: overrides.apiTimeoutMs ?? 3000,
          fetchImpl: overrides.fetchImpl,
        });
        if (apiSteps) {
          const outPath = path.join(stateDir, "api-steps.json");
          fs.writeFileSync(outPath, JSON.stringify(apiSteps), {
            encoding: "utf8",
            mode: 0o600,
          });
          return outPath;
        }
      }
      return undefined;
    })();

    const oidcMintTask = (async (): Promise<string | null | undefined> => {
      if (!config.uploadReport || isTelemetryDisabled(process.env)) {
        return undefined;
      }
      try {
        return await mintOidcToken(
          config.oidcAudience,
          process.env,
          overrides.fetchImpl ?? fetch,
          3000,
        );
      } catch {
        return null;
      }
    })();

    const [, , apiStepsPath, preMintedToken] = await Promise.all([
      stopSamplerDaemon(stateDir, daemonPid, daemonStartTime),
      forensicsTask,
      apiStepsTask,
      oidcMintTask,
    ]);

    const { reportJsonPath, reportMdPath, reportHtmlPath } = resolveOutputPaths(
      stateDir,
      config.reportPath,
    );
    const reportArgs = [
      "report",
      "--state-dir",
      stateDir,
      "--out-json",
      reportJsonPath,
      "--out-md",
      reportMdPath,
    ];
    if (config.writeHtml) {
      reportArgs.push("--out-html", reportHtmlPath);
    }
    if (apiStepsPath) {
      reportArgs.push("--api-steps", apiStepsPath);
    }
    if (config.summaryTitle) {
      reportArgs.push("--summary-title", config.summaryTitle);
    }

    const stdout = execFileSync(xrayBin, reportArgs, {
      timeout: 2500,
      env: toolEnv,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const summary = JSON.parse(stdout.trim()) as ReportSummaryJson;

    if (config.writeSummary && fs.existsSync(summary.report_md_path)) {
      const md = fs.readFileSync(summary.report_md_path, "utf8");
      core.appendSummary(md);
    }

    const init = readInitOutputs(stateDir);
    if (init) {
      emitHardwareOutputs(init);
    }
    core.setOutput("report-json-path", summary.report_json_path);
    core.setOutput("report-md-path", summary.report_md_path);
    if (summary.report_html_path) {
      core.setOutput("report-html-path", summary.report_html_path);
    }
    core.setOutput("avg-active-cores", String(summary.avg_active_cores));
    core.setOutput("peak-mem-used-mib", String(summary.peak_mem_used_mib));
    core.setOutput("min-root-avail-mib", String(summary.min_root_avail_mib ?? 0));
    core.setOutput("net-rx-mib", String(summary.net_rx_mib));
    core.setOutput("net-tx-mib", String(summary.net_tx_mib));
    core.setOutput("top-bottleneck", summary.top_bottleneck);
    core.setOutput("findings-count", String(summary.findings_count));
    core.setOutput("runner-provider", summary.runner_provider ?? "unknown");
    core.info(
      `xray: avg ${summary.avg_active_cores} cores, peak ${summary.peak_mem_used_mib} MiB RAM, ${summary.findings_count} finding(s), top=${summary.top_bottleneck}`,
    );

    const postUploads: Array<Promise<unknown>> = [];
    if (config.artifactName) {
      const uploadFiles = [summary.report_json_path, summary.report_md_path];
      if (summary.report_html_path) {
        uploadFiles.push(summary.report_html_path);
      }
      postUploads.push(
        maybeUploadArtifact(
          config.artifactName,
          config.artifactRetentionDays,
          uploadFiles,
          overrides.fetchImpl,
        ),
      );
    }

    if (config.uploadReport) {
      postUploads.push(
        uploadXrayReport({
          reportJsonPath: summary.report_json_path,
          serverUrl: config.serverUrl,
          oidcAudience: config.oidcAudience,
          fetchImpl: overrides.fetchImpl,
          preMintedToken,
        }),
      );
    }
    if (postUploads.length > 0) {
      await Promise.all(postUploads);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: post failed open (${msg})`);
  }
}

interface ReportSummaryJson {
  report_json_path: string;
  report_md_path: string;
  report_html_path?: string;
  avg_active_cores: number;
  peak_mem_used_mib: number;
  min_root_avail_mib: number | null;
  net_rx_mib: number;
  net_tx_mib: number;
  top_bottleneck: string;
  findings_count: number;
  runner_provider?: string;
}

async function maybeUploadArtifact(
  artifactName: string,
  retentionDays: number,
  filePaths: string[],
  fetchImpl?: typeof fetch,
): Promise<void> {
  try {
    const uploaded = await uploadReportArtifact({
      artifactName,
      filePaths,
      retentionDays,
      fetchImpl,
    });
    if (uploaded) {
      core.setOutput("artifact-id", uploaded.artifactId);
      core.info(
        `xray: uploaded artifact "${artifactName}" (id=${uploaded.artifactId}, ${uploaded.fileCount} file(s), ${uploaded.sizeBytes} B)`,
      );
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    core.info(`xray: artifact upload failed open (${msg})`);
  }
}

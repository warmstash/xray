import { execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fetchJobSteps } from "./api";
import { uploadReportArtifact } from "./artifact";
import { detectLinuxTarget, locateOrInstallXray } from "./binary";
import { uploadXrayReport } from "./upload";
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
    execFileSync(xrayBin, initArgs, {
      timeout: 2000,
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
      stdio: "ignore",
    });
    const daemonPid = child.pid ?? 0;
    child.unref();

    core.exportVariable("XRAY_MARKER_FILE", path.join(stateDir, "markers.jsonl"));
    core.exportVariable("XRAY_ANNOTATIONS_FILE", path.join(stateDir, "annotations.jsonl"));
    core.exportVariable("WARMSTASH_XRAY_BIN", xrayBin);
    if (path.basename(xrayBin) === "xray") {
      core.addPath(path.dirname(xrayBin));
    }

    core.saveState("xray_mode", "linux");
    core.saveState("xray_bin", xrayBin);
    core.saveState("xray_state_dir", stateDir);
    core.saveState("xray_daemon_pid", String(daemonPid));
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

async function stopSamplerDaemon(stateDir: string, fallbackPid: number): Promise<void> {
  let pid = fallbackPid;
  const pidFile = path.join(stateDir, "sampler.pid");
  if (fs.existsSync(pidFile)) {
    const parsed = Number.parseInt(fs.readFileSync(pidFile, "utf8").trim(), 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      pid = parsed;
    }
  }
  if (!Number.isFinite(pid) || pid <= 0 || !isPidAlive(pid)) {
    return;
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
    await new Promise((r) => setTimeout(r, 50));
  }
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // Already exited.
  }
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
      if (config.artifactName && files.length > 0) {
        await maybeUploadArtifact(config.artifactName, config.artifactRetentionDays, files, overrides.fetchImpl);
      }
      return;
    }

    const xrayBin = core.getState("xray_bin");
    if (!xrayBin || !fs.existsSync(xrayBin)) {
      core.info("xray: post skipped (binary unavailable)");
      return;
    }

    const daemonPid = Number.parseInt(core.getState("xray_daemon_pid") || "0", 10);
    await stopSamplerDaemon(stateDir, daemonPid);

    // Bounded workspace forensics (fail-open).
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
    try {
      execFileSync(xrayBin, forensicsArgs, {
        timeout: 500,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      core.info(
        `xray: forensics skipped (${err instanceof Error ? err.message : String(err)})`,
      );
    }

    // Optional single-call GitHub Jobs API step-name overlay (fail-open).
    let apiStepsPath: string | undefined;
    if (config.fetchStepNames && config.githubToken) {
      const preMs = Number.parseInt(
        core.getState("xray_pre_started_at_ms") || "0",
        10,
      );
      const apiSteps = await fetchJobSteps({
        token: config.githubToken,
        repository: process.env["GITHUB_REPOSITORY"] || "",
        runId: process.env["GITHUB_RUN_ID"] || "",
        runAttempt: process.env["GITHUB_RUN_ATTEMPT"] || undefined,
        runnerName: process.env["RUNNER_NAME"] || undefined,
        preStartedAtMs: preMs > 0 ? preMs : undefined,
        apiBaseUrl: overrides.apiBaseUrl,
        timeoutMs: overrides.apiTimeoutMs ?? 3000,
        fetchImpl: overrides.fetchImpl,
      });
      if (apiSteps) {
        apiStepsPath = path.join(stateDir, "api-steps.json");
        fs.writeFileSync(apiStepsPath, JSON.stringify(apiSteps), "utf8");
      }
    }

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

    if (config.artifactName) {
      const uploadFiles = [summary.report_json_path, summary.report_md_path];
      if (summary.report_html_path) {
        uploadFiles.push(summary.report_html_path);
      }
      await maybeUploadArtifact(
        config.artifactName,
        config.artifactRetentionDays,
        uploadFiles,
        overrides.fetchImpl,
      );
    }

    if (config.uploadReport) {
      await uploadXrayReport({
        reportJsonPath: summary.report_json_path,
        serverUrl: config.serverUrl,
        oidcAudience: config.oidcAudience,
        fetchImpl: overrides.fetchImpl,
      });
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

import { execFile, execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type ApiStepsInput, fetchJobStepsWithMeta } from "./api";
import { uploadReportArtifact } from "./artifact";
import { type ActionConfig, loadPostConfig, resolveOutputPaths } from "./config";
import * as core from "./core";
import { emitHardwareOutputs, runFallbackPost, setOutputs } from "./fallback";
import {
  buildMinimalToolEnv,
  type LifecycleOverrides,
  readInitOutputs,
  readLinuxProcComm,
  readLinuxProcStartTime,
} from "./lifecycle-shared";
import type { PlacementHintsPayload } from "./placement";
import {
  isTelemetryDisabled,
  mintOidcToken,
  type UploadStatus,
  uploadXrayReportDetailed,
  XRAY_APP_URL,
} from "./upload";

function appendCloudSummaryNotice(status: UploadStatus, writeSummary: boolean): void {
  if (!writeSummary) return;
  if (status === "uploaded") {
    core.appendSummary(
      `\n<sub>Aggregated 30-day trends, runner lottery &amp; 1 Hz timelines → <a href="${XRAY_APP_URL}">app.warmstash.com/xray</a></sub>\n`,
    );
  } else if (status === "uploaded_unverified" || status === "oidc_unavailable") {
    core.appendSummary(
      `\n<sub>Unlock your private 30-day dashboard &amp; 1 Hz timelines: add <code>permissions: { id-token: write }</code> to verify this repo and open <a href="${XRAY_APP_URL}">app.warmstash.com/xray</a>.</sub>\n`,
    );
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

function sameProcess(pid: number, expectedStartTime: string): boolean {
  if (process.platform !== "linux") return true;
  const comm = readLinuxProcComm(pid);
  if (comm !== "xray") return false;
  if (!expectedStartTime) return true;
  return readLinuxProcStartTime(pid) === expectedStartTime;
}

async function stopSamplerDaemon(pid: number, expectedStartTime: string): Promise<void> {
  if (!Number.isFinite(pid) || pid <= 0 || !isPidAlive(pid)) return;
  if (!sameProcess(pid, expectedStartTime)) {
    core.info(`xray: refusing to signal PID ${pid} (identity mismatch)`);
    return;
  }
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }
  const deadline = Date.now() + 3000;
  while (Date.now() < deadline && isPidAlive(pid)) {
    await new Promise((r) => setTimeout(r, 10));
  }
  if (isPidAlive(pid) && sameProcess(pid, expectedStartTime)) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already exited.
    }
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

function readPlacementHints(filePath: string): PlacementHintsPayload | null {
  try {
    return JSON.parse(readFileSync(filePath, "utf8")) as PlacementHintsPayload;
  } catch {
    return null;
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
  cloud_provider?: string;
  runner_region?: string;
  runner_zone?: string;
  instance_type?: string;
  queue_wait_ms?: number;
}

async function maybeUploadArtifact(
  config: ActionConfig,
  filePaths: string[],
  fetchImpl?: typeof fetch,
): Promise<void> {
  if (!config.artifactName || filePaths.length === 0) return;
  try {
    const uploaded = await uploadReportArtifact({
      artifactName: config.artifactName,
      filePaths,
      retentionDays: config.artifactRetentionDays,
      fetchImpl,
    });
    if (uploaded) {
      core.setOutput("artifact-id", uploaded.artifactId);
      core.info(
        `xray: uploaded artifact "${config.artifactName}" (id=${uploaded.artifactId}, ${uploaded.fileCount} file(s), ${uploaded.sizeBytes} B)`,
      );
    }
  } catch (err) {
    core.info(`xray: artifact upload failed open (${String(err)})`);
  }
}

async function maybeFetchSteps(
  hintsPath: string,
  config: ActionConfig,
  overrides: LifecycleOverrides,
): Promise<ApiStepsInput | null> {
  if (
    !config.enabledGroups.includes("github") ||
    !config.fetchStepNames ||
    !config.githubToken
  ) {
    return null;
  }
  const preMs = Number.parseInt(core.getState("xray_pre_started_at_ms") || "0", 10);
  const result = await fetchJobStepsWithMeta({
    token: config.githubToken,
    repository: process.env["GITHUB_REPOSITORY"] || "",
    runId: process.env["GITHUB_RUN_ID"] || "",
    runAttempt: process.env["GITHUB_RUN_ATTEMPT"] || undefined,
    runnerName: process.env["RUNNER_NAME"] || undefined,
    preStartedAtMs: preMs > 0 ? preMs : undefined,
    apiBaseUrl:
      overrides.apiBaseUrl ||
      core.getState("xray_github_api_url") ||
      "https://api.github.com",
    timeoutMs: overrides.apiTimeoutMs ?? 3000,
    fetchImpl: overrides.fetchImpl,
  });
  if (result && config.enabledGroups.includes("network")) {
    try {
      const existing = readPlacementHints(hintsPath) ?? {};
      const rtts = Array.isArray(existing.passive_rtts) ? existing.passive_rtts : [];
      rtts.push({ target: "github_api", ttfb_ms: result.rttMs, total_ms: result.rttMs });
      existing.passive_rtts = rtts;
      writeFileSync(hintsPath, JSON.stringify(existing), { mode: 0o600 });
    } catch {
      // Fail open on passive RTT append
    }
  }
  return result?.data ?? null;
}

export async function runPost(overrides: LifecycleOverrides = {}): Promise<void> {
  try {
    if (core.getState("xray_disabled") === "true") return;
    const config = loadPostConfig();
    const stateDir = core.getState("xray_state_dir");
    if (!stateDir) return;
    const hintsPath = join(stateDir, "placement-hints.json");

    if (core.getState("xray_mode") === "fallback") {
      const apiSteps = await maybeFetchSteps(hintsPath, config, overrides);
      const files = runFallbackPost(stateDir, config, {
        apiSteps,
        placementHints: existsSync(hintsPath) ? readPlacementHints(hintsPath) : null,
      });
      const tasks: Array<Promise<unknown>> = [];
      if (config.artifactName && files.length > 0) {
        tasks.push(maybeUploadArtifact(config, files, overrides.fetchImpl));
      }
      if (config.uploadReport && files[0]) {
        tasks.push(
          uploadXrayReportDetailed({
            reportJsonPath: files[0],
            serverUrl: config.serverUrl,
            oidcAudience: config.oidcAudience,
            fetchImpl: overrides.fetchImpl,
          }).then((status) => appendCloudSummaryNotice(status, config.writeSummary)),
        );
      }
      if (tasks.length > 0) await Promise.all(tasks);
      return;
    }

    const xrayBin = core.getState("xray_bin");
    if (!xrayBin || !existsSync(xrayBin)) {
      core.info("xray: post skipped (binary unavailable)");
      return;
    }

    const daemonPid = Number.parseInt(core.getState("xray_daemon_pid") || "0", 10);
    const daemonStartTime = core.getState("xray_daemon_start_time") || "";
    const toolEnv = buildMinimalToolEnv();

    const forensicsTask = config.enabledGroups.includes("workspace")
      ? (() => {
          const args = [
            "forensics",
            "--state-dir",
            stateDir,
            "--telemetry-level",
            config.telemetryLevel,
          ];
          if (config.collect.trim()) args.push("--collect", config.collect.trim());
          const ws = process.env["GITHUB_WORKSPACE"]?.trim();
          if (ws) args.push("--workspace", ws);
          return execFileAsync(xrayBin, args, {
            timeout: 500,
            env: toolEnv,
          }).catch((err) => {
            core.info(`xray: forensics skipped (${String(err)})`);
          });
        })()
      : Promise.resolve();

    const oidcMintTask = (async (): Promise<string | null | undefined> => {
      if (!config.uploadReport || isTelemetryDisabled(process.env)) return undefined;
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

    const [, , apiSteps, preMintedToken] = await Promise.all([
      stopSamplerDaemon(daemonPid, daemonStartTime),
      forensicsTask,
      maybeFetchSteps(hintsPath, config, overrides),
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
    if (config.writeHtml) reportArgs.push("--out-html", reportHtmlPath);
    if (apiSteps) {
      const apiStepsPath = join(stateDir, "api-steps.json");
      writeFileSync(apiStepsPath, JSON.stringify(apiSteps), { mode: 0o600 });
      reportArgs.push("--api-steps", apiStepsPath);
    }
    if (existsSync(hintsPath)) reportArgs.push("--placement-json", hintsPath);
    if (config.summaryTitle) reportArgs.push("--summary-title", config.summaryTitle);

    const s = JSON.parse(
      execFileSync(xrayBin, reportArgs, {
        timeout: 2500,
        env: toolEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim(),
    ) as ReportSummaryJson;

    if (config.writeSummary && existsSync(s.report_md_path)) {
      core.appendSummary(readFileSync(s.report_md_path, "utf8"));
    }

    const init = readInitOutputs(stateDir);
    if (init) emitHardwareOutputs(init);
    setOutputs([
      ["report-json-path", s.report_json_path],
      ["report-md-path", s.report_md_path],
      ["report-html-path", s.report_html_path],
      ["avg-active-cores", s.avg_active_cores],
      ["peak-mem-used-mib", s.peak_mem_used_mib],
      ["min-root-avail-mib", s.min_root_avail_mib ?? 0],
      ["net-rx-mib", s.net_rx_mib],
      ["net-tx-mib", s.net_tx_mib],
      ["top-bottleneck", s.top_bottleneck],
      ["findings-count", s.findings_count],
      ["runner-provider", s.runner_provider ?? "unknown"],
      ["cloud-provider", s.cloud_provider],
      ["runner-region", s.runner_region],
      ["runner-zone", s.runner_zone],
      ["instance-type", s.instance_type],
      ["queue-wait-ms", s.queue_wait_ms],
    ]);
    core.info(
      `xray: avg ${s.avg_active_cores} cores, peak ${s.peak_mem_used_mib} MiB RAM, ${s.findings_count} finding(s), top=${s.top_bottleneck}`,
    );

    const postUploads: Array<Promise<unknown>> = [];
    if (config.artifactName) {
      const files = [s.report_json_path, s.report_md_path];
      if (s.report_html_path) files.push(s.report_html_path);
      postUploads.push(maybeUploadArtifact(config, files, overrides.fetchImpl));
    }
    if (config.uploadReport) {
      postUploads.push(
        uploadXrayReportDetailed({
          reportJsonPath: s.report_json_path,
          serverUrl: config.serverUrl,
          oidcAudience: config.oidcAudience,
          fetchImpl: overrides.fetchImpl,
          preMintedToken,
        }).then((status) => appendCloudSummaryNotice(status, config.writeSummary)),
      );
    }
    if (postUploads.length > 0) await Promise.all(postUploads);
  } catch (err) {
    core.info(`xray: post failed open (${String(err)})`);
  }
}

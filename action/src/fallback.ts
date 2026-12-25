import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ActionConfig } from "./config";
import { resolveOutputPaths } from "./config";
import * as core from "./core";

export interface FallbackInit {
  osFamily: "darwin" | "windows";
  arch: string;
  cpuModel: string;
  cpuCores: number;
  memTotalMib: number;
  kernelRelease: string;
  preStartedAtUtc: string;
  preStartedAtMs: number;
}

function osFamilyOf(platform: NodeJS.Platform): "darwin" | "windows" {
  return platform === "darwin" ? "darwin" : "windows";
}

function fallbackInitPath(stateDir: string): string {
  return path.join(stateDir, "fallback-init.json");
}

export function runFallbackPre(
  stateDir: string,
  platform: NodeJS.Platform,
  arch: string,
): FallbackInit {
  fs.mkdirSync(stateDir, { recursive: true });
  const cpus = os.cpus();
  const nowMs = Date.now();
  const info: FallbackInit = {
    osFamily: osFamilyOf(platform),
    arch,
    cpuModel: cpus[0]?.model?.trim() || `${platform}-${arch}`,
    cpuCores: Math.max(1, cpus.length),
    memTotalMib: Math.floor(os.totalmem() / (1024 * 1024)),
    kernelRelease: os.release(),
    preStartedAtUtc: new Date(nowMs).toISOString(),
    preStartedAtMs: nowMs,
  };
  fs.writeFileSync(fallbackInitPath(stateDir), JSON.stringify(info), "utf8");
  return info;
}

export function readFallbackInit(stateDir: string): FallbackInit | null {
  try {
    return JSON.parse(
      fs.readFileSync(fallbackInitPath(stateDir), "utf8"),
    ) as FallbackInit;
  } catch {
    return null;
  }
}

export interface HardwareOutputs {
  cpuModel: string;
  cpuCores: number;
  rootDisk: string;
  kernelVersion: string;
  cpuSkuKey: string;
  cpuSkuTier: string;
  rootDiskTransport: string;
  hasEphemeralMnt: boolean;
}

export function emitHardwareOutputs(hw: HardwareOutputs): void {
  core.setOutput("cpu-model", hw.cpuModel);
  core.setOutput("cpu-cores", String(hw.cpuCores));
  core.setOutput("root-disk", hw.rootDisk);
  core.setOutput("kernel-version", hw.kernelVersion);
  core.setOutput("cpu-sku-key", hw.cpuSkuKey);
  core.setOutput("cpu-sku-tier", hw.cpuSkuTier);
  core.setOutput("root-disk-transport", hw.rootDiskTransport);
  core.setOutput("has-ephemeral-mnt", hw.hasEphemeralMnt ? "true" : "false");
}

export function runFallbackMain(stateDir: string): void {
  const init = readFallbackInit(stateDir);
  if (!init) {
    return;
  }
  emitHardwareOutputs({
    cpuModel: init.cpuModel,
    cpuCores: init.cpuCores,
    rootDisk: "unknown",
    kernelVersion: init.kernelRelease,
    cpuSkuKey: "unknown",
    cpuSkuTier: "unknown",
    rootDiskTransport: "unknown",
    hasEphemeralMnt: false,
  });
  core.info(
    `xray: ${init.cpuModel} (${init.cpuCores} vCPU, unknown) · / on unknown (unknown) · kernel ${init.kernelRelease}`,
  );
}

function inferFallbackProvider(runnerEnv: string | undefined, runnerName: string | undefined): {
  provider: string;
  confidence: string;
  evidence: string[];
} | null {
  const env = runnerEnv?.trim().toLowerCase() ?? "";
  const name = runnerName?.trim() ?? "";
  const lowName = name.toLowerCase();
  if (lowName.startsWith("github actions")) {
    return { provider: "github-hosted", confidence: "high", evidence: [`runner_name:${name}`] };
  }
  const known: Array<[string, string]> = [
    ["blacksmith", "blacksmith"],
    ["nscloud", "namespace"],
    ["namespace", "namespace"],
    ["runs-on", "runs-on"],
    ["warpbuild", "warpbuild"],
    ["ubicloud", "ubicloud"],
    ["depot", "depot"],
    ["tenki", "tenki"],
    ["buildjet", "buildjet"],
    ["cirrus", "cirrus"],
  ];
  for (const [needle, id] of known) {
    if (lowName.includes(needle)) {
      return { provider: id, confidence: "medium", evidence: [`runner_name:${name}`] };
    }
  }
  if (env === "github-hosted") {
    return {
      provider: "github-hosted",
      confidence: "high",
      evidence: ["env:RUNNER_ENVIRONMENT=github-hosted"],
    };
  }
  if (env === "self-hosted") {
    return {
      provider: "self-hosted",
      confidence: "medium",
      evidence: ["env:RUNNER_ENVIRONMENT=self-hosted"],
    };
  }
  return null;
}

export function runFallbackPost(stateDir: string, config: ActionConfig): string[] {
  const init = readFallbackInit(stateDir);
  if (!init) {
    core.info("xray: fallback-init.json missing; skipping fallback summary");
    return [];
  }
  const endedMs = Date.now();
  const durationMs = Math.max(0, endedMs - init.preStartedAtMs);
  const { reportJsonPath, reportMdPath } = resolveOutputPaths(
    stateDir,
    config.reportPath,
  );
  const runnerEnv = process.env["RUNNER_ENVIRONMENT"]?.trim() || null;
  const runnerName = process.env["RUNNER_NAME"]?.trim() || null;
  const detected = inferFallbackProvider(runnerEnv ?? undefined, runnerName ?? undefined);

  const report = {
    schema_version: "1.0",
    xray_version: "0.1.0",
    telemetry_level: config.telemetryLevel,
    run_context: {
      repository: process.env["GITHUB_REPOSITORY"] || null,
      repository_id: null,
      workflow: process.env["GITHUB_WORKFLOW"] || null,
      job_id_hint: process.env["GITHUB_JOB"] || null,
      job_name: null,
      run_id: process.env["GITHUB_RUN_ID"]
        ? Number.parseInt(process.env["GITHUB_RUN_ID"], 10) || null
        : null,
      run_attempt: process.env["GITHUB_RUN_ATTEMPT"]
        ? Number.parseInt(process.env["GITHUB_RUN_ATTEMPT"], 10) || null
        : null,
      event_name: process.env["GITHUB_EVENT_NAME"] || null,
      git_ref: process.env["GITHUB_REF"] || null,
      runner_name: process.env["RUNNER_NAME"] || null,
      runner_os: process.env["RUNNER_OS"] || init.osFamily,
      runner_arch: process.env["RUNNER_ARCH"] || init.arch,
      runner_image_os: process.env["ImageOS"] || null,
      runner_image_version: process.env["ImageVersion"] || null,
      runner_environment: runnerEnv,
      ...(detected
        ? {
            runner_provider: detected.provider,
            runner_provider_confidence: detected.confidence,
            runner_provider_evidence: detected.evidence,
          }
        : {}),
      step_name_source: "fallback",
      pre_started_at_utc: init.preStartedAtUtc,
      post_ended_at_utc: new Date(endedMs).toISOString(),
      job_duration_ms: durationMs,
    },
    hardware: {
      os_family: init.osFamily,
      arch: init.arch,
      cpu_vendor: null,
      cpu_model: init.cpuModel,
      cpu_sku_key: null,
      cpu_sku_tier: null,
      cpu_reference_index: null,
      logical_cpus: init.cpuCores,
      physical_cores: null,
      hypervisor: null,
      dmi_sys_vendor: null,
      dmi_product_name: null,
      dmi_bios_version: null,
      kernel_release: init.kernelRelease,
      kernel_advisories: [],
      mem_total_mib: init.memTotalMib,
      swap_total_mib: 0,
      erofs_loaded: false,
      overlay_loaded: false,
      psi_available: false,
      region_hint: null,
      asn_hint: null,
    },
    storage: {
      mounts: [],
      workspace_mount_path: null,
      workspace_dev_id: null,
      tmp_dev_id: null,
      shm_dev_id: null,
      cross_device_workspace_tmp: false,
      network_interfaces: [],
    },
    samples: [],
    steps: [],
    process_spans: [],
    workspace_forensics: null,
    amdahl: null,
    findings: [],
    collector_meta: {
      sample_interval_ms: config.sampleIntervalMs,
      proc_poll_interval_ms: Math.min(250, config.sampleIntervalMs),
      samples_collected: 0,
      samples_dropped: 0,
      process_spans_total: 0,
      process_spans_capped: false,
      sampler_cpu_ms: 0,
      sampler_cpu_pct: 0,
      sampler_peak_rss_kib: 0,
      forensics_ms: 0,
      warnings: [
        "1 Hz /proc + PSI profiling is Linux-only in warmstash/xray v1",
      ],
    },
  };

  const escapeMdPlain = (raw: string): string =>
    raw
      .replace(/[\r\n\t]/g, " ")
      .replace(/`/g, "'")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .trim();
  const title = escapeMdPlain(config.summaryTitle || "warmstash/xray · Job Flight Recorder");
  const durSecs = (durationMs / 1000).toFixed(1);
  const ramGib = (init.memTotalMib / 1024).toFixed(1);
  const md = [
    `## ${title}`,
    "",
    `- **Platform:** \`${escapeMdPlain(init.osFamily)}\` (\`${escapeMdPlain(init.arch)}\`) · **Duration:** \`${durSecs}s\``,
    `- **CPU:** \`${escapeMdPlain(init.cpuModel)}\` · \`${init.cpuCores}\` vCPU · **RAM:** \`${ramGib} GiB\``,
    `- **Kernel/OS Release:** \`${escapeMdPlain(init.kernelRelease)}\``,
    "",
    "> [!NOTE]",
    "> 1 Hz `/proc`, PSI, disk, network, and process-tree profiling are Linux-only in `warmstash/xray` v1. This matrix runner emitted a basic hardware and duration card without failing the job.",
    "",
  ].join("\n");

  fs.mkdirSync(path.dirname(reportJsonPath), { recursive: true });
  fs.mkdirSync(path.dirname(reportMdPath), { recursive: true });
  fs.writeFileSync(reportJsonPath, JSON.stringify(report), "utf8");
  fs.writeFileSync(reportMdPath, md, "utf8");
  if (config.writeSummary) {
    core.appendSummary(md);
  }

  emitHardwareOutputs({
    cpuModel: init.cpuModel,
    cpuCores: init.cpuCores,
    rootDisk: "unknown",
    kernelVersion: init.kernelRelease,
    cpuSkuKey: "unknown",
    cpuSkuTier: "unknown",
    rootDiskTransport: "unknown",
    hasEphemeralMnt: false,
  });
  core.setOutput("report-json-path", reportJsonPath);
  core.setOutput("report-md-path", reportMdPath);
  core.setOutput("avg-active-cores", "0");
  core.setOutput("peak-mem-used-mib", "0");
  core.setOutput("min-root-avail-mib", "0");
  core.setOutput("net-rx-mib", "0");
  core.setOutput("net-tx-mib", "0");
  core.setOutput("top-bottleneck", "none");
  core.setOutput("findings-count", "0");
  core.setOutput("runner-provider", detected?.provider ?? "unknown");
  return [reportJsonPath, reportMdPath];
}

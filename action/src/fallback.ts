import { mkdirSync, readFileSync, statfsSync, writeFileSync } from "node:fs";
import { cpus as osCpus, release as osRelease, totalmem } from "node:os";
import { dirname, join } from "node:path";
import type { ApiStepsInput } from "./api";
import type { ActionConfig } from "./config";
import { resolveOutputPaths } from "./config";
import * as core from "./core";
import type { PlacementHintsPayload } from "./placement";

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

const initPath = (dir: string) => join(dir, "fallback-init.json");

export const setOutputs = (pairs: Array<[string, string | number | undefined | null]>) => {
  for (const [k, v] of pairs) {
    if (v !== undefined && v !== null && v !== "") core.setOutput(k, String(v));
  }
};

export function runFallbackPre(
  stateDir: string,
  platform: NodeJS.Platform,
  arch: string,
): FallbackInit {
  mkdirSync(stateDir, { recursive: true });
  const cpus = osCpus();
  const nowMs = Date.now();
  const info: FallbackInit = {
    osFamily: platform === "darwin" ? "darwin" : "windows",
    arch,
    cpuModel: cpus[0]?.model?.trim() || `${platform}-${arch}`,
    cpuCores: Math.max(1, cpus.length),
    memTotalMib: Math.floor(totalmem() / 1_048_576),
    kernelRelease: osRelease(),
    preStartedAtUtc: new Date(nowMs).toISOString(),
    preStartedAtMs: nowMs,
  };
  writeFileSync(initPath(stateDir), JSON.stringify(info), "utf8");
  return info;
}

export function readFallbackInit(stateDir: string): FallbackInit | null {
  try {
    return JSON.parse(readFileSync(initPath(stateDir), "utf8")) as FallbackInit;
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
  cloudProvider?: string;
  runnerRegion?: string;
  runnerZone?: string;
  instanceType?: string;
  queueWaitMs?: number;
}

export function emitHardwareOutputs(hw: HardwareOutputs): void {
  setOutputs([
    ["cpu-model", hw.cpuModel],
    ["cpu-cores", hw.cpuCores],
    ["root-disk", hw.rootDisk],
    ["kernel-version", hw.kernelVersion],
    ["cpu-sku-key", hw.cpuSkuKey],
    ["cpu-sku-tier", hw.cpuSkuTier],
    ["root-disk-transport", hw.rootDiskTransport],
    ["has-ephemeral-mnt", hw.hasEphemeralMnt ? "true" : "false"],
    ["cloud-provider", hw.cloudProvider],
    ["runner-region", hw.runnerRegion],
    ["runner-zone", hw.runnerZone],
    ["instance-type", hw.instanceType],
    ["queue-wait-ms", hw.queueWaitMs],
  ]);
}

export function runFallbackMain(stateDir: string): void {
  const init = readFallbackInit(stateDir);
  if (!init) return;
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

function inferFallbackProvider(runnerEnv?: string, runnerName?: string) {
  const knownProviders =
    "blacksmith:blacksmith nscloud:namespace namespace:namespace runs-on:runs-on warpbuild:warpbuild ubicloud:ubicloud depot:depot tenki:tenki buildjet:buildjet cirrus:cirrus".split(
      " ",
    );
  const env = runnerEnv?.trim().toLowerCase() ?? "";
  const name = runnerName?.trim() ?? "";
  const low = name.toLowerCase();
  if (low.startsWith("github actions")) {
    return { provider: "github-hosted", confidence: "high", evidence: [`runner_name:${name}`] };
  }
  for (const pair of knownProviders) {
    const [needle, id] = pair.split(":");
    if (needle && id && low.includes(needle)) {
      return { provider: id, confidence: "medium", evidence: [`runner_name:${name}`] };
    }
  }
  if (env === "github-hosted" || env === "self-hosted") {
    return {
      provider: env,
      confidence: env === "github-hosted" ? "high" : "medium",
      evidence: [`env:RUNNER_ENVIRONMENT=${env}`],
    };
  }
  return null;
}

const ZERO_STEP = {
  sample_count: 0,
  avg_active_cores: 0,
  p95_active_cores: 0,
  max_single_core_pct: 0,
  cpu_user_pct: 0,
  cpu_sys_pct: 0,
  cpu_iowait_pct: 0,
  cpu_steal_pct: 0,
  peak_mem_used_mib: 0,
  min_mem_avail_mib: 0,
  peak_swap_used_mib: 0,
  disk_read_mib: 0,
  disk_write_mib: 0,
  disk_io_util_avg_pct: 0,
  net_rx_mib: 0,
  net_tx_mib: 0,
  bottleneck_badge: "none",
};

function statRootMount() {
  try {
    const st = statfsSync("/");
    const b = Number(st.bsize);
    const total = Math.floor((Number(st.blocks) * b) / 1_048_576);
    const avail = Math.floor((Number(st.bavail) * b) / 1_048_576);
    const inodes = Number(st.files);
    const free = Number(st.ffree);
    return {
      path: "/",
      dev_id: 0,
      transport: "unknown",
      total_mib: total,
      start_avail_mib: avail,
      min_avail_mib: avail,
      end_avail_mib: avail,
      ...(inodes > 0
        ? {
            inodes_total: inodes,
            start_avail_inodes: free,
            min_avail_inodes: free,
            end_avail_inodes: free,
          }
        : {}),
    };
  } catch {
    return null;
  }
}

export interface FallbackPostExtras {
  apiSteps?: ApiStepsInput | null;
  placementHints?: PlacementHintsPayload | null;
}

export function runFallbackPost(
  stateDir: string,
  config: ActionConfig,
  extras: FallbackPostExtras = {},
): string[] {
  const init = readFallbackInit(stateDir);
  if (!init) {
    core.info("xray: fallback-init.json missing; skipping fallback summary");
    return [];
  }
  const endedMs = Date.now();
  const durationMs = Math.max(0, endedMs - init.preStartedAtMs);
  const { reportJsonPath, reportMdPath } = resolveOutputPaths(stateDir, config.reportPath);
  const env = process.env;
  const runnerEnv = env["RUNNER_ENVIRONMENT"]?.trim() || undefined;
  const detected = inferFallbackProvider(runnerEnv, env["RUNNER_NAME"]);
  const api = extras.apiSteps ?? null;
  const h = extras.placementHints ?? null;
  const queueWaitMs =
    api?.created_at && api.started_at
      ? Math.max(0, Date.parse(api.started_at) - Date.parse(api.created_at))
      : undefined;
  const validQueue =
    queueWaitMs !== undefined && Number.isFinite(queueWaitMs) ? queueWaitMs : undefined;

  const placement =
    h && (h.imds || h.cdn_cf_colo || h.cdn_asn || h.cdn_country)
      ? {
          ...h.imds,
          ...(h.cdn_cf_colo ? { cf_colo: h.cdn_cf_colo } : {}),
          ...(h.cdn_asn ? { asn: h.cdn_asn } : {}),
          ...(h.cdn_country ? { country: h.cdn_country } : {}),
        }
      : undefined;

  const steps = (api?.steps ?? []).map((st, index) => {
    const s = st.started_at ? Math.max(0, Date.parse(st.started_at) - init.preStartedAtMs) : 0;
    const e = st.completed_at ? Math.max(s, Date.parse(st.completed_at) - init.preStartedAtMs) : s;
    return {
      ...ZERO_STEP,
      index,
      api_step_number: st.number,
      name: st.name,
      name_source: "github_api",
      bucket: "other",
      conclusion: st.conclusion ?? null,
      start_ms: Number.isFinite(s) ? s : 0,
      end_ms: Number.isFinite(e) ? e : 0,
      duration_ms: Number.isFinite(s) && Number.isFinite(e) ? e - s : 0,
      skipped: st.conclusion === "skipped",
    };
  });

  const rootMount = statRootMount();
  const report = {
    schema_version: "1.0",
    xray_version: "1.0.0",
    telemetry_level: config.telemetryLevel,
    telemetry_groups: config.enabledGroups,
    run_context: {
      repository: env["GITHUB_REPOSITORY"],
      workflow: env["GITHUB_WORKFLOW"],
      job_id_hint: env["GITHUB_JOB"],
      job_name: api?.job_name,
      run_id: Number.parseInt(env["GITHUB_RUN_ID"] || "", 10) || undefined,
      run_attempt: Number.parseInt(env["GITHUB_RUN_ATTEMPT"] || "", 10) || undefined,
      event_name: env["GITHUB_EVENT_NAME"],
      git_ref: env["GITHUB_REF"],
      runner_name: env["RUNNER_NAME"],
      runner_os: env["RUNNER_OS"] || init.osFamily,
      runner_arch: env["RUNNER_ARCH"] || init.arch,
      runner_image_os: env["ImageOS"],
      runner_image_version: env["ImageVersion"],
      runner_environment: runnerEnv,
      ...(api?.runner_labels?.length ? { runner_labels: api.runner_labels } : {}),
      ...(api?.runner_group ? { runner_group: api.runner_group } : {}),
      ...(validQueue !== undefined ? { queue_wait_ms: validQueue } : {}),
      ...(detected
        ? {
            runner_provider: detected.provider,
            runner_provider_confidence: detected.confidence,
            runner_provider_evidence: detected.evidence,
          }
        : {}),
      step_name_source: api ? "github_api" : "fallback",
      pre_started_at_utc: init.preStartedAtUtc,
      post_ended_at_utc: new Date(endedMs).toISOString(),
      job_duration_ms: durationMs,
    },
    hardware: {
      os_family: init.osFamily,
      arch: init.arch,
      cpu_model: init.cpuModel,
      logical_cpus: init.cpuCores,
      kernel_release: init.kernelRelease,
      mem_total_mib: init.memTotalMib,
    },
    ...(placement ? { placement } : {}),
    storage: {
      mounts: rootMount ? [rootMount] : [],
      ...(rootMount ? { workspace_mount_path: "/" } : {}),
    },
    samples: [],
    steps,
    findings: [],
    collector_meta: {
      sample_interval_ms: config.sampleIntervalMs,
      proc_poll_interval_ms: Math.min(250, config.sampleIntervalMs),
      samples_collected: 0,
      samples_dropped: 0,
      process_spans_total: 0,
      sampler_cpu_ms: 0,
      sampler_cpu_pct: 0,
      sampler_peak_rss_kib: 0,
      warnings: ["1 Hz /proc + PSI profiling is Linux-only in warmstash/xray v1"],
    },
  };

  const esc = (raw: string) =>
    raw.replace(/[\r\n\t]/g, " ").replace(/`/g, "'").replace(/</g, "&lt;").replace(/>/g, "&gt;").trim();
  const md = [
    `## ${esc(config.summaryTitle || "warmstash/xray · Job Flight Recorder")}`,
    "",
    `- **Platform:** \`${esc(init.osFamily)}\` (\`${esc(init.arch)}\`) · **Duration:** \`${(durationMs / 1000).toFixed(1)}s\``,
    `- **CPU:** \`${esc(init.cpuModel)}\` · \`${init.cpuCores}\` vCPU · **RAM:** \`${(init.memTotalMib / 1024).toFixed(1)} GiB\``,
    `- **Kernel/OS Release:** \`${esc(init.kernelRelease)}\``,
    "",
    "> [!NOTE]",
    "> 1 Hz `/proc`, PSI, disk, network, and process-tree profiling are Linux-only in `warmstash/xray` v1. This matrix runner emitted a basic hardware and duration card without failing the job.",
    "",
  ].join("\n");

  mkdirSync(dirname(reportJsonPath), { recursive: true });
  mkdirSync(dirname(reportMdPath), { recursive: true });
  writeFileSync(reportJsonPath, JSON.stringify(report), "utf8");
  writeFileSync(reportMdPath, md, "utf8");
  if (config.writeSummary) core.appendSummary(md);

  emitHardwareOutputs({
    cpuModel: init.cpuModel,
    cpuCores: init.cpuCores,
    rootDisk: "unknown",
    kernelVersion: init.kernelRelease,
    cpuSkuKey: "unknown",
    cpuSkuTier: "unknown",
    rootDiskTransport: "unknown",
    hasEphemeralMnt: false,
    cloudProvider: placement?.cloud_provider,
    runnerRegion: placement?.region,
    runnerZone: placement?.availability_zone,
    instanceType: placement?.instance_type,
    queueWaitMs: validQueue,
  });
  setOutputs([
    ["report-json-path", reportJsonPath],
    ["report-md-path", reportMdPath],
    ["avg-active-cores", 0],
    ["peak-mem-used-mib", 0],
    ["min-root-avail-mib", rootMount?.min_avail_mib ?? 0],
    ["net-rx-mib", 0],
    ["net-tx-mib", 0],
    ["top-bottleneck", "none"],
    ["findings-count", 0],
    ["runner-provider", detected?.provider ?? "unknown"],
  ]);
  return [reportJsonPath, reportMdPath];
}

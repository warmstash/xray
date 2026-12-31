import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { HardwareOutputs } from "./fallback";

export interface LifecycleOverrides {
  platform?: NodeJS.Platform;
  arch?: string;
  skipLocalDiscovery?: boolean;
  githubReleasesBaseUrl?: string | null;
  toolCacheDir?: string;
  apiBaseUrl?: string;
  apiTimeoutMs?: number;
  fetchImpl?: typeof fetch;
  imdsDmiHint?: string | null;
  imdsTimeoutMs?: number;
}

export function readInitOutputs(stateDir: string): HardwareOutputs | null {
  try {
    const raw = JSON.parse(
      readFileSync(join(stateDir, "init.json"), "utf8"),
    ) as {
      hardware?: {
        cpu_model?: string;
        cpu_sku_key?: string | null;
        cpu_sku_tier?: string | null;
        logical_cpus?: number;
        kernel_release?: string;
      };
      local_placement?: {
        cloud_provider?: string | null;
        region?: string | null;
        availability_zone?: string | null;
        instance_type?: string | null;
      } | null;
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
    const hw = raw.hardware;
    const lp = raw.local_placement;
    return {
      cpuModel: hw?.cpu_model ?? "unknown",
      cpuCores: hw?.logical_cpus ?? 1,
      rootDisk: rootMount?.parent_block_dev ?? "unknown",
      kernelVersion: hw?.kernel_release ?? "unknown",
      cpuSkuKey: hw?.cpu_sku_key ?? "unknown",
      cpuSkuTier: hw?.cpu_sku_tier ?? "unknown",
      rootDiskTransport: rootMount?.transport ?? "unknown",
      hasEphemeralMnt: mounts.some(
        (m) => m.path === "/mnt" && m.is_ephemeral === true,
      ),
      cloudProvider: lp?.cloud_provider ?? undefined,
      runnerRegion: lp?.region ?? undefined,
      runnerZone: lp?.availability_zone ?? undefined,
      instanceType: lp?.instance_type ?? undefined,
    };
  } catch {
    return null;
  }
}

export function buildMinimalToolEnv(
  env: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  const allowEnv = new Set(
    "PATH HOME TMPDIR TEMP TMP LANG LC_ALL LC_CTYPE GITHUB_WORKSPACE GITHUB_REPOSITORY GITHUB_WORKFLOW GITHUB_JOB GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_EVENT_NAME GITHUB_REF GITHUB_SHA GITHUB_BASE_REF GITHUB_HEAD_REF GITHUB_REF_TYPE GITHUB_WORKFLOW_REF GITHUB_RUN_NUMBER GITHUB_ACTOR RUNNER_NAME RUNNER_TEMP RUNNER_TOOL_CACHE RUNNER_OS RUNNER_ARCH RUNNER_ENVIRONMENT ImageOS ImageVersion".split(
      " ",
    ),
  );
  const markerKeys =
    "BLACKSMITH_ENV STICKYDISK_MOUNT NSC_CACHE_PATH NSC_RUNNER_ID RUNS_ON_RUNNER_NAME WARPBUILD_RUNNER_VER WARPBUILD_RUNNER_ID WARP_CACHE_URL UBICLOUD_RUNNER_ID UBICLOUD_PROJECT DEPOT_RUNNER_ID DEPOT_BUILD_ID TENKI_RUNNER_ID BUILDJET_RUNNER_ID CIRRUS_RUNNER_ID CODEBUILD_BUILD_ID CODEBUILD_BUILD_ARN CODEBUILD_SRC_DIR CODEBUILD_INITIATOR ACTIONS_RUNNER_POD_NAME KUBERNETES_SERVICE_HOST SPRINTERS_JOB_ID FLY_MACHINE_ID FLY_ALLOC_ID FLY_APP_NAME ORKA_VM_NAME TART_VM_NAME ECS_CONTAINER_METADATA_URI_V4 ECS_CONTAINER_METADATA_URI NOMAD_ALLOC_ID".split(
      " ",
    );
  const regionKeys =
    "BLACKSMITH_REGION RUNS_ON_AWS_REGION RUNS_ON_INSTANCE_TYPE WARPBUILD_REGION NSC_REGION DEPOT_REGION UBICLOUD_REGION SPRINTERS_REGION FLY_REGION NOMAD_REGION".split(
      " ",
    );
  const safeRegionRe = /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,40}$/;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(env)) {
    if (v !== undefined && (allowEnv.has(k) || k.startsWith("LC_"))) {
      out[k] = v;
    }
  }
  for (const k of markerKeys) {
    if (env[k] !== undefined) out[k] = "1";
  }
  if (env["ACT"] === "true") out["ACT"] = "1";
  for (const k of regionKeys) {
    const raw = env[k]?.trim();
    if (raw !== undefined) {
      out[k] = safeRegionRe.test(raw) ? raw : "1";
    }
  }
  if (
    env["CODEBUILD_BUILD_ID"] !== undefined ||
    env["CODEBUILD_BUILD_ARN"] !== undefined ||
    env["ECS_CONTAINER_METADATA_URI_V4"] !== undefined ||
    env["ECS_CONTAINER_METADATA_URI"] !== undefined
  ) {
    for (const k of ["AWS_REGION", "AWS_DEFAULT_REGION"]) {
      const raw = env[k]?.trim();
      if (raw !== undefined && safeRegionRe.test(raw)) out[k] = raw;
    }
  }
  return out;
}

export function readLinuxProcStartTime(pid: number): string | null {
  if (!Number.isFinite(pid) || pid <= 0) return null;
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    const i = stat.lastIndexOf(")");
    return i === -1 ? null : (stat.slice(i + 2).trim().split(/\s+/)[19] ?? null);
  } catch {
    return null;
  }
}

export function readLinuxProcComm(pid: number): string | null {
  if (!Number.isFinite(pid) || pid <= 0) return null;
  try {
    return readFileSync(`/proc/${pid}/comm`, "utf8").trim();
  } catch {
    return null;
  }
}

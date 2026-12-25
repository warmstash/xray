import { chmodSync, lstatSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import * as core from "./core";
import {
  type CollectorGroup,
  presetGroups,
  resolveCollectorGroups,
  type TelemetryLevel,
} from "./groups";

export type { CollectorGroup, TelemetryLevel };
export { presetGroups, resolveCollectorGroups };

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

export function assertHttpsUrl(
  rawUrl: string,
  label: string,
  env: NodeJS.ProcessEnv = process.env,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid ${label} "${rawUrl}": must be a valid URL`);
  }
  if (
    parsed.protocol === "https:" ||
    (parsed.protocol === "http:" &&
      (isLoopbackHost(parsed.hostname) ||
        env["WARMSTASH_ALLOW_INSECURE_HTTP"] === "1"))
  ) {
    return parsed;
  }
  throw new Error(
    `Insecure ${label} "${rawUrl}" rejected: https:// is required`,
  );
}

export interface ActionConfig {
  githubToken: string;
  fetchStepNames: boolean;
  telemetryLevel: TelemetryLevel;
  collect: string;
  enabledGroups: CollectorGroup[];
  detectCloudMetadata: boolean;
  writeSummary: boolean;
  writeHtml: boolean;
  summaryTitle: string;
  reportPath: string;
  sampleIntervalMs: number;
  artifactName: string;
  artifactRetentionDays: number;
  xrayVersion: string;
  xrayPath: string;
  binaryCdnUrl: string;
  uploadReport: boolean;
  serverUrl: string;
  oidcAudience: string;
}

function parseBool(raw: string, defaultValue: boolean): boolean {
  const low = raw.toLowerCase();
  if (low === "true" || low === "1" || low === "yes") return true;
  if (low === "false" || low === "0" || low === "no") return false;
  return defaultValue;
}

function parseTelemetryLevel(raw: string): TelemetryLevel {
  const v = raw.trim().toLowerCase();
  return v === "minimal" || v === "lite" || v === "deep" ? v : "standard";
}

function parseIntClamped(raw: string, fallback: number, min: number, max: number): number {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
}

function loadSharedConfig(enabledGroups: CollectorGroup[], detectCloudMetadata: boolean): ActionConfig {
  const rawCdn = process.env["INPUT_BINARY-CDN-URL"];
  const githubToken = core.getInput("github-token");
  if (githubToken) core.setSecret(githubToken);
  return {
    githubToken,
    fetchStepNames: parseBool(core.getInput("fetch-step-names"), true),
    telemetryLevel: parseTelemetryLevel(core.getInput("telemetry-level")),
    collect: core.getInput("collect"),
    enabledGroups,
    detectCloudMetadata,
    writeSummary: parseBool(core.getInput("write-summary"), true),
    writeHtml: parseBool(core.getInput("write-html"), true),
    summaryTitle: core.getInput("summary-title"),
    reportPath: core.getInput("report-path"),
    sampleIntervalMs: parseIntClamped(core.getInput("sample-interval-ms"), 1000, 250, 5000),
    artifactName: core.getInput("artifact-name"),
    artifactRetentionDays: parseIntClamped(core.getInput("artifact-retention-days"), 0, 0, Number.MAX_SAFE_INTEGER),
    xrayVersion: core.getInput("xray-version") || "latest",
    xrayPath: core.getInput("xray-path"),
    binaryCdnUrl: rawCdn === undefined ? "https://releases.warmstash.com" : rawCdn.trim(),
    uploadReport: parseBool(core.getInput("upload-report"), true),
    serverUrl: core.getInput("server-url") || "https://ingest.warmstash.com",
    oidcAudience: core.getInput("oidc-audience") || "warmstash.com",
  };
}

export function loadConfig(): ActionConfig {
  const level = parseTelemetryLevel(core.getInput("telemetry-level"));
  const collect = core.getInput("collect");
  const groups = resolveCollectorGroups(level, collect, core.info);
  return loadSharedConfig(groups, parseBool(core.getInput("detect-cloud-metadata"), true));
}

export function loadPostConfig(): ActionConfig {
  const level = parseTelemetryLevel(core.getInput("telemetry-level"));
  const saved = core.getState("xray_groups").trim();
  const groups: CollectorGroup[] = saved
    ? (saved.split(",").filter(Boolean) as CollectorGroup[])
    : level === "minimal"
      ? ["system"]
      : ["system", "placement", "github", "processes", "network", "workspace"];
  return loadSharedConfig(groups, false);
}

export function resolveStateDir(env: NodeJS.ProcessEnv = process.env): string {
  const dir = mkdtempSync(
    join(env["RUNNER_TEMP"]?.trim() || tmpdir(), "warmstash-xray-"),
  );
  if (process.platform !== "win32") {
    try {
      chmodSync(dir, 0o700);
    } catch {
      // Best-effort tightening
    }
  }
  return dir;
}

export interface OutputPaths {
  reportJsonPath: string;
  reportMdPath: string;
  reportHtmlPath: string;
}

function isWithinDir(candidate: string, root: string): boolean {
  const rel = relative(root, candidate);
  return !rel || (!rel.startsWith("..") && !isAbsolute(rel));
}

export function resolveOutputPaths(
  stateDir: string,
  reportPathInput: string,
): OutputPaths {
  const trimmed = reportPathInput.trim();
  const base = (dir: string): OutputPaths => ({
    reportJsonPath: join(dir, "xray-report.json"),
    reportMdPath: join(dir, "xray-summary.md"),
    reportHtmlPath: join(dir, "xray-report.html"),
  });
  if (!trimmed) return base(stateDir);
  const resolved = resolve(trimmed);
  const allowedRoots = [
    stateDir,
    process.env["GITHUB_WORKSPACE"] || "",
    process.env["RUNNER_TEMP"] || "",
    tmpdir(),
  ]
    .filter(Boolean)
    .map((r) => resolve(r));
  if (!allowedRoots.some((root) => isWithinDir(resolved, root))) {
    throw new Error(
      `report-path "${reportPathInput}" escapes allowed workspace/temp directories`,
    );
  }
  let isDir = trimmed.endsWith("/") || trimmed.endsWith("\\");
  try {
    const lst = lstatSync(resolved);
    if (lst.isSymbolicLink()) {
      throw new Error(`report-path "${reportPathInput}" must not be a symlink`);
    }
    if (!isDir) isDir = lst.isDirectory();
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }
  if (isDir) return base(resolved);
  const stem = resolved.endsWith(".json") ? resolved.slice(0, -5) : resolved;
  return {
    reportJsonPath: `${stem}.json`,
    reportMdPath: `${stem}.md`,
    reportHtmlPath: `${stem}.html`,
  };
}

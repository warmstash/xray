import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as core from "./core";

export type TelemetryLevel = "standard" | "minimal";

export interface ActionConfig {
  githubToken: string;
  fetchStepNames: boolean;
  telemetryLevel: TelemetryLevel;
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
  if (!raw) {
    return defaultValue;
  }
  const low = raw.toLowerCase();
  if (low === "true" || low === "1" || low === "yes") {
    return true;
  }
  if (low === "false" || low === "0" || low === "no") {
    return false;
  }
  return defaultValue;
}

function parseTelemetryLevel(raw: string): TelemetryLevel {
  return raw.toLowerCase() === "minimal" ? "minimal" : "standard";
}

function parseIntervalMs(raw: string): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed)) {
    return 1000;
  }
  return Math.min(5000, Math.max(250, parsed));
}

function parseNonNegativeInt(raw: string, defaultValue: number): number {
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return defaultValue;
  }
  return parsed;
}

export function loadConfig(): ActionConfig {
  const rawCdn = process.env["INPUT_BINARY-CDN-URL"];
  const binaryCdnUrl =
    rawCdn === undefined ? "https://releases.warmstash.com" : rawCdn.trim();

  return {
    githubToken: core.getInput("github-token"),
    fetchStepNames: parseBool(core.getInput("fetch-step-names"), true),
    telemetryLevel: parseTelemetryLevel(core.getInput("telemetry-level")),
    writeSummary: parseBool(core.getInput("write-summary"), true),
    writeHtml: parseBool(core.getInput("write-html"), true),
    summaryTitle: core.getInput("summary-title"),
    reportPath: core.getInput("report-path"),
    sampleIntervalMs: parseIntervalMs(core.getInput("sample-interval-ms")),
    artifactName: core.getInput("artifact-name"),
    artifactRetentionDays: parseNonNegativeInt(
      core.getInput("artifact-retention-days"),
      0,
    ),
    xrayVersion: core.getInput("xray-version") || "latest",
    xrayPath: core.getInput("xray-path"),
    binaryCdnUrl,
    uploadReport: parseBool(core.getInput("upload-report"), false),
    serverUrl: core.getInput("server-url") || "https://ingest.warmstash.com",
    oidcAudience: core.getInput("oidc-audience") || "warmstash.com",
  };
}

export function resolveStateDir(env: NodeJS.ProcessEnv = process.env): string {
  const base = env["RUNNER_TEMP"]?.trim() || os.tmpdir();
  const key = [
    env["GITHUB_RUN_ID"] ?? "local",
    env["GITHUB_RUN_ATTEMPT"] ?? "1",
    env["GITHUB_JOB"] ?? "job",
    env["GITHUB_ACTION"] ?? "xray",
  ].join(":");
  const hash = crypto.createHash("sha256").update(key).digest("hex").slice(0, 12);
  return path.join(base, `warmstash-xray-${hash}`);
}

export interface OutputPaths {
  reportJsonPath: string;
  reportMdPath: string;
  reportHtmlPath: string;
}

export function resolveOutputPaths(
  stateDir: string,
  reportPathInput: string,
): OutputPaths {
  const trimmed = reportPathInput.trim();
  if (!trimmed) {
    return {
      reportJsonPath: path.join(stateDir, "xray-report.json"),
      reportMdPath: path.join(stateDir, "xray-summary.md"),
      reportHtmlPath: path.join(stateDir, "xray-report.html"),
    };
  }
  const resolved = path.resolve(trimmed);
  let isDir = trimmed.endsWith("/") || trimmed.endsWith("\\");
  if (!isDir) {
    try {
      isDir = fs.existsSync(resolved) && fs.statSync(resolved).isDirectory();
    } catch {
      isDir = false;
    }
  }
  if (isDir) {
    return {
      reportJsonPath: path.join(resolved, "xray-report.json"),
      reportMdPath: path.join(resolved, "xray-summary.md"),
      reportHtmlPath: path.join(resolved, "xray-report.html"),
    };
  }
  if (resolved.endsWith(".json")) {
    const stem = resolved.slice(0, -".json".length);
    return {
      reportJsonPath: resolved,
      reportMdPath: `${stem}.md`,
      reportHtmlPath: `${stem}.html`,
    };
  }
  return {
    reportJsonPath: `${resolved}.json`,
    reportMdPath: `${resolved}.md`,
    reportHtmlPath: `${resolved}.html`,
  };
}

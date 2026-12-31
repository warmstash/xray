import { chmodSync, lstatSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import * as core from "./core";
import {
  type CollectorGroup,
  presetGroups,
  resolveCollectorGroups,
  type TelemetryLevel,
} from "./groups";

export interface PinnedChecksums {
  version: string;
  sha256: Partial<Record<"linux-x64" | "linux-arm64", string>>;
}

export function loadPinnedChecksums(): PinnedChecksums | null {
  for (const p of [join(__dirname, "checksums.json"), join(__dirname, "../../dist/checksums.json")]) {
    try {
      const d = JSON.parse(readFileSync(p, "utf8")) as PinnedChecksums;
      if (d?.version && d?.sha256) return d;
    } catch {}
  }
  return null;
}

const defaultPinnedVersion = (): string => loadPinnedChecksums()?.version ?? "latest";

export type { CollectorGroup, TelemetryLevel };
export { presetGroups, resolveCollectorGroups };

function normalizeHostname(hostname: string): string {
  return hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
}

function parseIpv4Octets(h: string): [number, number] | null {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    const c = Number(v4[3]);
    const d = Number(v4[4]);
    if (a <= 255 && b <= 255 && c <= 255 && d <= 255) {
      return [a, b];
    }
    return null;
  }
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h);
  if (mapped && mapped[1]) {
    const hi = Number.parseInt(mapped[1], 16);
    return [hi >> 8, hi & 0xff];
  }
  return null;
}

function isLoopbackHost(hostname: string): boolean {
  const h = normalizeHostname(hostname);
  if (h === "localhost" || h === "::1") return true;
  const octets = parseIpv4Octets(h);
  return octets !== null && octets[0] === 127;
}

function isPrivateNetworkHost(hostname: string): boolean {
  const h = normalizeHostname(hostname);
  if (h === "host.docker.internal") return true;
  const octets = parseIpv4Octets(h);
  if (!octets) return false;
  const [a, b] = octets;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

export function assertHttpsUrl(
  rawUrl: string,
  label: string,
  env: NodeJS.ProcessEnv = process.env,
  allowPrivateHttp = false,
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
        (allowPrivateHttp && isPrivateNetworkHost(parsed.hostname)) ||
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
  previewLink: boolean;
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
    writeHtml: parseBool(core.getInput("write-html"), false),
    summaryTitle: core.getInput("summary-title"),
    reportPath: core.getInput("report-path"),
    sampleIntervalMs: parseIntClamped(core.getInput("sample-interval-ms"), 1000, 250, 5000),
    artifactName: core.getInput("artifact-name"),
    artifactRetentionDays: parseIntClamped(core.getInput("artifact-retention-days"), 0, 0, Number.MAX_SAFE_INTEGER),
    xrayVersion: core.getInput("xray-version") || defaultPinnedVersion(),
    xrayPath: core.getInput("xray-path"),
    binaryCdnUrl: rawCdn === undefined ? "https://releases.warmstash.com" : rawCdn.trim(),
    uploadReport: parseBool(core.getInput("upload-report"), true),
    previewLink: parseBool(core.getInput("preview-link"), true),
    serverUrl: core.getInput("server-url") || "https://ingest.warmstash.com",
    oidcAudience: core.getInput("oidc-audience") || "warmstash.com",
  };
}

export function loadConfig(): ActionConfig {
  const level = parseTelemetryLevel(core.getInput("telemetry-level"));
  const collect = core.getInput("collect");
  const groups = resolveCollectorGroups(level, collect, core.info);
  return loadSharedConfig(groups, parseBool(core.getInput("detect-cloud-metadata"), false));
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

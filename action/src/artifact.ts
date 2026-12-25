import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { crc32 as zlibCrc32, deflateRawSync } from "node:zlib";
import { assertHttpsUrl } from "./config";
import * as core from "./core";

export interface ZipEntryInput {
  name: string;
  data: Buffer;
}

export interface UploadArtifactOptions {
  artifactName: string;
  filePaths: string[];
  retentionDays?: number;
  resultsUrl?: string;
  runtimeToken?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxAttempts?: number;
  retryBaseDelayMs?: number;
}

export interface UploadArtifactResult {
  artifactId: string;
  sizeBytes: number;
  sha256: string;
  fileCount: number;
}

export function crc32(buf: Buffer): number {
  return zlibCrc32(buf) >>> 0;
}

/** Builds a standard DEFLATE-compressed PKZIP archive in memory (zero runtime dependencies). */
export function buildZipBuffer(entries: ZipEntryInput[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  // Fixed DOS timestamp: 2024-01-01 00:00:00 UTC for deterministic archives.
  const dosTime = 0x0000;
  const dosDate = 0x5821;
  const utf8Flag = 0x0800;
  const deflateMethod = 8;
  const versionNeeded = 20;
  const unixFileAttrs = (0o100644 << 16) >>> 0;
  const u16 = (b: Buffer, v: number, o: number) => b.writeUInt16LE(v, o);
  const u32 = (b: Buffer, v: number, o: number) => b.writeUInt32LE(v, o);

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, "/"), "utf8");
    const checksum = crc32(entry.data);
    const compressed = deflateRawSync(entry.data, { level: 1 });

    const localHeader = Buffer.alloc(30);
    u32(localHeader, 0x04034b50, 0);
    u16(localHeader, versionNeeded, 4);
    u16(localHeader, utf8Flag, 6);
    u16(localHeader, deflateMethod, 8);
    u16(localHeader, dosTime, 10);
    u16(localHeader, dosDate, 12);
    u32(localHeader, checksum, 14);
    u32(localHeader, compressed.length, 18);
    u32(localHeader, entry.data.length, 22);
    u16(localHeader, nameBuf.length, 26);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    u32(centralHeader, 0x02014b50, 0);
    u16(centralHeader, (3 << 8) | versionNeeded, 4);
    u16(centralHeader, versionNeeded, 6);
    u16(centralHeader, utf8Flag, 8);
    u16(centralHeader, deflateMethod, 10);
    u16(centralHeader, dosTime, 12);
    u16(centralHeader, dosDate, 14);
    u32(centralHeader, checksum, 16);
    u32(centralHeader, compressed.length, 20);
    u32(centralHeader, entry.data.length, 24);
    u16(centralHeader, nameBuf.length, 28);
    u32(centralHeader, unixFileAttrs, 38);
    u32(centralHeader, offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  u32(eocd, 0x06054b50, 0);
  u16(eocd, entries.length, 8);
  u16(eocd, entries.length, 10);
  u32(eocd, centralBuf.length, 12);
  u32(eocd, offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

export function validateArtifactName(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) {
    throw new Error("Artifact name cannot be empty");
  }
  if (/[\\/"':<>|*?\r\n]/.test(trimmed)) {
    throw new Error(`Invalid artifact name "${trimmed}"`);
  }
  return trimmed;
}

export interface BackendIds {
  workflowRunBackendId: string;
  workflowJobRunBackendId: string;
}

export function extractBackendIds(token: string): BackendIds {
  const parts = token.split(".");
  if (parts.length < 2 || !parts[1]) {
    throw new Error("ACTIONS_RUNTIME_TOKEN is not a valid JWT");
  }
  const payloadText = Buffer.from(parts[1], "base64url").toString("utf8");
  const payload = JSON.parse(payloadText) as { scp?: unknown };
  if (typeof payload.scp !== "string" || !payload.scp) {
    throw new Error("ACTIONS_RUNTIME_TOKEN is missing scp claim");
  }
  for (const scope of payload.scp.split(" ")) {
    const tokens = scope.split(":");
    if (tokens[0] === "Actions.Results" && tokens.length === 3 && tokens[1] && tokens[2]) {
      return {
        workflowRunBackendId: tokens[1],
        workflowJobRunBackendId: tokens[2],
      };
    }
  }
  throw new Error("ACTIONS_RUNTIME_TOKEN is missing Actions.Results scope");
}

function maskSasSignature(url: string): void {
  try {
    const parsed = new URL(url);
    const sig = parsed.searchParams.get("sig");
    if (sig) {
      core.setSecret(sig);
      core.setSecret(encodeURIComponent(sig));
    }
  } catch {
    // Ignore malformed URLs; caller will surface request failure.
  }
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || (status >= 500 && status <= 599);
}

async function fetchWithRetry(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  maxAttempts: number,
  retryBaseDelayMs: number,
): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(url, { ...init, signal: controller.signal });
      if (res.ok || !isRetryableStatus(res.status) || attempt + 1 >= maxAttempts) {
        return res;
      }
      lastErr = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
      if (attempt + 1 >= maxAttempts) {
        throw err;
      }
    } finally {
      clearTimeout(timer);
    }
    const delay = retryBaseDelayMs * (attempt + 1);
    await new Promise((r) => setTimeout(r, delay));
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

/**
 * Uploads report files via GitHub Actions Artifacts v4 (Twirp + direct BlockBlob PUT).
 * Returns `null` when `ACTIONS_RESULTS_URL` or `ACTIONS_RUNTIME_TOKEN` is absent.
 */
export async function uploadReportArtifact(
  opts: UploadArtifactOptions,
): Promise<UploadArtifactResult | null> {
  const resultsUrl = (opts.resultsUrl ?? process.env["ACTIONS_RESULTS_URL"] ?? "").trim();
  const runtimeToken = (opts.runtimeToken ?? process.env["ACTIONS_RUNTIME_TOKEN"] ?? "").trim();
  if (!resultsUrl || !runtimeToken) {
    core.info("xray: artifact upload skipped (ACTIONS_RESULTS_URL or ACTIONS_RUNTIME_TOKEN unavailable)");
    return null;
  }

  const name = validateArtifactName(opts.artifactName);
  const entries: ZipEntryInput[] = [];
  for (const filePath of opts.filePaths) {
    if (filePath && existsSync(filePath)) {
      entries.push({
        name: basename(filePath),
        data: readFileSync(filePath),
      });
    }
  }
  if (entries.length === 0) {
    core.info(`xray: artifact upload skipped (no report files found for "${name}")`);
    return null;
  }

  const origin = assertHttpsUrl(resultsUrl, "ACTIONS_RESULTS_URL").origin;
  const backendIds = extractBackendIds(runtimeToken);
  const zipBuf = buildZipBuffer(entries);
  const sha256 = createHash("sha256").update(zipBuf).digest("hex");
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const maxAttempts = opts.maxAttempts ?? 3;
  const retryBaseDelayMs = opts.retryBaseDelayMs ?? 1_000;

  const twirpPost = async <T>(method: string, body: Record<string, unknown>): Promise<T> => {
    const res = await fetchWithRetry(
      fetchImpl,
      `${origin}/twirp/github.actions.results.api.v1.ArtifactService/${method}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${runtimeToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      },
      timeoutMs,
      maxAttempts,
      retryBaseDelayMs,
    );
    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`${method} failed (${res.status}): ${errText.slice(0, 200)}`);
    }
    return (await res.json()) as T;
  };

  const baseBody = {
    workflow_run_backend_id: backendIds.workflowRunBackendId,
    workflow_job_run_backend_id: backendIds.workflowJobRunBackendId,
    name,
  };
  const createBody: Record<string, unknown> = {
    ...baseBody,
    version: 4,
    mime_type: "application/zip",
  };
  if (opts.retentionDays && opts.retentionDays > 0) {
    createBody["expires_at"] = new Date(
      Date.now() + opts.retentionDays * 86_400_000,
    ).toISOString();
  }

  const createJson = await twirpPost<{
    ok?: boolean;
    signed_upload_url?: string;
    signedUploadUrl?: string;
  }>("CreateArtifact", createBody);
  const signedUploadUrl = createJson.signed_upload_url ?? createJson.signedUploadUrl ?? "";
  if (!createJson.ok || !signedUploadUrl) {
    throw new Error("CreateArtifact response missing ok or signed_upload_url");
  }
  assertHttpsUrl(signedUploadUrl, "signedUploadUrl");
  maskSasSignature(signedUploadUrl);

  const uploadRes = await fetchWithRetry(
    fetchImpl,
    signedUploadUrl,
    {
      method: "PUT",
      headers: {
        "x-ms-blob-type": "BlockBlob",
        "Content-Type": "application/zip",
        "Content-Length": String(zipBuf.length),
      },
      body: new Uint8Array(zipBuf.buffer, zipBuf.byteOffset, zipBuf.byteLength),
    },
    timeoutMs,
    maxAttempts,
    retryBaseDelayMs,
  );
  if (!uploadRes.ok) {
    throw new Error(`Artifact blob PUT failed (${uploadRes.status})`);
  }

  const finalizeJson = await twirpPost<{
    ok?: boolean;
    artifact_id?: string | number;
    artifactId?: string | number;
  }>("FinalizeArtifact", {
    ...baseBody,
    size: String(zipBuf.length),
    hash: `sha256:${sha256}`,
  });
  const rawId = finalizeJson.artifact_id ?? finalizeJson.artifactId;
  if (!finalizeJson.ok || rawId === undefined || rawId === null) {
    throw new Error("FinalizeArtifact response missing ok or artifact_id");
  }

  return {
    artifactId: String(rawId),
    sizeBytes: zipBuf.length,
    sha256,
    fileCount: entries.length,
  };
}

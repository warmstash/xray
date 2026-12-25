import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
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

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i] ?? 0;
    crc = (CRC32_TABLE[(crc ^ b) & 0xff] ?? 0) ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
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

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name.replace(/\\/g, "/"), "utf8");
    const checksum = crc32(entry.data);
    const compressed = zlib.deflateRawSync(entry.data, { level: 1 });

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(versionNeeded, 4);
    localHeader.writeUInt16LE(utf8Flag, 6);
    localHeader.writeUInt16LE(deflateMethod, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE((3 << 8) | versionNeeded, 4);
    centralHeader.writeUInt16LE(versionNeeded, 6);
    centralHeader.writeUInt16LE(utf8Flag, 8);
    centralHeader.writeUInt16LE(deflateMethod, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(unixFileAttrs, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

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
    if (filePath && fs.existsSync(filePath)) {
      entries.push({
        name: path.basename(filePath),
        data: fs.readFileSync(filePath),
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
  const sha256 = crypto.createHash("sha256").update(zipBuf).digest("hex");
  const fetchImpl = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 30_000;
  const maxAttempts = opts.maxAttempts ?? 3;
  const retryBaseDelayMs = opts.retryBaseDelayMs ?? 1_000;

  const createBody: Record<string, unknown> = {
    workflow_run_backend_id: backendIds.workflowRunBackendId,
    workflow_job_run_backend_id: backendIds.workflowJobRunBackendId,
    name,
    version: 4,
    mime_type: "application/zip",
  };
  if (opts.retentionDays && opts.retentionDays > 0) {
    createBody["expires_at"] = new Date(
      Date.now() + opts.retentionDays * 86_400_000,
    ).toISOString();
  }

  const createRes = await fetchWithRetry(
    fetchImpl,
    `${origin}/twirp/github.actions.results.api.v1.ArtifactService/CreateArtifact`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${runtimeToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(createBody),
    },
    timeoutMs,
    maxAttempts,
    retryBaseDelayMs,
  );
  if (!createRes.ok) {
    const errText = await createRes.text().catch(() => "");
    throw new Error(`CreateArtifact failed (${createRes.status}): ${errText.slice(0, 200)}`);
  }
  const createJson = (await createRes.json()) as {
    ok?: boolean;
    signed_upload_url?: string;
    signedUploadUrl?: string;
  };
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

  const finalizeRes = await fetchWithRetry(
    fetchImpl,
    `${origin}/twirp/github.actions.results.api.v1.ArtifactService/FinalizeArtifact`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${runtimeToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        workflow_run_backend_id: backendIds.workflowRunBackendId,
        workflow_job_run_backend_id: backendIds.workflowJobRunBackendId,
        name,
        size: String(zipBuf.length),
        hash: `sha256:${sha256}`,
      }),
    },
    timeoutMs,
    maxAttempts,
    retryBaseDelayMs,
  );
  if (!finalizeRes.ok) {
    const errText = await finalizeRes.text().catch(() => "");
    throw new Error(`FinalizeArtifact failed (${finalizeRes.status}): ${errText.slice(0, 200)}`);
  }
  const finalizeJson = (await finalizeRes.json()) as {
    ok?: boolean;
    artifact_id?: string | number;
    artifactId?: string | number;
  };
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

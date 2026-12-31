import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  chmodSync,
  createWriteStream,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
  type Stats,
  type WriteStream,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createZstdDecompress } from "node:zlib";
import { assertHttpsUrl, loadPinnedChecksums } from "./config";
import * as core from "./core";
import { type CdnPlacementHeaders, parseCdnPlacementHeaders } from "./placement";

export { assertHttpsUrl };

export const DEFAULT_BINARY_CDN_BASE_URL = "https://releases.warmstash.com";
export const FALLBACK_BINARY_CDN_BASE_URL = "https://api.warmstash.com/v1/binaries";
export const DEFAULT_GITHUB_RELEASES_BASE_URL =
  "https://github.com/warmstash/xray/releases";

const MAX_CHECKSUM_BYTES = 64 * 1024;
const MAX_DECOMPRESSED_BINARY_BYTES = 32 * 1024 * 1024;
const HEADER_TIMEOUT_MS = 15_000;
const STREAM_TIMEOUT_MS = 30_000;

export class ChecksumMismatchError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ChecksumMismatchError";
  }
}

export interface LocateXrayOptions {
  explicitPath?: string;
  version?: string;
  binaryCdnUrl?: string;
  githubReleasesBaseUrl?: string | null;
  toolCacheDir?: string;
  skipLocalDiscovery?: boolean;
  platform?: NodeJS.Platform;
  arch?: string;
  authToken?: string;
  authOrigin?: string;
  pinnedSha256?: string;
}

export { loadPinnedChecksums, type PinnedChecksums } from "./config";

export interface LocateXrayResult extends CdnPlacementHeaders {
  binPath: string;
  downloadRttMs?: number;
}

const posixUid = (): number | undefined =>
  process.platform !== "win32" && typeof process.getuid === "function"
    ? process.getuid()
    : undefined;

export function isTrustedStat(stat: Stats, modeMask = 0o022): boolean {
  if (stat.isSymbolicLink()) return false;
  const uid = posixUid();
  return (
    uid === undefined ||
    ((stat.uid === uid || stat.uid === 0) && (stat.mode & modeMask) === 0)
  );
}

export function isTrustedExecutableFile(filePath: string): boolean {
  try {
    const s = lstatSync(filePath);
    return s.isFile() && s.size > 0 && isTrustedStat(s);
  } catch {
    return false;
  }
}

export function ensureScopedTempDir(prefix: string): string {
  const uid = posixUid();
  const dir = join(
    tmpdir(),
    uid === undefined ? prefix : `${prefix}-${uid}`,
  );
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (uid !== undefined) {
    let s = lstatSync(dir);
    if (s.isDirectory() && !s.isSymbolicLink() && (s.mode & 0o077) !== 0) {
      chmodSync(dir, 0o700);
      s = lstatSync(dir);
    }
    if (!s.isDirectory() || !isTrustedStat(s, 0o077)) {
      throw new Error(`Unsafe directory: ${dir}`);
    }
  }
  return dir;
}

export function detectLinuxTarget(
  platform: NodeJS.Platform = process.platform,
  arch: string = process.arch,
): "linux-x64" | "linux-arm64" | null {
  if (platform !== "linux") {
    return null;
  }
  if (arch === "arm64") {
    return "linux-arm64";
  }
  if (arch === "x64") {
    return "linux-x64";
  }
  return null;
}

function sanitizeVersion(version?: string): string {
  const trimmed = (version || "latest").trim();
  if (
    !trimmed ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("..") ||
    trimmed.includes("\0")
  ) {
    throw new Error(`Invalid xray version string: "${version}"`);
  }
  return trimmed;
}

function hasZstdDecompressor(): boolean {
  return typeof createZstdDecompress === "function";
}

function hashesEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
}

function parseSha256Text(raw: string, url: string): string {
  const firstLine = raw.trim().split(/\r?\n/)[0]?.trim() ?? "";
  const match = /^([a-fA-F0-9]{64})(?:\s|$)/.exec(firstLine);
  if (!match?.[1]) {
    throw new Error(`Invalid SHA-256 checksum from ${url}: "${firstLine}"`);
  }
  return match[1].toLowerCase();
}

function parseHeaderSha256(headers: Headers): string | null {
  const raw = headers.get("x-warmstash-sha256")?.trim();
  if (!raw) return null;
  const match = /^([a-fA-F0-9]{64})$/.exec(raw);
  return match?.[1] ? match[1].toLowerCase() : null;
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((v, k) => {
    out[k] = v;
  });
  return out;
}

async function openUrl(
  initialUrl: string,
  allowedAuthOrigin: string | undefined,
  authToken: string | undefined,
  nullOnNotFound: boolean,
): Promise<{ resp: Response; finalUrl: string; ac: AbortController } | null> {
  let currentUrl = initialUrl;
  let initialWasHttps = false;
  for (let i = 0; i <= 5; i++) {
    const parsed = assertHttpsUrl(currentUrl, "xray binary URL");
    if (i === 0) {
      initialWasHttps = parsed.protocol === "https:";
    } else if (initialWasHttps && parsed.protocol !== "https:") {
      throw new Error(
        `Refusing insecure redirect downgrade from https to ${parsed.protocol} (${currentUrl})`,
      );
    }
    const headers: Record<string, string> = {
      "User-Agent": "warmstash-xray-action/1.0",
    };
    if (authToken && allowedAuthOrigin && parsed.origin === allowedAuthOrigin) {
      headers["Authorization"] = `Bearer ${authToken}`;
    }

    const ac = new AbortController();
    const timer = setTimeout(() => {
      ac.abort(new Error(`HTTP timeout fetching ${currentUrl}`));
    }, HEADER_TIMEOUT_MS);
    let resp: Response;
    try {
      resp = await fetch(parsed, {
        method: "GET",
        headers,
        redirect: "manual",
        signal: ac.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (resp.status >= 300 && resp.status < 400) {
      const next = resp.headers.get("location");
      void resp.body?.cancel().catch(() => {});
      if (!next) {
        throw new Error(`HTTP ${resp.status} redirect missing Location from ${currentUrl}`);
      }
      currentUrl = new URL(next, currentUrl).toString();
      continue;
    }
    if (nullOnNotFound && resp.status === 404) {
      void resp.body?.cancel().catch(() => {});
      return null;
    }
    if (!resp.ok) {
      void resp.body?.cancel().catch(() => {});
      throw new Error(`HTTP ${resp.status} fetching ${currentUrl}`);
    }
    return { resp, finalUrl: currentUrl, ac };
  }
  throw new Error(`Too many redirects fetching ${initialUrl}`);
}

async function fetchTextBounded(
  url: string,
  allowedAuthOrigin: string | undefined,
  authToken: string | undefined,
): Promise<string> {
  const opened = await openUrl(url, allowedAuthOrigin, authToken, false);
  if (!opened) throw new Error(`HTTP 404 fetching ${url}`);
  const { resp, finalUrl, ac } = opened;
  const reader = resp.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  const timer = setTimeout(() => {
    const err = new Error(`Timeout reading ${finalUrl}`);
    ac.abort(err);
    void reader.cancel(err).catch(() => {});
  }, STREAM_TIMEOUT_MS);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_CHECKSUM_BYTES) {
        throw new Error(`Checksum payload exceeded limit from ${finalUrl}`);
      }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  } finally {
    clearTimeout(timer);
    void reader.cancel().catch(() => {});
  }
}

interface StreamResult extends CdnPlacementHeaders {
  compressedSha256: string;
  decompressedSha256: string;
  decompressedBytes: number;
  headerSha256: string | null;
  sourceUrl: string;
  downloadRttMs?: number;
}

function waitForDrain(
  stream: NodeJS.WritableStream,
  allowClose: boolean,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const cleanup = () => {
      stream.off("drain", onDrain);
      stream.off("error", onError);
      if (allowClose) stream.off("close", onClose);
    };
    const onDrain = () => {
      cleanup();
      resolve();
    };
    const onClose = () => {
      cleanup();
      resolve();
    };
    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    stream.on("drain", onDrain);
    stream.on("error", onError);
    if (allowClose) stream.on("close", onClose);
  });
}

function closeWriteStream(out: WriteStream): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    out.once("close", () => resolve());
    out.once("error", reject);
    out.end();
  });
}

async function streamResponseToFile(
  resp: Response,
  sourceUrl: string,
  destPath: string,
  ac: AbortController,
  zst: boolean,
): Promise<StreamResult> {
  const headerSha256 = parseHeaderSha256(resp.headers);
  const cdnHeaders = parseCdnPlacementHeaders(headersToRecord(resp.headers));
  const startedAt = Date.now();
  const compressedHash = createHash("sha256");
  const decompressedHash = zst ? createHash("sha256") : compressedHash;
  let total = 0;

  const reader = resp.body?.getReader();
  const out = createWriteStream(destPath, { mode: 0o755 });
  const decoder =
    zst && typeof createZstdDecompress === "function"
      ? (createZstdDecompress() as NodeJS.ReadWriteStream & {
          destroyed?: boolean;
          writableEnded?: boolean;
          destroy?: (err?: Error) => void;
        })
      : null;
  if (zst && !decoder) {
    out.destroy();
    void reader?.cancel().catch(() => {});
    throw new Error("Native zstd decompressor unavailable");
  }

  const timer = setTimeout(() => {
    const err = new Error(`Download timed out for ${sourceUrl}`);
    ac.abort(err);
    void reader?.cancel(err).catch(() => {});
    decoder?.destroy?.(err);
    out.destroy(err);
  }, STREAM_TIMEOUT_MS);

  const checkLimit = (n: number) => {
    total += n;
    if (total > MAX_DECOMPRESSED_BINARY_BYTES) {
      const err = new Error(
        `Downloaded binary exceeded ${MAX_DECOMPRESSED_BINARY_BYTES} bytes`,
      );
      decoder?.destroy?.(err);
      throw err;
    }
  };

  try {
    if (!decoder) {
      if (reader) {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          checkLimit(value.byteLength);
          compressedHash.update(value);
          if (!out.write(value)) await waitForDrain(out, false);
        }
      }
      await closeWriteStream(out);
    } else {
      const waitDone = new Promise<void>((resolve, reject) => {
        const done = () => {
          decoder.off("error", onErr);
          decoder.off("end", done);
          decoder.off("close", done);
          resolve();
        };
        const onErr = (err: Error) => {
          void reader?.cancel(err).catch(() => {});
          out.destroy(err);
          reject(err);
        };
        decoder.once("error", onErr);
        decoder.once("end", done);
        decoder.once("close", done);
      });
      waitDone.catch(() => {});

      const readOut = (async () => {
        for await (const chunk of decoder) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          checkLimit(buf.length);
          decompressedHash.update(buf);
          if (!out.write(buf)) await waitForDrain(out, false);
        }
        await closeWriteStream(out);
      })();

      const feedIn = (async () => {
        try {
          if (reader) {
            for (;;) {
              if (decoder.destroyed || decoder.writableEnded) break;
              const { done, value } = await reader.read();
              if (done) break;
              compressedHash.update(value);
              if (!decoder.write(value)) await waitForDrain(decoder, true);
            }
          }
        } finally {
          decoder.end();
        }
      })();

      await Promise.all([feedIn, readOut, waitDone]);
    }
  } catch (err) {
    void reader?.cancel().catch(() => {});
    decoder?.destroy?.();
    out.destroy();
    throw err;
  } finally {
    clearTimeout(timer);
  }

  const compressedSha256 = compressedHash.digest("hex").toLowerCase();
  const decompressedSha256 = zst
    ? decompressedHash.digest("hex").toLowerCase()
    : compressedSha256;
  return {
    compressedSha256,
    decompressedSha256,
    decompressedBytes: total,
    headerSha256,
    sourceUrl,
    ...cdnHeaders,
    downloadRttMs: Math.max(0, Date.now() - startedAt),
  };
}

interface BinarySource {
  binaryUrl: string;
  zstUrl: string;
  checksumUrl: string;
  allowedAuthOrigin?: string;
}

async function downloadAndVerify(
  src: BinarySource,
  authToken: string | undefined,
  cachedBinPath: string,
  pinHash?: string,
): Promise<LocateXrayResult> {
  const dir = dirname(cachedBinPath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = `${cachedBinPath}.tmp.${process.pid}.${randomBytes(4).toString("hex")}`;

  try {
    let streamed: StreamResult | undefined;
    let checksumPromise: Promise<string> | undefined;

    if (hasZstdDecompressor()) {
      const eagerSha = !pinHash && (() => {
        try {
          return new URL(src.zstUrl).hostname === "releases.warmstash.com";
        } catch {
          return false;
        }
      })();
      if (eagerSha) {
        checksumPromise = fetchTextBounded(
          src.checksumUrl,
          src.allowedAuthOrigin,
          authToken,
        );
        checksumPromise.catch(() => {});
      }
      const zstOpened = await openUrl(
        src.zstUrl,
        src.allowedAuthOrigin,
        authToken,
        true,
      ).catch(() => null);
      if (zstOpened) {
        if (!pinHash && !parseHeaderSha256(zstOpened.resp.headers) && !checksumPromise) {
          checksumPromise = fetchTextBounded(
            src.checksumUrl,
            src.allowedAuthOrigin,
            authToken,
          );
          checksumPromise.catch(() => {});
        }
        try {
          streamed = await streamResponseToFile(
            zstOpened.resp,
            src.zstUrl,
            tmpPath,
            zstOpened.ac,
            true,
          );
        } catch {
          rmSync(tmpPath, { force: true });
          streamed = undefined;
        }
      }
    }

    if (!streamed) {
      const binOpened = await openUrl(
        src.binaryUrl,
        src.allowedAuthOrigin,
        authToken,
        false,
      );
      if (!binOpened) {
        throw new Error(`HTTP 404 fetching ${src.binaryUrl}`);
      }
      if (!pinHash && !parseHeaderSha256(binOpened.resp.headers) && !checksumPromise) {
        checksumPromise = fetchTextBounded(
          src.checksumUrl,
          src.allowedAuthOrigin,
          authToken,
        );
        checksumPromise.catch(() => {});
      }
      streamed = await streamResponseToFile(
        binOpened.resp,
        src.binaryUrl,
        tmpPath,
        binOpened.ac,
        false,
      );
    }

    if (streamed.decompressedBytes === 0) {
      throw new Error(`Downloaded empty xray binary from ${streamed.sourceUrl}`);
    }

    let verifiedHex: string;
    if (pinHash) {
      if (!hashesEqualHex(pinHash, streamed.decompressedSha256)) {
        throw new ChecksumMismatchError(
          `Pinned SHA-256 mismatch for xray (${streamed.sourceUrl}): expected ${pinHash}, got ${streamed.decompressedSha256}`,
        );
      }
      verifiedHex = streamed.decompressedSha256;
    } else if (streamed.headerSha256) {
      const ok =
        hashesEqualHex(streamed.headerSha256, streamed.decompressedSha256) ||
        hashesEqualHex(streamed.headerSha256, streamed.compressedSha256);
      if (!ok) {
        throw new ChecksumMismatchError(
          `SHA-256 mismatch for xray (${streamed.sourceUrl})`,
        );
      }
      verifiedHex = streamed.decompressedSha256;
    } else {
      const text = await (checksumPromise ??
        fetchTextBounded(src.checksumUrl, src.allowedAuthOrigin, authToken));
      const expected = parseSha256Text(text, src.checksumUrl);
      const ok =
        hashesEqualHex(expected, streamed.decompressedSha256) ||
        hashesEqualHex(expected, streamed.compressedSha256);
      if (!ok) {
        throw new ChecksumMismatchError(
          `SHA-256 mismatch for xray (${streamed.sourceUrl}): expected ${expected}, got ${streamed.decompressedSha256}`,
        );
      }
      verifiedHex = streamed.decompressedSha256;
    }

    chmodSync(tmpPath, 0o755);
    renameSync(tmpPath, cachedBinPath);
    const sidecar = `${cachedBinPath}.verified.sha256`;
    rmSync(sidecar, { force: true });
    writeFileSync(sidecar, `${verifiedHex}\n`, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
    });
    return {
      binPath: cachedBinPath,
      cdnCfColo: streamed.cdnCfColo,
      cdnAsn: streamed.cdnAsn,
      cdnCountry: streamed.cdnCountry,
      downloadRttMs: streamed.downloadRttMs,
    };
  } catch (err) {
    rmSync(tmpPath, { force: true });
    throw err;
  }
}

export async function locateOrInstallXrayWithMeta(
  opts: LocateXrayOptions = {},
): Promise<LocateXrayResult> {
  const target = detectLinuxTarget(opts.platform, opts.arch);
  if (!target) {
    throw new Error("xray binary is Linux-only (x64/arm64)");
  }
  const version = sanitizeVersion(opts.version);
  const pinned = loadPinnedChecksums();
  const pinHash =
    opts.pinnedSha256?.toLowerCase() ??
    (pinned?.version === version ? pinned.sha256[target]?.toLowerCase() : undefined);

  // 1. Explicit path input.
  if (opts.explicitPath) {
    const resolved = resolve(opts.explicitPath);
    if (isTrustedExecutableFile(resolved)) {
      return { binPath: resolved };
    }
    throw new Error(
      `Configured xray-path "${opts.explicitPath}" not found or untrusted`,
    );
  }

  // 2. Local dev discovery is disabled by default; explicit opt-in only.
  const allowLocal =
    opts.skipLocalDiscovery === false ||
    process.env["WARMSTASH_XRAY_ALLOW_LOCAL_BINARY"] === "1";
  if (allowLocal && opts.skipLocalDiscovery !== true) {
    const candidates = [
      resolve("target/release/xray"),
      resolve("../target/release/xray"),
      resolve("target/debug/xray"),
      resolve("../target/debug/xray"),
    ];
    for (const c of candidates) {
      if (isTrustedExecutableFile(c)) {
        return { binPath: c };
      }
    }
  }

  // 3. Tool cache hit (in private managed directory).
  const cacheRoot =
    opts.toolCacheDir?.trim() ||
    process.env["RUNNER_TOOL_CACHE"]?.trim() ||
    ensureScopedTempDir("warmstash-xray-cache");
  const cachedBinPath = join(
    cacheRoot,
    "warmstash-xray",
    version,
    target,
    "xray",
  );
  if (isTrustedExecutableFile(cachedBinPath)) {
    const fileOk =
      !pinHash ||
      hashesEqualHex(
        createHash("sha256").update(readFileSync(cachedBinPath)).digest("hex"),
        pinHash,
      );
    if (fileOk) {
      const st = lstatSync(cachedBinPath);
      if ((st.mode & 0o111) === 0) {
        chmodSync(cachedBinPath, 0o755);
      }
      return { binPath: cachedBinPath };
    }
    rmSync(cachedBinPath, { force: true });
  }

  // 4. Remote download (edge CDN first, direct R2 fallback when using default CDN, GitHub Releases fallback).
  const sources: BinarySource[] = [];
  const cdnBase = (opts.binaryCdnUrl ?? "").trim().replace(/\/+$/, "");
  if (cdnBase) {
    const base = `${cdnBase}/xray/${encodeURIComponent(version)}/xray-${target}`;
    sources.push({
      binaryUrl: base,
      zstUrl: `${base}.zst`,
      checksumUrl: `${base}.sha256`,
      allowedAuthOrigin: opts.authOrigin,
    });
    if (cdnBase === DEFAULT_BINARY_CDN_BASE_URL) {
      const fallbackBase = `${FALLBACK_BINARY_CDN_BASE_URL}/xray/${encodeURIComponent(version)}/xray-${target}`;
      sources.push({
        binaryUrl: fallbackBase,
        zstUrl: `${fallbackBase}.zst`,
        checksumUrl: `${fallbackBase}.sha256`,
      });
    }
  }

  const ghBaseRaw =
    opts.githubReleasesBaseUrl === undefined
      ? DEFAULT_GITHUB_RELEASES_BASE_URL
      : opts.githubReleasesBaseUrl;
  const ghBase = (ghBaseRaw ?? "").trim().replace(/\/+$/, "");
  if (ghBase) {
    const base =
      version === "latest"
        ? `${ghBase}/latest/download/xray-${target}`
        : `${ghBase}/download/${encodeURIComponent(version)}/xray-${target}`;
    sources.push({
      binaryUrl: base,
      zstUrl: `${base}.zst`,
      checksumUrl: `${base}.sha256`,
    });
  }

  const errors: string[] = [];
  for (const src of sources) {
    try {
      const installed = await downloadAndVerify(src, opts.authToken, cachedBinPath, pinHash);
      core.info(`Installed verified xray binary to ${installed.binPath}`);
      return installed;
    } catch (err) {
      if (err instanceof ChecksumMismatchError) {
        throw err;
      }
      errors.push(err instanceof Error ? err.message : String(err));
    }
  }

  throw new Error(
    `Unable to locate or download xray (${version}, ${target}): ${errors.join("; ")}`,
  );
}

export async function locateOrInstallXray(
  opts: LocateXrayOptions = {},
): Promise<string> {
  const result = await locateOrInstallXrayWithMeta(opts);
  return result.binPath;
}

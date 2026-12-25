import { spawn } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as os from "node:os";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { assertHttpsUrl } from "./config";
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
}

export interface LocateXrayResult extends CdnPlacementHeaders {
  binPath: string;
  downloadRttMs?: number;
}

const posixUid = (): number | undefined =>
  process.platform !== "win32" && typeof process.getuid === "function"
    ? process.getuid()
    : undefined;

export function isTrustedStat(stat: fs.Stats, modeMask = 0o022): boolean {
  if (stat.isSymbolicLink()) return false;
  const uid = posixUid();
  return (
    uid === undefined ||
    ((stat.uid === uid || stat.uid === 0) && (stat.mode & modeMask) === 0)
  );
}

export function isTrustedExecutableFile(filePath: string): boolean {
  try {
    const s = fs.lstatSync(filePath);
    return s.isFile() && s.size > 0 && isTrustedStat(s);
  } catch {
    return false;
  }
}

export function ensureScopedTempDir(prefix: string): string {
  const uid = posixUid();
  const dir = path.join(
    os.tmpdir(),
    uid === undefined ? prefix : `${prefix}-${uid}`,
  );
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (uid !== undefined) {
    let s = fs.lstatSync(dir);
    if (s.isDirectory() && !s.isSymbolicLink() && (s.mode & 0o077) !== 0) {
      fs.chmodSync(dir, 0o700);
      s = fs.lstatSync(dir);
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

function whichExecutable(name: string): string | null {
  const dirs = (process.env["PATH"] || "").split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    const candidate = path.join(dir, name);
    try {
      const stat = fs.statSync(candidate);
      if (stat.isFile()) {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      }
    } catch {
      // Ignore missing or non-executable entries.
    }
  }
  return null;
}

interface NativeZstdZlib {
  createZstdDecompress?: () => NodeJS.ReadWriteStream;
}

function getNativeZstdDecompress(): (() => NodeJS.ReadWriteStream) | null {
  const fn = (zlib as unknown as NativeZstdZlib).createZstdDecompress;
  return typeof fn === "function" ? fn : null;
}

let cachedZstdCli: boolean | undefined;

function hasZstdCli(): boolean {
  if (cachedZstdCli === undefined) {
    cachedZstdCli = whichExecutable("zstd") !== null;
  }
  return cachedZstdCli;
}

function hasZstdDecompressor(): boolean {
  return getNativeZstdDecompress() !== null || hasZstdCli();
}

function hashesEqualHex(a: string, b: string): boolean {
  const bufA = Buffer.from(a.toLowerCase(), "utf8");
  const bufB = Buffer.from(b.toLowerCase(), "utf8");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function parseSha256Text(raw: string, url: string): string {
  const firstLine = raw.trim().split(/\r?\n/)[0]?.trim() ?? "";
  const match = /^([a-fA-F0-9]{64})(?:\s|$)/.exec(firstLine);
  if (!match?.[1]) {
    throw new Error(`Invalid SHA-256 checksum from ${url}: "${firstLine}"`);
  }
  return match[1].toLowerCase();
}

function parseHeaderSha256(resp: http.IncomingMessage): string | null {
  const rawHeader = resp.headers["x-warmstash-sha256"];
  const raw = (Array.isArray(rawHeader) ? rawHeader[0] : rawHeader)?.trim();
  if (!raw) {
    return null;
  }
  const match = /^([a-fA-F0-9]{64})$/.exec(raw);
  return match?.[1] ? match[1].toLowerCase() : null;
}

async function openUrlStream(
  initialUrl: string,
  allowedAuthOrigin: string | undefined,
  authToken: string | undefined,
  nullOnNotFound: boolean,
): Promise<{ resp: http.IncomingMessage; finalUrl: string } | null> {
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

    const transport = parsed.protocol === "https:" ? https : http;
    const resp = await new Promise<http.IncomingMessage>((resolve, reject) => {
      let settled = false;
      const req = transport.request(parsed, { method: "GET", headers });
      const timer = setTimeout(() => {
        req.destroy(new Error(`HTTP timeout fetching ${currentUrl}`));
      }, HEADER_TIMEOUT_MS);

      const finishErr = (err: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
      };
      req.once("response", (res) => {
        if (settled) {
          res.destroy();
          return;
        }
        settled = true;
        clearTimeout(timer);
        req.off("error", finishErr);
        req.on("error", (err) => {
          if (!res.destroyed) res.destroy(err);
        });
        resolve(res);
      });
      req.once("error", finishErr);
      req.end();
    });

    const status = resp.statusCode ?? 0;
    if (status >= 300 && status < 400) {
      const loc = resp.headers["location"];
      const next = Array.isArray(loc) ? loc[0] : loc;
      resp.destroy();
      if (!next) {
        throw new Error(`HTTP ${status} redirect missing Location from ${currentUrl}`);
      }
      currentUrl = new URL(next, currentUrl).toString();
      continue;
    }
    if (nullOnNotFound && status === 404) {
      resp.destroy();
      return null;
    }
    if (status < 200 || status >= 300) {
      resp.destroy();
      throw new Error(`HTTP ${status} fetching ${currentUrl}`);
    }
    return { resp, finalUrl: currentUrl };
  }
  throw new Error(`Too many redirects fetching ${initialUrl}`);
}

async function fetchTextBounded(
  url: string,
  allowedAuthOrigin: string | undefined,
  authToken: string | undefined,
): Promise<string> {
  const opened = await openUrlStream(url, allowedAuthOrigin, authToken, false);
  if (!opened) {
    throw new Error(`HTTP 404 fetching ${url}`);
  }
  const { resp, finalUrl } = opened;
  const chunks: Buffer[] = [];
  let total = 0;
  const timer = setTimeout(() => {
    resp.destroy(new Error(`Timeout reading ${finalUrl}`));
  }, STREAM_TIMEOUT_MS);
  try {
    for await (const chunk of resp) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_CHECKSUM_BYTES) {
        throw new Error(`Checksum payload exceeded limit from ${finalUrl}`);
      }
      chunks.push(buf);
    }
    if (!resp.complete) {
      throw new Error(`Truncated checksum response from ${finalUrl}`);
    }
    return Buffer.concat(chunks).toString("utf8");
  } finally {
    clearTimeout(timer);
    resp.destroy();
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
      if (allowClose) {
        stream.off("close", onClose);
      }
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
    if (allowClose) {
      stream.on("close", onClose);
    }
  });
}

async function streamPlainToFile(
  resp: http.IncomingMessage,
  sourceUrl: string,
  destPath: string,
): Promise<StreamResult> {
  const headerSha256 = parseHeaderSha256(resp);
  const cdnHeaders = parseCdnPlacementHeaders(resp.headers);
  const hash = crypto.createHash("sha256");
  const out = fs.createWriteStream(destPath, { mode: 0o755 });
  let total = 0;
  const startedAt = Date.now();
  const timer = setTimeout(() => {
    const err = new Error(`Download timed out for ${sourceUrl}`);
    resp.destroy(err);
    out.destroy(err);
  }, STREAM_TIMEOUT_MS);

  try {
    for await (const chunk of resp) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_DECOMPRESSED_BINARY_BYTES) {
        throw new Error(`Downloaded binary exceeded ${MAX_DECOMPRESSED_BINARY_BYTES} bytes`);
      }
      hash.update(buf);
      if (!out.write(buf)) {
        await waitForDrain(out, false);
      }
    }
    if (!resp.complete) {
      throw new Error(`Truncated binary response from ${sourceUrl}`);
    }
    await new Promise<void>((resolve, reject) => {
      out.once("close", () => resolve());
      out.once("error", reject);
      out.end();
    });
  } catch (err) {
    resp.destroy();
    out.destroy();
    throw err;
  } finally {
    clearTimeout(timer);
  }

  const digest = hash.digest("hex").toLowerCase();
  return {
    compressedSha256: digest,
    decompressedSha256: digest,
    decompressedBytes: total,
    headerSha256,
    sourceUrl,
    ...cdnHeaders,
    downloadRttMs: Math.max(0, Date.now() - startedAt),
  };
}

async function streamNativeZstToFile(
  resp: http.IncomingMessage,
  sourceUrl: string,
  destPath: string,
  createZstdDecompress: () => NodeJS.ReadWriteStream,
): Promise<StreamResult> {
  const headerSha256 = parseHeaderSha256(resp);
  const cdnHeaders = parseCdnPlacementHeaders(resp.headers);
  const startedAt = Date.now();
  const compressedHash = crypto.createHash("sha256");
  const decompressedHash = crypto.createHash("sha256");
  let total = 0;

  const decoder = createZstdDecompress() as NodeJS.ReadWriteStream & {
    destroy?: (err?: Error) => void;
  };
  const out = fs.createWriteStream(destPath, { mode: 0o755 });
  const timer = setTimeout(() => {
    const err = new Error(`Download timed out for ${sourceUrl}`);
    resp.destroy(err);
    decoder.destroy?.(err);
    out.destroy(err);
  }, STREAM_TIMEOUT_MS);

  const decoderError = new Promise<never>((_resolve, reject) => {
    decoder.once("error", (err: Error) => {
      resp.destroy(err);
      out.destroy(err);
      reject(err);
    });
  });
  decoderError.catch(() => {});

  const readOut = (async () => {
    for await (const chunk of decoder) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_DECOMPRESSED_BINARY_BYTES) {
        const err = new Error(
          `Decompressed binary exceeded ${MAX_DECOMPRESSED_BINARY_BYTES} bytes`,
        );
        decoder.destroy?.(err);
        throw err;
      }
      decompressedHash.update(buf);
      if (!out.write(buf)) {
        await waitForDrain(out, false);
      }
    }
    await new Promise<void>((resolve, reject) => {
      out.once("close", () => resolve());
      out.once("error", reject);
      out.end();
    });
  })();

  const feedIn = (async () => {
    try {
      for await (const chunk of resp) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        compressedHash.update(buf);
        if (!decoder.write(buf)) {
          await waitForDrain(decoder, true);
        }
      }
      if (!resp.complete) {
        throw new Error(`Truncated .zst response from ${sourceUrl}`);
      }
    } finally {
      decoder.end();
    }
  })();

  try {
    await Promise.race([Promise.all([feedIn, readOut]), decoderError]);
  } catch (err) {
    resp.destroy();
    decoder.destroy?.();
    out.destroy();
    throw err;
  } finally {
    clearTimeout(timer);
  }

  return {
    compressedSha256: compressedHash.digest("hex").toLowerCase(),
    decompressedSha256: decompressedHash.digest("hex").toLowerCase(),
    decompressedBytes: total,
    headerSha256,
    sourceUrl,
    ...cdnHeaders,
    downloadRttMs: Math.max(0, Date.now() - startedAt),
  };
}

async function streamZstToFile(
  resp: http.IncomingMessage,
  sourceUrl: string,
  destPath: string,
): Promise<StreamResult> {
  const nativeFactory = getNativeZstdDecompress();
  if (nativeFactory) {
    return streamNativeZstToFile(resp, sourceUrl, destPath, nativeFactory);
  }
  const headerSha256 = parseHeaderSha256(resp);
  const cdnHeaders = parseCdnPlacementHeaders(resp.headers);
  const startedAt = Date.now();
  const compressedHash = crypto.createHash("sha256");
  const decompressedHash = crypto.createHash("sha256");
  let total = 0;

  const child = spawn("zstd", ["-d", "--stdout"], {
    stdio: ["pipe", "pipe", "ignore"],
  });
  const out = fs.createWriteStream(destPath, { mode: 0o755 });
  const timer = setTimeout(() => {
    const err = new Error(`Download timed out for ${sourceUrl}`);
    resp.destroy(err);
    out.destroy(err);
    try {
      child.kill("SIGKILL");
    } catch {
      // Ignore kill failure.
    }
  }, STREAM_TIMEOUT_MS);

  child.stdin.on("error", () => {});

  const readOut = (async () => {
    for await (const chunk of child.stdout) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_DECOMPRESSED_BINARY_BYTES) {
        child.kill("SIGKILL");
        throw new Error(`Decompressed binary exceeded ${MAX_DECOMPRESSED_BINARY_BYTES} bytes`);
      }
      decompressedHash.update(buf);
      if (!out.write(buf)) {
        await waitForDrain(out, false);
      }
    }
    await new Promise<void>((resolve, reject) => {
      out.once("close", () => resolve());
      out.once("error", reject);
      out.end();
    });
  })();

  const feedIn = (async () => {
    try {
      for await (const chunk of resp) {
        if (child.stdin.destroyed || child.stdin.writableEnded) {
          break;
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        compressedHash.update(buf);
        if (!child.stdin.write(buf)) {
          await waitForDrain(child.stdin, true);
        }
      }
      if (!resp.complete) {
        throw new Error(`Truncated .zst response from ${sourceUrl}`);
      }
    } finally {
      child.stdin.end();
    }
  })();

  const waitExit = new Promise<void>((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`zstd exited with code ${code}`));
    });
  });

  try {
    await Promise.all([feedIn, readOut, waitExit]);
  } catch (err) {
    resp.destroy();
    out.destroy();
    try {
      child.kill("SIGKILL");
    } catch {
      // Ignore kill failure.
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }

  return {
    compressedSha256: compressedHash.digest("hex").toLowerCase(),
    decompressedSha256: decompressedHash.digest("hex").toLowerCase(),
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
): Promise<LocateXrayResult> {
  const dir = path.dirname(cachedBinPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${cachedBinPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;

  try {
    let streamed: StreamResult | undefined;
    let checksumPromise: Promise<string> | undefined;

    if (hasZstdDecompressor()) {
      const eagerSha = (() => {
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
      const zstOpened = await openUrlStream(
        src.zstUrl,
        src.allowedAuthOrigin,
        authToken,
        true,
      ).catch(() => null);
      if (zstOpened) {
        if (!parseHeaderSha256(zstOpened.resp) && !checksumPromise) {
          checksumPromise = fetchTextBounded(
            src.checksumUrl,
            src.allowedAuthOrigin,
            authToken,
          );
          checksumPromise.catch(() => {});
        }
        try {
          streamed = await streamZstToFile(zstOpened.resp, src.zstUrl, tmpPath);
        } catch {
          fs.rmSync(tmpPath, { force: true });
          streamed = undefined;
        }
      }
    }

    if (!streamed) {
      const binOpened = await openUrlStream(
        src.binaryUrl,
        src.allowedAuthOrigin,
        authToken,
        false,
      );
      if (!binOpened) {
        throw new Error(`HTTP 404 fetching ${src.binaryUrl}`);
      }
      if (!parseHeaderSha256(binOpened.resp) && !checksumPromise) {
        checksumPromise = fetchTextBounded(
          src.checksumUrl,
          src.allowedAuthOrigin,
          authToken,
        );
        checksumPromise.catch(() => {});
      }
      streamed = await streamPlainToFile(binOpened.resp, src.binaryUrl, tmpPath);
    }

    if (streamed.decompressedBytes === 0) {
      throw new Error(`Downloaded empty xray binary from ${streamed.sourceUrl}`);
    }

    let verifiedHex: string;
    if (streamed.headerSha256) {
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

    fs.chmodSync(tmpPath, 0o755);
    fs.renameSync(tmpPath, cachedBinPath);
    const sidecar = `${cachedBinPath}.verified.sha256`;
    fs.rmSync(sidecar, { force: true });
    fs.writeFileSync(sidecar, `${verifiedHex}\n`, {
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
    fs.rmSync(tmpPath, { force: true });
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

  // 1. Explicit path input.
  if (opts.explicitPath) {
    const resolved = path.resolve(opts.explicitPath);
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
      path.resolve("target/release/xray"),
      path.resolve("../target/release/xray"),
      path.resolve("target/debug/xray"),
      path.resolve("../target/debug/xray"),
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
  const cachedBinPath = path.join(
    cacheRoot,
    "warmstash-xray",
    version,
    target,
    "xray",
  );
  if (isTrustedExecutableFile(cachedBinPath)) {
    const st = fs.lstatSync(cachedBinPath);
    if ((st.mode & 0o111) === 0) {
      fs.chmodSync(cachedBinPath, 0o755);
    }
    return { binPath: cachedBinPath };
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
      const installed = await downloadAndVerify(src, opts.authToken, cachedBinPath);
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

import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  ChecksumMismatchError,
  DEFAULT_BINARY_CDN_BASE_URL,
  FALLBACK_BINARY_CDN_BASE_URL,
  detectLinuxTarget,
  loadPinnedChecksums,
  locateOrInstallXray,
} from "../src/binary";

function sha256(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("unexpected server address");
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

describe("binary downloader & verification", () => {
  it("detects linux-x64 and linux-arm64 targets only", () => {
    assert.equal(DEFAULT_BINARY_CDN_BASE_URL, "https://releases.warmstash.com");
    assert.equal(FALLBACK_BINARY_CDN_BASE_URL, "https://api.warmstash.com/v1/binaries");
    assert.equal(detectLinuxTarget("linux", "x64"), "linux-x64");
    assert.equal(detectLinuxTarget("linux", "arm64"), "linux-arm64");
    assert.equal(detectLinuxTarget("darwin", "arm64"), null);
    assert.equal(detectLinuxTarget("win32", "x64"), null);
  });

  it("downloads .zst verified by X-WarmStash-Sha256 header and hits tool cache next time", async () => {
    const raw = Buffer.from("#!/bin/sh\necho xray\n", "utf8");
    const zst = execFileSync("zstd", ["-19", "--stdout"], { input: raw });
    const rawHash = sha256(raw);
    let hits = 0;

    const srv = await startServer((req, res) => {
      hits += 1;
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200, { "x-warmstash-sha256": rawHash });
        res.end(zst);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-test-");
    try {
      const first = await locateOrInstallXray({
        version: "v0.1.0",
        binaryCdnUrl: srv.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "arm64",
      });
      assert.equal(fs.readFileSync(first).toString("utf8"), raw.toString("utf8"));
      assert.equal(hits, 1);

      const second = await locateOrInstallXray({
        version: "v0.1.0",
        binaryCdnUrl: srv.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "arm64",
      });
      assert.equal(second, first);
      assert.equal(hits, 1);
    } finally {
      await srv.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("verifies .zst against .sha256 sidecar and falls back from CDN 404 to GitHub Releases", async () => {
    const raw = Buffer.from("xray-mock-binary-bytes", "utf8");
    const zst = execFileSync("zstd", ["-19", "--stdout"], { input: raw });
    const rawHash = sha256(raw);

    const cdn = await startServer((_req, res) => {
      res.writeHead(404);
      res.end();
    });
    const gh = await startServer((req, res) => {
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200);
        res.end(zst);
        return;
      }
      if (req.url?.endsWith(".sha256")) {
        res.writeHead(200);
        res.end(`${rawHash}  xray-linux-x64\n`);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-fb-");
    try {
      const bin = await locateOrInstallXray({
        version: "v0.1.0",
        binaryCdnUrl: cdn.url,
        githubReleasesBaseUrl: gh.url,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "x64",
      });
      assert.deepEqual(fs.readFileSync(bin), raw);
    } finally {
      await cdn.close();
      await gh.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("rejects ChecksumMismatchError without falling back to another source", async () => {
    const raw = Buffer.from("tampered-binary", "utf8");
    const zst = execFileSync("zstd", ["-19", "--stdout"], { input: raw });
    const badHash = "0".repeat(64);
    let fallbackHit = false;

    const cdn = await startServer((req, res) => {
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200, { "x-warmstash-sha256": badHash });
        res.end(zst);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const gh = await startServer((_req, res) => {
      fallbackHit = true;
      res.writeHead(500);
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-bad-");
    try {
      await assert.rejects(
        () =>
          locateOrInstallXray({
            version: "v0.1.0",
            binaryCdnUrl: cdn.url,
            githubReleasesBaseUrl: gh.url,
            toolCacheDir: cacheDir,
            skipLocalDiscovery: true,
            platform: "linux",
            arch: "x64",
          }),
        (err: unknown) => err instanceof ChecksumMismatchError,
      );
      assert.equal(fallbackHit, false);
    } finally {
      await cdn.close();
      await gh.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("does not forward auth headers across redirect origins", async () => {
    const raw = Buffer.from("redirected-binary", "utf8");
    const rawHash = sha256(raw);
    let seenAuthOnTarget: string | undefined;

    const target = await startServer((req, res) => {
      seenAuthOnTarget = req.headers["authorization"];
      if (req.url?.endsWith(".sha256")) {
        res.writeHead(200);
        res.end(`${rawHash}  xray\n`);
        return;
      }
      res.writeHead(200);
      res.end(raw);
    });
    const cdn = await startServer((req, res) => {
      if (req.url?.endsWith(".zst")) {
        res.writeHead(404);
        res.end();
        return;
      }
      const suffix = req.url?.endsWith(".sha256") ? "/b.sha256" : "/b";
      res.writeHead(302, { location: `${target.url}${suffix}` });
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-redir-");
    try {
      await locateOrInstallXray({
        version: "v0.1.0",
        binaryCdnUrl: cdn.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "x64",
        authToken: "secret-token",
        authOrigin: cdn.url,
      });
      assert.equal(seenAuthOnTarget, undefined);
    } finally {
      await cdn.close();
      await target.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("streams large .zst payloads across many backpressure drains without MaxListenersExceededWarning", async () => {
    // Generate ~2 MiB pseudo-random buffer so zstd output exceeds Node pipe highWaterMark (64 KiB) many times.
    const raw = crypto.randomBytes(2 * 1024 * 1024);
    const zst = execFileSync("zstd", ["-1", "--stdout"], {
      input: raw,
      maxBuffer: 8 * 1024 * 1024,
    });
    const rawHash = sha256(raw);
    const warnings: string[] = [];
    const onWarning = (w: Error) => warnings.push(`${w.name}: ${w.message}`);
    process.on("warning", onWarning);

    const srv = await startServer((req, res) => {
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200, { "x-warmstash-sha256": rawHash });
        const chunkSize = 16 * 1024;
        for (let off = 0; off < zst.length; off += chunkSize) {
          res.write(zst.subarray(off, Math.min(off + chunkSize, zst.length)));
        }
        res.end();
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-drain-");
    try {
      const bin = await locateOrInstallXray({
        version: "v0.2.0",
        binaryCdnUrl: srv.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: process.arch === "arm64" ? "arm64" : "x64",
      });
      assert.equal(fs.statSync(bin).size, raw.length);
      assert.deepEqual(
        warnings.filter((w) => w.includes("MaxListenersExceededWarning")),
        [],
      );
    } finally {
      process.off("warning", onWarning);
      await srv.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });

  it("verifies pinnedSha256 without fetching .sha256, rejects tampered binary even if header matches, and re-hashes cache hits", async () => {
    const pinned = loadPinnedChecksums();
    assert.ok(pinned?.version && pinned.sha256["linux-x64"] && pinned.sha256["linux-arm64"]);

    const raw = Buffer.from("trusted-pinned-binary", "utf8");
    const zst = execFileSync("zstd", ["-19", "--stdout"], { input: raw });
    const pinHash = sha256(raw);
    const badRaw = Buffer.from("tampered-cdn-binary", "utf8");
    const badZst = execFileSync("zstd", ["-19", "--stdout"], { input: badRaw });
    const badHeaderHash = sha256(badRaw);
    let sidecarHits = 0;

    const okSrv = await startServer((req, res) => {
      if (req.url?.endsWith(".sha256")) {
        sidecarHits += 1;
        res.writeHead(500);
        res.end();
        return;
      }
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200);
        res.end(zst);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const badSrv = await startServer((req, res) => {
      if (req.url?.endsWith(".zst")) {
        res.writeHead(200, { "x-warmstash-sha256": badHeaderHash });
        res.end(badZst);
        return;
      }
      res.writeHead(404);
      res.end();
    });
    const cacheDir = makeTempDir("xray-bin-pin-");
    try {
      const bin = await locateOrInstallXray({
        version: "v9.9.9",
        binaryCdnUrl: okSrv.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "x64",
        pinnedSha256: pinHash,
      });
      assert.deepEqual(fs.readFileSync(bin), raw);
      assert.equal(sidecarHits, 0);

      // Corrupt cached file and confirm cache hit is rejected and re-downloaded.
      fs.writeFileSync(bin, badRaw);
      const healed = await locateOrInstallXray({
        version: "v9.9.9",
        binaryCdnUrl: okSrv.url,
        githubReleasesBaseUrl: null,
        toolCacheDir: cacheDir,
        skipLocalDiscovery: true,
        platform: "linux",
        arch: "x64",
        pinnedSha256: pinHash,
      });
      assert.deepEqual(fs.readFileSync(healed), raw);

      await assert.rejects(
        () =>
          locateOrInstallXray({
            version: "v9.9.8",
            binaryCdnUrl: badSrv.url,
            githubReleasesBaseUrl: null,
            toolCacheDir: cacheDir,
            skipLocalDiscovery: true,
            platform: "linux",
            arch: "x64",
            pinnedSha256: pinHash,
          }),
        (err: unknown) => err instanceof ChecksumMismatchError,
      );
    } finally {
      await okSrv.close();
      await badSrv.close();
      fs.rmSync(cacheDir, { recursive: true, force: true });
    }
  });
});

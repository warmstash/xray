import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import * as zlib from "node:zlib";
import {
  buildZipBuffer,
  crc32,
  extractBackendIds,
  uploadReportArtifact,
  validateArtifactName,
} from "../src/artifact";

function makeFakeJwt(scp: string): string {
  const hdr = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
  const body = Buffer.from(JSON.stringify({ scp })).toString("base64url");
  return `${hdr}.${body}.sig`;
}

function parseZipEntries(zip: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  let eocdOffset = -1;
  for (let i = zip.length - 22; i >= 0; i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  assert.ok(eocdOffset >= 0, "EOCD signature missing");
  const entryCount = zip.readUInt16LE(eocdOffset + 10);
  let cdOffset = zip.readUInt32LE(eocdOffset + 16);

  for (let i = 0; i < entryCount; i++) {
    assert.equal(zip.readUInt32LE(cdOffset), 0x02014b50);
    const method = zip.readUInt16LE(cdOffset + 10);
    const expectedCrc = zip.readUInt32LE(cdOffset + 16);
    const compSize = zip.readUInt32LE(cdOffset + 20);
    const uncompSize = zip.readUInt32LE(cdOffset + 24);
    const nameLen = zip.readUInt16LE(cdOffset + 28);
    const extraLen = zip.readUInt16LE(cdOffset + 30);
    const commentLen = zip.readUInt16LE(cdOffset + 32);
    const localOffset = zip.readUInt32LE(cdOffset + 42);
    const name = zip.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString("utf8");

    assert.equal(zip.readUInt32LE(localOffset), 0x04034b50);
    const localNameLen = zip.readUInt16LE(localOffset + 26);
    const localExtraLen = zip.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const compData = zip.subarray(dataStart, dataStart + compSize);
    assert.equal(method, 8);
    const raw = zlib.inflateRawSync(compData);
    assert.equal(raw.length, uncompSize);
    assert.equal(crc32(raw), expectedCrc);
    out.set(name, raw);
    cdOffset += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

describe("artifact v4 zero-dep uploader", () => {
  it("builds valid DEFLATE PKZIP archives with accurate CRC32", () => {
    const a = Buffer.from('{"hello":"world","repeat":"' + "x".repeat(200) + '"}', "utf8");
    const b = Buffer.from("# X-Ray Summary\nAll good.\n", "utf8");
    const zip = buildZipBuffer([
      { name: "xray-report.json", data: a },
      { name: "xray-summary.md", data: b },
    ]);
    const entries = parseZipEntries(zip);
    assert.equal(entries.size, 2);
    assert.deepEqual(entries.get("xray-report.json"), a);
    assert.deepEqual(entries.get("xray-summary.md"), b);
  });

  it("extracts Actions.Results backend IDs and validates names", () => {
    const token = makeFakeJwt(
      "Actions.Read Actions.Results:11111111-2222-3333-4444-555555555555:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    );
    assert.deepEqual(extractBackendIds(token), {
      workflowRunBackendId: "11111111-2222-3333-4444-555555555555",
      workflowJobRunBackendId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    });
    assert.throws(() => extractBackendIds(makeFakeJwt("Actions.Read")));
    assert.throws(() => validateArtifactName(""));
    assert.throws(() => validateArtifactName("bad/name"));
    assert.equal(validateArtifactName("xray-baseline-stock"), "xray-baseline-stock");
  });

  it("completes CreateArtifact -> BlockBlob PUT -> FinalizeArtifact and verifies SHA-256", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-art-test-"));
    const jsonFile = path.join(dir, "xray-report.json");
    const mdFile = path.join(dir, "xray-summary.md");
    fs.writeFileSync(jsonFile, JSON.stringify({ schema_version: "1.0", ok: true }), "utf8");
    fs.writeFileSync(mdFile, "# Report\n", "utf8");

    const seen: {
      create?: Record<string, unknown>;
      putHeaders?: http.IncomingHttpHeaders;
      putBody?: Buffer;
      finalize?: Record<string, unknown>;
    } = {};

    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const body = Buffer.concat(chunks);
      const url = req.url ?? "";

      if (url.endsWith("/CreateArtifact")) {
        seen.create = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
        const addr = server.address();
        const port = typeof addr === "object" && addr ? addr.port : 0;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            signed_upload_url: `http://127.0.0.1:${port}/blob?sig=topsecret`,
          }),
        );
        return;
      }
      if (url.startsWith("/blob")) {
        seen.putHeaders = req.headers;
        seen.putBody = body;
        res.writeHead(201);
        res.end();
        return;
      }
      if (url.endsWith("/FinalizeArtifact")) {
        seen.finalize = JSON.parse(body.toString("utf8")) as Record<string, unknown>;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, artifact_id: "987654321" }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      const result = await uploadReportArtifact({
        artifactName: "xray-test",
        filePaths: [jsonFile, mdFile, path.join(dir, "missing.html")],
        retentionDays: 7,
        resultsUrl: `http://127.0.0.1:${port}/`,
        runtimeToken: makeFakeJwt("Actions.Results:run-uuid:job-uuid"),
        retryBaseDelayMs: 5,
      });

      assert.ok(result);
      assert.equal(result.artifactId, "987654321");
      assert.equal(result.fileCount, 2);
      assert.equal(seen.create?.["workflow_run_backend_id"], "run-uuid");
      assert.equal(seen.create?.["workflow_job_run_backend_id"], "job-uuid");
      assert.equal(seen.create?.["version"], 4);
      assert.equal(seen.create?.["mime_type"], "application/zip");
      assert.equal(typeof seen.create?.["expires_at"], "string");
      assert.equal(seen.putHeaders?.["x-ms-blob-type"], "BlockBlob");
      assert.ok(seen.putBody);

      const expectedSha = crypto.createHash("sha256").update(seen.putBody).digest("hex");
      assert.equal(seen.finalize?.["size"], String(seen.putBody.length));
      assert.equal(seen.finalize?.["hash"], `sha256:${expectedSha}`);

      const unzipped = parseZipEntries(seen.putBody);
      assert.deepEqual(
        JSON.parse(unzipped.get("xray-report.json")?.toString("utf8") ?? "{}"),
        { schema_version: "1.0", ok: true },
      );
      assert.equal(unzipped.get("xray-summary.md")?.toString("utf8"), "# Report\n");
    } finally {
      server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("skips cleanly when runtime env vars are absent and fails on HTTP 500", async () => {
    const skipped = await uploadReportArtifact({
      artifactName: "xray-skip",
      filePaths: [],
      resultsUrl: "",
      runtimeToken: "",
    });
    assert.equal(skipped, null);

    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-art-err-"));
    const f = path.join(dir, "xray-report.json");
    fs.writeFileSync(f, "{}", "utf8");
    let calls = 0;
    const mockFetch: typeof fetch = async () => {
      calls += 1;
      return new Response("boom", { status: 500 });
    };
    try {
      await assert.rejects(() =>
        uploadReportArtifact({
          artifactName: "xray-err",
          filePaths: [f],
          resultsUrl: "http://127.0.0.1:9",
          runtimeToken: makeFakeJwt("Actions.Results:r:j"),
          fetchImpl: mockFetch,
          maxAttempts: 2,
          retryBaseDelayMs: 5,
        }),
      );
      assert.equal(calls, 2);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

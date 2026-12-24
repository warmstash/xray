import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { uploadXrayReport } from "../src/upload";

test("uploadXrayReport skips cleanly when OIDC env is absent", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(file, JSON.stringify({ schema_version: "1.0" }), "utf8");
  try {
    const res = await uploadXrayReport({
      reportJsonPath: file,
      serverUrl: "https://ingest.warmstash.com",
      oidcAudience: "warmstash.com",
      env: {},
    });
    assert.equal(res, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("uploadXrayReport mints OIDC token and posts to /v1/ingest/xray", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(
    file,
    JSON.stringify({ schema_version: "1.0", padding: "a".repeat(2048) }),
    "utf8",
  );
  const seen: Array<{ url: string; auth: string }> = [];
  try {
    const ok = await uploadXrayReport({
      reportJsonPath: file,
      serverUrl: "https://ingest.warmstash.com/",
      oidcAudience: "warmstash.com",
      env: {
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example/oidc",
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok",
      },
      fetchImpl: async (input, init) => {
        const url = String(input);
        const h = new Headers(init?.headers);
        seen.push({ url, auth: h.get("Authorization") ?? "" });
        if (url.startsWith("https://token.example/oidc")) {
          return new Response(JSON.stringify({ value: "signed-jwt" }), { status: 200 });
        }
        return new Response(JSON.stringify({ status: "accepted" }), { status: 202 });
      },
    });
    assert.equal(ok, true);
    assert.equal(seen.length, 2);
    assert.ok(seen[0]?.url.includes("audience=warmstash.com"));
    assert.equal(seen[1]?.url, "https://ingest.warmstash.com/v1/ingest/xray");
    assert.equal(seen[1]?.auth, "Bearer signed-jwt");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

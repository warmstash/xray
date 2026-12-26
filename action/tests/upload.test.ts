import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { loadConfig } from "../src/config";
import {
  isTelemetryDisabled,
  uploadXrayReport,
  uploadXrayReportDetailed,
} from "../src/upload";

test("loadConfig enables uploadReport by default and supports opt-out", () => {
  const saved = process.env["INPUT_UPLOAD-REPORT"];
  try {
    delete process.env["INPUT_UPLOAD-REPORT"];
    assert.equal(loadConfig().uploadReport, true);

    for (const val of ["false", "0", "no"]) {
      process.env["INPUT_UPLOAD-REPORT"] = val;
      assert.equal(loadConfig().uploadReport, false);
    }
  } finally {
    if (saved === undefined) {
      delete process.env["INPUT_UPLOAD-REPORT"];
    } else {
      process.env["INPUT_UPLOAD-REPORT"] = saved;
    }
  }
});

test("uploadXrayReport skips without fetching when WARMSTASH_DISABLE_TELEMETRY is set", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(file, JSON.stringify({ schema_version: "1.0" }), "utf8");
  let fetchCalls = 0;
  try {
    for (const val of ["true", "1", "yes"]) {
      const env = {
        WARMSTASH_DISABLE_TELEMETRY: val,
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example/oidc",
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok",
      };
      assert.equal(isTelemetryDisabled(env), true);
      const res = await uploadXrayReport({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        env,
        fetchImpl: async () => {
          fetchCalls += 1;
          return new Response("unexpected", { status: 500 });
        },
      });
      assert.equal(res, false);
    }
    assert.equal(fetchCalls, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("uploadXrayReport falls back to /v1/ingest/xray/unverified with repo headers when OIDC env is absent", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(file, JSON.stringify({ schema_version: "1.0" }), "utf8");
  const seen: Array<{
    url: string;
    auth: string | null;
    ownerId: string | null;
    repoId: string | null;
    repo: string | null;
  }> = [];
  try {
    const res = await uploadXrayReport({
      reportJsonPath: file,
      serverUrl: "https://ingest.warmstash.com",
      oidcAudience: "warmstash.com",
      env: {
        GITHUB_TOKEN: "ghs_must_never_leak",
        GITHUB_REPOSITORY_OWNER_ID: "364883158",
        GITHUB_REPOSITORY_ID: "1001",
        GITHUB_REPOSITORY: "warmstash/xray",
      },
      fetchImpl: async (input, init) => {
        const h = new Headers(init?.headers);
        seen.push({
          url: String(input),
          auth: h.get("Authorization"),
          ownerId: h.get("X-Warmstash-Owner-Id"),
          repoId: h.get("X-Warmstash-Repo-Id"),
          repo: h.get("X-Warmstash-Repository"),
        });
        return new Response(JSON.stringify({ status: "accepted", verified: false }), {
          status: 202,
        });
      },
    });
    assert.equal(res, true);
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.url, "https://ingest.warmstash.com/v1/ingest/xray/unverified");
    assert.equal(seen[0]?.auth, null);
    assert.equal(seen[0]?.ownerId, "364883158");
    assert.equal(seen[0]?.repoId, "1001");
    assert.equal(seen[0]?.repo, "warmstash/xray");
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

test("uploadXrayReport reuses preMintedToken without calling OIDC endpoint and zstd-compresses", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-pre-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(
    file,
    JSON.stringify({ schema_version: "1.0", padding: "z".repeat(4096) }),
    "utf8",
  );
  const seen: Array<{ url: string; auth: string; enc: string }> = [];
  try {
    const ok = await uploadXrayReport({
      reportJsonPath: file,
      serverUrl: "https://ingest.warmstash.com",
      oidcAudience: "warmstash.com",
      preMintedToken: "preminted-jwt",
      env: {
        ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example/oidc",
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok",
      },
      fetchImpl: async (input, init) => {
        const h = new Headers(init?.headers);
        seen.push({
          url: String(input),
          auth: h.get("Authorization") ?? "",
          enc: h.get("Content-Encoding") ?? "",
        });
        return new Response(JSON.stringify({ status: "accepted" }), { status: 202 });
      },
    });
    assert.equal(ok, true);
    assert.equal(seen.length, 1);
    assert.equal(seen[0]?.url, "https://ingest.warmstash.com/v1/ingest/xray");
    assert.equal(seen[0]?.auth, "Bearer preminted-jwt");
    assert.equal(seen[0]?.enc, "zstd");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("uploadXrayReportDetailed returns granular statuses for uploaded, uploaded_unverified, oidc_unavailable, disabled, and http_error", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "xray-up-det-"));
  const file = path.join(dir, "xray-report.json");
  fs.writeFileSync(file, JSON.stringify({ schema_version: "1.0" }), "utf8");
  let disabledFetchCalls = 0;
  try {
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        env: { WARMSTASH_DISABLE_TELEMETRY: "true" },
        fetchImpl: async () => {
          disabledFetchCalls += 1;
          return new Response("unexpected", { status: 500 });
        },
      }),
      "disabled",
    );
    assert.equal(disabledFetchCalls, 0);
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        env: {},
        fetchImpl: async () => new Response("ok", { status: 202 }),
      }),
      "uploaded_unverified",
    );
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        env: {},
        fetchImpl: async () => new Response("nope", { status: 503 }),
      }),
      "oidc_unavailable",
    );
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        env: {},
        fetchImpl: async () => {
          throw new Error("network down");
        },
      }),
      "oidc_unavailable",
    );
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        preMintedToken: "tok",
        env: {},
        fetchImpl: async () => new Response("nope", { status: 503 }),
      }),
      "http_error",
    );
    assert.equal(
      await uploadXrayReportDetailed({
        reportJsonPath: file,
        serverUrl: "https://ingest.warmstash.com",
        oidcAudience: "warmstash.com",
        preMintedToken: "tok",
        env: {},
        fetchImpl: async () => new Response("ok", { status: 202 }),
      }),
      "uploaded",
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

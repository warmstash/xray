import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import * as assert from "node:assert/strict";
import { before, describe, it } from "node:test";
import { buildMinimalToolEnv, runMain, runPost, runPre } from "../src/lifecycle";

const REAL_BIN = path.resolve(__dirname, "../../target/release/xray");

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function resetEnv(tmpDir: string, extra: Record<string, string> = {}): () => void {
  const saved = { ...process.env };
  for (const k of Object.keys(process.env)) {
    if (k.startsWith("INPUT_") || k.startsWith("STATE_")) {
      delete process.env[k];
    }
  }
  delete process.env["ACTIONS_ID_TOKEN_REQUEST_URL"];
  delete process.env["ACTIONS_ID_TOKEN_REQUEST_TOKEN"];
  delete process.env["WARMSTASH_DISABLE_TELEMETRY"];
  const summaryFile = path.join(tmpDir, "step_summary.md");
  const outputFile = path.join(tmpDir, "github_output.txt");
  const stateFile = path.join(tmpDir, "github_state.txt");
  process.env["RUNNER_TEMP"] = tmpDir;
  process.env["GITHUB_WORKSPACE"] = tmpDir;
  process.env["GITHUB_STEP_SUMMARY"] = summaryFile;
  process.env["GITHUB_OUTPUT"] = outputFile;
  process.env["GITHUB_STATE"] = stateFile;
  process.env["GITHUB_RUN_ID"] = "12345";
  process.env["GITHUB_RUN_ATTEMPT"] = "1";
  process.env["GITHUB_REPOSITORY"] = "warmstash/xray";
  process.env["RUNNER_NAME"] = "local-test-runner";
  process.env["INPUT_FETCH-STEP-NAMES"] = "false";
  process.env["INPUT_WRITE-SUMMARY"] = "true";
  process.env["INPUT_TELEMETRY-LEVEL"] = "standard";
  process.env["INPUT_SAMPLE-INTERVAL-MS"] = "250";
  process.env["INPUT_SERVER-URL"] = "http://127.0.0.1:1";
  Object.assign(process.env, extra);
  process.exitCode = 0;

  return () => {
    for (const k of Object.keys(process.env)) {
      if (!(k in saved)) delete process.env[k];
    }
    Object.assign(process.env, saved);
  };
}

function parseOutputs(filePath: string): Record<string, string> {
  if (!fs.existsSync(filePath)) return {};
  const text = fs.readFileSync(filePath, "utf8");
  const out: Record<string, string> = {};
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const sep = line.indexOf("<<");
    if (sep > 0) {
      const key = line.slice(0, sep);
      const delim = line.slice(sep + 2);
      const vals: string[] = [];
      i += 1;
      while (i < lines.length && lines[i] !== delim) {
        vals.push(lines[i] ?? "");
        i += 1;
      }
      out[key] = vals.join("\n");
    }
  }
  return out;
}

describe("lifecycle & chaos tests", () => {
  before(() => {
    if (process.platform !== "win32" && fs.existsSync(REAL_BIN)) {
      fs.chmodSync(REAL_BIN, 0o755);
    }
  });

  it("buildMinimalToolEnv preserves GHA metadata and provider markers without secrets", () => {
    const filtered = buildMinimalToolEnv({
      PATH: "/usr/bin",
      LANG: "C.UTF-8",
      LC_NUMERIC: "C",
      GITHUB_JOB: "warmstash",
      GITHUB_RUN_ID: "987654",
      GITHUB_RUN_ATTEMPT: "2",
      GITHUB_REPOSITORY: "warmstash/testing-faster-github-action-cache",
      GITHUB_WORKFLOW: "Bench TS",
      GITHUB_EVENT_NAME: "workflow_dispatch",
      GITHUB_REF: "refs/heads/main",
      RUNNER_NAME: "gh-runner-1",
      BLACKSMITH_ENV: "sensitive-region-value",
      BLACKSMITH_REGION: "us-east-2",
      RUNS_ON_INSTANCE_TYPE: "c7i.2xlarge",
      GITHUB_SHA: "deadbeef",
      GITHUB_TOKEN: "ghs_secret",
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: "oidc_secret",
      ARBITRARY_SECRET: "do-not-leak",
    });

    assert.equal(filtered["PATH"], "/usr/bin");
    assert.equal(filtered["LC_NUMERIC"], "C");
    assert.equal(filtered["GITHUB_JOB"], "warmstash");
    assert.equal(filtered["GITHUB_RUN_ID"], "987654");
    assert.equal(filtered["GITHUB_RUN_ATTEMPT"], "2");
    assert.equal(filtered["GITHUB_REPOSITORY"], "warmstash/testing-faster-github-action-cache");
    assert.equal(filtered["GITHUB_WORKFLOW"], "Bench TS");
    assert.equal(filtered["GITHUB_EVENT_NAME"], "workflow_dispatch");
    assert.equal(filtered["GITHUB_REF"], "refs/heads/main");
    assert.equal(filtered["GITHUB_SHA"], "deadbeef");
    assert.equal(filtered["RUNNER_NAME"], "gh-runner-1");
    assert.equal(filtered["BLACKSMITH_ENV"], "1");
    assert.equal(filtered["BLACKSMITH_REGION"], "us-east-2");
    assert.equal(filtered["RUNS_ON_INSTANCE_TYPE"], "c7i.2xlarge");
    assert.equal(filtered["GITHUB_TOKEN"], undefined);
    assert.equal(filtered["ACTIONS_ID_TOKEN_REQUEST_TOKEN"], undefined);
    assert.equal(filtered["ARBITRARY_SECRET"], undefined);
  });

  it("runs full Linux happy path with real xray binary", async () => {
    if (!fs.existsSync(REAL_BIN)) {
      throw new Error(`Expected compiled binary at ${REAL_BIN}`);
    }
    const tmp = makeTempDir("xray-lc-happy-");
    const restore = resetEnv(tmp, {
      "INPUT_XRAY-PATH": REAL_BIN,
      GITHUB_JOB: "warmstash",
      GITHUB_RUN_ID: "123456",
      GITHUB_RUN_ATTEMPT: "1",
    });
    try {
      await runPre({ platform: "linux", arch: process.arch });
      runMain();
      await new Promise((r) => setTimeout(r, 900));
      await runPost();

      assert.equal(process.exitCode, 0);
      const stateDir = process.env["STATE_xray_state_dir"] ?? "";
      assert.ok(fs.existsSync(path.join(stateDir, "init.json")));
      assert.equal(fs.existsSync(path.join(stateDir, "sampler.pid")), false);

      const outputs = parseOutputs(process.env["GITHUB_OUTPUT"] ?? "");
      assert.ok(outputs["cpu-model"]);
      assert.ok(outputs["cpu-cores"]);
      assert.ok(outputs["root-disk"]);
      assert.ok(outputs["kernel-version"]);
      assert.ok(outputs["report-json-path"]);
      assert.ok(outputs["report-md-path"]);
      assert.ok(outputs["report-html-path"]);
      assert.ok(outputs["runner-provider"]);
      assert.ok(process.env["XRAY_MARKER_FILE"]?.endsWith("markers.jsonl"));

      const html = fs.readFileSync(outputs["report-html-path"] ?? "", "utf8");
      assert.ok(html.includes("<script id=\"xray-data\" type=\"application/json\">"));
      assert.ok(!html.includes("https://"));

      const report = JSON.parse(
        fs.readFileSync(outputs["report-json-path"] ?? "", "utf8"),
      ) as {
        schema_version: string;
        samples: unknown[];
        run_context: {
          job_id_hint: string | null;
          run_id: number | null;
          run_attempt: number | null;
        };
      };
      assert.equal(report.schema_version, "1.0");
      assert.equal(report.run_context.job_id_hint, "warmstash");
      assert.equal(report.run_context.run_id, 123456);
      assert.equal(report.run_context.run_attempt, 1);
      assert.ok(report.samples.length >= 2);

      const summary = fs.readFileSync(
        process.env["GITHUB_STEP_SUMMARY"] ?? "",
        "utf8",
      );
      assert.ok(summary.includes("## warmstash/xray · Job Flight Recorder"));
      assert.ok(summary.includes("Stage Footprint & Amdahl Breakdown"));
    } finally {
      restore();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("chaos 1: bad xray-path and unreachable CDN fail open cleanly (exit 0)", async () => {
    const tmp = makeTempDir("xray-lc-badbin-");
    const restore = resetEnv(tmp, {
      "INPUT_XRAY-PATH": path.join(tmp, "does-not-exist"),
      "INPUT_BINARY-CDN-URL": "http://127.0.0.1:1",
    });
    try {
      await runPre({
        platform: "linux",
        arch: process.arch,
        skipLocalDiscovery: true,
        githubReleasesBaseUrl: null,
      });
      runMain();
      await runPost();
      assert.equal(process.exitCode, 0);
      assert.equal(process.env["STATE_xray_disabled"], "true");
    } finally {
      restore();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("chaos 2: SIGKILL sampler mid-job still renders partial summary in post", async () => {
    const tmp = makeTempDir("xray-lc-kill-");
    const restore = resetEnv(tmp, {
      "INPUT_XRAY-PATH": REAL_BIN,
    });
    try {
      await runPre({ platform: "linux", arch: process.arch });
      await new Promise((r) => setTimeout(r, 700));
      const pid = Number.parseInt(process.env["STATE_xray_daemon_pid"] ?? "0", 10);
      assert.ok(pid > 0);
      process.kill(pid, "SIGKILL");
      await new Promise((r) => setTimeout(r, 150));

      await runPost();
      assert.equal(process.exitCode, 0);
      const summary = fs.readFileSync(
        process.env["GITHUB_STEP_SUMMARY"] ?? "",
        "utf8",
      );
      assert.ok(summary.includes("sampler-meta.json missing"));
    } finally {
      restore();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("chaos 3: Jobs API 403 fails open and still renders summary", async () => {
    const srv = http.createServer((_req, res) => {
      res.writeHead(403);
      res.end("forbidden");
    });
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
    const addr = srv.address();
    if (!addr || typeof addr === "string") throw new Error("bad addr");

    const tmp = makeTempDir("xray-lc-403-");
    const restore = resetEnv(tmp, {
      "INPUT_XRAY-PATH": REAL_BIN,
      "INPUT_FETCH-STEP-NAMES": "true",
      "INPUT_GITHUB-TOKEN": "ghs_test",
    });
    try {
      await runPre({ platform: "linux", arch: process.arch });
      await new Promise((r) => setTimeout(r, 500));
      await runPost({ apiBaseUrl: `http://127.0.0.1:${addr.port}` });
      assert.equal(process.exitCode, 0);
      const outputs = parseOutputs(process.env["GITHUB_OUTPUT"] ?? "");
      assert.ok(outputs["report-json-path"]);
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
      restore();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("non-Linux matrix fallback emits valid report and summary without downloading binary", async () => {
    for (const [plat, arch, expectedOs] of [
      ["darwin", "arm64", "darwin"],
      ["win32", "x64", "windows"],
    ] as const) {
      const tmp = makeTempDir(`xray-lc-${plat}-`);
      const restore = resetEnv(tmp, {
        "INPUT_BINARY-CDN-URL": "http://127.0.0.1:1",
        "INPUT_FETCH-STEP-NAMES": "true",
        "INPUT_GITHUB-TOKEN": "ghs_test",
      });
      const srv = http.createServer((_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jobs: [
              {
                name: "Matrix Job",
                runner_name: "local-test-runner",
                labels: ["macos-15"],
                runner_group_name: "GitHub Actions",
                status: "in_progress",
                created_at: "2026-12-19T12:00:00Z",
                started_at: "2026-12-19T12:00:08Z",
                steps: [
                  {
                    number: 1,
                    name: "Checkout",
                    conclusion: "success",
                    started_at: "2026-12-19T12:00:08Z",
                    completed_at: "2026-12-19T12:00:12Z",
                  },
                ],
              },
            ],
          }),
        );
      });
      await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
      const addr = srv.address();
      if (!addr || typeof addr === "string") throw new Error("bad addr");
      try {
        await runPre({
          platform: plat,
          arch,
          skipLocalDiscovery: true,
          githubReleasesBaseUrl: null,
          imdsDmiHint: null,
        });
        runMain();
        await runPost({ apiBaseUrl: `http://127.0.0.1:${addr.port}` });
        assert.equal(process.exitCode, 0);

        const outputs = parseOutputs(process.env["GITHUB_OUTPUT"] ?? "");
        assert.equal(outputs["root-disk"], "unknown");
        assert.equal(outputs["queue-wait-ms"], "8000");
        const report = JSON.parse(
          fs.readFileSync(outputs["report-json-path"] ?? "", "utf8"),
        ) as {
          schema_version: string;
          hardware: { os_family: string };
          samples: unknown[];
          steps: Array<{ name: string }>;
          run_context: { queue_wait_ms?: number; runner_group?: string };
          storage: { mounts: Array<{ path: string; total_mib: number }> };
        };
        assert.equal(report.schema_version, "1.0");
        assert.equal(report.hardware.os_family, expectedOs);
        assert.deepEqual(report.samples, []);
        assert.equal(report.steps[0]?.name, "Checkout");
        assert.equal(report.run_context.queue_wait_ms, 8000);
        assert.equal(report.run_context.runner_group, "GitHub Actions");
        assert.ok((report.storage.mounts[0]?.total_mib ?? 0) > 0);

        const summary = fs.readFileSync(
          process.env["GITHUB_STEP_SUMMARY"] ?? "",
          "utf8",
        );
        assert.ok(summary.includes("Linux-only"));
      } finally {
        await new Promise<void>((r) => srv.close(() => r()));
        restore();
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  });

  it("appends cloud dashboard link in step summary based on upload outcome and opt-out", async () => {
    const cases: Array<{
      name: string;
      extraEnv: Record<string, string>;
      unverifiedStatus?: number;
      expectUrls: string[];
      expectSubstr: string;
      forbidSubstr: string;
    }> = [
      {
        name: "uploaded",
        extraEnv: {
          ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.example/oidc",
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: "req-tok",
        },
        expectUrls: ["https://ingest.warmstash.com/v1/ingest/xray"],
        expectSubstr: "Aggregated 30-day trends",
        forbidSubstr: "permissions: { id-token: write }",
      },
      {
        name: "uploaded_unverified",
        extraEnv: {},
        unverifiedStatus: 202,
        expectUrls: ["https://ingest.warmstash.com/v1/ingest/xray/unverified"],
        expectSubstr: "Unlock your private 30-day dashboard",
        forbidSubstr: "Aggregated 30-day trends",
      },
      {
        name: "oidc_unavailable",
        extraEnv: {},
        unverifiedStatus: 503,
        expectUrls: ["https://ingest.warmstash.com/v1/ingest/xray/unverified"],
        expectSubstr: "permissions: { id-token: write }",
        forbidSubstr: "Aggregated 30-day trends",
      },
      {
        name: "upload_report_false",
        extraEnv: { "INPUT_UPLOAD-REPORT": "false" },
        expectUrls: [],
        expectSubstr: "",
        forbidSubstr: "Unlock your private 30-day dashboard",
      },
      {
        name: "telemetry_disabled_env",
        extraEnv: { WARMSTASH_DISABLE_TELEMETRY: "true" },
        expectUrls: [],
        expectSubstr: "",
        forbidSubstr: "Unlock your private 30-day dashboard",
      },
    ];

    for (const tc of cases) {
      const tmp = makeTempDir(`xray-lc-cloud-${tc.name}-`);
      const restore = resetEnv(tmp, {
        "INPUT_XRAY-PATH": REAL_BIN,
        "INPUT_SERVER-URL": "https://ingest.warmstash.com",
        ...tc.extraEnv,
      });
      const ingestUrls: string[] = [];
      try {
        await runPre({ platform: "linux", arch: process.arch });
        runMain();
        await new Promise((r) => setTimeout(r, 400));
        await runPost({
          fetchImpl: async (input) => {
            const url = String(input);
            if (url.startsWith("https://token.example/oidc")) {
              return new Response(JSON.stringify({ value: "signed-jwt" }), { status: 200 });
            }
            ingestUrls.push(url);
            if (url.endsWith("/v1/ingest/xray/unverified")) {
              return new Response(JSON.stringify({ status: "unverified" }), {
                status: tc.unverifiedStatus ?? 202,
              });
            }
            return new Response(JSON.stringify({ status: "accepted" }), { status: 202 });
          },
        });
        assert.equal(process.exitCode, 0, tc.name);
        assert.deepEqual(ingestUrls, tc.expectUrls, tc.name);
        const summary = fs.readFileSync(process.env["GITHUB_STEP_SUMMARY"] ?? "", "utf8");
        if (tc.expectSubstr) {
          assert.ok(summary.includes(tc.expectSubstr), `${tc.name}: expected "${tc.expectSubstr}"`);
          assert.ok(summary.includes("https://app.warmstash.com/xray"), `${tc.name}: expected link`);
        }
        if (tc.name === "uploaded_unverified") {
          assert.ok(
            summary.includes("permissions: { id-token: write }"),
            `${tc.name}: expected OIDC nudge`,
          );
        }
        if (tc.forbidSubstr) {
          assert.ok(!summary.includes(tc.forbidSubstr), `${tc.name}: forbid "${tc.forbidSubstr}"`);
        }
        if (tc.name === "upload_report_false" || tc.name === "telemetry_disabled_env") {
          assert.ok(
            !summary.includes("Aggregated 30-day trends"),
            `${tc.name}: must omit uploaded nudge`,
          );
          assert.ok(
            !summary.includes("permissions: { id-token: write }"),
            `${tc.name}: must omit oidc nudge`,
          );
        }
      } finally {
        restore();
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    }
  });
});

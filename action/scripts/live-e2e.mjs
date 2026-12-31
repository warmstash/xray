import * as assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

const bin = process.argv[2];
const baseDir = process.argv[3];
if (!bin || !baseDir) {
  throw new Error("Usage: node action/scripts/live-e2e.mjs <xray-bin> <out-dir>");
}

const absBin = path.resolve(bin);
const absBase = path.resolve(baseDir);
const work = path.join(absBase, "work");
const out1 = path.join(absBase, "base");
const out2 = path.join(absBase, "head");
const includeFailureDemo = process.env["INCLUDE_FAILURE_DEMO"] !== "false";

fs.rmSync(absBase, { recursive: true, force: true });
fs.mkdirSync(work, { recursive: true });
fs.mkdirSync(out1, { recursive: true });
fs.mkdirSync(out2, { recursive: true });

function parseKv(filePath, prefix = "") {
  if (!fs.existsSync(filePath)) return {};
  const lines = fs.readFileSync(filePath, "utf8").split("\n");
  const env = {};
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const sep = line.indexOf("<<");
    if (sep > 0) {
      const key = line.slice(0, sep);
      const delim = line.slice(sep + 2);
      const vals = [];
      i += 1;
      while (i < lines.length && lines[i] !== delim) {
        vals.push(lines[i] ?? "");
        i += 1;
      }
      env[`${prefix}${key}`] = vals.join("\n");
    }
  }
  return env;
}

function makeRunEnv(outDir, runId, job, action) {
  const envFile = path.join(outDir, "github_env");
  const pathFile = path.join(outDir, "github_path");
  const outputFile = path.join(outDir, "github_output");
  const stateFile = path.join(outDir, "github_state");
  for (const f of [envFile, pathFile, outputFile, stateFile]) {
    fs.writeFileSync(f, "", "utf8");
  }
  return {
    ...process.env,
    GITHUB_RUN_ID: runId,
    GITHUB_RUN_ATTEMPT: "1",
    GITHUB_JOB: job,
    GITHUB_ACTION: action,
    GITHUB_WORKSPACE: work,
    GITHUB_ENV: envFile,
    GITHUB_PATH: pathFile,
    GITHUB_OUTPUT: outputFile,
    GITHUB_STATE: stateFile,
    GITHUB_STEP_SUMMARY: path.join(outDir, "summary.md"),
    "INPUT_XRAY-PATH": absBin,
    "INPUT_FETCH-STEP-NAMES": "false",
    "INPUT_WRITE-SUMMARY": "true",
    "INPUT_WRITE-HTML": "true",
    "INPUT_REPORT-PATH": `${outDir}${path.sep}`,
    "INPUT_SAMPLE-INTERVAL-MS": "500",
  };
}

function sleepMs(ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // Busy-free sleep via Atomics.wait avoids pinning a core during quiet stages.
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(250, end - Date.now()));
  }
}

// Run 1: lightweight baseline for xray diff.
const baseEnv = makeRunEnv(out1, "90001", "e2e-base", "xray-base");
execFileSync(process.execPath, ["dist/pre.js"], { stdio: "inherit", env: baseEnv });
const baseState = parseKv(baseEnv["GITHUB_STATE"], "STATE_");
execFileSync(process.execPath, ["dist/main.js"], {
  stdio: "inherit",
  env: { ...baseEnv, ...baseState },
});
sleepMs(2500);
execFileSync(process.execPath, ["dist/post.js"], {
  stdio: "inherit",
  env: { ...baseEnv, ...baseState },
});

// Run 2: multi-stage synthetic workload with xray mark, CPU burst, RAM + 256 MiB disk alloc, and cleanup.
const headEnv = makeRunEnv(out2, "90002", "e2e-head", "xray-head");
execFileSync(process.execPath, ["dist/pre.js"], { stdio: "inherit", env: headEnv });
const headState = parseKv(headEnv["GITHUB_STATE"], "STATE_");
const headExported = parseKv(headEnv["GITHUB_ENV"]);
const wenv = { ...headEnv, ...headState, ...headExported };
const xrayBin = wenv["WARMSTASH_XRAY_BIN"] || absBin;
const tmpBlob = path.join(work, "alloc-256m.bin");

// Stage 1: CPU burst across two worker processes.
execFileSync(xrayBin, ["annotate", "e2e_phase=head", "cache_hit=true"], { env: wenv });
execFileSync(xrayBin, ["mark", "cpu-burst"], { env: wenv });
const cpuScript =
  "import time; end=time.time()+3.5\nwhile time.time()<end:\n sum(range(5000))\n";
const py = spawnSync("bash", ["-c", "command -v python3 || command -v python"], {
  encoding: "utf8",
}).stdout.trim();
if (py) {
  spawnSync(
    "bash",
    [
      "-c",
      `"$1" -c "$2" & "$1" -c "$2" & wait`,
      "--",
      py,
      cpuScript,
    ],
    { stdio: "inherit" },
  );
} else {
  const spinEnd = Date.now() + 3000;
  let acc = 0;
  while (Date.now() < spinEnd) {
    acc += 1;
  }
  void acc;
}

// Stage 2: RAM + 256 MiB disk allocation.
execFileSync(xrayBin, ["mark", "mem-and-disk-alloc"], { env: wenv });
const ramBuf = Buffer.alloc(256 * 1024 * 1024, 1);
fs.writeFileSync(tmpBlob, ramBuf);
execFileSync("sync");
sleepMs(2500);

// Stage 3: disk cleanup to verify negative storage delta.
execFileSync(xrayBin, ["mark", "disk-cleanup"], { env: wenv });
fs.rmSync(tmpBlob, { force: true });
execFileSync("sync");
sleepMs(2000);

// Keep RAM buffer live until post stops the sampler.
void ramBuf[0];
execFileSync(process.execPath, ["dist/main.js"], { stdio: "inherit", env: wenv });
execFileSync(process.execPath, ["dist/post.js"], { stdio: "inherit", env: wenv });

// Run xray diff between base and head.
execFileSync(absBin, [
  "diff",
  path.join(out1, "xray-report.json"),
  path.join(out2, "xray-report.json"),
  "--format",
  "md",
  "--out",
  path.join(out2, "xray-diff.md"),
]);
execFileSync(absBin, [
  "diff",
  path.join(out1, "xray-report.json"),
  path.join(out2, "xray-report.json"),
  "--format",
  "json",
  "--out",
  path.join(out2, "xray-diff.json"),
]);

// Assert every v0.2.0 analytics invariant.
const report = JSON.parse(fs.readFileSync(path.join(out2, "xray-report.json"), "utf8"));
const md = fs.readFileSync(path.join(out2, "xray-summary.md"), "utf8");
const html = fs.readFileSync(path.join(out2, "xray-report.html"), "utf8");
const diffMd = fs.readFileSync(path.join(out2, "xray-diff.md"), "utf8");

assert.equal(report.schema_version, "1.0");
assert.ok(report.samples.length >= 5, `expected >=5 samples, got ${report.samples.length}`);
assert.ok(
  report.collector_meta.sampler_cpu_pct < 1.0,
  `CPU overhead too high: ${report.collector_meta.sampler_cpu_pct}%`,
);
assert.ok(
  report.collector_meta.sampler_peak_rss_kib < 15360,
  `RSS too high: ${report.collector_meta.sampler_peak_rss_kib} KiB`,
);
assert.ok(
  !report.steps.some((s) => s.name.toLowerCase().includes("x-ray")),
  "self X-Ray step leaked into report.steps",
);

const cpuStage = report.steps.find((s) => s.name.includes("cpu-burst"));
const allocStage = report.steps.find((s) => s.name.includes("mem-and-disk-alloc"));
const cleanStage = report.steps.find((s) => s.name.includes("disk-cleanup"));
assert.ok(
  cpuStage && cpuStage.cpu_core_seconds > 0.5,
  `missing/low cpu-burst: ${JSON.stringify(cpuStage)}`,
);
assert.ok(
  allocStage && allocStage.disk_space_delta_mib >= 100,
  `expected >=100 MiB disk alloc, got ${JSON.stringify(allocStage)}`,
);
assert.ok(
  cleanStage && cleanStage.disk_space_delta_mib <= -100,
  `expected <=-100 MiB disk cleanup, got ${JSON.stringify(cleanStage)}`,
);
assert.ok(report.amdahl && report.amdahl.buckets.length > 0, "missing amdahl buckets");
assert.ok(md.includes("Runner Identity & Capacity Gauges"), "missing capacity gauges");
assert.ok(md.includes("STAGE"), "missing STAGE ribbon");
assert.ok(md.includes("SPACE"), "missing SPACE sparkline");
assert.ok(md.includes("```mermaid") && md.includes("xychart-beta") && md.includes("gantt"), "missing visible Mermaid charts");
assert.ok(
  md.includes("Space reclaimed:") || md.includes("Storage Reclaimed by Stage"),
  "missing reclaimed storage indicator",
);
assert.equal(report.annotations?.e2e_phase, "head", "missing e2e_phase annotation");
assert.equal(report.annotations?.cache_hit, "true", "missing cache_hit annotation");
assert.ok(Array.isArray(report.disk_devices), "missing disk_devices array");
assert.ok(
  allocStage.disk_read_ops !== undefined && allocStage.disk_write_ops !== undefined,
  "missing per-step disk op counters",
);
assert.ok(md.includes("e2e_phase"), "missing annotation in rendered markdown");
assert.ok(!md.includes("\x1b"), "ANSI escape leaked into summary");
assert.ok(
  html.includes('<script id="xray-data" type="application/json">'),
  "missing embedded JSON in HTML",
);
assert.ok(
  !/<(?:script|link)[^>]+https?:\/\//i.test(html),
  "external CDN tag found in HTML report",
);
assert.ok(diffMd.includes("Run Comparison"), "missing diff heading");

if (includeFailureDemo) {
  const stateDir = headState["STATE_xray_state_dir"];
  const fakeStepsPath = path.join(out2, "fake-failed-steps.json");
  fs.writeFileSync(
    fakeStepsPath,
    JSON.stringify({
      job_name: "E2E Failure Demo",
      steps: [
        {
          number: 1,
          name: "Synthetic failing step",
          status: "completed",
          conclusion: "failure",
          started_at_ms: 0,
          completed_at_ms: 60000,
        },
      ],
    }),
    "utf8",
  );
  execFileSync(absBin, [
    "report",
    "--state-dir",
    stateDir,
    "--api-steps",
    fakeStepsPath,
    "--out-json",
    path.join(out2, "autopsy.json"),
    "--out-md",
    path.join(out2, "autopsy.md"),
  ]);
  const autopsyReport = JSON.parse(fs.readFileSync(path.join(out2, "autopsy.json"), "utf8"));
  const autopsyMd = fs.readFileSync(path.join(out2, "autopsy.md"), "utf8");
  assert.ok(
    autopsyReport.failure_autopsy &&
      autopsyReport.failure_autopsy.primary_failed_step === "Synthetic failing step",
  );
  assert.ok(autopsyMd.includes("> [!CAUTION]") && autopsyMd.includes("Failure Autopsy"));
}

const summaryOut = process.env["GITHUB_STEP_SUMMARY"];
if (summaryOut) {
  const binBytes = fs.existsSync(absBin) ? fs.statSync(absBin).size : 0;
  const overheadMd = [
    "### Measured Sampler Overhead",
    "",
    "| Metric | Value | Budget |",
    "| :--- | ---: | ---: |",
    `| Sampler CPU % | \`${report.collector_meta.sampler_cpu_pct.toFixed(3)}%\` | \`<1.0%\` |`,
    `| Sampler CPU time | \`${report.collector_meta.sampler_cpu_ms} ms\` | - |`,
    `| Sampler Peak RSS | \`${report.collector_meta.sampler_peak_rss_kib} KiB\` | \`<15360 KiB\` |`,
    `| Raw Binary Size | \`${binBytes.toLocaleString("en-US")} B\` | - |`,
    `| Samples Collected | \`${report.samples.length}\` | - |`,
    "",
  ].join("\n");
  fs.appendFileSync(summaryOut, `${overheadMd}\n---\n\n${md}\n---\n\n${diffMd}\n`, "utf8");
}

console.log("Analytics E2E assertions passed:", {
  samples: report.samples.length,
  cpu_pct: report.collector_meta.sampler_cpu_pct,
  rss_kib: report.collector_meta.sampler_peak_rss_kib,
  cpu_stage_core_s: cpuStage.cpu_core_seconds,
  alloc_disk_delta_mib: allocStage.disk_space_delta_mib,
  clean_disk_delta_mib: cleanStage.disk_space_delta_mib,
  tools: report.tool_rollups.length,
  findings: report.findings.length,
});

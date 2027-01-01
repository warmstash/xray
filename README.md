<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/warmstash/xray/main/docs/assets/xray-header-dark.svg">
  <img alt="warmstash/xray — GitHub Actions Flight Recorder" src="https://raw.githubusercontent.com/warmstash/xray/main/docs/assets/xray-header-light.svg" width="510" height="52">
</picture>

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-v1-B5383A?logo=github)](https://github.com/marketplace/actions/warmstash-x-ray)
[![CI](https://github.com/warmstash/xray/actions/workflows/ci.yml/badge.svg)](https://github.com/warmstash/xray/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/warmstash/xray/badge)](https://scorecard.dev/viewer/?uri=github.com/warmstash/xray)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19117/badge)](https://www.bestpractices.dev/projects/19117)
[![SLSA Provenance](https://img.shields.io/badge/SLSA-build%20provenance-2A6B52)](SECURITY.md#verify-slsa-build-provenance-of-release-binaries)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-1B1D20)](LICENSE-MIT)
[![Overhead](https://img.shields.io/badge/overhead-%3C0.5%25%20CPU%20%C2%B7%20%3C10%20MiB%20RSS-2A6B52)](https://github.com/warmstash/xray/actions/workflows/live-e2e.yml)

**See exactly why a GitHub Actions job is slow or crashed — in 1 line of YAML.**

WarmStash X-Ray is a fail-open Linux flight recorder (`<0.5%` CPU, `<10 MiB` RSS) that automatically generates a visual `$GITHUB_STEP_SUMMARY` and structured `xray-report.json` on every run, plus an optional standalone zero-CDN `xray-report.html` (`write-html: true`). Supports GitHub-hosted, **AWS CodeBuild**, **Kubernetes ARC**, and self-hosted Linux containers (cgroup v1/v2 CPU quotas, throttling, and memory limits).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/warmstash/xray/main/docs/assets/xray-report-preview-dark.svg">
  <img alt="Sample warmstash/xray job flight recorder report showing KPI cards, synchronized 1 Hz CPU/RAM/PSI/IO timeline, per-step waterfall with bottleneck badges, Amdahl 0.0s ceiling breakdown, and actionable findings" src="https://raw.githubusercontent.com/warmstash/xray/main/docs/assets/xray-report-preview-light.svg" width="920">
</picture>

<sub>Illustrative sample of the report generated automatically with zero configuration. See <a href="https://warmstash.com">warmstash.com</a> for full documentation and benchmarks.</sub>

## Quickstart (2-Step Setup, zero secrets)

### Step 1: Add `warmstash/xray@v1` with job-level OIDC permissions

Place `warmstash/xray@v1` as the first step of each profiled job with job-level `permissions: { contents: read, actions: read, id-token: write }` (do not add top-level `permissions:` or sibling jobs may lose scopes):

```yaml
jobs:
  ci:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      actions: read
      id-token: write
    steps:
      - uses: warmstash/xray@v1
      - uses: actions/checkout@v4
      # ... rest of job ...
```

- `id-token: write` grants zero write access to repository code, pull requests, packages, or secrets; it lets the runner mint a short-lived signed OIDC token so WarmStash Cloud can verify repo identity and unlock interactive 1 Hz timelines, 7-day live preview links, full step waterfalls, Amdahl `0.0s` ceilings, and 30-day trends.
- `actions: read` lets `fetch-step-names: true` overlay exact YAML step names (read-only metadata).
- On strict or AWS OIDC / CodeBuild jobs where process command lines should not leave the runner, set `telemetry-level: lite` (zero process `argv` or workspace reads while keeping 1 Hz timelines, 7-day previews, exact YAML step waterfalls, and 30-day trends).
- Without `id-token: write`, X-Ray skips cloud publishing and renders only a compact offline hardware and KPI snapshot.

### Step 2: Install the read-only WarmStash GitHub App

Open **[app.warmstash.com/xray](https://app.warmstash.com/xray)** (or install directly at **[github.com/apps/warmstash/installations/new](https://github.com/apps/warmstash/installations/new)**) on your organization or personal account.

- **Metadata-only read access:** zero source code, zero repository contents, zero CI secrets, and zero write access.
- **What it unlocks:** private 30-day trends, CPU SKU lottery normalization, OOM-gated runner rightsizing, interactive 1 Hz timelines, and 1-click access to the `warmstash/cache@v1` waitlist.

On Linux (`x64`/`arm64`), `pre` starts the lightweight sampler before your steps run, `main` exports early hardware outputs for downstream gating, and `post` (`post-if: always()`) publishes the report and renders your summary even when a job fails. On macOS and Windows runners, it gracefully emits a basic hardware/duration fallback card and exits `0`.

## Why Teams Add X-Ray

- **Amdahl "0.0s Ceiling" Stage Breakdown:** Quantifies the maximum possible speedup for each stage (`Build`, `Test`, `OS/Toolchain`, `Checkout`, `Cache Restore` / `Cache Save`) so you never waste time optimizing a 3% stage.
- **Per-Step Bottleneck Classification:** Tags every step with a clear badge (`🔥 CPU-Saturated`, `🐌 Single-Core`, `🧠 Memory/PSI`, `💾 Disk I/O`, `🌐 Network`, `⏸️ Idle Wait`, `✅ Light`) so you know whether to buy larger runners, parallelize, or fix I/O.
- **Hardware Lottery & 18 Deterministic Rules (`XRAY-001`–`XRAY-018`):** Surfaces CPU SKU & tier (`fast` / `medium` / `slow`), cloud region/instance type, queue wait, Linux `7.0.0` kernel advisories, uniform git `mtime` resets, unused `/mnt` NVMe scratch disks, legacy GNU `ld` linking, swap thrashing, and elevated TCP retransmits.
- **Automatic Failure Autopsy:** On any failed job, promotes a trailing-10s `Failure Autopsy` banner right beneath the KPI strip to pinpoint OOM kills, disk exhaustion, or stalled steps.

## What Gets Added to `$GITHUB_STEP_SUMMARY`

Every Linux run appends a dark/light-safe summary directly to the GitHub Actions job summary page (with native Mermaid `pie`, `gantt` waterfall, and `xychart-beta` stage/timeline charts rendered inline). Here is an excerpt of the real Markdown output:

| Wall-Clock | Compute | Active Cores (Avg / p95) | Peak RAM / Min Avail | Disk R / W | Net RX / TX | Min `/` Free | Findings |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **5m 18s** (`318.0s`) | **680.5** core-s | **2.14 / 3.92** of `4` | **9.4 GiB** / `6.2 GiB` | `1.6 GiB` / `4.2 GiB` | `265 MiB` / `19 MiB` | `41.8 GiB` | `2 warn · 1 tip` |

| Resource | Peak Utilization | Headroom |
| :--- | :--- | :--- |
| **CPU** | 🔥 `██████████` **98%** | p95 `3.92` / `4` vCPU |
| **RAM** | 🟢 `██████░░░░` **60%** | `9.4 GiB` / `15.6 GiB` (`6.2 GiB` min free) |
| **Disk `/`** | 🟢 `████░░░░░░` **42%** | `30.2 GiB` / `72.0 GiB` (`41.8 GiB` min free) |

> [!CAUTION]
> **Failure Autopsy (shown only on failed jobs) · `memory_pressure`** — Failed step `Run tests` (80.0s). Available RAM dropped below `256 MiB` during the trailing 10s before exit.

> [!WARNING]
> **XRAY-005 · Git mtime reset risk for incremental native builds** — 99% of tracked files share one checkout timestamp, which can trigger unnecessary native rebuilds.

> [!WARNING]
> **XRAY-001 · Dominant step is single-core bound** — `Run tests` averaged `1.21` / `4` cores under light RAM usage. Split or shard tests before upgrading runner size.

> [!TIP]
> **XRAY-011 · Unused ephemeral scratch disk available at `/mnt`** — Job wrote `4.2 GiB` to `/` while `140.0 GiB` on ephemeral NVMe `/mnt` sat unused.

| Stage | Time & Share | 0.0s Ceiling | CPU (Avg · Core-s) | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| Build/Compile | `████░░░░` `174.6s` (`55%`) | `2.22x` | `3.18` · `555.2s` | `9.4 GiB` (`+7.7 GiB`) | `+3.4 GiB` (`1.2 GiB` / `3.6 GiB`) | `12 MiB` / `4 MiB` |
| Test | `██░░░░░░` `80.0s` (`25%`) | `1.34x` | `1.21` · `96.8s` | `3.6 GiB` (`+0.0 GiB`) | `+0.4 GiB` (`0.2 GiB` / `0.3 GiB`) | `4 MiB` / `2 MiB` |
| OS/Toolchain | `█░░░░░░░` `34.8s` (`11%`) | `1.12x` | `0.78` · `27.1s` | `1.4 GiB` (`+0.5 GiB`) | `+0.3 GiB` (`0.1 GiB` / `0.2 GiB`) | `184 MiB` / `8 MiB` |
| Checkout | `█░░░░░░░` `19.2s` (`6%`) | `1.06x` | `0.64` · `12.3s` | `0.9 GiB` (`+0.2 GiB`) | `+0.1 GiB` (`0.1 GiB` / `0.1 GiB`) | `65 MiB` / `5 MiB` |
| Cache Lifecycle | `░░░░░░░░` `9.4s` (`3%`) | **`1.03x`** | `0.46` · `4.3s` | `1.7 GiB` (`+0.3 GiB`) | `+0.0 GiB` (`0.0 GiB` / `0.0 GiB`) | `0 MiB` / `0 MiB` |

<details>
<summary>See Per-Step X-Ray table, Mermaid charts &amp; ASCII vital-sign sparklines</summary>

_In real GitHub Actions summaries, Mermaid `pie`, `gantt` step waterfall, and `xychart-beta` stage/timeline charts render directly above these tables._

| # | Step | Stage | Duration | CPU Utilization | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) | Bottleneck |
| ---: | :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| 1 | Checkout | Checkout | `19.2s` | `█░░░░░` `0.64` (`12.3s`) | `0.9 GiB` (`+0.2 GiB`) | `+0.1 GiB` (`0.1 GiB` / `0.1 GiB`) | `65 MiB` / `5 MiB` | 🌐 Network |
| 2 | Install toolchain | OS/Toolchain | `34.8s` | `█░░░░░` `0.78` (`27.1s`) | `1.4 GiB` (`+0.5 GiB`) | `+0.3 GiB` (`0.1 GiB` / `0.2 GiB`) | `184 MiB` / `8 MiB` | 🌐 Network |
| 3 | Restore cache | Cache | `9.4s` | `█░░░░░` `0.46` (`4.3s`) | `1.7 GiB` (`+0.3 GiB`) | `+0.0 GiB` (`0.0 GiB` / `0.0 GiB`) | `0 MiB` / `0 MiB` | ✅ Light |
| 4 | Compile & link | Build | `174.6s` | `█████░` `3.18` (`555.2s`) | `9.4 GiB` (`+7.7 GiB`) | `+3.4 GiB` (`1.2 GiB` / `3.6 GiB`) | `12 MiB` / `4 MiB` | 🔥 CPU-Saturated |
| 5 | Run tests | Test | `80.0s` | `██░░░░` `1.21` (`96.8s`) | `3.6 GiB` (`+0.0 GiB`) | `+0.4 GiB` (`0.2 GiB` / `0.3 GiB`) | `4 MiB` / `2 MiB` | 🐌 Single-Core |

```text
STAGE GOOOCBBBBBBBBBBBBBBBBBBBBBBBBBBTTTTTTTTTTT   (G=Checkout O=OS/Tools C=Cache B=Build T=Test)
      0s                  2m 39s              5m 18s
CPU   ▂▃▂▁▅▇█▇▇█▇▆▆▇▇▅▃▃▃▃▂   (max 3.92 / 4.0 cores)
RAM   ▁▁▂▂▃▄▅▆▆▇█▇▆▆▅▄▃▃▃▂▁   (peak 9.4 GiB / 15.6 GiB)
SPACE ▁▁▁▁▂▂▃▄▅▆▆▇▇▇▇██████   (peak +4.2 GiB / min 41.8 GiB free)
PSI   ▁▁▂▁▁▂▃▂▄▆█▅▃▂▁▁▁▁▁▁▁   (mem full max 0.2%)
DISK  ▂▄▅▂▃▅▆▆▅▆▇█▇▅▄▄▃▂▁▁▁   (peak 148.0 MiB/s)
NET   █▇▆▅▂▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (peak 82.0 MiB/s)
```

</details>

### Primary Surfaces From Every Job

| Surface | Best For | How to Access |
| :--- | :--- | :--- |
| **WarmStash Cloud (`app.warmstash.com/xray`)** | Interactive 1 Hz timelines, 7-day live previews, 30-day trends, CPU SKU lottery spread, runner rightsizing & Cache ROI | Enabled by default with job-level `id-token: write` + read-only [GitHub App](https://github.com/apps/warmstash/installations/new) |
| **`$GITHUB_STEP_SUMMARY`** | Instant visual triage directly in the GitHub Actions UI (compact hardware/KPI stub when cloud publishing is inactive) | Enabled by default (`write-summary: true`) |
| **`xray-report.json`** | CI diffing (`xray diff`), custom automation & companion `@warmstash/mcp` queries | Always emitted (`report-json-path`, `artifact-name`, or `report-path`; optional local HTML via `write-html: true`, default `false`) |

## Common Workflows & Recipes

### SHA-Pinned 1-Job Trial (CodeBuild / Zero-Argv)

Pin `warmstash/xray@<release-commit-sha>` to any release commit from [GitHub Releases](https://github.com/warmstash/xray/releases) (built by `.github/workflows/release.yml`) to lock `action.yml`, `dist/bundle.js`, and the expected binary SHA-256 digests in `dist/checksums.json` together:

```yaml
jobs:
  ci:
    runs-on: ubuntu-latest # or codebuild-... / self-hosted Linux
    permissions:
      contents: read
      actions: read
      id-token: write
    steps:
      # Pin to a release commit SHA from https://github.com/warmstash/xray/releases
      - uses: warmstash/xray@<release-commit-sha> # v1.4.4
        with:
          telemetry-level: lite # optional: zero process argv, zero workspace reads
      - uses: actions/checkout@v4
```

### Save Optional JSON Artifact or Local HTML

Upload `xray-report.json` and `xray-summary.md` straight from `post` (add `write-html: true` only if you also need a local standalone `xray-report.html`):

```yaml
- uses: warmstash/xray@v1
  with:
    artifact-name: xray-report-${{ github.job }}-${{ matrix.os }}
    artifact-retention-days: 7
```

### Sub-Stage Markers, Annotations & SKU-Normalized Diffs

On Linux runners, `xray` is added to `PATH` with `$XRAY_MARKER_FILE` and `$XRAY_ANNOTATIONS_FILE` pre-configured so steps can mark named phases and compare any two JSON reports locally:

```bash
xray mark "integration-tests"
xray annotate shard=2 cache_hit=true
xray diff base/xray-report.json head/xray-report.json
```

### Companion AI Agent Queries (`@warmstash/mcp`)

Alongside your [app.warmstash.com/xray](https://app.warmstash.com/xray) dashboard, you can query `xray-report.json` / `.zip` artifacts in Antigravity, Claude Code, OpenAI Codex, Cursor, VS Code, Gemini CLI, Windsurf, or Claude Desktop using the companion MCP server:

```bash
npx -y @warmstash/mcp install
```

See [warmstash.com/mcp](https://warmstash.com/mcp/) for per-agent setup instructions and companion skills.

## Safety, Overhead & Privacy

| Guarantee | Behavior |
| :--- | :--- |
| **Low overhead** | `<0.5%` CPU and `<10 MiB` RSS during sampling, plus `<100 ms` bounded workspace forensics. Verified on every run in [`live-e2e.yml`](https://github.com/warmstash/xray/actions/workflows/live-e2e.yml) (`Measured Sampler Overhead` summary table). |
| **Pinned supply chain** | Release binaries are verified strictly against hardcoded SHA-256 digests in [`dist/checksums.json`](dist/checksums.json) and signed with SLSA Build Provenance (`gh attestation verify`). See [`SECURITY.md`](SECURITY.md) for the 60-second audit map and [`docs/sample-xray-report.json`](docs/sample-xray-report.json) for an exact payload sample. |
| **Fail-open always** | Runs `post-if: always()` and exits `0` on collector/API errors. macOS and Windows emit a graceful fallback card. |
| **Runner & container support** | Detects GitHub-hosted, AWS CodeBuild (`aws-codebuild`), AWS ECS/Fargate (`aws-ecs`), Kubernetes ARC (`k8s-arc`), Actuated, Sprinters, HyperEnv, StepSecurity, Garm, Fly.io, Orka/Tart (MacStadium), Nomad, local `act`, Blacksmith, Namespace, RunsOn, WarpBuild, BuildJet, Ubicloud, Depot, Tenki, Cirrus, and self-hosted clouds (AWS, GCP, Azure, Hetzner, OCI, DigitalOcean, OVH, Vultr, Scaleway, Linode), with Linux cgroup v1/v2 CPU quota, throttling, and memory limit tracking. |
| **Allowlist-only redaction** | Child process arguments pass a strict allowlist redactor; secrets, env vars, build logs, and source files are never collected. |
| **Keyless OIDC cloud publishing** | Publishes sanitized profiles exclusively via verified keyless GitHub OIDC (`permissions: { contents: read, actions: read, id-token: write }` → `/v1/ingest/xray`, 90-day retention) with no unverified fallback and no static API keys. Jobs already holding `id-token: write` (e.g., AWS OIDC deploy / CodeBuild) mint a separate `warmstash.com`-audience JWT and can set `telemetry-level: lite` to omit process `argv`. Connect the read-only [WarmStash GitHub App](https://github.com/apps/warmstash/installations/new) at [app.warmstash.com/xray](https://app.warmstash.com/xray) (zero source code access) to view private 30-day trends, runner lottery spread, rightsizing, and 1 Hz timelines. Missing `id-token: write` skips publishing and shows only a compact offline hardware/KPI snapshot. See [warmstash.com/privacy](https://warmstash.com/privacy/) for full retention and compliance disclosures. |

### 60-Second Security Audit & Allowlist Redaction Proof

The static musl Rust sampler has zero HTTP or TLS dependencies (it cannot open network sockets). Inspect every network call, download check, and redaction rule directly:

- [`SECURITY.md`](SECURITY.md) (audit map & threat model) · [`docs/sample-xray-report.json`](docs/sample-xray-report.json) (exact payload sample)
- [`action/src/binary.ts`](action/src/binary.ts) + [`dist/checksums.json`](dist/checksums.json) (pinned SHA-256 verification)
- [`action/src/upload.ts`](action/src/upload.ts) (OIDC-only upload, zero unverified fallback) · [`crates/xray-sampler/src/redactor.rs`](crates/xray-sampler/src/redactor.rs) (allowlist redactor)

| Raw `argv` seen by kernel | Emitted `argv_redacted` |
| :--- | :--- |
| `git clone https://ghp_SECRET...@github.com/org/private-repo.git` | `git clone` |
| `curl -fsSL -H "Authorization: Bearer ..." https://api.example.com/secret?sig=abc` | `curl` |
| `docker login -u admin --password=supersecret registry.internal.local` | `docker login` |
| `cargo build --release --manifest-path /workspace/secret/Cargo.toml` | `cargo build --release` |

## Key Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `telemetry-level` | `standard` | Preset depth: `minimal` (system only), `lite` (+placement/github), `standard` (+processes/network/workspace), or `deep` (+build-tool traces) |
| `collect` | `""` | Leave empty for 99% of workflows (default `standard` preset). Delta tokens (`+tools,-workspace`) modify `telemetry-level`; a bare list (`system,network`) **replaces** the preset completely — omitting both `github` and `processes` disables per-step waterfalls, Amdahl stage buckets, and Cache ROI. If a security policy forbids process/workspace inspection, use `telemetry-level: lite` or `collect: -processes,-workspace` (keeping `github` + `actions: read`). |
| `write-summary` | `true` | Append Markdown report to `$GITHUB_STEP_SUMMARY` |
| `write-html` | `false` | Optional local standalone zero-CDN `xray-report.html` (interactive 1 Hz timelines are hosted at `app.warmstash.com/xray` and via 7-day OIDC previews) |
| `artifact-name` | `""` | Upload `xray-report.json` and `xray-summary.md` (plus `xray-report.html` if `write-html: true`) directly from `post` |
| `artifact-retention-days` | `0` | Retention days for uploaded artifact (`0` uses repository default) |
| `report-path` | `""` | Directory or file prefix to copy generated report files for `actions/upload-artifact` |
| `sample-interval-ms` | `1000` | `/proc` sampling interval in milliseconds (clamped `250..=5000`) |
| `fetch-step-names` | `true` | Overlay exact YAML step names via one read-only Jobs API call (`3s` timeout, fail-open). Requires the `github` collector group (default in `lite`/`standard`/`deep`) and `actions: read` when `permissions:` is declared. |
| `detect-cloud-metadata` | `false` | Opt-in bounded `150ms` DMI-targeted IMDS lookup for instance/region/zone (never credentials). Local DMI, `cloud-init`, and allowlisted env hints detect placement without IMDS. |
| `xray-path` | `""` | Path to a pre-installed `xray` binary on custom or restricted-egress runners (skips runtime download) |
| `binary-cdn-url` | `"https://releases.warmstash.com"` | Override binary download base URL (set empty string to fall back directly to GitHub Releases) |
| `upload-report` | `true` | Publish sanitized profile via keyless GitHub OIDC (`id-token: write` required) to unlock interactive 1 Hz timelines, 7-day previews, full step waterfalls, and `app.warmstash.com/xray` |
| `preview-link` | `true` | Show 7-day live interactive preview link in `$GITHUB_STEP_SUMMARY` when OIDC publishing succeeds |

See [`action.yml`](action.yml) for the complete input reference (`summary-title`, `github-token`, `xray-version`, `xray-path`, `binary-cdn-url`, `server-url`, `oidc-audience`).

## Key Outputs

| Group | Outputs |
| :--- | :--- |
| **Hardware** _(emitted in `main` & `post`)_ | `cpu-model`, `cpu-cores`, `cpu-sku-key`, `cpu-sku-tier`, `root-disk`, `root-disk-transport`, `has-ephemeral-mnt`, `kernel-version` |
| **Placement & Queue** | `runner-provider`, `cloud-provider`, `runner-region`, `runner-zone`, `instance-type`, `queue-wait-ms` |
| **Metrics & Diagnostics** | `avg-active-cores`, `peak-mem-used-mib`, `min-root-avail-mib`, `net-rx-mib`, `net-tx-mib`, `top-bottleneck`, `findings-count` |
| **Artifacts & Paths** | `report-json-path`, `report-md-path`, `report-html-path`, `artifact-id` |

<details>
<summary>Repository layout &amp; local verification</summary>

- `action.yml`: GitHub Action metadata (`node24`, `pre`/`main`/`post` with `pre-if`/`post-if: always()`).
- `action/`: Zero-runtime-dependency TypeScript wrapper (`core`, `config`, `binary`, `api`, `fallback`, `lifecycle`).
- `dist/`: Committed minified esbuild bundle (`bundle.js`) and entrypoint shims (`pre.js`, `main.js`, `post.js`).
- `crates/xray-protocol`: Canonical `schema_version: "1.0"` structs and handoff state types.
- `crates/xray-sampler`: Linux `/proc`, `/sys`, PSI, `statvfs`, subtree tracking, allowlist-only `argv` redactor, and background daemon.
- `crates/xray-report`: Bounded `<100 ms` workspace forensics, step alignment, sub-stage marker splitting, stage footprint & Amdahl breakdown, bottleneck badges, grouped tool rollups, Failure Autopsy, deterministic rules `XRAY-001`–`XRAY-018`, Markdown + Mermaid renderer, `diff`, and standalone HTML report.
- `crates/xray-cli`: Zero-dependency CLI binary (`init`, `sample`, `forensics`, `mark`, `annotate`, `diff`, `report`).
- `.github/workflows/`: `ci.yml`, `live-e2e.yml`, and static musl `release.yml`.

```bash
just check
just build-release
```

</details>

## Maintainer, Why X-Ray Is Free & Contact

- **Maintainer:** Built and maintained by the [WarmStash Team](https://github.com/warmstash) (independent developer-infrastructure project; see [warmstash.com/privacy](https://warmstash.com/privacy/) and [warmstash.com/terms](https://warmstash.com/terms/)).
- **Why X-Ray is free:** WarmStash builds paid persistent build caching for GitHub Actions (`warmstash/cache@v1`, `$100/mo` Team, invite-only preview). X-Ray is free and dual-licensed MIT / Apache-2.0 so teams can verify with Amdahl `0.0s` ceilings whether caching actually helps before paying anything. WarmStash does not sell CI telemetry and does not train AI models on customer data.
- **Contact:** Security [`security@warmstash.com`](mailto:security@warmstash.com) · Privacy [`privacy@warmstash.com`](mailto:privacy@warmstash.com) · Team/Enterprise [`sales@warmstash.com`](mailto:sales@warmstash.com) · Legal [`legal@warmstash.com`](mailto:legal@warmstash.com).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

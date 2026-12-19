# warmstash/xray

Zero-backend, fail-open, job-local GitHub Actions flight recorder and report generator.

Dedicated repository under `warmstash` — see the formal design specification at `../docs/specs/xray-v1.md`.

## Usage

```yaml
steps:
  - uses: warmstash/xray@v1
  - uses: actions/checkout@v4
  # ... rest of job ...
```

On Linux (`x64`/`arm64`), `pre` captures hardware/storage topology and starts the low-overhead `xray` background sampler (`<0.5%` CPU, `<10 MiB` RSS), `main` emits early runner outputs (`cpu-model`, `cpu-cores`, `root-disk`, `kernel-version`), and `post` (`post-if: always()`) runs bounded forensics, overlays optional exact YAML step names via a single fail-open Jobs API call, renders `xray-report.json` + Markdown summary, and appends to `$GITHUB_STEP_SUMMARY`.

On macOS and Windows matrix runners, `xray` gracefully emits a basic hardware/duration fallback card and exits `0`.

## Capabilities

- **Stage Footprint & Amdahl Breakdown:** CPU (`Avg Cores` · `Core-s`), Peak RAM (`+Δ`), Storage `Δ` (`/` and distinct `/mnt` / workspace mounts), Disk R/W, and Net RX/TX per stage (`Cache Restore` and `Cache Save` split cleanly).
- **Visual-First Summary & Mermaid Charts:** Directly visible Mermaid `pie`, `gantt` execution waterfall, Stage Footprint `xychart-beta` bars (0-based added storage with reclaimed callout), and single-metric Resource Curves, plus inline capacity gauges and compact ASCII sparklines tucked inside `<details>`.
- **Sub-Stage Markers (`xray mark`):** On Linux runners, `warmstash/xray` exports `$XRAY_MARKER_FILE` and adds `xray` to `PATH` so monolithic `run:` steps can record named phases (`xray mark "compile"`).
- **Grouped Tool Rollups & Failure Autopsy:** Aggregates child processes by `(step, comm)` with Disk R/W and promotes a trailing-10s `Failure Autopsy` banner on failed jobs.
- **SKU-Aware Local Diff (`xray diff`) & Self-Contained HTML:** Emits zero-CDN `xray-report.html` (`write-html: true`, `report-html-path` output) and compares any two JSON reports via `xray diff base.json head.json`.
- **Fast Live E2E Harness:** [live-e2e.yml](.github/workflows/live-e2e.yml) verifies real multi-stage CPU/RAM/Disk `+/-` attribution, `xray mark`, `xray diff`, Failure Autopsy, and live `uses: warmstash/xray@v1` dogfooding across `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, and `windows-latest`.

## Layout

- `action.yml`: GitHub Action metadata (`node24`, `pre`/`main`/`post` with `pre-if`/`post-if: always()`).
- `action/`: Zero-runtime-dependency TypeScript wrapper (`core`, `config`, `binary`, `api`, `fallback`, `lifecycle`).
- `dist/`: Committed minified esbuild bundles (`pre.js`, `main.js`, `post.js`, `<60 KiB` total).
- `crates/xray-protocol`: Canonical `schema_version: "1.0"` structs and handoff state types.
- `crates/xray-sampler`: Linux `/proc`, `/sys`, PSI, `statvfs`, `CONFIG_PROC_CHILDREN` subtree tracking, strict allowlist-only `argv` redactor, and background daemon.
- `crates/xray-report`: Bounded `<100 ms` workspace forensics, step alignment, sub-stage marker splitting, stage footprint & Amdahl breakdown, 7 bottleneck badges, grouped tool rollups, Failure Autopsy, deterministic rules `XRAY-001`–`XRAY-013`, Markdown + Mermaid renderer, `diff`, and standalone HTML report.
- `crates/xray-cli`: Zero-dependency CLI binary (`init`, `sample`, `forensics`, `mark`, `diff`, `report`, `<500 KiB .zst`).
- `.github/workflows/`: `ci.yml`, `live-e2e.yml`, and static musl `release.yml`.

## Verification

```bash
just check
just build-release
```

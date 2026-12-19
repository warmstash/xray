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

## Layout

- `action.yml`: GitHub Action metadata (`node20`, `pre`/`main`/`post` with `pre-if`/`post-if: always()`).
- `action/`: Zero-runtime-dependency TypeScript wrapper (`core`, `config`, `binary`, `api`, `fallback`, `lifecycle`).
- `dist/`: Committed minified esbuild bundles (`pre.js`, `main.js`, `post.js`, `<60 KiB` total).
- `crates/xray-protocol`: Canonical `schema_version: "1.0"` structs and handoff state types.
- `crates/xray-sampler`: Linux `/proc`, `/sys`, PSI, `statvfs`, `CONFIG_PROC_CHILDREN` subtree tracking, strict allowlist-only `argv` redactor, and background daemon.
- `crates/xray-report`: Bounded `<100 ms` workspace forensics, step alignment, 10 Amdahl phase buckets, 7 bottleneck badges, deterministic rules `XRAY-001`–`XRAY-008`, and Markdown renderer.
- `crates/xray-cli`: Zero-dependency CLI binary (`init`, `sample`, `forensics`, `report`, `<400 KiB .zst`).
- `.github/workflows/`: `ci.yml` and static musl `release.yml`.

## Verification

```bash
just check
just build-release
```

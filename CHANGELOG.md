# Changelog

All notable changes to `warmstash/xray` are documented in this file.

## [Unreleased]

### Security & Supply Chain
- Pinned default `xray-version` to the exact release tag in `action.yml` and added hardcoded SHA-256 verification via `dist/checksums.json` (ignoring remote CDN checksum headers and `.sha256` sidecars whenever a pinned digest matches, and re-hashing tool-cache hits).
- Changed `detect-cloud-metadata` (link-local IMDS `169.254.169.254` probe) default from `'true'` to `'false'`; cloud placement uses local DMI, `cloud-init`, and allowlisted env-key hints by default.
- Updated `.github/workflows/release.yml` to commit `dist/checksums.json`, `SECURITY.md`, and `CHANGELOG.md` into release dist commits with `-p "$TARGET_SHA"`, tag exact `vX.Y.Z` releases at the pinned dist commit, and compute changelogs via `git merge-base`.
- Added `SECURITY.md` with a 60-second 4-file audit map, SLSA attestation verification instructions, deterministic bundle checks, and AWS OIDC / `telemetry-level: lite` disclosures.
- Added `.github/workflows/scorecard.yml` (OpenSSF Scorecard with SHA-pinned actions and minimal permissions).
- Added real sanitized sample payload at `docs/sample-xray-report.json` and live measured sampler overhead table in `.github/workflows/live-e2e.yml`.

### Added
- First-class AWS CodeBuild (`aws-codebuild`) and Kubernetes ARC (`k8s-arc`) runner provider detection via runner labels and non-secret env-key presence (`CODEBUILD_*`, `ACTIONS_RUNNER_POD_NAME`, `KUBERNETES_SERVICE_HOST`).
- CodeBuild-scoped `AWS_REGION` / `AWS_DEFAULT_REGION` region detection (strictly suppressed on non-CodeBuild runners to avoid misattributing GitHub-hosted AWS deploy jobs).

## [1.4.3] - 2026-12-29
- Warn clearly when bare `collect:` overrides disable both `github` and `processes`, and explain fallback step attribution in `$GITHUB_STEP_SUMMARY`.

## [1.4.2] - 2026-12-29
- Streamlined keyless GitHub OIDC cloud onboarding and removed legacy unverified ingest fallback.

## [1.4.1] - 2026-12-27
- Allowed private-network HTTP `ACTIONS_RESULTS_URL` proxies for GitHub Actions artifact upload (e.g., Blacksmith runners).

## [1.4.0] - 2026-12-27
- Added 7-day multi-view interactive preview links in `$GITHUB_STEP_SUMMARY` on OIDC-verified runs.

## [1.3.0] - 2026-12-26
- Added unverified ingest fallback (subsequently retired in `v1.4.2`).

## [1.2.0] - 2026-12-25
- Linked step summaries to `app.warmstash.com/xray` and documented job-level OIDC setup.

## [1.1.0] - 2026-12-22
- Added runner placement, cgroup v1/v2 metrics, network health, linker summary, and deterministic rules `XRAY-009`–`XRAY-018`.

## [1.0.0] - 2026-12-19
- Initial public release: static musl Rust Linux flight recorder (`<0.5%` CPU, `<10 MiB` RSS), allowlist-only `argv` redactor, Amdahl `0.0s` ceilings, bottleneck badges, deterministic rules `XRAY-001`–`XRAY-008`, `xray diff`, and cross-platform matrix fallback.

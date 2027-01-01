# Security Policy

## Reporting a Vulnerability

Please report security issues privately over HTTPS using [GitHub Private Vulnerability Reporting](https://github.com/warmstash/xray/security/advisories/new) (preferred — encrypted in transit over TLS and visible only to maintainers), or email **security@warmstash.com**. Do not open public GitHub issues for suspected vulnerabilities.

We acknowledge reports promptly (within 14 days at most) and coordinate fixes and release notes before public disclosure.

## 60-Second Security Audit Map

`warmstash/xray` is intentionally small so security teams can inspect every network call, download check, and redaction rule in minutes:

1. **Binary download & cryptographic pinning:** [`action/src/binary.ts`](action/src/binary.ts) + [`dist/checksums.json`](dist/checksums.json)
   - Downloads are verified strictly against the pinned SHA-256 hash embedded in `dist/checksums.json` when using the default release version (remote CDN `.sha256` files and `x-warmstash-sha256` headers are ignored when a pinned hash is present).
   - Tool-cache hits are re-hashed against the pinned SHA-256 before execution.
   - HTTPS is enforced with redirect downgrade rejection and origin-scoped auth headers.
2. **Cloud upload & OIDC handling:** [`action/src/upload.ts`](action/src/upload.ts)
   - Publishes exclusively to `POST /v1/ingest/xray` using a short-lived GitHub OIDC JWT scoped to `oidc-audience: warmstash.com`.
   - Zero unverified fallback uploads: when `id-token: write` is absent, zero HTTP requests are made to WarmStash.
   - Raw preview link tokens stay in URL fragments (`#...`) and are never printed to action logs.
   - Set `WARMSTASH_DISABLE_TELEMETRY=true` or `upload-report: 'false'` to disable cloud publishing completely.
3. **Allowlist-only command redaction:** [`crates/xray-sampler/src/redactor.rs`](crates/xray-sampler/src/redactor.rs)
   - Process arguments are scrubbed inside the static musl Rust binary before writing to disk.
   - Never reads `/proc/<pid>/environ`, secrets, `_temp/*.sh` scripts, build logs, source code, `~/.ssh`, `~/.aws`, `.env*`, or identifying DMI serials/UUIDs.
   - Drops URLs, tokens, headers, passwords, inline scripts, arbitrary paths, and all arguments after `--`.
4. **Opt-in cloud metadata lookup:** [`action/src/placement.ts`](action/src/placement.ts)
   - `detect-cloud-metadata` defaults to `'false'` so link-local IMDS (`169.254.169.254`) is never queried unless explicitly opted in.
   - Local DMI vendor/product, `cloud-init`, kernel flavor, and allowlisted non-secret env-key presence (`CODEBUILD_*`, `ACTIONS_RUNNER_POD_NAME`, etc.) detect cloud placement without IMDS.

## Exact Payload Example

Inspect [`docs/sample-xray-report.json`](docs/sample-xray-report.json) for a real `schema_version: "1.0"` report showing every emitted field (hardware fingerprint, cgroup limits, step metrics, Amdahl stage buckets, findings, and allowlist-redacted `argv`).

## Supply-Chain Verification

### Verify SLSA Build Provenance of Release Binaries

Every release binary published by `.github/workflows/release.yml` carries GitHub Actions SLSA build provenance attestations (`actions/attest-build-provenance`):

```bash
curl -sSfLO https://github.com/warmstash/xray/releases/download/v1.4.3/xray-linux-x64
gh attestation verify xray-linux-x64 --repo warmstash/xray
```

### Verify Deterministic Action Bundle

Confirm committed `dist/*.js` matches `action/src/*.ts` byte-for-byte:

```bash
just action-check ci-dist-diff
```

### SHA-Pinning in Workflows

When you pin `warmstash/xray@<commit-sha>` to any release commit produced by `release.yml`, both `action.yml`'s default `xray-version` and the expected SHA-256 digests in `dist/checksums.json` are pinned to that exact release.

## Jobs With Existing `id-token: write` (e.g., AWS OIDC Deploy / CodeBuild)

GitHub Actions jobs that already declare `id-token: write` (for example, AWS IAM role assumption via OIDC) will automatically allow `warmstash/xray@v1` to mint a separate, audience-scoped JWT (`oidc-audience: warmstash.com`) and publish the allowlist-redacted report unless `upload-report: 'false'` is set. X-Ray never accesses AWS credentials or IAM tokens.

If your security policy restricts sending redacted process `argv` from deploy or privileged jobs:

- Use `telemetry-level: lite` (keeps system metrics, placement, and exact step waterfalls via `actions: read` with zero process `argv`, network, or workspace inspection), or
- Set `upload-report: 'false'` to keep telemetry completely local to the runner.

## Live Overhead Verification

Every push and PR runs [`live-e2e.yml`](.github/workflows/live-e2e.yml), which records actual `sampler_cpu_pct`, `sampler_cpu_ms`, `sampler_peak_rss_kib`, and compressed binary size in the public workflow job summary.

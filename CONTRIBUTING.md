# Contributing to WarmStash X-Ray

Thank you for your interest in contributing to `warmstash/xray`.

## How to Contribute

- **Bug reports & feature requests:** Open a [GitHub Issue](https://github.com/warmstash/xray/issues) with reproduction steps, runner OS/architecture, and relevant workflow configuration (with any secrets redacted).
- **Security vulnerabilities:** Do **not** open a public issue. Follow [`SECURITY.md`](SECURITY.md) and report privately to `security@warmstash.com`.
- **Pull requests:** Fork the repository (or create a focused branch from `main`), keep changes scoped to a single concern, and open a pull request targeting `main`.

## Requirements for Acceptable Contributions

All pull requests targeting `main` must meet the following coding, testing, bundle, and security standards (enforced automatically by CI):

### 1. Coding Standards
- **Rust (`crates/`):**
  - Formatting must match [`rustfmt.toml`](rustfmt.toml) (`edition = "2021"`, `max_width = 100`, Unix LF newlines), verified by `cargo fmt --check`.
  - Linting must pass `cargo clippy --workspace --all-targets -- -D warnings` with the rules in [`clippy.toml`](clippy.toml) (no `unwrap`, `expect`, or `panic` in production code; maximum 7 function arguments).
- **TypeScript Action wrapper (`action/`):**
  - Must pass `oxlint` (`action/.oxlintrc.json`) and strict TypeScript typechecking (`tsc --noEmit`).
  - Keep zero runtime npm dependencies (`action/package.json` has `"dependencies": {}`).
- **Editor formatting:** Follow [`.editorconfig`](.editorconfig) (UTF-8, LF line endings).
- **GitHub Actions workflows (`.github/workflows/`):**
  - Must pass `actionlint` and `zizmor .github/workflows`.
  - Pin all third-party actions to full 40-character commit SHAs and declare least-privilege `permissions` (top-level `permissions: {}` with job-scoped grants).

### 2. Testing Policy
- New functionality and bug fixes **must** include automated unit or regression tests covering the change:
  - Rust workspace tests: `cargo test --workspace`
  - Action unit, API, fallback, and chaos tests: `cd action && npm test`
- Changes to `crates/xray-sampler/src/redactor.rs` or `crates/xray-sampler/src/proc_parsers.rs` must maintain fail-open parsing and allowlist-only redaction invariants exercised by the `cargo-fuzz` targets under `fuzz/`.

### 3. Deterministic Action Bundle
- Any modification under `action/src/` requires rebuilding the committed bundle (`cd action && node build.mjs`) and including the updated `dist/*.js` files in the same pull request.
- CI enforces deterministic output and zero uncommitted drift (`just action-build` and `just ci-dist-diff`).

### 4. Dependencies & Binary Size Budget
- Rust dependency additions or updates must pass `cargo deny check` ([`deny.toml`](deny.toml)) covering licenses, advisories, bans, and sources.
- Changes to `xray-cli` must remain within the compressed `.zst` release size gate enforced by CI.

## Local Verification Before Opening a PR

Run the full local gate suite defined in [`justfile`](justfile):

```bash
just check
```

This runs `just rust-check` (`fmt`, `clippy`, `test`, `deny`), `just action-check` (`oxlint`, `typecheck`, `npm test`, deterministic `dist/*.js` build check), and `just ci-lint` (`actionlint`, `zizmor`).

All required CI checks (`Rust Checks, Tests & Release Size Gate`, `Action Lint, Tests & Deterministic Bundle Check`, and `Workflow Security & Syntax Lint`) must pass on an up-to-date branch before a PR can merge into `main`.

## Licensing

`warmstash/xray` is dual-licensed under the [Apache License, Version 2.0](LICENSE-APACHE) and the [MIT License](LICENSE-MIT). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project is dual-licensed under the same terms, without any additional terms or conditions.

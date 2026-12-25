set shell := ["bash", "-euo", "pipefail", "-c"]

export PATH := env('HOME', '') + "/.bun/bin:" + env('HOME', '') + "/.local/bin:" + env('HOME', '') + "/.cargo/bin:" + env('PATH')

default:
    @just --list

# Run all static checks, tests, deterministic dist check, and workflow lints
check: rust-check action-check ci-lint

# Run Rust static and unit gates
rust-check: fmt clippy test deny

# Check Rust formatting
fmt:
    cargo fmt --check

# Run strict Clippy checks across workspace
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Run Rust workspace tests
test:
    cargo test --workspace

# Check licenses, bans, and sources via cargo-deny
deny:
    cargo deny check

# Run Action static checks, tests, and deterministic bundle verification
action-check: action-lint action-test action-build

# Lint and typecheck the Node20 Action wrapper
action-lint:
    cd action && ./node_modules/.bin/oxlint -c .oxlintrc.json src tests build.mjs scripts
    cd action && npm run typecheck

# Run Action unit, API, fallback, and chaos tests
action-test:
    cd action && npm test

# Rebuild dist/*.js and verify deterministic output
action-build:
    #!/usr/bin/env bash
    set -euo pipefail
    hash_cmd() {
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum dist/*.js
        else
            shasum -a 256 dist/*.js
        fi
    }
    before=$(hash_cmd)
    (cd action && node build.mjs)
    after=$(hash_cmd)
    if ! diff -u <(printf '%s\n' "$before") <(printf '%s\n' "$after"); then
        echo "ERROR: dist/*.js changed after rebuilding with node action/build.mjs" >&2
        exit 1
    fi

# Enforce zero uncommitted git diff drift on dist/ (used in CI)
ci-dist-diff:
    git diff --exit-code dist/

# Lint GitHub Actions workflows with actionlint and zizmor
ci-lint:
    actionlint
    zizmor .github/workflows

# Build stripped release binary and check compressed size budget (<600 KiB .zst)
build-release:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --release -p xray-cli
    chmod 0755 target/release/xray
    zstd -19 -f target/release/xray -o target/release/xray.zst
    ls -lh target/release/xray target/release/xray.zst
    zst_bytes=$(wc -c < target/release/xray.zst)
    max_bytes=614400
    if [ "$zst_bytes" -gt "$max_bytes" ]; then
        echo "ERROR: xray.zst ($zst_bytes bytes) exceeds budget ($max_bytes bytes)" >&2
        exit 1
    fi

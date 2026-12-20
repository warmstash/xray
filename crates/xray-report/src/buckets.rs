//! Canonical workflow phase classification, stage footprint rollups, and Amdahl "0.0s Ceiling".

use std::collections::BTreeMap;

use xray_protocol::{AmdahlBucket, AmdahlSummary, PhaseBucket, StepSummary};

/// Human-readable display label for a `PhaseBucket`.
#[must_use]
pub const fn bucket_display_label(bucket: PhaseBucket) -> &'static str {
    match bucket {
        PhaseBucket::Setup => "Setup/Provisioning",
        PhaseBucket::Checkout => "Checkout",
        PhaseBucket::OsToolchain => "OS/Toolchain Install",
        PhaseBucket::CacheRestore => "Cache Restore",
        PhaseBucket::CacheSave => "Cache Save",
        PhaseBucket::CacheLifecycle => "Cache Lifecycle",
        PhaseBucket::Dependencies => "Dependencies",
        PhaseBucket::Build => "Build/Compile",
        PhaseBucket::LintTypecheck => "Lint/Typecheck",
        PhaseBucket::Test => "Test",
        PhaseBucket::PostCleanup => "Post/Cleanup",
        PhaseBucket::Other => "Other",
    }
}

/// Short display label for compact Markdown table cells.
#[must_use]
pub const fn bucket_short_label(bucket: PhaseBucket) -> &'static str {
    match bucket {
        PhaseBucket::Setup => "Setup",
        PhaseBucket::Checkout => "Checkout",
        PhaseBucket::OsToolchain => "OS/Toolchain",
        PhaseBucket::CacheRestore => "Cache Restore",
        PhaseBucket::CacheSave => "Cache Save",
        PhaseBucket::CacheLifecycle => "Cache",
        PhaseBucket::Dependencies => "Dependencies",
        PhaseBucket::Build => "Build/Compile",
        PhaseBucket::LintTypecheck => "Lint/Typecheck",
        PhaseBucket::Test => "Test",
        PhaseBucket::PostCleanup => "Post/Cleanup",
        PhaseBucket::Other => "Other",
    }
}

/// Single-character ribbon code used in the Vital Sign Timeline `STAGE` track.
#[must_use]
pub const fn bucket_stage_code(bucket: PhaseBucket) -> char {
    match bucket {
        PhaseBucket::Setup => 'S',
        PhaseBucket::Checkout => 'C',
        PhaseBucket::OsToolchain => 'O',
        PhaseBucket::CacheRestore => 'R',
        PhaseBucket::CacheSave => 'V',
        PhaseBucket::CacheLifecycle => 'K',
        PhaseBucket::Dependencies => 'D',
        PhaseBucket::Build => 'B',
        PhaseBucket::LintTypecheck => 'L',
        PhaseBucket::Test => 'T',
        PhaseBucket::PostCleanup => 'P',
        PhaseBucket::Other => '.',
    }
}

/// Classifies a step into a canonical bucket using name/action slug first,
/// falling back to allowlist-redacted `observed_commands` for opaque `run:` steps.
#[must_use]
pub fn classify_step_bucket(
    name: &str,
    action_slug: Option<&str>,
    observed_commands: &[String],
) -> PhaseBucket {
    let low_name = name.trim().to_ascii_lowercase();
    let low_slug = action_slug.map(str::to_ascii_lowercase);
    let slug = low_slug.as_deref().unwrap_or("");

    // 1. Cache restore / save (must beat generic `post *` rule).
    if let Some(cache_bucket) = classify_cache_bucket(&low_name, slug) {
        return cache_bucket;
    }
    // 2. Post/Cleanup.
    if low_name.starts_with("post ")
        || low_name == "complete job"
        || contains_any(&low_name, &["cleanup", "teardown", "clean up"])
    {
        return PhaseBucket::PostCleanup;
    }
    // 3. Setup/Provisioning.
    if matches!(
        low_name.as_str(),
        "set up job" | "setup runner" | "cpu sku gate"
    ) || contains_any(&low_name, &["cpu sku gate", "fleet", "snapshot"])
    {
        return PhaseBucket::Setup;
    }
    // 4. Checkout (never matching `post ` checkout steps, handled above).
    if slug == "actions/checkout" || low_name.contains("checkout") {
        return PhaseBucket::Checkout;
    }
    // 5. OS/Toolchain Install (must beat generic `install dependencies`).
    if matches_os_toolchain(&low_name, slug) {
        return PhaseBucket::OsToolchain;
    }
    // 6. Dependencies.
    if matches_dependencies(&low_name) {
        return PhaseBucket::Dependencies;
    }
    // 7. Lint/Typecheck.
    if contains_any(
        &low_name,
        &[
            "lint",
            "eslint",
            "typecheck",
            "type-check",
            "type check",
            "tsc",
            "clippy",
            "fmt",
            "prettier",
            "biome",
            "check-exports",
            "actionlint",
        ],
    ) {
        return PhaseBucket::LintTypecheck;
    }
    // 8. Test.
    if contains_any(
        &low_name,
        &[
            "test",
            "pytest",
            "vitest",
            "jest",
            "ctest",
            "playwright",
            "cypress",
            "e2e",
        ],
    ) {
        return PhaseBucket::Test;
    }
    // 9. Build/Compile.
    if contains_any(
        &low_name,
        &[
            "build",
            "compile",
            "cmake",
            "ninja",
            "next build",
            "registry:build",
            "bundle",
            "package",
            "docker build",
        ],
    ) {
        return PhaseBucket::Build;
    }

    // Fallback: inspect observed allowlist-redacted commands for opaque `run:` steps.
    if let Some(bucket) = classify_from_commands(observed_commands) {
        return bucket;
    }

    PhaseBucket::Other
}

fn classify_cache_bucket(low_name: &str, slug: &str) -> Option<PhaseBucket> {
    if slug == "actions/cache/save"
        || (low_name.starts_with("post ") && low_name.contains("cache"))
        || contains_any(low_name, &["save cache", "cache save", "upload cache"])
    {
        return Some(PhaseBucket::CacheSave);
    }
    if matches!(
        slug,
        "actions/cache" | "actions/cache/restore" | "warmstash/cache" | "swatinem/rust-cache"
    ) || contains_any(
        low_name,
        &[
            "actions/cache",
            "warmstash/cache",
            "swatinem/rust-cache",
            "warmstash cache",
            "rust cache",
            "cache pre",
            "cache restore",
            "restore cache",
            "restore git mtimes",
            "setup pnpm store cache",
            "setup tuned cache",
            "setup ccache cache",
        ],
    ) {
        return Some(PhaseBucket::CacheRestore);
    }
    None
}

fn matches_os_toolchain(low_name: &str, slug: &str) -> bool {
    if matches!(
        slug,
        "dtolnay/rust-toolchain"
            | "actions/setup-node"
            | "actions/setup-go"
            | "actions/setup-python"
            | "oven-sh/setup-bun"
            | "pnpm/action-setup"
    ) {
        return true;
    }
    contains_any(
        low_name,
        &[
            "install linux dependencies",
            "install build dependencies",
            "install os dependencies",
            "apt-get",
            "apt ",
            "dtolnay/rust-toolchain",
            "setup-node",
            "setup-go",
            "setup-python",
            "setup-bun",
            "install rust",
            "install node",
            "install pnpm",
            "install bun",
            "pnpm/action-setup",
            "rustup",
        ],
    )
}

fn matches_dependencies(low_name: &str) -> bool {
    contains_any(
        low_name,
        &[
            "install dependencies",
            "install deps",
            "pnpm install",
            "npm ci",
            "npm install",
            "yarn install",
            "bun install",
            "cargo fetch",
            "pip install",
            "uv sync",
            "go mod download",
        ],
    )
}

fn classify_from_commands(commands: &[String]) -> Option<PhaseBucket> {
    let mut best: Option<(u8, PhaseBucket)> = None;
    let mut consider = |priority: u8, bucket: PhaseBucket| {
        if best.is_none_or(|(p, _)| priority < p) {
            best = Some((priority, bucket));
        }
    };

    for cmd in commands {
        let low = cmd.to_ascii_lowercase();
        if contains_any(&low, &["apt-get", "apt ", "dpkg", "rustup"]) {
            consider(1, PhaseBucket::OsToolchain);
        } else if contains_any(
            &low,
            &[
                "pnpm install",
                "npm ci",
                "npm install",
                "yarn install",
                "bun install",
                "uv sync",
                "pip install",
                "go mod download",
            ],
        ) {
            consider(2, PhaseBucket::Dependencies);
        } else if contains_any(&low, &["git clone", "git fetch", "git checkout"]) {
            consider(3, PhaseBucket::Checkout);
        } else if contains_any(
            &low,
            &["cargo test", "ctest", "pytest", "vitest", "jest", "go test"],
        ) {
            consider(4, PhaseBucket::Test);
        } else if contains_any(&low, &["eslint", "tsc", "cargo clippy", "biome"]) {
            consider(5, PhaseBucket::LintTypecheck);
        } else if contains_any(
            &low,
            &[
                "cargo build",
                "rustc",
                "cmake",
                "ninja",
                "make",
                "gcc",
                "g++",
                "clang",
                "clang++",
                "next build",
                "docker build",
            ],
        ) {
            consider(6, PhaseBucket::Build);
        }
    }

    best.map(|(_, b)| b)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn bucket_order_key(bucket: PhaseBucket) -> u8 {
    match bucket {
        PhaseBucket::Setup => 0,
        PhaseBucket::Checkout => 1,
        PhaseBucket::OsToolchain => 2,
        PhaseBucket::CacheRestore => 3,
        PhaseBucket::CacheLifecycle => 4,
        PhaseBucket::Dependencies => 5,
        PhaseBucket::Build => 6,
        PhaseBucket::LintTypecheck => 7,
        PhaseBucket::Test => 8,
        PhaseBucket::CacheSave => 9,
        PhaseBucket::PostCleanup => 10,
        PhaseBucket::Other => 11,
    }
}

struct BucketAccum {
    bucket: PhaseBucket,
    duration_ms: u64,
    step_count: u32,
    cpu_core_seconds: f64,
    peak_mem_used_mib: u64,
    peak_mem_delta_mib: i64,
    peak_mem_shmem_mib: u64,
    disk_space_delta_mib: i64,
    disk_read_mib: f64,
    disk_write_mib: f64,
    disk_io_ms: u64,
    net_rx_mib: f64,
    net_tx_mib: f64,
}

/// Computes the Amdahl phase breakdown, stage resource footprint, and `"0.0s"` speedup ceiling.
#[must_use]
pub fn compute_amdahl(steps: &[StepSummary], job_duration_ms: u64) -> AmdahlSummary {
    let mut totals: BTreeMap<u8, BucketAccum> = BTreeMap::new();
    let mut step_sum = 0u64;

    for step in steps {
        if step.skipped {
            continue;
        }
        step_sum = step_sum.saturating_add(step.duration_ms);
        let entry = totals
            .entry(bucket_order_key(step.bucket))
            .or_insert(BucketAccum {
                bucket: step.bucket,
                duration_ms: 0,
                step_count: 0,
                cpu_core_seconds: 0.0,
                peak_mem_used_mib: 0,
                peak_mem_delta_mib: 0,
                peak_mem_shmem_mib: 0,
                disk_space_delta_mib: 0,
                disk_read_mib: 0.0,
                disk_write_mib: 0.0,
                disk_io_ms: 0,
                net_rx_mib: 0.0,
                net_tx_mib: 0.0,
            });
        entry.duration_ms = entry.duration_ms.saturating_add(step.duration_ms);
        entry.step_count = entry.step_count.saturating_add(1);
        entry.cpu_core_seconds += step.cpu_core_seconds;
        entry.peak_mem_used_mib = entry.peak_mem_used_mib.max(step.peak_mem_used_mib);
        entry.peak_mem_delta_mib = entry.peak_mem_delta_mib.max(step.peak_mem_delta_mib);
        entry.peak_mem_shmem_mib = entry.peak_mem_shmem_mib.max(step.peak_mem_shmem_mib);
        entry.disk_space_delta_mib = entry
            .disk_space_delta_mib
            .saturating_add(step.disk_space_delta_mib);
        entry.disk_read_mib += step.disk_read_mib;
        entry.disk_write_mib += step.disk_write_mib;
        entry.disk_io_ms = entry.disk_io_ms.saturating_add(step.disk_io_ms);
        entry.net_rx_mib += step.net_rx_mib;
        entry.net_tx_mib += step.net_tx_mib;
    }

    let total_wall_ms = job_duration_ms.max(step_sum);
    let mut buckets: Vec<AmdahlBucket> = totals
        .into_values()
        .map(|acc| {
            let fraction = if total_wall_ms > 0 {
                (acc.duration_ms as f64 / total_wall_ms as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let zero_ceiling_speedup = if fraction < 0.999 {
                Some(round2(1.0 / (1.0 - fraction)))
            } else {
                None
            };
            let avg_active_cores = if acc.duration_ms > 0 {
                round2(acc.cpu_core_seconds / (acc.duration_ms as f64 / 1000.0))
            } else {
                0.0
            };
            AmdahlBucket {
                bucket: acc.bucket,
                label: bucket_display_label(acc.bucket).to_string(),
                duration_ms: acc.duration_ms,
                fraction: round4(fraction),
                zero_ceiling_speedup,
                step_count: acc.step_count,
                avg_active_cores,
                cpu_core_seconds: round2(acc.cpu_core_seconds),
                peak_mem_used_mib: acc.peak_mem_used_mib,
                peak_mem_delta_mib: acc.peak_mem_delta_mib,
                peak_mem_shmem_mib: acc.peak_mem_shmem_mib,
                disk_space_delta_mib: acc.disk_space_delta_mib,
                disk_read_mib: round2(acc.disk_read_mib),
                disk_write_mib: round2(acc.disk_write_mib),
                disk_io_ms: acc.disk_io_ms,
                net_rx_mib: round2(acc.net_rx_mib),
                net_tx_mib: round2(acc.net_tx_mib),
            }
        })
        .collect();

    buckets.sort_by(|a, b| {
        b.duration_ms
            .cmp(&a.duration_ms)
            .then_with(|| a.label.cmp(&b.label))
    });

    AmdahlSummary {
        total_wall_ms,
        buckets,
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

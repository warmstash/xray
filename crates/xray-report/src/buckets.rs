//! Canonical 10-bucket workflow phase classification and Amdahl "0.0s Ceiling" calculation.

use std::collections::BTreeMap;

use xray_protocol::{AmdahlBucket, AmdahlSummary, PhaseBucket, StepSummary};

/// Human-readable display label for a `PhaseBucket`.
#[must_use]
pub const fn bucket_display_label(bucket: PhaseBucket) -> &'static str {
    match bucket {
        PhaseBucket::Setup => "Setup/Provisioning",
        PhaseBucket::Checkout => "Checkout",
        PhaseBucket::OsToolchain => "OS/Toolchain Install",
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
        PhaseBucket::CacheLifecycle => "Cache",
        PhaseBucket::Dependencies => "Dependencies",
        PhaseBucket::Build => "Build/Compile",
        PhaseBucket::LintTypecheck => "Lint/Typecheck",
        PhaseBucket::Test => "Test",
        PhaseBucket::PostCleanup => "Post/Cleanup",
        PhaseBucket::Other => "Other",
    }
}

/// Classifies a step into one of the 10 canonical buckets using name/action slug first,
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

    // 1. Cache lifecycle (must beat generic `post *` rule).
    if matches_cache_lifecycle(&low_name, slug) {
        return PhaseBucket::CacheLifecycle;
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

fn matches_cache_lifecycle(low_name: &str, slug: &str) -> bool {
    if matches!(
        slug,
        "actions/cache" | "warmstash/cache" | "swatinem/rust-cache"
    ) {
        return true;
    }
    if low_name.starts_with("post ") && low_name.contains("cache") {
        return true;
    }
    contains_any(
        low_name,
        &[
            "actions/cache",
            "warmstash/cache",
            "swatinem/rust-cache",
            "warmstash cache",
            "rust cache",
            "cache pre",
            "cache restore",
            "cache save",
            "restore cache",
            "save cache",
            "restore git mtimes",
            "setup pnpm store cache",
            "setup tuned cache",
            "setup ccache cache",
        ],
    )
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
        PhaseBucket::CacheLifecycle => 3,
        PhaseBucket::Dependencies => 4,
        PhaseBucket::Build => 5,
        PhaseBucket::LintTypecheck => 6,
        PhaseBucket::Test => 7,
        PhaseBucket::PostCleanup => 8,
        PhaseBucket::Other => 9,
    }
}

/// Computes the Amdahl phase breakdown and theoretical `"0.0s"` speedup ceiling per bucket.
#[must_use]
pub fn compute_amdahl(steps: &[StepSummary], job_duration_ms: u64) -> AmdahlSummary {
    let mut totals: BTreeMap<u8, (PhaseBucket, u64, u32)> = BTreeMap::new();
    let mut step_sum = 0u64;

    for step in steps {
        step_sum = step_sum.saturating_add(step.duration_ms);
        let entry = totals
            .entry(bucket_order_key(step.bucket))
            .or_insert((step.bucket, 0, 0));
        entry.1 = entry.1.saturating_add(step.duration_ms);
        entry.2 = entry.2.saturating_add(1);
    }

    let total_wall_ms = job_duration_ms.max(step_sum);
    let mut buckets: Vec<AmdahlBucket> = totals
        .into_values()
        .map(|(bucket, duration_ms, step_count)| {
            let fraction = if total_wall_ms > 0 {
                (duration_ms as f64 / total_wall_ms as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let zero_ceiling_speedup = if fraction < 0.999 {
                Some(round2(1.0 / (1.0 - fraction)))
            } else {
                None
            };
            AmdahlBucket {
                bucket,
                label: bucket_display_label(bucket).to_string(),
                duration_ms,
                fraction: round4(fraction),
                zero_ceiling_speedup,
                step_count,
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

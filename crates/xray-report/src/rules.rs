//! Eight deterministic single-job diagnostic rules (`XRAY-001` through `XRAY-008`).

use serde_json::{json, Map};
use xray_protocol::{DiskTransport, Finding, FindingSeverity, PhaseBucket, XrayReport};

const MTIME_SENSITIVE_TOOLS: &[&str] = &[
    "cargo", "rustc", "make", "ninja", "cmake", "gcc", "g++", "clang", "clang++",
];

/// Evaluates all 8 deterministic rules against `report` and sorts by `(severity, id)`.
#[must_use]
pub fn evaluate_findings(report: &XrayReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    let total_wall_ms = report
        .amdahl
        .as_ref()
        .map_or(report.run_context.job_duration_ms, |a| a.total_wall_ms);
    let interval_s = report.collector_meta.sample_interval_ms.max(1) as f64 / 1000.0;

    if let Some(f) = rule_001_single_core_overprovisioned(report) {
        findings.push(f);
    }
    if let Some(f) = rule_002_amdahl_os_toolchain(report, total_wall_ms) {
        findings.push(f);
    }
    if let Some(f) = rule_003_cache_ceiling_honesty(report, total_wall_ms) {
        findings.push(f);
    }
    if let Some(f) = rule_004_fetch_depth_zero(report) {
        findings.push(f);
    }
    if let Some(f) = rule_005_mtime_reset(report) {
        findings.push(f);
    }
    findings.extend(rule_006_uncached_tool_output(report));
    if let Some(f) = rule_007_memory_disk_risk(report) {
        findings.push(f);
    }
    if let Some(f) = rule_008_storage_and_kernel(report, interval_s) {
        findings.push(f);
    }

    findings.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| a.id.cmp(&b.id))
    });
    findings
}

const fn severity_rank(s: FindingSeverity) -> u8 {
    match s {
        FindingSeverity::Critical => 0,
        FindingSeverity::Warning => 1,
        FindingSeverity::Tip => 2,
        FindingSeverity::Info => 3,
    }
}

fn rule_001_single_core_overprovisioned(report: &XrayReport) -> Option<Finding> {
    let cpus = report.hardware.logical_cpus;
    if cpus < 2 || report.samples.is_empty() {
        return None;
    }

    let active_dur_ms: u64 = report
        .steps
        .iter()
        .filter(|s| {
            matches!(
                s.bucket,
                PhaseBucket::Build | PhaseBucket::LintTypecheck | PhaseBucket::Test
            )
        })
        .fold(0u64, |acc, s| acc.saturating_add(s.duration_ms));

    let peak_mem_mib = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib)
        .max()
        .unwrap_or(0);

    let (avg_active, p95_active) = weighted_cpu_stats(report);

    if cpus >= 4 {
        let mem_ok = report.hardware.mem_total_mib > 0
            && (peak_mem_mib as f64) <= (report.hardware.mem_total_mib as f64 * 0.60);
        if active_dur_ms >= 30_000 && avg_active <= 1.6 && p95_active <= 2.2 && mem_ok {
            let mut evidence = Map::new();
            evidence.insert("logical_cpus".to_string(), json!(cpus));
            evidence.insert("avg_active_cores".to_string(), json!(round2(avg_active)));
            evidence.insert("p95_active_cores".to_string(), json!(round2(p95_active)));
            evidence.insert("peak_mem_used_mib".to_string(), json!(peak_mem_mib));
            evidence.insert("active_work_ms".to_string(), json!(active_dur_ms));
            return Some(Finding {
                id: "XRAY-001".to_string(),
                severity: FindingSeverity::Warning,
                title: "Single-core bound job leaves CPU capacity idle".to_string(),
                summary: format!(
                    "This {cpus}-core runner averaged {:.2} active cores (p95: {:.2}) with {peak_mem_mib} MiB peak RAM.",
                    round2(avg_active),
                    round2(p95_active),
                ),
                evidence,
                recommendation:
                    "Avoid scaling up runner core count; downsize to a smaller runner tier or split independent single-core steps into parallel jobs."
                        .to_string(),
            });
        }
        return None;
    }

    // `logical_cpus == 2`: emit informational note for dominant single-core steps >= 30s,
    // never recommending downsizing below 2 cores.
    let single_step = report.steps.iter().find(|s| {
        s.duration_ms >= 30_000 && s.max_single_core_pct >= 80.0 && s.avg_active_cores <= 1.35
    })?;
    let mut evidence = Map::new();
    evidence.insert("logical_cpus".to_string(), json!(cpus));
    evidence.insert("step_name".to_string(), json!(single_step.name));
    evidence.insert(
        "avg_active_cores".to_string(),
        json!(single_step.avg_active_cores),
    );
    evidence.insert("duration_ms".to_string(), json!(single_step.duration_ms));
    Some(Finding {
        id: "XRAY-001".to_string(),
        severity: FindingSeverity::Info,
        title: "Dominant step is single-core bound".to_string(),
        summary: format!(
            "{} ran {:.1}s using {:.2} / {cpus} active cores (peak single core {:.1}%).",
            single_step.name,
            single_step.duration_ms as f64 / 1000.0,
            single_step.avg_active_cores,
            single_step.max_single_core_pct,
        ),
        evidence,
        recommendation:
            "Avoid scaling up to larger multi-core runners for this step; parallelize the tool itself or split independent checks across jobs."
                .to_string(),
    })
}

fn rule_002_amdahl_os_toolchain(report: &XrayReport, total_wall_ms: u64) -> Option<Finding> {
    if total_wall_ms == 0 {
        return None;
    }
    let bucket = report
        .amdahl
        .as_ref()?
        .buckets
        .iter()
        .find(|b| b.bucket == PhaseBucket::OsToolchain)?;
    if bucket.duration_ms < 20_000 || bucket.fraction < 0.15 {
        return None;
    }
    let secs = bucket.duration_ms as f64 / 1000.0;
    let pct = bucket.fraction * 100.0;
    let mut evidence = Map::new();
    evidence.insert("duration_ms".to_string(), json!(bucket.duration_ms));
    evidence.insert("fraction".to_string(), json!(bucket.fraction));
    Some(Finding {
        id: "XRAY-002".to_string(),
        severity: FindingSeverity::Tip,
        title: "Amdahl fixed-setup ceiling from OS/toolchain install".to_string(),
        summary: format!(
            "OS/Toolchain Install consumed {secs:.1}s ({pct:.1}% of total job wall-clock)."
        ),
        evidence,
        recommendation:
            "Pre-bake OS packages and toolchains into a custom container image (`container:` job option) to eliminate repeated per-run installs."
                .to_string(),
    })
}

fn rule_003_cache_ceiling_honesty(report: &XrayReport, total_wall_ms: u64) -> Option<Finding> {
    if total_wall_ms < 60_000 {
        return None;
    }
    let amdahl = report.amdahl.as_ref()?;
    let cache = amdahl
        .buckets
        .iter()
        .find(|b| b.bucket == PhaseBucket::CacheLifecycle)?;
    if cache.step_count == 0 || cache.duration_ms > 15_000 || cache.fraction > 0.10 {
        return None;
    }
    let top_other = amdahl
        .buckets
        .iter()
        .find(|b| {
            !matches!(
                b.bucket,
                PhaseBucket::CacheLifecycle | PhaseBucket::Setup | PhaseBucket::PostCleanup
            )
        })
        .or_else(|| {
            amdahl
                .buckets
                .iter()
                .find(|b| b.bucket != PhaseBucket::CacheLifecycle)
        });

    let secs = cache.duration_ms as f64 / 1000.0;
    let pct = cache.fraction * 100.0;
    let ceiling = cache.zero_ceiling_speedup.unwrap_or(1.0);
    let mut evidence = Map::new();
    evidence.insert("cache_duration_ms".to_string(), json!(cache.duration_ms));
    evidence.insert("cache_fraction".to_string(), json!(cache.fraction));
    evidence.insert("zero_ceiling_speedup".to_string(), json!(ceiling));

    let focus = top_other.map_or_else(
        || "non-cache steps".to_string(),
        |b| {
            evidence.insert("top_non_cache_bucket".to_string(), json!(b.label));
            evidence.insert("top_non_cache_ms".to_string(), json!(b.duration_ms));
            format!(
                "{} ({:.1}s, {:.1}%)",
                b.label,
                b.duration_ms as f64 / 1000.0,
                b.fraction * 100.0
            )
        },
    );

    Some(Finding {
        id: "XRAY-003".to_string(),
        severity: FindingSeverity::Info,
        title: "Cache lifecycle is no longer the job bottleneck".to_string(),
        summary: format!(
            "Cache Lifecycle is only {secs:.1}s ({pct:.1}% of wall time; 0.0s ceiling is {ceiling:.2}x)."
        ),
        evidence,
        recommendation: format!(
            "Further cache tuning yields minimal return — focus on {focus}."
        ),
    })
}

fn rule_004_fetch_depth_zero(report: &XrayReport) -> Option<Finding> {
    let git = report.workspace_forensics.as_ref()?.git.as_ref()?;
    if !git.fetch_depth_zero_suspected {
        return None;
    }
    let checkout_s = git.checkout_step_ms.unwrap_or(0) as f64 / 1000.0;
    let mut evidence = Map::new();
    evidence.insert("is_shallow".to_string(), json!(git.is_shallow));
    evidence.insert(
        "commit_count_capped".to_string(),
        json!(git.commit_count_capped),
    );
    evidence.insert("checkout_step_ms".to_string(), json!(git.checkout_step_ms));

    Some(Finding {
        id: "XRAY-004".to_string(),
        severity: FindingSeverity::Warning,
        title: "Suspected fetch-depth: 0 full-history clone tax".to_string(),
        summary: format!(
            "Checkout is non-shallow (>= 100 commits) and took {checkout_s:.1}s."
        ),
        evidence,
        recommendation:
            "Unless a step requires full git history, switch `actions/checkout` to `fetch-depth: 1` (or `--filter=blob:none`)."
                .to_string(),
    })
}

fn rule_005_mtime_reset(report: &XrayReport) -> Option<Finding> {
    let mtime = report.workspace_forensics.as_ref()?.mtime.as_ref()?;
    if !mtime.uniform_reset_detected {
        return None;
    }
    let matched_tool = find_mtime_sensitive_tool(report)?;
    let pct = mtime.fraction_within_5s * 100.0;
    let mut evidence = Map::new();
    evidence.insert("files_sampled".to_string(), json!(mtime.files_sampled));
    evidence.insert(
        "fraction_within_5s".to_string(),
        json!(mtime.fraction_within_5s),
    );
    evidence.insert("tool".to_string(), json!(matched_tool));

    Some(Finding {
        id: "XRAY-005".to_string(),
        severity: FindingSeverity::Warning,
        title: "Git mtime reset risk for incremental native builds".to_string(),
        summary: format!(
            "{pct:.1}% of {} sampled tracked files share one checkout mtime window while `{matched_tool}` ran.",
            mtime.files_sampled
        ),
        evidence,
        recommendation:
            "If build caches are restored across runs, restore deterministic git mtimes or verify cache fingerprinting to avoid silent full rebuilds."
                .to_string(),
    })
}

fn find_mtime_sensitive_tool(report: &XrayReport) -> Option<&'static str> {
    for span in &report.process_spans {
        let low_comm = span.comm.to_ascii_lowercase();
        let low_argv = span.argv_redacted.to_ascii_lowercase();
        for &tool in MTIME_SENSITIVE_TOOLS {
            if low_comm == tool || low_argv == tool || low_argv.starts_with(&format!("{tool} ")) {
                return Some(tool);
            }
        }
    }
    for step in &report.steps {
        for cmd in &step.observed_commands {
            let low = cmd.to_ascii_lowercase();
            for &tool in MTIME_SENSITIVE_TOOLS {
                if low == tool || low.starts_with(&format!("{tool} ")) {
                    return Some(tool);
                }
            }
        }
    }
    None
}

fn rule_006_uncached_tool_output(report: &XrayReport) -> Vec<Finding> {
    let Some(forensics) = report.workspace_forensics.as_ref() else {
        return Vec::new();
    };
    if !forensics.scanned || forensics.truncated {
        return Vec::new();
    }
    let cache_rx_mib: f64 = report
        .steps
        .iter()
        .filter(|s| s.bucket == PhaseBucket::CacheLifecycle)
        .map(|s| s.net_rx_mib)
        .sum();
    if cache_rx_mib >= 5.0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    for dir in &forensics.cache_dirs {
        if !dir.exists {
            continue;
        }
        let (min_bytes, matching_buckets): (u64, &[PhaseBucket]) = match dir.kind.as_str() {
            "eslint_cache" => (1024, &[PhaseBucket::LintTypecheck]),
            "next_cache" | "ccache" => (10 * 1024 * 1024, &[PhaseBucket::Build]),
            "turbo_cache" => (
                10 * 1024 * 1024,
                &[
                    PhaseBucket::Build,
                    PhaseBucket::LintTypecheck,
                    PhaseBucket::Test,
                ],
            ),
            "cargo_target" => (100 * 1024 * 1024, &[PhaseBucket::Build, PhaseBucket::Test]),
            _ => continue,
        };
        if dir.bytes < min_bytes {
            continue;
        }
        let Some(matched_step) = report
            .steps
            .iter()
            .filter(|s| matching_buckets.contains(&s.bucket) && s.duration_ms >= 15_000)
            .max_by_key(|s| s.duration_ms)
        else {
            continue;
        };

        let mut evidence = Map::new();
        evidence.insert("path_label".to_string(), json!(dir.path_label));
        evidence.insert("bytes".to_string(), json!(dir.bytes));
        evidence.insert("step_name".to_string(), json!(matched_step.name));
        evidence.insert("step_ms".to_string(), json!(matched_step.duration_ms));
        evidence.insert("cache_rx_mib".to_string(), json!(round2(cache_rx_mib)));

        out.push(Finding {
            id: "XRAY-006".to_string(),
            severity: FindingSeverity::Tip,
            title: format!("Suspected uncached tool output ({})", dir.path_label),
            summary: format!(
                "Observed `{}` ({}) after a {:.1}s `{}` step with {:.1} MiB cache restore traffic.",
                dir.path_label,
                fmt_bytes(dir.bytes),
                matched_step.duration_ms as f64 / 1000.0,
                matched_step.name,
                cache_rx_mib,
            ),
            evidence,
            recommendation: format!(
                "Confirm `{}` is included in your cache configuration.",
                dir.path_label
            ),
        });
        // Emit at most one high-signal XRAY-006 per distinct cache kind.
    }
    out
}

fn rule_007_memory_disk_risk(report: &XrayReport) -> Option<Finding> {
    let has_mem_data = report.hardware.mem_total_mib > 0 && !report.samples.is_empty();
    let min_mem_avail = if has_mem_data {
        report.samples.iter().map(|s| s.mem_avail_mib).min()
    } else {
        None
    };
    let peak_swap = report
        .samples
        .iter()
        .map(|s| s.swap_used_mib)
        .max()
        .unwrap_or(0);
    let max_psi_mem_full = report
        .samples
        .iter()
        .filter_map(|s| s.psi_mem_full_pct)
        .reduce(f64::max)
        .unwrap_or(0.0);
    let root_min_avail = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/" && m.total_mib > 0)
        .map(|m| m.min_avail_mib);

    let is_critical = min_mem_avail.is_some_and(|v| v <= 512)
        || root_min_avail.is_some_and(|v| v <= 2_048)
        || peak_swap >= 1_024;
    let is_warning = min_mem_avail.is_some_and(|v| v <= 1_024)
        || max_psi_mem_full >= 2.0
        || root_min_avail.is_some_and(|v| v <= 5_120);

    if !is_critical && !is_warning {
        return None;
    }

    let severity = if is_critical {
        FindingSeverity::Critical
    } else {
        FindingSeverity::Warning
    };
    let mut evidence = Map::new();
    evidence.insert("min_mem_avail_mib".to_string(), json!(min_mem_avail));
    evidence.insert("peak_swap_used_mib".to_string(), json!(peak_swap));
    evidence.insert(
        "psi_mem_full_max_pct".to_string(),
        json!(round2(max_psi_mem_full)),
    );
    evidence.insert("root_min_avail_mib".to_string(), json!(root_min_avail));

    let ram_disp = min_mem_avail.map_or_else(|| "n/a".to_string(), |v| format!("{v} MiB"));
    let disk_disp = root_min_avail.map_or_else(|| "n/a".to_string(), |v| format!("{v} MiB"));

    Some(Finding {
        id: "XRAY-007".to_string(),
        severity,
        title: if is_critical {
            "Critical pre-OOM or disk-full risk detected".to_string()
        } else {
            "Memory PSI pressure or low disk headroom detected".to_string()
        },
        summary: format!(
            "Min available RAM {ram_disp}, peak swap {peak_swap} MiB, max mem PSI full {:.2}%, min `/` free {disk_disp}.",
            round2(max_psi_mem_full),
        ),
        evidence,
        recommendation:
            "Reduce compiler/test parallelism (`-j`), clean intermediate build artifacts, or move scratch outputs to ephemeral `/mnt`."
                .to_string(),
    })
}

fn rule_008_storage_and_kernel(report: &XrayReport, interval_s: f64) -> Option<Finding> {
    let total_disk_write_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.disk_write_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let avg_disk_io_util = if report.samples.is_empty() {
        0.0
    } else {
        report
            .samples
            .iter()
            .map(|s| s.disk_io_util_pct)
            .sum::<f64>()
            / report.samples.len() as f64
    };

    let root_scsi = report
        .storage
        .mounts
        .iter()
        .any(|m| m.path == "/" && m.transport == DiskTransport::ScsiOrVirtual);
    let big_mnt_nvme =
        report.storage.mounts.iter().any(|m| {
            m.path == "/mnt" && m.transport == DiskTransport::Nvme && m.total_mib >= 51_200
        });

    let mut notes = Vec::new();
    let mut recs = Vec::new();
    let mut evidence = Map::new();

    if root_scsi && big_mnt_nvme && (total_disk_write_mib >= 1024.0 || avg_disk_io_util >= 25.0) {
        notes.push(format!(
            "unused ephemeral `/mnt` NVMe available while `/` (`scsi_or_virtual`) saw {total_disk_write_mib:.0} MiB writes ({avg_disk_io_util:.1}% avg I/O util)"
        ));
        recs.push("Redirect heavy build/cache scratch directories onto ephemeral `/mnt` NVMe.");
        evidence.insert("unused_ephemeral_nvme".to_string(), json!(true));
    }

    if report.storage.cross_device_workspace_tmp && avg_disk_io_util >= 25.0 {
        notes.push(format!(
            "workspace and `/tmp` reside on different devices under {avg_disk_io_util:.1}% avg disk I/O util"
        ));
        recs.push("Align `$TMPDIR` with `$GITHUB_WORKSPACE` device to avoid cross-device copies.");
        evidence.insert("cross_device_workspace_tmp".to_string(), json!(true));
    }

    if !report.hardware.kernel_advisories.is_empty() {
        notes.extend(report.hardware.kernel_advisories.iter().cloned());
        recs.push(
            "Keep runner kernel version in mind when comparing I/O-sensitive step deltas across runs.",
        );
        evidence.insert(
            "kernel_advisories".to_string(),
            json!(report.hardware.kernel_advisories),
        );
    }

    if notes.is_empty() {
        return None;
    }

    Some(Finding {
        id: "XRAY-008".to_string(),
        severity: FindingSeverity::Info,
        title: "Storage layout or kernel advisory".to_string(),
        summary: notes.join("; "),
        evidence,
        recommendation: recs.join(" "),
    })
}

fn weighted_cpu_stats(report: &XrayReport) -> (f64, f64) {
    let mut vals: Vec<f64> = report.samples.iter().map(|s| s.active_cores).collect();
    if vals.is_empty() {
        return (0.0, 0.0);
    }
    let avg = vals.iter().sum::<f64>() / vals.len() as f64;
    vals.sort_by(f64::total_cmp);
    let p95_idx = ((vals.len() * 95).div_ceil(100)).saturating_sub(1);
    (avg, vals[p95_idx])
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

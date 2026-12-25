//! Deterministic single-job diagnostic rules (`XRAY-001` through `XRAY-013`).

use std::fmt::Write;

use serde_json::{json, Map};
use xray_protocol::{
    effective_groups, has_group, CollectorGroup, DiskTransport, Finding, FindingSeverity,
    PhaseBucket, XrayReport,
};

const MTIME_SENSITIVE_TOOLS: &[&str] = &[
    "cargo", "rustc", "make", "ninja", "cmake", "gcc", "g++", "clang", "clang++",
];

/// Evaluates all deterministic rules (`XRAY-001` through `XRAY-018`) against `report`,
/// respecting enabled collector groups and sorting by `(severity, id)`.
#[must_use]
pub fn evaluate_findings(report: &XrayReport) -> Vec<Finding> {
    let mut findings = Vec::new();
    let groups = effective_groups(report);
    let has_processes = has_group(&groups, CollectorGroup::Processes);
    let has_workspace = has_group(&groups, CollectorGroup::Workspace);
    let has_network = has_group(&groups, CollectorGroup::Network);
    let has_github = has_group(&groups, CollectorGroup::Github);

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
    if has_workspace {
        if let Some(f) = rule_004_fetch_depth_zero(report) {
            findings.push(f);
        }
        if has_processes {
            if let Some(f) = rule_005_mtime_reset(report) {
                findings.push(f);
            }
        }
        findings.extend(rule_006_uncached_tool_output(report));
    }
    if let Some(f) = rule_007_memory_disk_risk(report) {
        findings.push(f);
    }
    if let Some(f) = rule_008_storage_and_kernel(report, interval_s) {
        findings.push(f);
    }
    if let Some(f) = rule_009_cpu_steal(report) {
        findings.push(f);
    }
    if let Some(f) = rule_010_swap_thrashing(report) {
        findings.push(f);
    }
    if let Some(f) = rule_011_unused_ephemeral_mnt(report, interval_s) {
        findings.push(f);
    }
    if let Some(f) = rule_012_runner_rightsizing(report, total_wall_ms) {
        findings.push(f);
    }
    if let Some(f) = rule_013_heavy_cache_save(report) {
        findings.push(f);
    }
    if let Some(f) = rule_014_cgroup_limits(report, total_wall_ms) {
        findings.push(f);
    }
    if has_network {
        if let Some(f) = rule_015_tcp_retransmits(report) {
            findings.push(f);
        }
    }
    if has_processes {
        if let Some(f) = rule_016_slow_gnu_ld_linker(report) {
            findings.push(f);
        }
    }
    if let Some(f) = rule_017_inode_headroom(report) {
        findings.push(f);
    }
    if has_github {
        if let Some(f) = rule_018_queue_wait(report) {
            findings.push(f);
        }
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

fn effective_cpu_and_mem(report: &XrayReport) -> (f64, u64) {
    let eff_cpus = report
        .cgroup
        .as_ref()
        .and_then(|c| c.cpu_quota_cores)
        .filter(|&q| q > 0.0)
        .map_or(f64::from(report.hardware.logical_cpus), |q| {
            q.min(f64::from(report.hardware.logical_cpus.max(1)))
        });
    let eff_mem = report
        .cgroup
        .as_ref()
        .and_then(|c| c.mem_limit_mib)
        .filter(|&m| m > 0)
        .map_or(report.hardware.mem_total_mib, |m| {
            if report.hardware.mem_total_mib > 0 {
                m.min(report.hardware.mem_total_mib)
            } else {
                m
            }
        });
    (eff_cpus, eff_mem)
}

fn rule_001_single_core_overprovisioned(report: &XrayReport) -> Option<Finding> {
    let (eff_cpus_f, eff_mem_mib) = effective_cpu_and_mem(report);
    let cpus = eff_cpus_f.round() as u32;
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
        let mem_ok = eff_mem_mib > 0 && (peak_mem_mib as f64) <= (eff_mem_mib as f64 * 0.60);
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

fn is_cache_bucket(b: PhaseBucket) -> bool {
    matches!(
        b,
        PhaseBucket::CacheRestore | PhaseBucket::CacheSave | PhaseBucket::CacheLifecycle
    )
}

fn rule_003_cache_ceiling_honesty(report: &XrayReport, total_wall_ms: u64) -> Option<Finding> {
    if total_wall_ms < 60_000 {
        return None;
    }
    let amdahl = report.amdahl.as_ref()?;
    let mut cache_ms = 0u64;
    let mut cache_steps = 0u32;
    let mut restore_ms = 0u64;
    let mut save_ms = 0u64;
    for b in &amdahl.buckets {
        if is_cache_bucket(b.bucket) {
            cache_ms = cache_ms.saturating_add(b.duration_ms);
            cache_steps = cache_steps.saturating_add(b.step_count);
            if b.bucket == PhaseBucket::CacheRestore {
                restore_ms = restore_ms.saturating_add(b.duration_ms);
            } else if b.bucket == PhaseBucket::CacheSave {
                save_ms = save_ms.saturating_add(b.duration_ms);
            }
        }
    }
    let cache_fraction = (cache_ms as f64 / total_wall_ms as f64).clamp(0.0, 1.0);
    if cache_steps == 0 || cache_ms > 15_000 || cache_fraction > 0.10 {
        return None;
    }
    let top_other = amdahl
        .buckets
        .iter()
        .find(|b| {
            !is_cache_bucket(b.bucket)
                && !matches!(b.bucket, PhaseBucket::Setup | PhaseBucket::PostCleanup)
        })
        .or_else(|| amdahl.buckets.iter().find(|b| !is_cache_bucket(b.bucket)));

    let secs = cache_ms as f64 / 1000.0;
    let pct = cache_fraction * 100.0;
    let ceiling = if cache_fraction < 0.999 {
        round2(1.0 / (1.0 - cache_fraction))
    } else {
        1.0
    };
    let mut evidence = Map::new();
    evidence.insert("cache_duration_ms".to_string(), json!(cache_ms));
    evidence.insert("cache_fraction".to_string(), json!(round2(cache_fraction)));
    evidence.insert("zero_ceiling_speedup".to_string(), json!(ceiling));
    if restore_ms > 0 || save_ms > 0 {
        evidence.insert("cache_restore_ms".to_string(), json!(restore_ms));
        evidence.insert("cache_save_ms".to_string(), json!(save_ms));
    }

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
    let split = if restore_ms > 0 && save_ms > 0 {
        format!(
            " ({:.1}s restore / {:.1}s save)",
            restore_ms as f64 / 1000.0,
            save_ms as f64 / 1000.0
        )
    } else {
        String::new()
    };

    Some(Finding {
        id: "XRAY-003".to_string(),
        severity: FindingSeverity::Info,
        title: "Cache lifecycle is no longer the job bottleneck".to_string(),
        summary: format!(
            "Cache Lifecycle is only {secs:.1}s{split} ({pct:.1}% of wall time; 0.0s ceiling is {ceiling:.2}x)."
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
        .filter(|s| {
            matches!(
                s.bucket,
                PhaseBucket::CacheRestore | PhaseBucket::CacheLifecycle
            )
        })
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

fn rule_009_cpu_steal(report: &XrayReport) -> Option<Finding> {
    if report.samples.is_empty() {
        return None;
    }
    let avg_steal =
        report.samples.iter().map(|s| s.cpu_steal_pct).sum::<f64>() / report.samples.len() as f64;
    let worst_step = report
        .steps
        .iter()
        .filter(|s| !s.skipped && s.duration_ms >= 10_000 && s.cpu_steal_pct >= 10.0)
        .max_by(|a, b| a.cpu_steal_pct.total_cmp(&b.cpu_steal_pct));

    if worst_step.is_none() && avg_steal < 5.0 {
        return None;
    }
    let mut evidence = Map::new();
    evidence.insert("job_avg_steal_pct".to_string(), json!(round2(avg_steal)));
    let summary = if let Some(s) = worst_step {
        evidence.insert("worst_step".to_string(), json!(s.name));
        evidence.insert(
            "worst_step_steal_pct".to_string(),
            json!(round2(s.cpu_steal_pct)),
        );
        format!(
            "Hypervisor CPU steal hit {:.1}% on `{}` (job avg {:.1}%).",
            s.cpu_steal_pct, s.name, avg_steal
        )
    } else {
        format!("Hypervisor CPU steal averaged {avg_steal:.1}% across this job.")
    };
    Some(Finding {
        id: "XRAY-009".to_string(),
        severity: FindingSeverity::Warning,
        title: "Noisy neighbor / CPU steal contention detected".to_string(),
        summary,
        evidence,
        recommendation:
            "Re-run or compare on a clean runner before attributing timing regressions to code changes."
                .to_string(),
    })
}

fn rule_010_swap_thrashing(report: &XrayReport) -> Option<Finding> {
    let peak_swap = report
        .samples
        .iter()
        .map(|s| s.swap_used_mib)
        .max()
        .unwrap_or(0);
    if peak_swap < 256 {
        return None;
    }
    let worst_step = report
        .steps
        .iter()
        .filter(|s| !s.skipped)
        .max_by_key(|s| s.peak_swap_used_mib);
    let top_tool = report.tool_rollups.iter().max_by_key(|t| t.peak_rss_mib);
    let mut evidence = Map::new();
    evidence.insert("peak_swap_used_mib".to_string(), json!(peak_swap));
    let mut context = String::new();
    if let Some(s) = worst_step {
        evidence.insert("worst_step".to_string(), json!(s.name));
        let _ = write!(context, " during `{}`", s.name);
    }
    if let Some(t) = top_tool {
        evidence.insert("top_rss_tool".to_string(), json!(t.comm));
        evidence.insert("top_rss_mib".to_string(), json!(t.peak_rss_mib));
        let _ = write!(
            context,
            " (top tool `{}` at {} MiB RSS)",
            t.comm, t.peak_rss_mib
        );
    }
    Some(Finding {
        id: "XRAY-010".to_string(),
        severity: FindingSeverity::Warning,
        title: "Swap thrashing detected during job".to_string(),
        summary: format!("Peak swap usage reached {peak_swap} MiB{context}."),
        evidence,
        recommendation:
            "Lower build/test concurrency or move to a higher-memory runner tier to avoid swap stalls and OOM kills."
                .to_string(),
    })
}

fn rule_011_unused_ephemeral_mnt(report: &XrayReport, interval_s: f64) -> Option<Finding> {
    let ws_dev = report.storage.workspace_dev_id;
    let ws_mount = report
        .storage
        .workspace_mount_path
        .as_deref()
        .unwrap_or("/");
    let root_scsi = report
        .storage
        .mounts
        .iter()
        .any(|m| m.path == ws_mount && m.transport == DiskTransport::ScsiOrVirtual);
    if !root_scsi {
        return None;
    }
    let mnt = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/mnt" && Some(m.dev_id) != ws_dev)?;
    let mnt_used_delta = mnt.start_avail_mib.saturating_sub(mnt.min_avail_mib);
    if mnt.min_avail_mib < 20_480 || mnt_used_delta >= 2_048 {
        return None;
    }
    let total_writes_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.disk_write_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let root_min_avail = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == ws_mount)
        .map(|m| m.min_avail_mib);
    if total_writes_mib < 2_048.0 && root_min_avail.is_none_or(|v| v >= 10_240) {
        return None;
    }
    let mut evidence = Map::new();
    evidence.insert("mnt_min_avail_mib".to_string(), json!(mnt.min_avail_mib));
    evidence.insert("mnt_used_delta_mib".to_string(), json!(mnt_used_delta));
    evidence.insert(
        "disk_write_mib".to_string(),
        json!(round2(total_writes_mib)),
    );
    Some(Finding {
        id: "XRAY-011".to_string(),
        severity: FindingSeverity::Tip,
        title: "Unused ephemeral scratch disk available at /mnt".to_string(),
        summary: format!(
            "Workspace on `{ws_mount}` saw {total_writes_mib:.0} MiB writes ({} MiB min free) while separate `/mnt` kept {} MiB free.",
            root_min_avail.unwrap_or(0),
            mnt.min_avail_mib,
        ),
        evidence,
        recommendation:
            "Point build outputs, `TMPDIR`, or tool caches at `/mnt` for extra headroom and often faster ephemeral I/O."
                .to_string(),
    })
}

fn rule_012_runner_rightsizing(report: &XrayReport, total_wall_ms: u64) -> Option<Finding> {
    let (cpus, eff_mem_mib) = effective_cpu_and_mem(report);
    if total_wall_ms < 30_000 || report.samples.is_empty() || cpus <= 0.0 {
        return None;
    }
    let (avg_active, p95_active) = weighted_cpu_stats(report);
    let cpu_peak_pct = (p95_active / cpus * 100.0).clamp(0.0, 100.0);
    let peak_mem_mib = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib)
        .max()
        .unwrap_or(0);
    let ram_pct = if eff_mem_mib > 0 {
        (peak_mem_mib as f64 / eff_mem_mib as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let disk_pct = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/" && m.total_mib > 0)
        .map_or(0.0, |m| {
            (m.total_mib.saturating_sub(m.min_avail_mib) as f64 / m.total_mib as f64 * 100.0)
                .clamp(0.0, 100.0)
        });

    let sat_work_ms: u64 = report
        .steps
        .iter()
        .filter(|s| {
            !s.skipped
                && matches!(s.bucket, PhaseBucket::Build | PhaseBucket::Test)
                && s.avg_active_cores >= cpus * 0.80
        })
        .fold(0u64, |acc, s| acc.saturating_add(s.duration_ms));

    let mut evidence = Map::new();
    evidence.insert("cpu_p95_pct".to_string(), json!(round2(cpu_peak_pct)));
    evidence.insert("avg_active_cores".to_string(), json!(round2(avg_active)));
    evidence.insert("ram_peak_pct".to_string(), json!(round2(ram_pct)));
    evidence.insert("disk_peak_pct".to_string(), json!(round2(disk_pct)));

    if sat_work_ms >= 90_000 {
        let sat_frac = (sat_work_ms as f64 / total_wall_ms as f64).clamp(0.0, 1.0);
        let est_save_pct = (sat_frac * 0.50 * 100.0).round();
        let next_cpus = report.hardware.logical_cpus.saturating_mul(2);
        evidence.insert("saturated_work_ms".to_string(), json!(sat_work_ms));
        evidence.insert("est_2x_scale_savings_pct".to_string(), json!(est_save_pct));
        return Some(Finding {
            id: "XRAY-012".to_string(),
            severity: FindingSeverity::Tip,
            title: "CPU-saturated build/test could benefit from larger runner".to_string(),
            summary: format!(
                "Peak utilization: {cpu_peak_pct:.0}% CPU (p95 {p95_active:.2}/{cpus:.0}) · {ram_pct:.0}% RAM · {disk_pct:.0}% Disk; {:.1}s ran at >=80% core saturation.",
                sat_work_ms as f64 / 1000.0,
            ),
            evidence,
            recommendation: format!(
                "A {next_cpus}-vCPU runner could reduce total wall-clock by roughly ~{est_save_pct:.0}% (Amdahl upper bound assuming 2x scaling on saturated steps)."
            ),
        });
    }

    // Avoid overlapping with XRAY-001 on idle 4+ vCPU single-core jobs.
    if report.hardware.logical_cpus >= 4 && avg_active <= 1.6 && p95_active <= 2.2 {
        return None;
    }

    Some(Finding {
        id: "XRAY-012".to_string(),
        severity: FindingSeverity::Info,
        title: "Runner utilization balance summary".to_string(),
        summary: format!(
            "Peak utilization vs runner capacity: {cpu_peak_pct:.0}% CPU (avg {avg_active:.2} / p95 {p95_active:.2} of {cpus:.0}) · {ram_pct:.0}% RAM · {disk_pct:.0}% Disk."
        ),
        evidence,
        recommendation:
            "Runner sizing appears balanced for the observed peak CPU, memory, and disk footprint."
                .to_string(),
    })
}

fn rule_013_heavy_cache_save(report: &XrayReport) -> Option<Finding> {
    let amdahl = report.amdahl.as_ref()?;
    let save = amdahl
        .buckets
        .iter()
        .find(|b| b.bucket == PhaseBucket::CacheSave)?;
    if save.duration_ms < 20_000 {
        return None;
    }
    let restore_ms = amdahl
        .buckets
        .iter()
        .find(|b| b.bucket == PhaseBucket::CacheRestore)
        .map_or(0, |b| b.duration_ms);
    let large_upload = save.net_tx_mib >= 512.0;
    let slower_than_restore = restore_ms > 0 && save.duration_ms >= restore_ms.saturating_mul(2);
    if !large_upload && !slower_than_restore {
        return None;
    }
    let mut evidence = Map::new();
    evidence.insert("cache_save_ms".to_string(), json!(save.duration_ms));
    evidence.insert(
        "cache_save_tx_mib".to_string(),
        json!(round2(save.net_tx_mib)),
    );
    evidence.insert("cache_restore_ms".to_string(), json!(restore_ms));
    Some(Finding {
        id: "XRAY-013".to_string(),
        severity: FindingSeverity::Warning,
        title: "Slow or heavy cache save overhead".to_string(),
        summary: format!(
            "Cache Save took {:.1}s ({:.0} MiB TX) vs {:.1}s Cache Restore.",
            save.duration_ms as f64 / 1000.0,
            save.net_tx_mib,
            restore_ms as f64 / 1000.0,
        ),
        evidence,
        recommendation:
            "Prune transient/rebuildable files from cached paths or tighten cache keys so saves do not upload large cold blobs."
                .to_string(),
    })
}

fn rule_014_cgroup_limits(report: &XrayReport, total_wall_ms: u64) -> Option<Finding> {
    let cg = report.cgroup.as_ref()?;
    let oom_kills = cg.mem_oom_kill_events.unwrap_or(0);
    let throttled_ms = cg.cpu_throttled_ms.unwrap_or(0);
    let throttled_pct = if total_wall_ms > 0 {
        throttled_ms as f64 / total_wall_ms as f64 * 100.0
    } else {
        0.0
    };
    if oom_kills == 0 && (throttled_ms < 5_000 || throttled_pct < 10.0) {
        return None;
    }
    let severity = if oom_kills > 0 {
        FindingSeverity::Critical
    } else {
        FindingSeverity::Warning
    };
    let mut evidence = Map::new();
    evidence.insert("oom_kill_events".to_string(), json!(oom_kills));
    evidence.insert("cpu_throttled_ms".to_string(), json!(throttled_ms));
    evidence.insert(
        "cpu_throttled_pct".to_string(),
        json!(round2(throttled_pct)),
    );
    if let Some(q) = cg.cpu_quota_cores {
        evidence.insert("cpu_quota_cores".to_string(), json!(q));
    }
    if let Some(m) = cg.mem_limit_mib {
        evidence.insert("mem_limit_mib".to_string(), json!(m));
    }
    let (title, summary, recommendation) = if oom_kills > 0 {
        (
            "Container cgroup OOM kill detected",
            format!("cgroup recorded {oom_kills} OOM kill event(s) during this job."),
            "Raise container memory limits or lower build/test parallelism to prevent OOM kills.",
        )
    } else {
        (
            "Container cgroup CPU throttling detected",
            format!(
                "Processes were CFS-throttled for {:.1}s ({throttled_pct:.1}% of job wall-clock).",
                throttled_ms as f64 / 1000.0,
            ),
            "Increase container CPU quota or align compiler/test thread counts with the cgroup limit.",
        )
    };
    Some(Finding {
        id: "XRAY-014".to_string(),
        severity,
        title: title.to_string(),
        summary,
        evidence,
        recommendation: recommendation.to_string(),
    })
}

fn rule_015_tcp_retransmits(report: &XrayReport) -> Option<Finding> {
    let nh = report.network_health.as_ref()?;
    if nh.tcp_out_segs < 500 || nh.tcp_retrans_pct < 2.0 {
        return None;
    }
    let mut evidence = Map::new();
    evidence.insert("tcp_retrans_segs".to_string(), json!(nh.tcp_retrans_segs));
    evidence.insert("tcp_out_segs".to_string(), json!(nh.tcp_out_segs));
    evidence.insert("tcp_retrans_pct".to_string(), json!(nh.tcp_retrans_pct));
    Some(Finding {
        id: "XRAY-015".to_string(),
        severity: FindingSeverity::Warning,
        title: "Elevated TCP retransmit rate during job".to_string(),
        summary: format!(
            "TCP retransmits hit {:.2}% ({} / {} segments).",
            nh.tcp_retrans_pct, nh.tcp_retrans_segs, nh.tcp_out_segs,
        ),
        evidence,
        recommendation:
            "Check network congestion, regional registry/mirror locality, or proxy saturation before blaming build tools."
                .to_string(),
    })
}

fn rule_016_slow_gnu_ld_linker(report: &XrayReport) -> Option<Finding> {
    let ls = report.linker_summary.as_ref()?;
    let dominant = ls.dominant_linker.as_deref()?;
    if !matches!(dominant, "ld" | "ld.bfd") {
        return None;
    }
    if ls.link_duration_ms < 15_000 && ls.link_peak_rss_mib < 2_048 {
        return None;
    }
    let mut evidence = Map::new();
    evidence.insert("dominant_linker".to_string(), json!(dominant));
    evidence.insert("link_duration_ms".to_string(), json!(ls.link_duration_ms));
    evidence.insert("link_peak_rss_mib".to_string(), json!(ls.link_peak_rss_mib));
    Some(Finding {
        id: "XRAY-016".to_string(),
        severity: FindingSeverity::Tip,
        title: "Slow legacy GNU ld linker detected".to_string(),
        summary: format!(
            "`{dominant}` ran for {:.1}s across {} invocation(s) (peak RSS {} MiB).",
            ls.link_duration_ms as f64 / 1000.0,
            ls.link_invocations,
            ls.link_peak_rss_mib,
        ),
        evidence,
        recommendation:
            "Switch to `lld` or `mold` (`-fuse-ld=mold` / `-fuse-ld=lld`) to cut link time and peak memory substantially."
                .to_string(),
    })
}

fn rule_017_inode_headroom(report: &XrayReport) -> Option<Finding> {
    let root = report.storage.mounts.iter().find(|m| m.path == "/")?;
    let total = root.inodes_total.filter(|&t| t > 0)?;
    let avail = root.min_avail_inodes?;
    let free_pct = avail as f64 / total as f64 * 100.0;
    if avail >= 50_000 && free_pct >= 5.0 {
        return None;
    }
    let severity = if avail < 10_000 || free_pct < 1.0 {
        FindingSeverity::Critical
    } else {
        FindingSeverity::Warning
    };
    let mut evidence = Map::new();
    evidence.insert("min_avail_inodes".to_string(), json!(avail));
    evidence.insert("inodes_total".to_string(), json!(total));
    evidence.insert("free_inodes_pct".to_string(), json!(round2(free_pct)));
    Some(Finding {
        id: "XRAY-017".to_string(),
        severity,
        title: "Low root filesystem inode headroom".to_string(),
        summary: format!(
            "Minimum free inodes on `/` dropped to {avail} ({free_pct:.1}% of {total})."
        ),
        evidence,
        recommendation:
            "Clean up large small-file trees (`node_modules`, Cargo build artifacts, temp caches) or redirect scratch outputs to `/mnt`."
                .to_string(),
    })
}

fn rule_018_queue_wait(report: &XrayReport) -> Option<Finding> {
    let queue_ms = report.run_context.queue_wait_ms?;
    let job_ms = report.run_context.job_duration_ms;
    if queue_ms < 60_000 || queue_ms.saturating_mul(4) < job_ms {
        return None;
    }
    let severity = if queue_ms >= 300_000 {
        FindingSeverity::Warning
    } else {
        FindingSeverity::Info
    };
    let mut evidence = Map::new();
    evidence.insert("queue_wait_ms".to_string(), json!(queue_ms));
    evidence.insert("job_duration_ms".to_string(), json!(job_ms));
    Some(Finding {
        id: "XRAY-018".to_string(),
        severity,
        title: "High runner queue wait time".to_string(),
        summary: format!(
            "Job waited {:.1}s in queue before starting ({:.1}s execution).",
            queue_ms as f64 / 1000.0,
            job_ms as f64 / 1000.0,
        ),
        evidence,
        recommendation:
            "Investigate runner pool concurrency, autoscaler cold-start latency, or peak-hour hosted runner queueing."
                .to_string(),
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

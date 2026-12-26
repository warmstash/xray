//! Visual-first deterministic `$GITHUB_STEP_SUMMARY` Markdown renderer.
//!
//! Produces dark/light-safe GitHub-flavored Markdown with native Mermaid charts (`pie`, `gantt`,
//! single-metric `xychart-beta` stage and timeline graphs), inline block gauges, emoji bottleneck
//! badges, and collapsible deep-dive tables.

use std::fmt::Write;

use xray_protocol::{
    preset_groups, AmdahlBucket, BottleneckBadge, DiskTransport, FindingSeverity, PhaseBucket,
    StepNameSource, StepSummary, TelemetryLevel, XrayReport,
};

use crate::buckets::{bucket_short_label, bucket_stage_code};
use crate::skus::lookup_sku_info;

const MAX_SUMMARY_BYTES: usize = 256 * 1024;
const SPARK_BINS: usize = 48;
const XY_BINS: usize = 20;
const SPARK_CHARS: &[char] = &['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Renders a deterministic, dark/light-mode-safe Markdown summary for `$GITHUB_STEP_SUMMARY`.
///
/// Strips ANSI escape sequences and control characters, escapes Markdown table delimiters,
/// never embeds external images or HTML `<style>` tags, and enforces the `256 KiB` hard cap.
#[must_use]
pub fn render_markdown_summary(report: &XrayReport, title: Option<&str>) -> String {
    let mut out = String::with_capacity(8192);
    let heading = title
        .map(escape_table_cell)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "warmstash/xray · Job Flight Recorder".to_string());

    let _ = writeln!(out, "## {heading}\n");

    let kpi = compute_kpi(report);
    let _ = writeln!(
        out,
        "| Wall-Clock | Compute | Active Cores (Avg / p95) | Peak RAM / Min Avail | Disk R / W | Net RX / TX | Min `/` Free | Findings |"
    );
    let _ = writeln!(
        out,
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    let _ = writeln!(
        out,
        "| **{}** (`{:.1}s`) | **{:.1}** core-s | **{:.2} / {:.2}** of `{}` | **{}** / `{}` | `{}` / `{}` | `{}` / `{}` | `{}` | `{}` |",
        fmt_duration_short(report.run_context.job_duration_ms),
        report.run_context.job_duration_ms as f64 / 1000.0,
        kpi.core_seconds,
        kpi.avg_active_cores,
        kpi.p95_active_cores,
        report.hardware.logical_cpus,
        fmt_mib(kpi.peak_mem_mib),
        fmt_mib(kpi.min_mem_avail_mib),
        fmt_mib_f(kpi.disk_read_mib),
        fmt_mib_f(kpi.disk_write_mib),
        fmt_mib_f(kpi.net_rx_mib),
        fmt_mib_f(kpi.net_tx_mib),
        kpi.min_root_avail_mib.map_or_else(|| "n/a".to_string(), fmt_mib),
        fmt_finding_counts(report),
    );

    // Failure Autopsy Banner (promoted directly beneath KPI when any step failed).
    if let Some(ref autopsy) = report.failure_autopsy {
        let _ = writeln!(
            out,
            "\n> [!CAUTION]\n> **Failure Autopsy · `{}`** — Failed step `{}` ({:.1}s). {}\n",
            escape_code(&autopsy.likely_cause),
            escape_code(&autopsy.primary_failed_step),
            autopsy.primary_failed_duration_ms as f64 / 1000.0,
            escape_prose(&autopsy.diagnosis),
        );
    }

    // Runner Hardware Identity & Visual Capacity Gauges.
    render_hardware_and_gauges(&mut out, report, &kpi);

    // Actionable Findings.
    if !report.findings.is_empty() {
        let _ = writeln!(out, "\n### Top Actionable Findings\n");
        for f in &report.findings {
            let alert = match f.severity {
                FindingSeverity::Critical => "CAUTION",
                FindingSeverity::Warning => "WARNING",
                FindingSeverity::Tip => "TIP",
                FindingSeverity::Info => "NOTE",
            };
            let _ = writeln!(
                out,
                "> [!{alert}]\n> **{} · {}** — {} {}\n",
                escape_table_cell(&f.id),
                escape_table_cell(&f.title),
                escape_prose(&f.summary),
                escape_prose(&f.recommendation),
            );
        }
    }

    // Visual Stage & Execution Graphs (directly visible, not hidden in <details>).
    render_visual_graphs(&mut out, report);

    // Compact Visual Tables.
    render_stage_table(&mut out, report);
    if !report.steps.is_empty() {
        render_steps_table(&mut out, &report.steps, report.hardware.logical_cpus);
    }

    // Collapsible Deep-Dive Drill-Downs.
    let mut details = String::new();
    render_ascii_sparklines_details(&mut details, report);
    render_tool_rollups_details(&mut details, report);
    render_process_spans_details(&mut details, report);
    render_storage_and_forensics_details(&mut details, report);
    if out.len() + details.len() < MAX_SUMMARY_BYTES.saturating_sub(2048) {
        out.push_str(&details);
    }

    // Always include Collector Self-Overhead & Scope Note footer.
    let cm = &report.collector_meta;
    let _ = writeln!(out, "<details>");
    let _ = writeln!(
        out,
        "<summary>Collector Self-Overhead & Scope Note</summary>\n"
    );
    let _ = writeln!(
        out,
        "- `xray v{}` · `{}` samples collected (`{}` dropped) · Sampler CPU: `{} ms` (`{:.2}%` of 1 core) · Peak RSS: `{:.1} MiB` · Forensics: `{} ms`",
        escape_code(&report.xray_version),
        cm.samples_collected,
        cm.samples_dropped,
        cm.sampler_cpu_ms,
        cm.sampler_cpu_pct,
        cm.sampler_peak_rss_kib as f64 / 1024.0,
        cm.forensics_ms,
    );
    if !cm.warnings.is_empty() {
        let joined: Vec<String> = cm.warnings.iter().map(|w| sanitize_plain(w)).collect();
        let _ = writeln!(out, "- Warnings: {}", joined.join("; "));
    }
    let _ = writeln!(
        out,
        "- Single-job summary; view 30-day aggregated trends, runner lottery, and 1 Hz timelines at [app.warmstash.com/xray](https://app.warmstash.com/xray)."
    );
    let _ = writeln!(out, "\n</details>");

    // Optional collapsible AI-agent discovery footer (included when budget allows).
    let mut agent_footer = String::new();
    let _ = writeln!(agent_footer, "\n<details>");
    let _ = writeln!(
        agent_footer,
        "<summary>Analyze this run with an AI agent (Claude Code, Codex, Antigravity, Cursor)</summary>\n"
    );
    let _ = writeln!(
        agent_footer,
        "- Install the local MCP server: `npx -y @warmstash/mcp install` ([setup guide](https://warmstash.com/mcp/))"
    );
    match (
        report.run_context.repository.as_deref(),
        report.run_context.run_id,
    ) {
        (Some(repo), Some(run_id)) if !repo.trim().is_empty() => {
            let _ = writeln!(
                agent_footer,
                "- Prompt hint: _\"Call `fetch_github_xray_reports` for `{}` run `{run_id}`, then run `generate_optimization_playbook`.\"_",
                escape_code(repo),
            );
        }
        _ => {
            let _ = writeln!(
                agent_footer,
                "- Prompt hint: _\"Call `load_xray_reports` on `xray-report.json`, then run `generate_optimization_playbook`.\"_"
            );
        }
    }
    let _ = writeln!(agent_footer, "\n</details>");
    if out.len() + agent_footer.len() < MAX_SUMMARY_BYTES {
        out.push_str(&agent_footer);
    }

    if out.len() > MAX_SUMMARY_BYTES {
        let mut cut = MAX_SUMMARY_BYTES.saturating_sub(64);
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        let _ = writeln!(out, "\n\n_(Report truncated to fit 256 KiB summary cap.)_");
    }

    out
}

fn render_hardware_and_gauges(out: &mut String, report: &XrayReport, kpi: &KpiSummary) {
    let _ = writeln!(out, "\n### Runner Identity & Capacity Gauges");
    let sku_desc = if let Some(ref sku_key) = report.hardware.cpu_sku_key {
        let info = lookup_sku_info(Some(sku_key.as_str()));
        let tier = info
            .map(|s| s.class_label)
            .or(report.hardware.cpu_sku_tier.as_deref())
            .unwrap_or("unknown");
        format!(
            " (`{}`, **{}**)",
            escape_code(sku_key),
            escape_table_cell(tier)
        )
    } else {
        String::new()
    };
    let cores_extra = report
        .hardware
        .physical_cores
        .map_or(String::new(), |c| format!(" (`{c}` cores)"));
    let hv = report
        .hardware
        .hypervisor
        .as_deref()
        .map_or(String::new(), |h| format!(" · {}", sanitize_plain(h)));
    let _ = writeln!(
        out,
        "- **CPU:** `{}`{sku_desc} · `{}` vCPU{cores_extra}{hv}",
        escape_code(&report.hardware.cpu_model),
        report.hardware.logical_cpus,
    );

    let img_extra = match (
        report.run_context.runner_image_os.as_deref(),
        report.run_context.runner_image_version.as_deref(),
    ) {
        (Some(os), Some(ver)) => format!(" (`{}` / `{}`)", escape_code(os), escape_code(ver)),
        (Some(os), None) => format!(" (`{}`)", escape_code(os)),
        _ => String::new(),
    };
    let _ = writeln!(
        out,
        "- **Kernel & Image:** `{}`{img_extra} · PSI: `{}` · `overlay`: `{}` · `erofs`: `{}`",
        escape_code(&report.hardware.kernel_release),
        yes_no_on_off(report.hardware.psi_available, "on", "off"),
        yes_no_on_off(report.hardware.overlay_loaded, "yes", "no"),
        yes_no_on_off(report.hardware.erofs_loaded, "yes", "no"),
    );
    let storage_line = format_storage_identity(report);
    if !storage_line.is_empty() {
        let _ = writeln!(out, "- **Storage:** {storage_line}");
    }
    if let Some(ref provider) = report.run_context.runner_provider {
        let conf = report
            .run_context
            .runner_provider_confidence
            .as_deref()
            .map_or(String::new(), |c| {
                format!(" (`{}` confidence)", escape_code(c))
            });
        let group = report
            .run_context
            .runner_group
            .as_deref()
            .map_or(String::new(), |g| format!(" · group `{}`", escape_code(g)));
        let _ = writeln!(
            out,
            "- **Runner Provider:** `{}`{conf}{group}",
            escape_code(provider),
        );
    }
    if let Some(ref pl) = report.placement {
        let mut parts = Vec::new();
        if let Some(ref cloud) = pl.cloud_provider {
            parts.push(format!("`{}`", escape_code(cloud)));
        }
        if let Some(ref reg) = pl.region {
            parts.push(format!("region `{}`", escape_code(reg)));
        }
        if let Some(ref zone) = pl.availability_zone {
            parts.push(format!("zone `{}`", escape_code(zone)));
        }
        if let Some(ref it) = pl.instance_type {
            parts.push(format!("`{}`", escape_code(it)));
        }
        if let Some(ref ct) = pl.capacity_type {
            parts.push(format!("`{}`", escape_code(ct)));
        }
        if let Some(asn) = pl.asn {
            parts.push(format!("AS{asn}"));
        }
        if let Some(ref colo) = pl.cf_colo {
            parts.push(format!("edge `{}`", escape_code(colo)));
        }
        if !parts.is_empty() {
            let src = pl
                .region_source
                .as_deref()
                .map_or(String::new(), |s| format!(" ({})", escape_code(s)));
            let _ = writeln!(out, "- **Placement:** {}{src}", parts.join(" · "));
        }
    }
    if let Some(qw) = report.run_context.queue_wait_ms {
        let setup_extra = report.run_context.setup_job_ms.map_or(String::new(), |s| {
            format!(" · setup `{:.1}s`", s as f64 / 1000.0)
        });
        let _ = writeln!(
            out,
            "- **Queue Wait:** `{:.1}s`{setup_extra}",
            qw as f64 / 1000.0
        );
    }
    if let Some(ref cg) = report.cgroup {
        let mut parts = Vec::new();
        if cg.in_container {
            parts.push(format!("cgroup v{}", cg.version));
        }
        if let Some(q) = cg.cpu_quota_cores {
            parts.push(format!("CPU quota `{q:.2}`"));
        }
        if let Some(m) = cg.mem_limit_mib {
            parts.push(format!("RAM limit `{}`", fmt_mib(m)));
        }
        if let Some(t) = cg.cpu_throttled_ms.filter(|&v| v > 0) {
            parts.push(format!("throttled `{:.1}s`", t as f64 / 1000.0));
        }
        if let Some(o) = cg.mem_oom_kill_events.filter(|&v| v > 0) {
            parts.push(format!("OOM kills `{o}`"));
        }
        if !parts.is_empty() {
            let _ = writeln!(out, "- **Container Limits:** {}", parts.join(" · "));
        }
    }
    if let Some(ref nh) = report.network_health {
        if nh.tcp_out_segs > 0 || nh.nic_speed_mbps.is_some() || !nh.passive_rtts.is_empty() {
            let mut parts = Vec::new();
            if nh.tcp_out_segs > 0 {
                parts.push(format!(
                    "TCP retrans `{:.2}%` ({}/{})",
                    nh.tcp_retrans_pct, nh.tcp_retrans_segs, nh.tcp_out_segs
                ));
            }
            if let Some(s) = nh.nic_speed_mbps {
                parts.push(format!("NIC `{s} Mbps`"));
            }
            if let Some(pk) = nh.peak_sockets_used {
                parts.push(format!("peak sockets `{pk}`"));
            }
            for rtt in &nh.passive_rtts {
                parts.push(format!("{} `{}ms`", escape_code(&rtt.target), rtt.ttfb_ms));
            }
            if !parts.is_empty() {
                let _ = writeln!(out, "- **Network Health:** {}", parts.join(" · "));
            }
        }
    }
    if let Some(ref ls) = report.linker_summary {
        if let Some(ref dom) = ls.dominant_linker {
            let mut parts = vec![format!("`{}`", escape_code(dom))];
            if ls.link_invocations > 0 {
                parts.push(format!(
                    "{:.1}s (×{}, peak RSS {})",
                    ls.link_duration_ms as f64 / 1000.0,
                    ls.link_invocations,
                    fmt_mib(ls.link_peak_rss_mib)
                ));
            }
            if !ls.detected_jobs_flags.is_empty() {
                parts.push(format!(
                    "flags `{}`",
                    escape_code(&ls.detected_jobs_flags.join(" "))
                ));
            }
            let _ = writeln!(out, "- **Linker:** {}", parts.join(" · "));
        }
    }
    if let Some(ref wf) = report.workspace_forensics {
        if !wf.stack_tags.is_empty() {
            let _ = writeln!(
                out,
                "- **Stack:** {}",
                wf.stack_tags
                    .iter()
                    .map(|t| format!("`{}`", escape_code(t)))
                    .collect::<Vec<_>>()
                    .join(" · ")
            );
        }
    }
    let custom_groups_suffix = if !report.telemetry_groups.is_empty()
        && report.telemetry_groups != preset_groups(report.telemetry_level)
    {
        let joined = report
            .telemetry_groups
            .iter()
            .map(|g| g.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        format!(" (`{joined}`)")
    } else {
        String::new()
    };
    let _ = writeln!(
        out,
        "- **Step Source:** `{}` · **Telemetry:** `{}`{custom_groups_suffix}",
        step_source_label(report.run_context.step_name_source),
        telemetry_level_label(report.telemetry_level),
    );
    if !report.annotations.is_empty() {
        let pairs: Vec<String> = report
            .annotations
            .iter()
            .map(|(k, v)| format!("`{}={}`", escape_code(k), escape_code(v)))
            .collect();
        let _ = writeln!(out, "- **Annotations:** {}", pairs.join(" · "));
    }
    let _ = writeln!(out);

    let cpus = f64::from(report.hardware.logical_cpus.max(1));
    let cpu_peak_pct = (kpi.p95_active_cores / cpus * 100.0).clamp(0.0, 100.0);
    let ram_peak_pct = if report.hardware.mem_total_mib > 0 {
        (kpi.peak_mem_mib as f64 / report.hardware.mem_total_mib as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let (disk_used_mib, disk_total_mib, disk_peak_pct) = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/" && m.total_mib > 0)
        .map_or((0, 0, 0.0), |m| {
            let used = m.total_mib.saturating_sub(m.min_avail_mib);
            (
                used,
                m.total_mib,
                (used as f64 / m.total_mib as f64 * 100.0).clamp(0.0, 100.0),
            )
        });

    let _ = writeln!(out, "| Resource | Peak Utilization | Headroom |");
    let _ = writeln!(out, "| :--- | :--- | :--- |");
    let _ = writeln!(
        out,
        "| **CPU** | {} `{}` **{cpu_peak_pct:.0}%** | p95 `{:.2}` / `{}` vCPU |",
        cpu_dot(cpu_peak_pct),
        render_bar(cpu_peak_pct / 100.0, 10),
        kpi.p95_active_cores,
        report.hardware.logical_cpus,
    );
    let _ = writeln!(
        out,
        "| **RAM** | {} `{}` **{ram_peak_pct:.0}%** | `{}` / `{}` (`{}` min free) |",
        headroom_dot(ram_peak_pct),
        render_bar(ram_peak_pct / 100.0, 10),
        fmt_mib(kpi.peak_mem_mib),
        fmt_mib(report.hardware.mem_total_mib),
        fmt_mib(kpi.min_mem_avail_mib),
    );
    let _ = writeln!(
        out,
        "| **Disk `/`** | {} `{}` **{disk_peak_pct:.0}%** | `{}` / `{}` (`{}` min free) |",
        headroom_dot(disk_peak_pct),
        render_bar(disk_peak_pct / 100.0, 10),
        fmt_mib(disk_used_mib),
        fmt_mib(disk_total_mib),
        kpi.min_root_avail_mib
            .map_or_else(|| "n/a".to_string(), fmt_mib),
    );
}

fn render_visual_graphs(out: &mut String, report: &XrayReport) {
    let amdahl_buckets: Vec<&AmdahlBucket> = report
        .amdahl
        .as_ref()
        .map_or_else(Vec::new, |a| a.buckets.iter().collect());
    let has_pie = amdahl_buckets
        .iter()
        .filter(|b| (b.duration_ms as f64 / 1000.0) >= 0.1)
        .count()
        >= 2;
    let gantt_steps = collect_gantt_steps(&report.steps);
    let has_stage_bars = amdahl_buckets.len() >= 2;
    let has_timeline = report.samples.len() >= 2;

    if !has_pie && gantt_steps.is_empty() && !has_stage_bars && !has_timeline {
        return;
    }

    let _ = writeln!(out, "\n### Visual Stage & Execution Timeline\n");

    // Chart A: Stage Time Breakdown (Pie).
    if has_pie {
        let _ = writeln!(out, "```mermaid");
        let _ = writeln!(out, "pie showData");
        let _ = writeln!(out, "    title Stage Wall-Clock Share (seconds)");
        for b in &amdahl_buckets {
            let secs = b.duration_ms as f64 / 1000.0;
            if secs >= 0.1 {
                let _ = writeln!(
                    out,
                    "    \"{}\" : {secs:.1}",
                    sanitize_pie_label(bucket_short_label(b.bucket))
                );
            }
        }
        let _ = writeln!(out, "```\n");
    }

    // Chart B: Job Execution Waterfall (Gantt, color-coded by bottleneck/outcome).
    if !gantt_steps.is_empty() {
        let _ = writeln!(out, "```mermaid");
        let _ = writeln!(out, "gantt");
        let _ = writeln!(out, "    title Step Execution Waterfall");
        let _ = writeln!(out, "    dateFormat x");
        let _ = writeln!(out, "    axisFormat %M:%S");
        let mut current_section: Option<PhaseBucket> = None;
        for (idx, s) in gantt_steps.iter().enumerate() {
            if current_section != Some(s.bucket) {
                let _ = writeln!(
                    out,
                    "    section {}",
                    sanitize_mermaid_label(bucket_short_label(s.bucket))
                );
                current_section = Some(s.bucket);
            }
            let tag = gantt_task_tag(s);
            let safe = sanitize_mermaid_label(&s.name);
            let end_ms = s.end_ms.max(s.start_ms + 1_000);
            if tag.is_empty() {
                let _ = writeln!(out, "    {safe} :s{idx}, {}, {end_ms}", s.start_ms);
            } else {
                let _ = writeln!(out, "    {safe} :{tag}, s{idx}, {}, {end_ms}", s.start_ms);
            }
        }
        let _ = writeln!(out, "```");
        let _ = writeln!(
            out,
            "_Waterfall key: `crit` (red) = Memory/PSI, Disk I/O, or failed · `active` (blue) = CPU-saturated · default = Single-core/Net/Wait · `done` (muted) = Light/Cache/Setup._\n"
        );
    }

    // Chart C: Stage Footprint Bar Charts.
    if has_stage_bars {
        let _ = writeln!(out, "### Stage Footprint Charts\n");
        let labels = amdahl_buckets
            .iter()
            .map(|b| {
                format!(
                    "\"{}\"",
                    sanitize_axis_label(bucket_compact_label(b.bucket))
                )
            })
            .collect::<Vec<_>>()
            .join(", ");

        let core_s_vals: Vec<f64> = amdahl_buckets.iter().map(|b| b.cpu_core_seconds).collect();
        let max_cs = max_f(&core_s_vals).max(1.0);
        write_xy_chart(
            out,
            "Compute Cost by Stage (Core-Seconds)",
            &labels,
            "Core-s",
            0.0,
            ceil_nice(max_cs),
            Some(&core_s_vals),
            None,
        );

        if report.hardware.mem_total_mib > 0 {
            let ram_vals: Vec<f64> = amdahl_buckets
                .iter()
                .map(|b| b.peak_mem_used_mib as f64 / 1024.0)
                .collect();
            let max_ram = (report.hardware.mem_total_mib as f64 / 1024.0)
                .max(max_f(&ram_vals))
                .max(1.0);
            write_xy_chart(
                out,
                "Peak Memory Footprint by Stage (GiB)",
                &labels,
                "RAM (GiB)",
                0.0,
                max_ram.ceil(),
                Some(&ram_vals),
                None,
            );
        }

        let has_added = amdahl_buckets.iter().any(|b| b.disk_space_delta_mib >= 10);
        let reclaimed: Vec<(PhaseBucket, i64)> = {
            let mut r: Vec<_> = amdahl_buckets
                .iter()
                .filter(|b| b.disk_space_delta_mib <= -10)
                .map(|b| (b.bucket, b.disk_space_delta_mib))
                .collect();
            r.sort_by_key(|(_, delta)| *delta);
            r
        };
        // Mermaid v11 xychart-beta anchors every bar at y_min instead of 0, so
        // keep bar charts 0-based and surface reclaimed space separately.
        if has_added {
            let added_vals: Vec<f64> = amdahl_buckets
                .iter()
                .map(|b| b.disk_space_delta_mib.max(0) as f64)
                .collect();
            let max_added = max_f(&added_vals).max(64.0);
            write_xy_chart(
                out,
                "Storage Added by Stage (MiB)",
                &labels,
                "Added MiB",
                0.0,
                ceil_nice(max_added),
                Some(&added_vals),
                None,
            );
            if !reclaimed.is_empty() {
                let parts: Vec<String> = reclaimed
                    .iter()
                    .map(|(bucket, delta)| {
                        format!(
                            "{} `{}`",
                            bucket_compact_label(*bucket),
                            fmt_signed_mib(*delta)
                        )
                    })
                    .collect();
                let _ = writeln!(out, "_Space reclaimed: {}._\n", parts.join(" · "));
            }
        } else if !reclaimed.is_empty() {
            let freed_vals: Vec<f64> = amdahl_buckets
                .iter()
                .map(|b| (-b.disk_space_delta_mib.min(0)) as f64)
                .collect();
            let max_freed = max_f(&freed_vals).max(64.0);
            write_xy_chart(
                out,
                "Storage Reclaimed by Stage (MiB)",
                &labels,
                "Freed MiB",
                0.0,
                ceil_nice(max_freed),
                Some(&freed_vals),
                None,
            );
        }
    }

    // Chart D: Resource Curves Over Time (separate single-metric axes).
    if has_timeline {
        let _ = writeln!(out, "### Resource Curves Over Time\n");
        let bins = XY_BINS.min(report.samples.len());
        let mut x_labels = Vec::with_capacity(bins);
        let mut cpu_pts = Vec::with_capacity(bins);
        let mut ram_pts = Vec::with_capacity(bins);
        let mut space_pts = Vec::with_capacity(bins);
        let mut disk_io_pts = Vec::with_capacity(bins);
        let mut net_io_pts = Vec::with_capacity(bins);

        let base_avail = report.samples[0]
            .workspace_avail_mib
            .unwrap_or(report.samples[0].root_avail_mib);

        for b in 0..bins {
            let start = b * report.samples.len() / bins;
            let end = ((b + 1) * report.samples.len() / bins)
                .max(start + 1)
                .min(report.samples.len());
            let slice = &report.samples[start..end];
            let n = slice.len() as f64;
            let t_s = slice[slice.len() - 1].t_ms / 1000;
            x_labels.push(format!("\"{t_s}s\""));
            cpu_pts.push(slice.iter().map(|s| s.active_cores).sum::<f64>() / n);
            ram_pts.push(
                slice
                    .iter()
                    .map(|s| s.mem_used_mib as f64 / 1024.0)
                    .sum::<f64>()
                    / n,
            );
            let avg_avail = slice
                .iter()
                .map(|s| s.workspace_avail_mib.unwrap_or(s.root_avail_mib) as f64)
                .sum::<f64>()
                / n;
            space_pts.push((base_avail as f64 - avg_avail).max(0.0));
            disk_io_pts.push(
                slice
                    .iter()
                    .map(|s| (s.disk_read_kib_s.saturating_add(s.disk_write_kib_s)) as f64 / 1024.0)
                    .sum::<f64>()
                    / n,
            );
            net_io_pts.push(
                slice
                    .iter()
                    .map(|s| (s.net_rx_kib_s.saturating_add(s.net_tx_kib_s)) as f64 / 1024.0)
                    .sum::<f64>()
                    / n,
            );
        }

        let x_joined = x_labels.join(", ");
        let max_cpu = f64::from(report.hardware.logical_cpus.max(1)).max(max_f(&cpu_pts));
        write_xy_chart(
            out,
            "CPU Active Cores Over Time",
            &x_joined,
            "Cores",
            0.0,
            max_cpu.ceil(),
            Some(&cpu_pts),
            Some(&cpu_pts),
        );

        let max_ram = (report.hardware.mem_total_mib as f64 / 1024.0)
            .max(max_f(&ram_pts))
            .max(1.0);
        write_xy_chart(
            out,
            "Memory Used Over Time (GiB)",
            &x_joined,
            "GiB",
            0.0,
            max_ram.ceil(),
            Some(&ram_pts),
            Some(&ram_pts),
        );

        let max_space = max_f(&space_pts);
        if max_space >= 10.0 {
            write_xy_chart(
                out,
                "Workspace Storage Growth Over Time (+Δ MiB)",
                &x_joined,
                "Added MiB",
                0.0,
                ceil_nice(max_space),
                Some(&space_pts),
                Some(&space_pts),
            );
        }

        let max_io = max_f(&disk_io_pts).max(max_f(&net_io_pts));
        if max_io >= 1.0 {
            write_xy_chart(
                out,
                "Disk I/O & Net Throughput (MiB/s)",
                &x_joined,
                "MiB/s",
                0.0,
                ceil_nice(max_io),
                Some(&disk_io_pts),
                Some(&net_io_pts),
            );
            let _ = writeln!(out, "_Bars = Disk R+W · Line = Net RX+TX._\n");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_xy_chart(
    out: &mut String,
    title: &str,
    x_labels: &str,
    y_label: &str,
    y_min: f64,
    y_max: f64,
    bars: Option<&[f64]>,
    line: Option<&[f64]>,
) {
    let safe_max = if y_max <= y_min { y_min + 1.0 } else { y_max };
    let _ = writeln!(out, "```mermaid");
    let _ = writeln!(out, "xychart-beta");
    let _ = writeln!(out, "    title \"{}\"", sanitize_pie_label(title));
    let _ = writeln!(out, "    x-axis [{x_labels}]");
    let _ = writeln!(
        out,
        "    y-axis \"{}\" {y_min:.0} --> {safe_max:.0}",
        sanitize_pie_label(y_label)
    );
    if let Some(vals) = bars {
        let _ = writeln!(out, "    bar [{}]", fmt_series(vals));
    }
    if let Some(vals) = line {
        let _ = writeln!(out, "    line [{}]", fmt_series(vals));
    }
    let _ = writeln!(out, "```\n");
}

fn fmt_series(vals: &[f64]) -> String {
    vals.iter()
        .map(|v| {
            if v.abs() >= 100.0 {
                format!("{v:.0}")
            } else {
                format!("{v:.2}")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn collect_gantt_steps(steps: &[StepSummary]) -> Vec<&StepSummary> {
    let mut s: Vec<&StepSummary> = steps
        .iter()
        .filter(|s| !s.skipped && s.duration_ms >= 1_000)
        .collect();
    if s.len() > 20 {
        s.sort_by_key(|x| std::cmp::Reverse(x.duration_ms));
        s.truncate(20);
        s.sort_by_key(|x| (x.start_ms, x.index));
    }
    s
}

fn gantt_task_tag(s: &StepSummary) -> &'static str {
    if s.conclusion
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("failure"))
    {
        return "crit";
    }
    match s.bottleneck_badge {
        BottleneckBadge::MemoryPsiPressure | BottleneckBadge::DiskIoBound => "crit",
        BottleneckBadge::CpuSaturatedMulti => "active",
        BottleneckBadge::BalancedLight => "done",
        BottleneckBadge::SingleCoreBound
        | BottleneckBadge::NetworkMirrorBound
        | BottleneckBadge::IdleExternalWait => "",
        BottleneckBadge::None => {
            if matches!(
                s.bucket,
                PhaseBucket::CacheRestore
                    | PhaseBucket::CacheSave
                    | PhaseBucket::CacheLifecycle
                    | PhaseBucket::Setup
                    | PhaseBucket::PostCleanup
            ) {
                "done"
            } else {
                ""
            }
        }
    }
}

fn render_stage_table(out: &mut String, report: &XrayReport) {
    let Some(ref amdahl) = report.amdahl else {
        return;
    };
    if amdahl.buckets.is_empty() {
        return;
    }
    let _ = writeln!(out, "### Stage Footprint & Amdahl Breakdown\n");
    let _ = writeln!(
        out,
        "| Stage | Time & Share | 0.0s Ceiling | CPU (Avg · Core-s) | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) |"
    );
    let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |");
    for b in &amdahl.buckets {
        let ceiling = b
            .zero_ceiling_speedup
            .map_or_else(|| "—".to_string(), |x| format!("{x:.2}x"));
        let ceiling_cell = if matches!(
            b.bucket,
            PhaseBucket::CacheRestore | PhaseBucket::CacheSave | PhaseBucket::CacheLifecycle
        ) {
            format!("**`{ceiling}`**")
        } else {
            format!("`{ceiling}`")
        };
        let _ = writeln!(
            out,
            "| {} | `{}` `{:.1}s` (`{:.0}%`) | {ceiling_cell} | `{:.2}` · `{:.1}s` | `{}` (`{}`) | `{}` (`{}` / `{}`) | `{}` / `{}` |",
            escape_table_cell(&b.label),
            render_bar(b.fraction, 8),
            b.duration_ms as f64 / 1000.0,
            b.fraction * 100.0,
            b.avg_active_cores,
            b.cpu_core_seconds,
            fmt_mib(b.peak_mem_used_mib),
            fmt_signed_mib(b.peak_mem_delta_mib),
            fmt_signed_mib(b.disk_space_delta_mib),
            fmt_mib_f(b.disk_read_mib),
            fmt_mib_f(b.disk_write_mib),
            fmt_mib_f(b.net_rx_mib),
            fmt_mib_f(b.net_tx_mib),
        );
    }
    out.push('\n');
}

fn is_trivial_step(s: &StepSummary) -> bool {
    if s.skipped {
        return true;
    }
    let failed = s
        .conclusion
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("failure"));
    !failed
        && !s.is_substage
        && s.duration_ms < 500
        && s.disk_read_mib < 5.0
        && s.disk_write_mib < 5.0
        && s.peak_mem_delta_mib.abs() < 64
}

fn render_steps_table(out: &mut String, steps: &[StepSummary], logical_cpus: u32) {
    let mut meaningful = Vec::with_capacity(steps.len());
    let mut noise_count = 0usize;
    for s in steps {
        if is_trivial_step(s) {
            noise_count += 1;
        } else {
            meaningful.push(s);
        }
    }
    if meaningful.is_empty() {
        meaningful = steps.iter().filter(|s| !s.skipped).collect();
        noise_count = steps.len().saturating_sub(meaningful.len());
    }
    if meaningful.is_empty() {
        return;
    }

    let cpus = f64::from(logical_cpus.max(1));
    let _ = writeln!(out, "### Per-Step Resource X-Ray\n");
    let _ = writeln!(
        out,
        "| # | Step | Stage | Duration | CPU Utilization | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) | Bottleneck |"
    );
    let _ = writeln!(
        out,
        "| ---: | :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |"
    );

    let (display_steps, omitted_count, omitted_ms): (Vec<&StepSummary>, usize, u64) =
        if meaningful.len() > 60 {
            let mut by_dur = meaningful;
            by_dur.sort_by(|a, b| {
                b.duration_ms
                    .cmp(&a.duration_ms)
                    .then_with(|| a.index.cmp(&b.index))
            });
            let top = by_dur[..40].to_vec();
            let tail_ms = by_dur[40..]
                .iter()
                .fold(0u64, |acc, s| acc.saturating_add(s.duration_ms));
            let mut ordered = top;
            ordered.sort_by_key(|s| (s.start_ms, s.index));
            (ordered, by_dur.len() - 40, tail_ms)
        } else {
            (meaningful, 0, 0)
        };

    for s in display_steps {
        let num = s.api_step_number.unwrap_or((s.index + 1) as u32);
        let badge_cell = visual_badge_label(s.bottleneck_badge);
        let _ = writeln!(
            out,
            "| {num} | {} | {} | `{:.1}s` | `{}` `{:.2}` (`{:.1}s`) | `{}` (`{}`) | `{}` (`{}` / `{}`) | `{}` / `{}` | {badge_cell} |",
            escape_table_cell(&s.name),
            bucket_short_label(s.bucket),
            s.duration_ms as f64 / 1000.0,
            render_bar(s.avg_active_cores / cpus, 6),
            s.avg_active_cores,
            s.cpu_core_seconds,
            fmt_mib(s.peak_mem_used_mib),
            fmt_signed_mib(s.peak_mem_delta_mib),
            fmt_signed_mib(s.disk_space_delta_mib),
            fmt_mib_f(s.disk_read_mib),
            fmt_mib_f(s.disk_write_mib),
            fmt_mib_f(s.net_rx_mib),
            fmt_mib_f(s.net_tx_mib),
        );
    }

    if omitted_count > 0 {
        let _ = writeln!(
            out,
            "| — | _({omitted_count} smaller steps aggregated)_ | Other | `{:.1}s` | — | — | — | — | — |",
            omitted_ms as f64 / 1000.0,
        );
    }
    if noise_count > 0 {
        let _ = writeln!(out, "\n_({noise_count} skipped / <0.5s step(s) omitted)_");
    }
    out.push('\n');
}

fn render_ascii_sparklines_details(out: &mut String, report: &XrayReport) {
    if report.samples.is_empty() {
        return;
    }
    let cpu_vals: Vec<f64> = report.samples.iter().map(|s| s.active_cores).collect();
    let ram_vals: Vec<f64> = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib as f64)
        .collect();
    let base_avail = report.samples[0]
        .workspace_avail_mib
        .unwrap_or(report.samples[0].root_avail_mib);
    let space_delta_vals: Vec<f64> = report
        .samples
        .iter()
        .map(|s| {
            let avail = s.workspace_avail_mib.unwrap_or(s.root_avail_mib);
            (base_avail as i64 - avail as i64).max(0) as f64
        })
        .collect();
    let psi_vals: Vec<f64> = report
        .samples
        .iter()
        .map(|s| s.psi_mem_full_pct.unwrap_or(0.0))
        .collect();
    let disk_vals: Vec<f64> = report
        .samples
        .iter()
        .map(|s| (s.disk_read_kib_s.saturating_add(s.disk_write_kib_s)) as f64 / 1024.0)
        .collect();
    let net_vals: Vec<f64> = report
        .samples
        .iter()
        .map(|s| (s.net_rx_kib_s.saturating_add(s.net_tx_kib_s)) as f64 / 1024.0)
        .collect();

    let max_cpu = max_f(&cpu_vals);
    let max_ram = max_f(&ram_vals);
    let max_space = max_f(&space_delta_vals);
    let min_avail_disk = report
        .samples
        .iter()
        .map(|s| s.workspace_avail_mib.unwrap_or(s.root_avail_mib))
        .min()
        .unwrap_or(base_avail);
    let max_psi = max_f(&psi_vals);
    let max_disk = max_f(&disk_vals);
    let max_net = max_f(&net_vals);
    let (ribbon, legend) = build_stage_ribbon(report, SPARK_BINS.min(report.samples.len()));
    let bins_w = ribbon.chars().count();
    let mid_s = fmt_duration_short(report.run_context.job_duration_ms / 2);
    let end_s = fmt_duration_short(report.run_context.job_duration_ms);
    let axis = format_time_axis(bins_w, &mid_s, &end_s);

    let _ = writeln!(out, "<details>");
    let _ = writeln!(
        out,
        "<summary>Compact ASCII Vital Sign Sparklines ({} × 1s)</summary>\n",
        report.samples.len()
    );
    let _ = writeln!(out, "```text");
    if !ribbon.is_empty() {
        let _ = writeln!(out, "STAGE {ribbon}   ({legend})");
        let _ = writeln!(out, "      {axis}");
    }
    let _ = writeln!(
        out,
        "CPU   {}   (max {:.2} / {:.1} cores)",
        sparkline(&cpu_vals, f64::from(report.hardware.logical_cpus.max(1))),
        max_cpu,
        f64::from(report.hardware.logical_cpus),
    );
    let _ = writeln!(
        out,
        "RAM   {}   (peak {} / {})",
        sparkline(&ram_vals, report.hardware.mem_total_mib.max(1) as f64),
        fmt_mib(max_ram as u64),
        fmt_mib(report.hardware.mem_total_mib),
    );
    let _ = writeln!(
        out,
        "SPACE {}   (peak +{} / min {} free)",
        sparkline(&space_delta_vals, max_space.max(64.0)),
        fmt_mib(max_space as u64),
        fmt_mib(min_avail_disk),
    );
    let _ = writeln!(
        out,
        "PSI   {}   (mem full max {:.1}%)",
        sparkline(&psi_vals, max_psi.max(10.0)),
        max_psi,
    );
    let _ = writeln!(
        out,
        "DISK  {}   (peak {:.1} MiB/s)",
        sparkline(&disk_vals, max_disk.max(1.0)),
        max_disk,
    );
    let _ = writeln!(
        out,
        "NET   {}   (peak {:.1} MiB/s)",
        sparkline(&net_vals, max_net.max(1.0)),
        max_net,
    );
    let _ = writeln!(out, "```\n\n</details>\n");
}

fn render_tool_rollups_details(out: &mut String, report: &XrayReport) {
    if report.tool_rollups.is_empty() {
        return;
    }
    let top_cpu = report
        .tool_rollups
        .iter()
        .map(|t| t.total_cpu_ms)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let _ = writeln!(out, "<details>");
    let _ = writeln!(
        out,
        "<summary>Top Tools by Step ({} grouped tool entries)</summary>\n",
        report.tool_rollups.len()
    );
    let _ = writeln!(out, "| Step | Tool | CPU Share | Peak RSS | Disk R / W |");
    let _ = writeln!(out, "| :--- | :--- | :--- | ---: | ---: |");
    for t in report.tool_rollups.iter().take(25) {
        let step_name = t
            .step_index
            .and_then(|idx| report.steps.iter().find(|s| s.index == idx))
            .map_or("—", |s| s.name.as_str());
        let frac = t.total_cpu_ms as f64 / top_cpu;
        let _ = writeln!(
            out,
            "| {} | `{}` (×{}) | `{}` `{:.1}s` | `{}` | `{}` / `{}` |",
            escape_table_cell(step_name),
            escape_code(&t.comm),
            t.invocations,
            render_bar(frac, 6),
            t.total_cpu_ms as f64 / 1000.0,
            fmt_mib(t.peak_rss_mib),
            fmt_mib_f(t.total_read_mib),
            fmt_mib_f(t.total_write_mib),
        );
    }
    let _ = writeln!(out, "\n</details>\n");
}

fn render_process_spans_details(out: &mut String, report: &XrayReport) {
    if report.process_spans.is_empty() {
        return;
    }
    let mut ranked: Vec<_> = report.process_spans.iter().collect();
    ranked.sort_by(|a, b| {
        b.cpu_ms
            .saturating_add(b.duration_ms)
            .cmp(&a.cpu_ms.saturating_add(a.duration_ms))
            .then_with(|| a.start_ms.cmp(&b.start_ms))
    });
    ranked.truncate(25);

    let _ = writeln!(out, "<details>");
    let _ = writeln!(
        out,
        "<summary>Top Child Process Spans (allowlist-redacted, {} total)</summary>\n",
        report.collector_meta.process_spans_total
    );
    let _ = writeln!(
        out,
        "| Step | Command (Redacted) | Duration | CPU Time | Peak RSS | Disk R / W |"
    );
    let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | ---: |");
    for sp in ranked {
        let step_name = sp
            .step_index
            .and_then(|idx| report.steps.iter().find(|s| s.index == idx))
            .map_or("—", |s| s.name.as_str());
        let _ = writeln!(
            out,
            "| {} | `{}` | `{:.1}s` | `{:.1}s` | `{}` | `{}` / `{}` |",
            escape_table_cell(step_name),
            escape_code(&sp.argv_redacted),
            sp.duration_ms as f64 / 1000.0,
            sp.cpu_ms as f64 / 1000.0,
            fmt_mib(sp.peak_rss_mib),
            fmt_mib_f(sp.read_mib),
            fmt_mib_f(sp.write_mib),
        );
    }
    let _ = writeln!(out, "\n</details>\n");
}

fn render_storage_and_forensics_details(out: &mut String, report: &XrayReport) {
    let _ = writeln!(out, "<details>");
    let _ = writeln!(
        out,
        "<summary>Storage Mounts & Network Interfaces</summary>\n"
    );
    for m in &report.storage.mounts {
        let dev = m
            .parent_block_dev
            .as_deref()
            .or(m.device.as_deref())
            .unwrap_or("virtual");
        let fs = m.fs_type.as_deref().unwrap_or("unknown");
        let eph = if m.is_ephemeral { ", ephemeral" } else { "" };
        let rot = match m.rotational {
            Some(false) => ", SSD",
            Some(true) => ", HDD",
            None => "",
        };
        let sched = m
            .scheduler
            .as_deref()
            .map_or_else(String::new, |s| format!(", sched={}", escape_code(s)));
        let _ = writeln!(
            out,
            "- `{}` → `{}` (`{}`, `{}`{eph}{rot}{sched}), `{}` total, `{}` start / `{}` min / `{}` end free",
            escape_code(&m.path),
            escape_code(dev),
            escape_code(fs),
            transport_label(m.transport),
            fmt_mib(m.total_mib),
            fmt_mib(m.start_avail_mib),
            fmt_mib(m.min_avail_mib),
            fmt_mib(m.end_avail_mib),
        );
    }
    if !report.disk_devices.is_empty() {
        let _ = writeln!(out, "\n**Per-Device Disk I/O**\n");
        let _ = writeln!(
            out,
            "| Device | Transport | Read (Ops) | Write (Ops) | Active io_ms |"
        );
        let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: |");
        for d in &report.disk_devices {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` ({}) | `{}` ({}) | `{} ms` |",
                escape_code(&d.device),
                transport_label(d.transport),
                fmt_mib_f(d.read_mib),
                d.read_ops,
                fmt_mib_f(d.write_mib),
                d.write_ops,
                d.io_ms,
            );
        }
        let _ = writeln!(out);
    }
    if !report.net_interfaces.is_empty() {
        let parts: Vec<String> = report
            .net_interfaces
            .iter()
            .map(|n| {
                format!(
                    "`{}` (`{}` RX / `{}` TX)",
                    escape_code(&n.iface),
                    fmt_mib_f(n.rx_mib),
                    fmt_mib_f(n.tx_mib),
                )
            })
            .collect();
        let _ = writeln!(out, "- Per-interface network totals: {}", parts.join(" · "));
    }
    if !report.storage.network_interfaces.is_empty() {
        let ifaces: Vec<String> = report
            .storage
            .network_interfaces
            .iter()
            .map(|i| format!("`{}`", escape_code(i)))
            .collect();
        let _ = writeln!(
            out,
            "- Network interfaces counted: {} (excluded: `lo`, `docker*`, `br-*`, `veth*`)",
            ifaces.join(", ")
        );
    }
    if let Some(ref wf) = report.workspace_forensics {
        if wf.scanned {
            let trunc = if wf.truncated { " (truncated)" } else { "" };
            let _ = writeln!(
                out,
                "- Workspace forensics: scanned in `{} ms`{trunc}; `{}` cache dir(s) observed",
                wf.scan_duration_ms,
                wf.cache_dirs.len()
            );
        }
    }
    let _ = writeln!(out, "\n</details>\n");
}

struct KpiSummary {
    avg_active_cores: f64,
    p95_active_cores: f64,
    core_seconds: f64,
    peak_mem_mib: u64,
    min_mem_avail_mib: u64,
    disk_read_mib: f64,
    disk_write_mib: f64,
    net_rx_mib: f64,
    net_tx_mib: f64,
    min_root_avail_mib: Option<u64>,
}

fn compute_kpi(report: &XrayReport) -> KpiSummary {
    let interval_s = report.collector_meta.sample_interval_ms.max(1) as f64 / 1000.0;
    let mut cpu_vals: Vec<f64> = report.samples.iter().map(|s| s.active_cores).collect();
    let (avg_active_cores, p95_active_cores, core_seconds) = if cpu_vals.is_empty() {
        (0.0, 0.0, 0.0)
    } else {
        let sum = cpu_vals.iter().sum::<f64>();
        let avg = sum / cpu_vals.len() as f64;
        cpu_vals.sort_by(f64::total_cmp);
        let idx = ((cpu_vals.len() * 95).div_ceil(100)).saturating_sub(1);
        (avg, cpu_vals[idx], sum * interval_s)
    };
    let peak_mem_mib = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib)
        .max()
        .unwrap_or(0);
    let min_mem_avail_mib = report
        .samples
        .iter()
        .map(|s| s.mem_avail_mib)
        .min()
        .unwrap_or(0);
    let disk_read_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.disk_read_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let disk_write_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.disk_write_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let net_rx_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.net_rx_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let net_tx_mib: f64 = report
        .samples
        .iter()
        .map(|s| s.net_tx_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let min_root_avail_mib = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/")
        .map(|m| m.min_avail_mib);

    KpiSummary {
        avg_active_cores,
        p95_active_cores,
        core_seconds,
        peak_mem_mib,
        min_mem_avail_mib,
        disk_read_mib,
        disk_write_mib,
        net_rx_mib,
        net_tx_mib,
        min_root_avail_mib,
    }
}

const fn visual_badge_label(b: BottleneckBadge) -> &'static str {
    match b {
        BottleneckBadge::MemoryPsiPressure => "🧠 Memory/PSI",
        BottleneckBadge::DiskIoBound => "💾 Disk I/O",
        BottleneckBadge::CpuSaturatedMulti => "🔥 CPU-Saturated",
        BottleneckBadge::SingleCoreBound => "🐌 Single-Core",
        BottleneckBadge::NetworkMirrorBound => "🌐 Network",
        BottleneckBadge::IdleExternalWait => "⏸️ Idle Wait",
        BottleneckBadge::BalancedLight => "✅ Light",
        BottleneckBadge::None => "—",
    }
}

const fn bucket_compact_label(b: PhaseBucket) -> &'static str {
    match b {
        PhaseBucket::Setup => "Setup",
        PhaseBucket::Checkout => "Checkout",
        PhaseBucket::OsToolchain => "OS/Tools",
        PhaseBucket::CacheRestore => "Cache R",
        PhaseBucket::CacheSave => "Cache S",
        PhaseBucket::CacheLifecycle => "Cache",
        PhaseBucket::Dependencies => "Deps",
        PhaseBucket::Build => "Build",
        PhaseBucket::LintTypecheck => "Lint",
        PhaseBucket::Test => "Test",
        PhaseBucket::PostCleanup => "Cleanup",
        PhaseBucket::Other => "Other",
    }
}

const fn cpu_dot(pct: f64) -> &'static str {
    if pct >= 75.0 {
        "🔥"
    } else if pct >= 40.0 {
        "🟢"
    } else {
        "🟡"
    }
}

const fn headroom_dot(pct: f64) -> &'static str {
    if pct >= 85.0 {
        "🔴"
    } else if pct >= 65.0 {
        "🟡"
    } else {
        "🟢"
    }
}

fn format_storage_identity(report: &XrayReport) -> String {
    let mut parts = Vec::new();
    if let Some(root) = report.storage.mounts.iter().find(|m| m.path == "/") {
        let dev = root.parent_block_dev.as_deref().unwrap_or("virtual");
        parts.push(format!(
            "Workspace `/` on `{}` (`{}`, `{}` total, `{}` min free)",
            escape_code(dev),
            transport_label(root.transport),
            fmt_mib(root.total_mib),
            fmt_mib(root.min_avail_mib),
        ));
    }
    if let Some(mnt) = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/mnt" && m.is_ephemeral)
    {
        let dev = mnt.parent_block_dev.as_deref().unwrap_or("nvme");
        parts.push(format!(
            "Ephemeral `/mnt` on `{}` (`nvme`, `{}`)",
            escape_code(dev),
            fmt_mib(mnt.total_mib),
        ));
    }
    parts.join(" · ")
}

fn fmt_finding_counts(report: &XrayReport) -> String {
    if report.findings.is_empty() {
        return "0".to_string();
    }
    let mut crit = 0u32;
    let mut warn = 0u32;
    let mut tip = 0u32;
    let mut info = 0u32;
    for f in &report.findings {
        match f.severity {
            FindingSeverity::Critical => crit += 1,
            FindingSeverity::Warning => warn += 1,
            FindingSeverity::Tip => tip += 1,
            FindingSeverity::Info => info += 1,
        }
    }
    let mut parts = Vec::new();
    if crit > 0 {
        parts.push(format!("{crit} crit"));
    }
    if warn > 0 {
        parts.push(format!("{warn} warn"));
    }
    if tip > 0 {
        parts.push(format!("{tip} tip"));
    }
    if info > 0 {
        parts.push(format!("{info} info"));
    }
    parts.join(" · ")
}

fn render_bar(fraction: f64, width: usize) -> String {
    let clamped = fraction.clamp(0.0, 1.0);
    let filled = (clamped * width as f64).round() as usize;
    let mut s = String::with_capacity(width * 3);
    for i in 0..width {
        s.push(if i < filled { '█' } else { '░' });
    }
    s
}

fn ceil_nice(val: f64) -> f64 {
    if val <= 5.0 {
        val.ceil().max(1.0)
    } else if val <= 50.0 {
        (val / 5.0).ceil() * 5.0
    } else if val <= 200.0 {
        (val / 25.0).ceil() * 25.0
    } else if val <= 1000.0 {
        (val / 100.0).ceil() * 100.0
    } else {
        (val / 250.0).ceil() * 250.0
    }
}

fn build_stage_ribbon(report: &XrayReport, bins: usize) -> (String, String) {
    if bins == 0 || report.samples.is_empty() {
        return (String::new(), String::new());
    }
    let active_steps: Vec<&StepSummary> = report.steps.iter().filter(|s| !s.skipped).collect();
    let mut ribbon = String::with_capacity(bins);
    let mut seen: Vec<(char, &'static str)> = Vec::new();
    for b in 0..bins {
        let start = b * report.samples.len() / bins;
        let end = ((b + 1) * report.samples.len() / bins)
            .max(start + 1)
            .min(report.samples.len());
        let mid_t = report.samples[start + (end - start) / 2].t_ms;
        let matched = active_steps
            .iter()
            .filter(|s| mid_t >= s.start_ms && mid_t <= s.end_ms)
            .max_by_key(|s| (s.is_substage, s.start_ms));
        let (code, label) = matched.map_or(('.', "Other"), |s| {
            (bucket_stage_code(s.bucket), bucket_short_label(s.bucket))
        });
        ribbon.push(code);
        if !seen.iter().any(|(c, _)| *c == code) {
            seen.push((code, label));
        }
    }
    let legend = seen
        .into_iter()
        .map(|(c, l)| format!("{c}={l}"))
        .collect::<Vec<_>>()
        .join(" ");
    (ribbon, legend)
}

fn format_time_axis(width: usize, mid_label: &str, end_label: &str) -> String {
    let start_label = "0s";
    if width <= start_label.len() + end_label.len() + 2 {
        return start_label.to_string();
    }
    let mut buf = vec![' '; width];
    for (i, ch) in start_label.chars().enumerate() {
        buf[i] = ch;
    }
    let end_pos = width.saturating_sub(end_label.len());
    for (i, ch) in end_label.chars().enumerate() {
        if end_pos + i < width {
            buf[end_pos + i] = ch;
        }
    }
    if width > start_label.len() + mid_label.len() + end_label.len() + 4 {
        let mid_pos = (width.saturating_sub(mid_label.len())) / 2;
        for (i, ch) in mid_label.chars().enumerate() {
            buf[mid_pos + i] = ch;
        }
    }
    buf.into_iter().collect::<String>().trim_end().to_string()
}

fn fmt_signed_mib(mib: i64) -> String {
    let sign = if mib >= 0 { "+" } else { "-" };
    let abs = mib.unsigned_abs();
    if abs >= 1024 {
        format!("{sign}{:.1} GiB", abs as f64 / 1024.0)
    } else {
        format!("{sign}{abs} MiB")
    }
}

fn sanitize_mermaid_label(raw: &str) -> String {
    let cleaned = sanitize_plain(raw).replace(
        [
            ':', ';', ',', '"', '\'', '#', '`', '(', ')', '[', ']', '<', '>',
        ],
        " ",
    );
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let s = if collapsed.is_empty() {
        "step".to_string()
    } else {
        collapsed
    };
    s.chars().take(34).collect()
}

fn sanitize_pie_label(raw: &str) -> String {
    let cleaned = sanitize_plain(raw).replace(['"', '\\', '<', '>', '\n', '\r'], " ");
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "item".to_string()
    } else {
        collapsed.chars().take(60).collect()
    }
}

fn sanitize_axis_label(raw: &str) -> String {
    sanitize_pie_label(raw).chars().take(12).collect()
}

fn sparkline(values: &[f64], scale_max: f64) -> String {
    if values.is_empty() {
        return String::new();
    }
    let denom = scale_max.max(0.001);
    let bins = SPARK_BINS.min(values.len());
    let mut out = String::with_capacity(bins * 3);
    for b in 0..bins {
        let start = b * values.len() / bins;
        let end = ((b + 1) * values.len() / bins)
            .max(start + 1)
            .min(values.len());
        let avg = values[start..end].iter().sum::<f64>() / (end - start) as f64;
        let norm = (avg / denom).clamp(0.0, 1.0);
        let idx =
            ((norm * (SPARK_CHARS.len() - 1) as f64).round() as usize).min(SPARK_CHARS.len() - 1);
        out.push(SPARK_CHARS[idx]);
    }
    out
}

fn max_f(vals: &[f64]) -> f64 {
    vals.iter().copied().reduce(f64::max).unwrap_or(0.0)
}

fn fmt_duration_short(ms: u64) -> String {
    let total_s = ms / 1000;
    let mins = total_s / 60;
    let secs = total_s % 60;
    if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

fn fmt_mib(mib: u64) -> String {
    if mib >= 1024 {
        format!("{:.1} GiB", mib as f64 / 1024.0)
    } else {
        format!("{mib} MiB")
    }
}

fn fmt_mib_f(mib: f64) -> String {
    if mib >= 1024.0 {
        format!("{:.1} GiB", mib / 1024.0)
    } else {
        format!("{mib:.0} MiB")
    }
}

const fn yes_no_on_off<'a>(flag: bool, yes: &'a str, no: &'a str) -> &'a str {
    if flag {
        yes
    } else {
        no
    }
}

const fn transport_label(t: DiskTransport) -> &'static str {
    match t {
        DiskTransport::Nvme => "nvme",
        DiskTransport::Virtio => "virtio",
        DiskTransport::ScsiOrVirtual => "scsi_or_virtual",
        DiskTransport::Ublk => "ublk",
        DiskTransport::Tmpfs => "tmpfs",
        DiskTransport::Unknown => "unknown",
    }
}

const fn step_source_label(s: StepNameSource) -> &'static str {
    match s {
        StepNameSource::GithubApi => "github_api",
        StepNameSource::RunnerWorker => "runner_worker",
        StepNameSource::Fallback => "fallback",
    }
}

const fn telemetry_level_label(t: TelemetryLevel) -> &'static str {
    match t {
        TelemetryLevel::Minimal => "minimal",
        TelemetryLevel::Lite => "lite",
        TelemetryLevel::Standard => "standard",
        TelemetryLevel::Deep => "deep",
    }
}

/// Strips ANSI escape sequences and ASCII control characters (replacing newlines with spaces).
fn sanitize_plain(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc in chars.by_ref() {
                    if esc.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else if chars.peek() == Some(&']') {
                // OSC escape sequence terminated by BEL (\x07) or ST (\x1b\\).
                let _ = chars.next();
                while let Some(esc) = chars.next() {
                    if esc == '\x07' {
                        break;
                    }
                    if esc == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' || c == '\n' || c == '\t' {
            out.push(' ');
            continue;
        }
        if (c as u32) < 0x20 || c == '\x7f' {
            continue;
        }
        out.push(c);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn escape_prose(raw: &str) -> String {
    sanitize_plain(raw)
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_code(raw: &str) -> String {
    sanitize_plain(raw)
        .replace('`', "'")
        .replace('|', "\\|")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn escape_table_cell(raw: &str) -> String {
    sanitize_plain(raw)
        .replace('|', "\\|")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

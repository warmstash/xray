//! Deterministic `$GITHUB_STEP_SUMMARY` Markdown renderer (`docs/specs/xray-v1.md` section 6).

use std::fmt::Write;

use xray_protocol::{
    DiskTransport, FindingSeverity, PhaseBucket, StepNameSource, StepSummary, TelemetryLevel,
    XrayReport,
};

use crate::badges::badge_display_label;
use crate::buckets::bucket_short_label;
use crate::skus::lookup_sku_info;

const MAX_SUMMARY_BYTES: usize = 256 * 1024;
const SPARK_BINS: usize = 48;
const SPARK_CHARS: &[char] = &['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Renders a deterministic, dark/light-mode-safe Markdown summary for `$GITHUB_STEP_SUMMARY`.
///
/// Strips ANSI escape sequences and control characters, escapes Markdown table delimiters,
/// never embeds external images or HTML `<style>` tags, and enforces the `256 KiB` hard cap.
#[must_use]
pub fn render_markdown_summary(report: &XrayReport, title: Option<&str>) -> String {
    let mut out = String::with_capacity(4096);
    let heading = title
        .map(sanitize_plain)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "warmstash/xray · Job Flight Recorder".to_string());

    let _ = writeln!(out, "## {heading}\n");

    let kpi = compute_kpi(report);
    let _ = writeln!(
        out,
        "| Wall-Clock | Active Cores (Avg / p95) | Peak RAM / Min Avail | Disk R / W | Net RX / TX | Min `/` Free | Findings |"
    );
    let _ = writeln!(out, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| **{}** (`{:.1}s`) | **{:.2} / {:.2}** of `{}` | **{}** / `{}` | `{}` / `{}` | `{}` / `{}` | `{}` | `{}` |",
        fmt_duration_short(report.run_context.job_duration_ms),
        report.run_context.job_duration_ms as f64 / 1000.0,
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

    // Hardware & Storage Identity
    let _ = writeln!(out, "\n### Runner Hardware & Storage Identity");
    let sku_desc = if let Some(ref sku_key) = report.hardware.cpu_sku_key {
        let info = lookup_sku_info(Some(sku_key.as_str()));
        let tier = info
            .map(|s| s.class_label)
            .or(report.hardware.cpu_sku_tier.as_deref())
            .unwrap_or("unknown");
        format!(" (`{sku_key}`, **{tier}**)")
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
    let _ = writeln!(
        out,
        "- **Step Timing Source:** `{}` · **Telemetry:** `{}`",
        step_source_label(report.run_context.step_name_source),
        telemetry_level_label(report.telemetry_level),
    );

    // Findings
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
                sanitize_plain(&f.summary),
                sanitize_plain(&f.recommendation),
            );
        }
    }

    // Amdahl Phase Breakdown
    if let Some(ref amdahl) = report.amdahl {
        if !amdahl.buckets.is_empty() {
            let _ = writeln!(out, "### Amdahl Phase Breakdown (\"0.0s Ceiling\")\n");
            let _ = writeln!(
                out,
                "| Phase Bucket | Duration | Share | Bar | 0.0s Ceiling |"
            );
            let _ = writeln!(out, "| :--- | ---: | ---: | :--- | ---: |");
            for b in &amdahl.buckets {
                let ceiling = b
                    .zero_ceiling_speedup
                    .map_or_else(|| "—".to_string(), |x| format!("{x:.2}x"));
                let ceiling_cell = if b.bucket == PhaseBucket::CacheLifecycle {
                    format!("**`{ceiling}`**")
                } else {
                    format!("`{ceiling}`")
                };
                let _ = writeln!(
                    out,
                    "| {} | `{:.1}s` | `{:.1}%` | `{}` | {ceiling_cell} |",
                    escape_table_cell(&b.label),
                    b.duration_ms as f64 / 1000.0,
                    b.fraction * 100.0,
                    render_bar(b.fraction, 16),
                );
            }
            out.push('\n');
        }
    }

    // Vital Sign Timeline
    let _ = writeln!(
        out,
        "### Job-Wide Vital Sign Timeline (`1s` buckets downsampled to `{SPARK_BINS}` bins)\n"
    );
    if report.samples.is_empty() {
        let _ = writeln!(out, "_No 1 Hz samples captured._\n");
    } else {
        let cpu_vals: Vec<f64> = report.samples.iter().map(|s| s.active_cores).collect();
        let ram_vals: Vec<f64> = report
            .samples
            .iter()
            .map(|s| s.mem_used_mib as f64)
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
        let max_psi = max_f(&psi_vals);
        let max_disk = max_f(&disk_vals);
        let max_net = max_f(&net_vals);

        let _ = writeln!(out, "```text");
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
        let _ = writeln!(out, "```\n");
    }

    // Per-Step Resource X-Ray Table
    if !report.steps.is_empty() {
        render_steps_table(&mut out, &report.steps, report.hardware.logical_cpus);
    }

    // Collapsible details sections (bounded by hard size cap).
    let mut details = String::new();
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
        "- Single-job local report only; live cross-org fleet landing shares and SKU-normalized trends require the deferred cloud tier."
    );
    let _ = writeln!(out, "\n</details>");

    if out.len() > MAX_SUMMARY_BYTES {
        out.truncate(MAX_SUMMARY_BYTES.saturating_sub(64));
        let _ = writeln!(out, "\n\n_(Report truncated to fit 256 KiB summary cap.)_");
    }

    out
}

fn render_steps_table(out: &mut String, steps: &[StepSummary], logical_cpus: u32) {
    let _ = writeln!(out, "### Per-Step Resource X-Ray\n");
    let _ = writeln!(
        out,
        "| # | Step | Bucket | Duration | Core Utilization | Peak RAM | PSI (mem/io) | Disk R/W | Net RX/TX | Bottleneck |"
    );
    let _ = writeln!(
        out,
        "| ---: | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | :--- |"
    );

    let cpus = f64::from(logical_cpus.max(1));
    let (display_steps, omitted_count, omitted_ms): (Vec<&StepSummary>, usize, u64) =
        if steps.len() > 60 {
            let mut by_dur: Vec<&StepSummary> = steps.iter().collect();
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
            (ordered, steps.len() - 40, tail_ms)
        } else {
            (steps.iter().collect(), 0, 0)
        };

    for s in display_steps {
        let num = s.api_step_number.unwrap_or((s.index + 1) as u32);
        let psi_mem = s
            .psi_mem_full_max_pct
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.1}%"));
        let psi_io = s
            .psi_io_some_avg_pct
            .map_or_else(|| "n/a".to_string(), |v| format!("{v:.1}%"));
        let badge = badge_display_label(s.bottleneck_badge);
        let badge_cell = if badge == "—" {
            "—".to_string()
        } else {
            format!("`{badge}`")
        };
        let _ = writeln!(
            out,
            "| {num} | {} | {} | `{:.1}s` | `{:.2}` `{}` | `{}` | `{psi_mem} / {psi_io}` | `{}` / `{}` | `{}` / `{}` | {badge_cell} |",
            escape_table_cell(&s.name),
            bucket_short_label(s.bucket),
            s.duration_ms as f64 / 1000.0,
            s.avg_active_cores,
            render_bar(s.avg_active_cores / cpus, 8),
            fmt_mib(s.peak_mem_used_mib),
            fmt_mib_f(s.disk_read_mib),
            fmt_mib_f(s.disk_write_mib),
            fmt_mib_f(s.net_rx_mib),
            fmt_mib_f(s.net_tx_mib),
        );
    }

    if omitted_count > 0 {
        let _ = writeln!(
            out,
            "| — | _({omitted_count} smaller steps aggregated)_ | Other | `{:.1}s` | — | — | — | — | — | — |",
            omitted_ms as f64 / 1000.0,
        );
    }
    out.push('\n');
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
        "| Step | Command (Redacted) | Duration | CPU Time | Peak RSS |"
    );
    let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: |");
    for sp in ranked {
        let step_name = sp
            .step_index
            .and_then(|idx| report.steps.iter().find(|s| s.index == idx))
            .map_or("—", |s| s.name.as_str());
        let _ = writeln!(
            out,
            "| {} | `{}` | `{:.1}s` | `{:.1}s` | `{}` |",
            escape_table_cell(step_name),
            escape_code(&sp.argv_redacted),
            sp.duration_ms as f64 / 1000.0,
            sp.cpu_ms as f64 / 1000.0,
            fmt_mib(sp.peak_rss_mib),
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
        let _ = writeln!(
            out,
            "- `{}` → `{}` (`{}`, `{}`{eph}), `{}` total, `{}` start / `{}` min / `{}` end free",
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
    let (avg_active_cores, p95_active_cores) = if cpu_vals.is_empty() {
        (0.0, 0.0)
    } else {
        let avg = cpu_vals.iter().sum::<f64>() / cpu_vals.len() as f64;
        cpu_vals.sort_by(f64::total_cmp);
        let idx = ((cpu_vals.len() * 95).div_ceil(100)).saturating_sub(1);
        (avg, cpu_vals[idx])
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
        peak_mem_mib,
        min_mem_avail_mib,
        disk_read_mib,
        disk_write_mib,
        net_rx_mib,
        net_tx_mib,
        min_root_avail_mib,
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
        TelemetryLevel::Standard => "standard",
        TelemetryLevel::Minimal => "minimal",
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

fn escape_code(raw: &str) -> String {
    sanitize_plain(raw).replace('`', "'").replace('|', "\\|")
}

fn escape_table_cell(raw: &str) -> String {
    sanitize_plain(raw)
        .replace('|', "\\|")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

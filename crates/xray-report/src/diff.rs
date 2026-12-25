//! SKU-aware comparison (`xray diff`) between two canonical `xray-report.json` payloads.

use std::collections::HashMap;
use std::fmt::Write;

use serde::{Deserialize, Serialize};
use xray_protocol::XrayReport;

/// High-level and per-step diff between a `base` and `head` `XrayReport`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReportDiff {
    pub base_cpu_model: String,
    pub head_cpu_model: String,
    pub base_sku_key: Option<String>,
    pub head_sku_key: Option<String>,
    pub sku_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_runner_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_runner_provider: Option<String>,
    #[serde(default)]
    pub provider_mismatch: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_cloud_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_cloud_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_region: Option<String>,
    #[serde(default)]
    pub region_mismatch: bool,
    pub normalization_ratio: Option<f64>,
    pub base_wall_ms: u64,
    pub head_wall_ms: u64,
    pub wall_delta_ms: i64,
    pub wall_delta_pct: Option<f64>,
    pub normalized_head_wall_ms: Option<u64>,
    pub normalized_wall_delta_ms: Option<i64>,
    pub base_core_seconds: f64,
    pub head_core_seconds: f64,
    pub core_seconds_delta: f64,
    pub base_peak_mem_mib: u64,
    pub head_peak_mem_mib: u64,
    pub peak_mem_delta_mib: i64,
    pub base_disk_write_mib: f64,
    pub head_disk_write_mib: f64,
    pub disk_write_delta_mib: f64,
    pub base_min_root_avail_mib: Option<u64>,
    pub head_min_root_avail_mib: Option<u64>,
    pub base_net_rx_mib: f64,
    pub head_net_rx_mib: f64,
    pub base_net_tx_mib: f64,
    pub head_net_tx_mib: f64,
    pub step_diffs: Vec<StepDiff>,
    pub added_findings: Vec<String>,
    pub resolved_findings: Vec<String>,
}

/// Comparison row for a matched, added, or removed step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepDiff {
    pub name: String,
    pub status: String,
    pub base_duration_ms: Option<u64>,
    pub head_duration_ms: Option<u64>,
    pub duration_delta_ms: i64,
    pub base_core_seconds: Option<f64>,
    pub head_core_seconds: Option<f64>,
    pub base_peak_mem_mib: Option<u64>,
    pub head_peak_mem_mib: Option<u64>,
    pub peak_mem_delta_mib: i64,
    pub base_disk_space_delta_mib: Option<i64>,
    pub head_disk_space_delta_mib: Option<i64>,
}

/// Computes a structured, SKU-aware diff comparing `head` against `base`.
#[must_use]
pub fn diff_reports(base: &XrayReport, head: &XrayReport) -> ReportDiff {
    let base_wall = base.run_context.job_duration_ms;
    let head_wall = head.run_context.job_duration_ms;
    let wall_delta_ms = head_wall as i64 - base_wall as i64;
    let wall_delta_pct =
        (base_wall > 0).then(|| round2(wall_delta_ms as f64 / base_wall as f64 * 100.0));

    let sku_mismatch = match (
        base.hardware.cpu_sku_key.as_deref(),
        head.hardware.cpu_sku_key.as_deref(),
    ) {
        (Some(b), Some(h)) => b != h,
        _ => base.hardware.cpu_model != head.hardware.cpu_model,
    };

    let base_runner_provider = base.run_context.runner_provider.clone();
    let head_runner_provider = head.run_context.runner_provider.clone();
    let provider_mismatch = match (
        base_runner_provider.as_deref(),
        head_runner_provider.as_deref(),
    ) {
        (Some(b), Some(h)) => b != h,
        _ => false,
    };
    let base_cloud_provider = base
        .placement
        .as_ref()
        .and_then(|p| p.cloud_provider.clone());
    let head_cloud_provider = head
        .placement
        .as_ref()
        .and_then(|p| p.cloud_provider.clone());
    let base_region = base
        .placement
        .as_ref()
        .and_then(|p| p.region.clone())
        .or_else(|| base.hardware.region_hint.clone());
    let head_region = head
        .placement
        .as_ref()
        .and_then(|p| p.region.clone())
        .or_else(|| head.hardware.region_hint.clone());
    let region_mismatch = match (base_region.as_deref(), head_region.as_deref()) {
        (Some(b), Some(h)) => !b.eq_ignore_ascii_case(h),
        _ => false,
    };

    let normalization_ratio = match (
        base.hardware.cpu_reference_index,
        head.hardware.cpu_reference_index,
    ) {
        (Some(b_idx), Some(h_idx)) if b_idx > 0.0 && h_idx > 0.0 => Some(round3(h_idx / b_idx)),
        _ => None,
    };
    let normalized_head_wall_ms =
        normalization_ratio.map(|r| (head_wall as f64 * r).round() as u64);
    let normalized_wall_delta_ms = normalized_head_wall_ms.map(|nh| nh as i64 - base_wall as i64);

    let (base_cs, base_mem, base_dw, base_rx, base_tx, base_min_root) = aggregate_job_totals(base);
    let (head_cs, head_mem, head_dw, head_rx, head_tx, head_min_root) = aggregate_job_totals(head);

    let step_diffs = build_step_diffs(base, head);

    let base_fids: Vec<String> = base
        .findings
        .iter()
        .map(|f| format!("{}: {}", f.id, f.title))
        .collect();
    let head_fids: Vec<String> = head
        .findings
        .iter()
        .map(|f| format!("{}: {}", f.id, f.title))
        .collect();
    let added_findings: Vec<String> = head_fids
        .iter()
        .filter(|id| !base_fids.contains(id))
        .cloned()
        .collect();
    let resolved_findings: Vec<String> = base_fids
        .iter()
        .filter(|id| !head_fids.contains(id))
        .cloned()
        .collect();

    ReportDiff {
        base_cpu_model: base.hardware.cpu_model.clone(),
        head_cpu_model: head.hardware.cpu_model.clone(),
        base_sku_key: base.hardware.cpu_sku_key.clone(),
        head_sku_key: head.hardware.cpu_sku_key.clone(),
        sku_mismatch,
        base_runner_provider,
        head_runner_provider,
        provider_mismatch,
        base_cloud_provider,
        head_cloud_provider,
        base_region,
        head_region,
        region_mismatch,
        normalization_ratio,
        base_wall_ms: base_wall,
        head_wall_ms: head_wall,
        wall_delta_ms,
        wall_delta_pct,
        normalized_head_wall_ms,
        normalized_wall_delta_ms,
        base_core_seconds: round2(base_cs),
        head_core_seconds: round2(head_cs),
        core_seconds_delta: round2(head_cs - base_cs),
        base_peak_mem_mib: base_mem,
        head_peak_mem_mib: head_mem,
        peak_mem_delta_mib: head_mem as i64 - base_mem as i64,
        base_disk_write_mib: round2(base_dw),
        head_disk_write_mib: round2(head_dw),
        disk_write_delta_mib: round2(head_dw - base_dw),
        base_min_root_avail_mib: base_min_root,
        head_min_root_avail_mib: head_min_root,
        base_net_rx_mib: round2(base_rx),
        head_net_rx_mib: round2(head_rx),
        base_net_tx_mib: round2(base_tx),
        head_net_tx_mib: round2(head_tx),
        step_diffs,
        added_findings,
        resolved_findings,
    }
}

/// Renders a `ReportDiff` as clean GitHub-flavored Markdown.
#[must_use]
fn sanitize_md_plain(raw: &str) -> String {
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
    out.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('|', "\\|")
        .replace('`', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render_diff_markdown(diff: &ReportDiff) -> String {
    let mut out = String::with_capacity(2048);
    let _ = writeln!(out, "## warmstash/xray · Run Comparison\n");

    if diff.provider_mismatch {
        let bp = sanitize_md_plain(diff.base_runner_provider.as_deref().unwrap_or("unknown"));
        let hp = sanitize_md_plain(diff.head_runner_provider.as_deref().unwrap_or("unknown"));
        let _ = writeln!(
            out,
            "> [!WARNING]\n> **Runner provider mismatch** — base ran on `{bp}`, head ran on `{hp}`.\n"
        );
    }

    if diff.region_mismatch {
        let br = sanitize_md_plain(diff.base_region.as_deref().unwrap_or("unknown"));
        let hr = sanitize_md_plain(diff.head_region.as_deref().unwrap_or("unknown"));
        let _ = writeln!(
            out,
            "> [!WARNING]\n> **Runner region mismatch** — base ran in `{br}`, head ran in `{hr}`.\n"
        );
    }

    if diff.sku_mismatch {
        let b_label =
            sanitize_md_plain(diff.base_sku_key.as_deref().unwrap_or(&diff.base_cpu_model));
        let h_label =
            sanitize_md_plain(diff.head_sku_key.as_deref().unwrap_or(&diff.head_cpu_model));
        let norm_note = match (diff.normalization_ratio, diff.normalized_wall_delta_ms) {
            (Some(r), Some(nd)) => format!(
                " Reference index ratio `{r:.3}x`; SKU-normalized wall delta: **{}**.",
                fmt_signed_ms(nd)
            ),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "> [!WARNING]\n> **CPU SKU mismatch** — base ran on `{b_label}`, head ran on `{h_label}`.{norm_note}\n"
        );
    }

    let pct = diff
        .wall_delta_pct
        .map_or_else(String::new, |p| format!(" ({p:+.1}%)"));
    let _ = writeln!(out, "| Metric | Base | Head | Delta |");
    let _ = writeln!(out, "| :--- | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| Wall-Clock | `{:.1}s` | `{:.1}s` | **{}**{pct} |",
        diff.base_wall_ms as f64 / 1000.0,
        diff.head_wall_ms as f64 / 1000.0,
        fmt_signed_ms(diff.wall_delta_ms),
    );
    if let (Some(nw), Some(nd)) = (diff.normalized_head_wall_ms, diff.normalized_wall_delta_ms) {
        if diff.sku_mismatch {
            let _ = writeln!(
                out,
                "| SKU-Normalized Wall-Clock | `{:.1}s` | `{:.1}s` | `{}` |",
                diff.base_wall_ms as f64 / 1000.0,
                nw as f64 / 1000.0,
                fmt_signed_ms(nd),
            );
        }
    }
    let _ = writeln!(
        out,
        "| Compute (Core-s) | `{:.1}` | `{:.1}` | `{:+.1}` |",
        diff.base_core_seconds, diff.head_core_seconds, diff.core_seconds_delta,
    );
    let _ = writeln!(
        out,
        "| Peak RAM | `{} MiB` | `{} MiB` | `{:+} MiB` |",
        diff.base_peak_mem_mib, diff.head_peak_mem_mib, diff.peak_mem_delta_mib,
    );
    let _ = writeln!(
        out,
        "| Disk Writes | `{:.1} MiB` | `{:.1} MiB` | `{:+.1} MiB` |",
        diff.base_disk_write_mib, diff.head_disk_write_mib, diff.disk_write_delta_mib,
    );
    let _ = writeln!(
        out,
        "| Net RX / TX | `{:.1} / {:.1} MiB` | `{:.1} / {:.1} MiB` | `{:+.1} / {:+.1} MiB` |",
        diff.base_net_rx_mib,
        diff.base_net_tx_mib,
        diff.head_net_rx_mib,
        diff.head_net_tx_mib,
        diff.head_net_rx_mib - diff.base_net_rx_mib,
        diff.head_net_tx_mib - diff.base_net_tx_mib,
    );

    if !diff.step_diffs.is_empty() {
        let _ = writeln!(out, "\n### Per-Step Deltas (sorted by |Δ duration|)\n");
        let _ = writeln!(
            out,
            "| Step | Status | Base | Head | Δ Duration | Δ Peak RAM | Disk Δ (B → H) |"
        );
        let _ = writeln!(out, "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |");
        for s in diff.step_diffs.iter().take(30) {
            let b_dur = s.base_duration_ms.map_or_else(
                || "—".to_string(),
                |v| format!("`{:.1}s`", v as f64 / 1000.0),
            );
            let h_dur = s.head_duration_ms.map_or_else(
                || "—".to_string(),
                |v| format!("`{:.1}s`", v as f64 / 1000.0),
            );
            let b_ds = s
                .base_disk_space_delta_mib
                .map_or_else(|| "—".to_string(), |v| format!("{v:+} MiB"));
            let h_ds = s
                .head_disk_space_delta_mib
                .map_or_else(|| "—".to_string(), |v| format!("{v:+} MiB"));
            let safe_name = sanitize_md_plain(&s.name);
            let _ = writeln!(
                out,
                "| {safe_name} | `{}` | {b_dur} | {h_dur} | `{}` | `{:+} MiB` | `{b_ds} → {h_ds}` |",
                s.status,
                fmt_signed_ms(s.duration_delta_ms),
                s.peak_mem_delta_mib,
            );
        }
    }

    if !diff.added_findings.is_empty() || !diff.resolved_findings.is_empty() {
        let _ = writeln!(out, "\n### Finding Changes\n");
        for f in &diff.added_findings {
            let _ = writeln!(out, "- **Added:** {}", sanitize_md_plain(f));
        }
        for f in &diff.resolved_findings {
            let _ = writeln!(out, "- **Resolved:** {}", sanitize_md_plain(f));
        }
    }

    out
}

fn aggregate_job_totals(report: &XrayReport) -> (f64, u64, f64, f64, f64, Option<u64>) {
    let interval_s = report.collector_meta.sample_interval_ms.max(1) as f64 / 1000.0;
    let core_s: f64 = report
        .samples
        .iter()
        .map(|s| s.active_cores * interval_s)
        .sum();
    let peak_mem = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib)
        .max()
        .unwrap_or(0);
    let disk_w: f64 = report
        .samples
        .iter()
        .map(|s| s.disk_write_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let net_rx: f64 = report
        .samples
        .iter()
        .map(|s| s.net_rx_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let net_tx: f64 = report
        .samples
        .iter()
        .map(|s| s.net_tx_kib_s as f64 * interval_s / 1024.0)
        .sum();
    let min_root = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/")
        .map(|m| m.min_avail_mib);
    (core_s, peak_mem, disk_w, net_rx, net_tx, min_root)
}

fn build_step_diffs(base: &XrayReport, head: &XrayReport) -> Vec<StepDiff> {
    let mut base_map: HashMap<&str, &xray_protocol::StepSummary> = HashMap::new();
    for s in base.steps.iter().filter(|s| !s.skipped) {
        base_map.entry(s.name.as_str()).or_insert(s);
    }
    let mut head_map: HashMap<&str, &xray_protocol::StepSummary> = HashMap::new();
    for s in head.steps.iter().filter(|s| !s.skipped) {
        head_map.entry(s.name.as_str()).or_insert(s);
    }

    let mut diffs = Vec::new();
    for (name, bs) in &base_map {
        if let Some(hs) = head_map.remove(name) {
            diffs.push(StepDiff {
                name: (*name).to_string(),
                status: "changed".to_string(),
                base_duration_ms: Some(bs.duration_ms),
                head_duration_ms: Some(hs.duration_ms),
                duration_delta_ms: hs.duration_ms as i64 - bs.duration_ms as i64,
                base_core_seconds: Some(bs.cpu_core_seconds),
                head_core_seconds: Some(hs.cpu_core_seconds),
                base_peak_mem_mib: Some(bs.peak_mem_used_mib),
                head_peak_mem_mib: Some(hs.peak_mem_used_mib),
                peak_mem_delta_mib: hs.peak_mem_used_mib as i64 - bs.peak_mem_used_mib as i64,
                base_disk_space_delta_mib: Some(bs.disk_space_delta_mib),
                head_disk_space_delta_mib: Some(hs.disk_space_delta_mib),
            });
        } else {
            diffs.push(StepDiff {
                name: (*name).to_string(),
                status: "removed".to_string(),
                base_duration_ms: Some(bs.duration_ms),
                head_duration_ms: None,
                duration_delta_ms: -(bs.duration_ms as i64),
                base_core_seconds: Some(bs.cpu_core_seconds),
                head_core_seconds: None,
                base_peak_mem_mib: Some(bs.peak_mem_used_mib),
                head_peak_mem_mib: None,
                peak_mem_delta_mib: -(bs.peak_mem_used_mib as i64),
                base_disk_space_delta_mib: Some(bs.disk_space_delta_mib),
                head_disk_space_delta_mib: None,
            });
        }
    }
    for (name, hs) in head_map {
        diffs.push(StepDiff {
            name: name.to_string(),
            status: "added".to_string(),
            base_duration_ms: None,
            head_duration_ms: Some(hs.duration_ms),
            duration_delta_ms: hs.duration_ms as i64,
            base_core_seconds: None,
            head_core_seconds: Some(hs.cpu_core_seconds),
            base_peak_mem_mib: None,
            head_peak_mem_mib: Some(hs.peak_mem_used_mib),
            peak_mem_delta_mib: hs.peak_mem_used_mib as i64,
            base_disk_space_delta_mib: None,
            head_disk_space_delta_mib: Some(hs.disk_space_delta_mib),
        });
    }

    diffs.sort_by(|a, b| {
        b.duration_delta_ms
            .unsigned_abs()
            .cmp(&a.duration_delta_ms.unsigned_abs())
            .then_with(|| a.name.cmp(&b.name))
    });
    diffs
}

fn fmt_signed_ms(delta_ms: i64) -> String {
    let sign = if delta_ms >= 0 { "+" } else { "-" };
    let secs = delta_ms.unsigned_abs() as f64 / 1000.0;
    format!("{sign}{secs:.1}s")
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

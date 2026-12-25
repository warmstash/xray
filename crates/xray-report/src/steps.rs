//! Step boundary alignment (GitHub Jobs API onto `Runner.Worker` windows), sub-stage splitting,
//! sample rollups, grouped tool attribution, and failure autopsy.

use std::collections::{BTreeMap, HashMap};

use xray_protocol::{
    ActionRefInfo, ApiStepRecord, ApiStepsInput, BottleneckBadge, CgroupLimits, DiskDevSummary,
    DiskTransport, FailureAutopsy, LinkerSummary, MountInfo, NetIfaceSummary, PhaseBucket,
    ProcessSpan, Sample1Hz, StageMarker, StepNameSource, StepSummary, StepWindow, ToolRollup,
};

use crate::badges::classify_bottleneck_badge;
use crate::buckets::classify_step_bucket;

const ALIGN_TOLERANCE_MS: i64 = 2_500;
const MAX_TOOL_ROLLUPS: usize = 40;

/// Inputs for `align_and_rollup_steps`.
#[derive(Debug)]
pub struct AlignStepsInput<'a> {
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub sample_interval_ms: u64,
    pub logical_cpus: u32,
    pub step_windows: &'a [StepWindow],
    pub api_steps: Option<&'a ApiStepsInput>,
    pub markers: &'a [StageMarker],
    pub samples: &'a [Sample1Hz],
    pub mounts: &'a [MountInfo],
}

#[derive(Debug, Clone)]
struct AlignedStep {
    api_step_number: Option<u32>,
    name: String,
    name_source: StepNameSource,
    action_slug: Option<String>,
    conclusion: Option<String>,
    start_ms: u64,
    end_ms: u64,
    observed_commands: Vec<String>,
    is_substage: bool,
    bucket_override: Option<PhaseBucket>,
}

/// Aligns optional API step metadata onto `Runner.Worker` windows, applies optional `xray mark`
/// sub-stage markers, and rolls up 1 Hz samples into per-step resource footprints.
#[must_use]
pub fn align_and_rollup_steps(input: &AlignStepsInput<'_>) -> (StepNameSource, Vec<StepSummary>) {
    let job_dur_ms = input.ended_at_ms.saturating_sub(input.started_at_ms);

    let (source, mut aligned) = if let Some(api) = input.api_steps.filter(|a| !a.steps.is_empty()) {
        (
            StepNameSource::GithubApi,
            align_api_with_windows(
                input.started_at_ms,
                input.ended_at_ms,
                api,
                input.step_windows,
            ),
        )
    } else if !input.step_windows.is_empty() {
        (
            StepNameSource::RunnerWorker,
            windows_only(input.step_windows, job_dur_ms),
        )
    } else if job_dur_ms > 0 || !input.samples.is_empty() {
        let end_ms = input
            .samples
            .last()
            .map_or(job_dur_ms, |s| s.t_ms.max(job_dur_ms));
        (
            StepNameSource::Fallback,
            vec![AlignedStep {
                api_step_number: None,
                name: "Job execution".to_string(),
                name_source: StepNameSource::Fallback,
                action_slug: None,
                conclusion: None,
                start_ms: 0,
                end_ms,
                observed_commands: Vec::new(),
                is_substage: false,
                bucket_override: None,
            }],
        )
    } else {
        (StepNameSource::Fallback, Vec::new())
    };

    if !input.markers.is_empty() {
        aligned = apply_stage_markers(aligned, input.markers, input.started_at_ms);
    }

    let summaries = aligned
        .into_iter()
        .enumerate()
        .map(|(index, st)| {
            rollup_step(
                index,
                st,
                input.samples,
                input.sample_interval_ms,
                input.logical_cpus,
                input.mounts,
            )
        })
        .collect();

    (source, summaries)
}

fn is_xray_window(win: &StepWindow) -> bool {
    win.action_slug
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("warmstash/xray"))
        || is_xray_step_name(&win.label)
}

fn align_api_with_windows(
    started_at_ms: u64,
    ended_at_ms: u64,
    api: &ApiStepsInput,
    windows: &[StepWindow],
) -> Vec<AlignedStep> {
    let job_dur_ms = ended_at_ms.saturating_sub(started_at_ms);
    let mut api_sorted: Vec<&ApiStepRecord> = api.steps.iter().collect();
    api_sorted.sort_by_key(|s| s.number);
    let filtered_windows: Vec<&StepWindow> =
        windows.iter().filter(|w| !is_xray_window(w)).collect();

    // Separate synthetic wrapper rows (`Set up job` / `Complete job`) and exclude `warmstash/xray`.
    let mut matchable_api: Vec<(&ApiStepRecord, Option<(u64, u64)>)> = Vec::new();
    let mut synthetic_rows: Vec<AlignedStep> = Vec::new();

    for rec in &api_sorted {
        if is_xray_step_name(&rec.name) {
            continue;
        }
        let rel_bounds = resolve_api_rel_bounds(rec, started_at_ms, job_dur_ms);
        if is_synthetic_gha_step(&rec.name) {
            let (s_ms, e_ms) = rel_bounds.unwrap_or((0, 0));
            synthetic_rows.push(AlignedStep {
                api_step_number: Some(rec.number),
                name: crate::redact_embedded_secrets(&rec.name),
                name_source: StepNameSource::GithubApi,
                action_slug: None,
                conclusion: rec.conclusion.clone(),
                start_ms: s_ms,
                end_ms: e_ms.max(s_ms),
                observed_commands: Vec::new(),
                is_substage: false,
                bucket_override: None,
            });
        } else {
            matchable_api.push((rec, rel_bounds));
        }
    }

    let mut matched_window_for_api: Vec<Option<usize>> = vec![None; matchable_api.len()];
    let mut used_windows = vec![false; filtered_windows.len()];

    // Pass 1: maximum timestamp overlap within ±2,500 ms tolerance.
    for (ai, (_rec, bounds)) in matchable_api.iter().enumerate() {
        let Some((a_start, a_end)) = *bounds else {
            continue;
        };
        let mut best: Option<(i64, usize)> = None;
        for (wi, win) in filtered_windows.iter().enumerate() {
            if used_windows[wi] {
                continue;
            }
            let w_start = win.start_ms as i64;
            let w_end = win.end_ms.unwrap_or(job_dur_ms) as i64;
            let overlap = (a_end as i64).min(w_end) - (a_start as i64).max(w_start);
            let close_start = (a_start as i64 - w_start).abs() <= ALIGN_TOLERANCE_MS;
            if (overlap > 0 || close_start) && best.is_none_or(|(b, _)| overlap > b) {
                best = Some((overlap, wi));
            }
        }
        if let Some((_, wi)) = best {
            matched_window_for_api[ai] = Some(wi);
            used_windows[wi] = true;
        }
    }

    // Pass 2: monotonic fallback when nothing overlapped and counts match identically.
    if matched_window_for_api.iter().all(Option::is_none)
        && !filtered_windows.is_empty()
        && matchable_api.len() == filtered_windows.len()
    {
        for (ai, slot) in matched_window_for_api.iter_mut().enumerate() {
            *slot = Some(ai);
            used_windows[ai] = true;
        }
    }

    let mut out = synthetic_rows;
    for (ai, (rec, bounds)) in matchable_api.into_iter().enumerate() {
        if let Some(wi) = matched_window_for_api[ai] {
            let win = filtered_windows[wi];
            let s_ms = win.start_ms;
            let e_ms = win.end_ms.unwrap_or(job_dur_ms).max(s_ms);
            out.push(AlignedStep {
                api_step_number: Some(rec.number),
                name: rec.name.clone(),
                name_source: StepNameSource::GithubApi,
                action_slug: win.action_slug.clone(),
                conclusion: rec.conclusion.clone(),
                start_ms: s_ms,
                end_ms: e_ms,
                observed_commands: win.observed_commands.clone(),
                is_substage: false,
                bucket_override: None,
            });
        } else {
            let (s_ms, e_ms) = bounds.unwrap_or((0, 0));
            out.push(AlignedStep {
                api_step_number: Some(rec.number),
                name: crate::redact_embedded_secrets(&rec.name),
                name_source: StepNameSource::GithubApi,
                action_slug: None,
                conclusion: rec.conclusion.clone(),
                start_ms: s_ms,
                end_ms: e_ms.max(s_ms),
                observed_commands: Vec::new(),
                is_substage: false,
                bucket_override: None,
            });
        }
    }

    // Sort chronologically with API step number as deterministic tie-breaker.
    out.sort_by_key(|s| (s.start_ms, s.api_step_number.unwrap_or(u32::MAX)));
    out
}

fn windows_only(windows: &[StepWindow], job_dur_ms: u64) -> Vec<AlignedStep> {
    windows
        .iter()
        .filter(|w| !is_xray_window(w))
        .map(|w| {
            let label = if w.label == "run: shell" {
                w.observed_commands
                    .first()
                    .map_or_else(|| w.label.clone(), |cmd| format!("run: {cmd}"))
            } else {
                w.label.clone()
            };
            let s_ms = w.start_ms;
            let e_ms = w.end_ms.unwrap_or(job_dur_ms).max(s_ms);
            AlignedStep {
                api_step_number: None,
                name: label,
                name_source: StepNameSource::RunnerWorker,
                action_slug: w.action_slug.clone(),
                conclusion: None,
                start_ms: s_ms,
                end_ms: e_ms,
                observed_commands: w.observed_commands.clone(),
                is_substage: false,
                bucket_override: None,
            }
        })
        .collect()
}

fn apply_stage_markers(
    aligned: Vec<AlignedStep>,
    markers: &[StageMarker],
    started_at_ms: u64,
) -> Vec<AlignedStep> {
    let mut rel_markers: Vec<(u64, &str)> = markers
        .iter()
        .filter(|m| !m.name.trim().is_empty())
        .map(|m| (m.ts_ms.saturating_sub(started_at_ms), m.name.trim()))
        .collect();
    rel_markers.sort_by_key(|(t, _)| *t);

    let mut out = Vec::with_capacity(aligned.len());
    for step in aligned {
        let skipped = step
            .conclusion
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case("skipped"));
        if skipped || is_synthetic_gha_step(&step.name) || step.end_ms <= step.start_ms {
            out.push(step);
            continue;
        }
        let inside: Vec<(u64, &str)> = rel_markers
            .iter()
            .copied()
            .filter(|(t, _)| *t >= step.start_ms && *t < step.end_ms)
            .collect();
        if inside.is_empty() {
            out.push(step);
            continue;
        }
        let parent_bucket = classify_step_bucket(
            &step.name,
            step.action_slug.as_deref(),
            &step.observed_commands,
        );
        if inside[0].0.saturating_sub(step.start_ms) >= 500 {
            out.push(AlignedStep {
                api_step_number: step.api_step_number,
                name: format!("{} › (init)", step.name),
                name_source: step.name_source,
                action_slug: step.action_slug.clone(),
                conclusion: step.conclusion.clone(),
                start_ms: step.start_ms,
                end_ms: inside[0].0,
                observed_commands: step.observed_commands.clone(),
                is_substage: true,
                bucket_override: Some(parent_bucket),
            });
        }
        for (idx, (m_start, m_name)) in inside.iter().enumerate() {
            let m_end = inside
                .get(idx + 1)
                .map_or(step.end_ms, |(next_t, _)| *next_t)
                .max(*m_start);
            let marker_bucket = classify_step_bucket(m_name, None, &[]);
            let resolved_bucket = if marker_bucket == PhaseBucket::Other {
                parent_bucket
            } else {
                marker_bucket
            };
            out.push(AlignedStep {
                api_step_number: step.api_step_number,
                name: format!("{} › {m_name}", step.name),
                name_source: step.name_source,
                action_slug: step.action_slug.clone(),
                conclusion: step.conclusion.clone(),
                start_ms: *m_start,
                end_ms: m_end,
                observed_commands: Vec::new(),
                is_substage: true,
                bucket_override: Some(resolved_bucket),
            });
        }
    }
    out
}

fn resolve_api_rel_bounds(
    rec: &ApiStepRecord,
    started_at_ms: u64,
    job_dur_ms: u64,
) -> Option<(u64, u64)> {
    let abs_start = rec
        .started_at_ms
        .or_else(|| rec.started_at.as_deref().and_then(parse_rfc3339_utc_ms))?;
    let abs_end = rec
        .completed_at_ms
        .or_else(|| rec.completed_at.as_deref().and_then(parse_rfc3339_utc_ms))
        .unwrap_or_else(|| started_at_ms.saturating_add(job_dur_ms));
    let rel_start = abs_start.saturating_sub(started_at_ms);
    let rel_end = abs_end.saturating_sub(started_at_ms).max(rel_start);
    Some((rel_start, rel_end))
}

fn is_xray_step_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.contains("warmstash/xray")
        || low.contains("warmstash x-ray")
        || low.contains("warmstash xray")
}

fn is_synthetic_gha_step(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "set up job" | "complete job"
    )
}

fn rollup_step(
    index: usize,
    st: AlignedStep,
    samples: &[Sample1Hz],
    sample_interval_ms: u64,
    logical_cpus: u32,
    mounts: &[MountInfo],
) -> StepSummary {
    let duration_ms = st.end_ms.saturating_sub(st.start_ms);
    let bucket = st.bucket_override.unwrap_or_else(|| {
        classify_step_bucket(&st.name, st.action_slug.as_deref(), &st.observed_commands)
    });
    let skipped = st
        .conclusion
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("skipped"));

    let step_samples: Vec<&Sample1Hz> = samples
        .iter()
        .filter(|s| s.t_ms >= st.start_ms && s.t_ms <= st.end_ms)
        .collect();
    let baseline_sample = samples.iter().rev().find(|s| s.t_ms <= st.start_ms);

    let sample_count = step_samples.len() as u32;
    let interval_s = sample_interval_ms.max(1) as f64 / 1000.0;

    let mut summary = StepSummary {
        index,
        api_step_number: st.api_step_number,
        name: st.name,
        name_source: st.name_source,
        bucket,
        conclusion: st.conclusion,
        start_ms: st.start_ms,
        end_ms: st.end_ms,
        duration_ms,
        sample_count,
        avg_active_cores: 0.0,
        p95_active_cores: 0.0,
        cpu_core_seconds: 0.0,
        max_single_core_pct: 0.0,
        cpu_user_pct: 0.0,
        cpu_sys_pct: 0.0,
        cpu_iowait_pct: 0.0,
        cpu_steal_pct: 0.0,
        start_mem_used_mib: 0,
        peak_mem_used_mib: 0,
        peak_mem_delta_mib: 0,
        min_mem_avail_mib: 0,
        peak_swap_used_mib: 0,
        peak_mem_shmem_mib: 0,
        peak_mem_dirty_mib: 0,
        psi_cpu_some_avg_pct: None,
        psi_mem_some_avg_pct: None,
        psi_mem_full_max_pct: None,
        psi_io_some_avg_pct: None,
        psi_io_full_max_pct: None,
        disk_read_mib: 0.0,
        disk_write_mib: 0.0,
        disk_read_ops: 0,
        disk_write_ops: 0,
        disk_io_ms: 0,
        disk_io_util_avg_pct: 0.0,
        disk_devices: Vec::new(),
        disk_space_delta_mib: 0,
        peak_disk_space_delta_mib: 0,
        min_root_avail_mib: None,
        net_rx_mib: 0.0,
        net_tx_mib: 0.0,
        net_interfaces: Vec::new(),
        bottleneck_badge: BottleneckBadge::None,
        observed_commands: st.observed_commands,
        is_substage: st.is_substage,
        skipped,
    };

    if !step_samples.is_empty() && !skipped {
        let n = step_samples.len() as f64;
        let mut active_vals: Vec<f64> = Vec::with_capacity(step_samples.len());
        let mut sum_active = 0.0;
        let mut max_core = 0.0f64;
        let mut sum_user = 0.0;
        let mut sum_sys = 0.0;
        let mut sum_iowait = 0.0;
        let mut sum_steal = 0.0;
        let mut peak_mem = 0u64;
        let mut min_avail = u64::MAX;
        let mut peak_swap = 0u64;
        let mut peak_shmem = 0u64;
        let mut peak_dirty = 0u64;
        let mut sum_disk_util = 0.0;
        let mut sum_disk_r = 0.0;
        let mut sum_disk_w = 0.0;
        let mut sum_net_rx = 0.0;
        let mut sum_net_tx = 0.0;

        let mut psi_cpu_sum = 0.0;
        let mut psi_cpu_n = 0u32;
        let mut psi_mem_some_sum = 0.0;
        let mut psi_mem_some_n = 0u32;
        let mut psi_mem_full_max: Option<f64> = None;
        let mut psi_io_some_sum = 0.0;
        let mut psi_io_some_n = 0u32;
        let mut psi_io_full_max: Option<f64> = None;

        for s in &step_samples {
            active_vals.push(s.active_cores);
            sum_active += s.active_cores;
            for &c in &s.per_core_busy_pct {
                if c > max_core {
                    max_core = c;
                }
            }
            sum_user += s.cpu_user_pct;
            sum_sys += s.cpu_sys_pct;
            sum_iowait += s.cpu_iowait_pct;
            sum_steal += s.cpu_steal_pct;
            peak_mem = peak_mem.max(s.mem_used_mib);
            min_avail = min_avail.min(s.mem_avail_mib);
            peak_swap = peak_swap.max(s.swap_used_mib);
            peak_shmem = peak_shmem.max(s.mem_shmem_mib);
            peak_dirty = peak_dirty.max(s.mem_dirty_mib);
            sum_disk_util += s.disk_io_util_pct;
            sum_disk_r += s.disk_read_kib_s as f64;
            sum_disk_w += s.disk_write_kib_s as f64;
            sum_net_rx += s.net_rx_kib_s as f64;
            sum_net_tx += s.net_tx_kib_s as f64;

            if let Some(v) = s.psi_cpu_some_pct {
                psi_cpu_sum += v;
                psi_cpu_n += 1;
            }
            if let Some(v) = s.psi_mem_some_pct {
                psi_mem_some_sum += v;
                psi_mem_some_n += 1;
            }
            if let Some(v) = s.psi_mem_full_pct {
                psi_mem_full_max = Some(psi_mem_full_max.map_or(v, |m| m.max(v)));
            }
            if let Some(v) = s.psi_io_some_pct {
                psi_io_some_sum += v;
                psi_io_some_n += 1;
            }
            if let Some(v) = s.psi_io_full_pct {
                psi_io_full_max = Some(psi_io_full_max.map_or(v, |m| m.max(v)));
            }
        }

        active_vals.sort_by(f64::total_cmp);
        let p95_idx = ((active_vals.len() * 95).div_ceil(100)).saturating_sub(1);

        let avg_active = sum_active / n;
        let start_sample = baseline_sample.unwrap_or(step_samples[0]);
        let end_sample = step_samples[step_samples.len() - 1];
        let start_mem = start_sample.mem_used_mib;
        let start_avail = start_sample
            .workspace_avail_mib
            .unwrap_or(start_sample.root_avail_mib);
        let end_avail = end_sample
            .workspace_avail_mib
            .unwrap_or(end_sample.root_avail_mib);
        let min_avail_disk = step_samples
            .iter()
            .map(|s| s.workspace_avail_mib.unwrap_or(s.root_avail_mib))
            .fold(start_avail, u64::min);
        let min_root = step_samples.iter().map(|s| s.root_avail_mib).min();

        let disk_devices = aggregate_disk_devices(&step_samples, mounts);
        let net_interfaces = aggregate_net_interfaces(&step_samples);
        let (disk_read_mib, disk_write_mib, disk_read_ops, disk_write_ops, disk_io_ms) =
            if disk_devices.is_empty() {
                (
                    round2(sum_disk_r * interval_s / 1024.0),
                    round2(sum_disk_w * interval_s / 1024.0),
                    0,
                    0,
                    0,
                )
            } else {
                (
                    round2(disk_devices.iter().map(|d| d.read_mib).sum()),
                    round2(disk_devices.iter().map(|d| d.write_mib).sum()),
                    disk_devices
                        .iter()
                        .fold(0u64, |acc, d| acc.saturating_add(d.read_ops)),
                    disk_devices
                        .iter()
                        .fold(0u64, |acc, d| acc.saturating_add(d.write_ops)),
                    disk_devices
                        .iter()
                        .fold(0u64, |acc, d| acc.saturating_add(d.io_ms)),
                )
            };
        let (net_rx_mib, net_tx_mib) = if net_interfaces.is_empty() {
            (
                round2(sum_net_rx * interval_s / 1024.0),
                round2(sum_net_tx * interval_s / 1024.0),
            )
        } else {
            (
                round2(net_interfaces.iter().map(|n| n.rx_mib).sum()),
                round2(net_interfaces.iter().map(|n| n.tx_mib).sum()),
            )
        };

        summary.avg_active_cores = round2(avg_active);
        summary.p95_active_cores = round2(active_vals[p95_idx]);
        summary.cpu_core_seconds = round2(avg_active * (duration_ms as f64 / 1000.0));
        summary.max_single_core_pct = round2(max_core);
        summary.cpu_user_pct = round2(sum_user / n);
        summary.cpu_sys_pct = round2(sum_sys / n);
        summary.cpu_iowait_pct = round2(sum_iowait / n);
        summary.cpu_steal_pct = round2(sum_steal / n);
        summary.start_mem_used_mib = start_mem;
        summary.peak_mem_used_mib = peak_mem;
        summary.peak_mem_delta_mib = peak_mem as i64 - start_mem as i64;
        summary.min_mem_avail_mib = if min_avail == u64::MAX { 0 } else { min_avail };
        summary.peak_swap_used_mib = peak_swap;
        summary.peak_mem_shmem_mib = peak_shmem;
        summary.peak_mem_dirty_mib = peak_dirty;
        summary.psi_cpu_some_avg_pct =
            (psi_cpu_n > 0).then(|| round2(psi_cpu_sum / f64::from(psi_cpu_n)));
        summary.psi_mem_some_avg_pct =
            (psi_mem_some_n > 0).then(|| round2(psi_mem_some_sum / f64::from(psi_mem_some_n)));
        summary.psi_mem_full_max_pct = psi_mem_full_max.map(round2);
        summary.psi_io_some_avg_pct =
            (psi_io_some_n > 0).then(|| round2(psi_io_some_sum / f64::from(psi_io_some_n)));
        summary.psi_io_full_max_pct = psi_io_full_max.map(round2);
        summary.disk_read_mib = disk_read_mib;
        summary.disk_write_mib = disk_write_mib;
        summary.disk_read_ops = disk_read_ops;
        summary.disk_write_ops = disk_write_ops;
        summary.disk_io_ms = disk_io_ms;
        summary.disk_io_util_avg_pct = round2(sum_disk_util / n);
        summary.disk_devices = disk_devices;
        summary.disk_space_delta_mib = start_avail as i64 - end_avail as i64;
        summary.peak_disk_space_delta_mib = (start_avail as i64 - min_avail_disk as i64).max(0);
        summary.min_root_avail_mib = min_root;
        summary.net_rx_mib = net_rx_mib;
        summary.net_tx_mib = net_tx_mib;
        summary.net_interfaces = net_interfaces;
        summary.bottleneck_badge = classify_bottleneck_badge(&summary, logical_cpus);
    }

    summary
}

/// Remaps every `ProcessSpan::step_index` onto the final aligned/split `steps[]` index
/// and aggregates spans by `(step_index, comm)` into ranked `ToolRollup` entries.
#[must_use]
pub fn reconcile_spans_and_build_tool_rollups(
    spans: &mut [ProcessSpan],
    steps: &[StepSummary],
) -> Vec<ToolRollup> {
    let active_steps: Vec<&StepSummary> = steps.iter().filter(|s| !s.skipped).collect();

    for sp in spans.iter_mut() {
        let mut best: Option<(i64, usize)> = None;
        for step in &active_steps {
            let overlap = (sp.end_ms as i64).min(step.end_ms as i64)
                - (sp.start_ms as i64).max(step.start_ms as i64);
            if overlap > 0 && best.is_none_or(|(b, _)| overlap > b) {
                best = Some((overlap, step.index));
            }
        }
        if let Some((_, idx)) = best {
            sp.step_index = Some(idx);
        } else if let Some(s) = active_steps
            .iter()
            .find(|s| sp.start_ms >= s.start_ms && sp.start_ms <= s.end_ms)
        {
            sp.step_index = Some(s.index);
        } else if let Some(existing) = sp.step_index {
            if !steps.iter().any(|s| s.index == existing && !s.skipped) {
                sp.step_index = active_steps
                    .iter()
                    .min_by_key(|s| s.start_ms.abs_diff(sp.start_ms))
                    .map(|s| s.index);
            }
        }
    }

    let mut grouped: HashMap<(Option<usize>, String), ToolRollup> = HashMap::new();
    for sp in spans.iter() {
        let key = (sp.step_index, sp.comm.clone());
        let entry = grouped.entry(key).or_insert_with(|| ToolRollup {
            step_index: sp.step_index,
            comm: sp.comm.clone(),
            sample_argv: sp.argv_redacted.clone(),
            invocations: 0,
            total_duration_ms: 0,
            total_cpu_ms: 0,
            peak_rss_mib: 0,
            total_read_mib: 0.0,
            total_write_mib: 0.0,
        });
        entry.invocations = entry.invocations.saturating_add(1);
        entry.total_duration_ms = entry.total_duration_ms.saturating_add(sp.duration_ms);
        entry.total_cpu_ms = entry.total_cpu_ms.saturating_add(sp.cpu_ms);
        if sp.peak_rss_mib > entry.peak_rss_mib {
            entry.peak_rss_mib = sp.peak_rss_mib;
            if !sp.argv_redacted.is_empty() {
                entry.sample_argv.clone_from(&sp.argv_redacted);
            }
        }
        entry.total_read_mib += sp.read_mib;
        entry.total_write_mib += sp.write_mib;
    }

    let mut rollups: Vec<ToolRollup> = grouped
        .into_values()
        .map(|mut r| {
            r.total_read_mib = round2(r.total_read_mib);
            r.total_write_mib = round2(r.total_write_mib);
            r
        })
        .collect();

    rollups.sort_by(|a, b| {
        b.total_cpu_ms
            .cmp(&a.total_cpu_ms)
            .then_with(|| {
                (b.total_read_mib + b.total_write_mib)
                    .total_cmp(&(a.total_read_mib + a.total_write_mib))
            })
            .then_with(|| b.peak_rss_mib.cmp(&a.peak_rss_mib))
            .then_with(|| a.comm.cmp(&b.comm))
    });
    rollups.truncate(MAX_TOOL_ROLLUPS);
    rollups
}

/// Diagnoses the trailing 10 seconds before the primary failed step when any step fails.
#[must_use]
pub fn compute_failure_autopsy(
    steps: &[StepSummary],
    samples: &[Sample1Hz],
) -> Option<FailureAutopsy> {
    compute_failure_autopsy_ext(steps, samples, 0, None, &[])
}

/// Extended failure autopsy incorporating definitive kernel/cgroup OOM kills and inode exhaustion.
#[must_use]
pub fn compute_failure_autopsy_ext(
    steps: &[StepSummary],
    samples: &[Sample1Hz],
    total_oom_kills: u64,
    cgroup: Option<&CgroupLimits>,
    mounts: &[MountInfo],
) -> Option<FailureAutopsy> {
    let failed: Vec<&StepSummary> = steps
        .iter()
        .filter(|s| {
            s.conclusion
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("failure"))
        })
        .collect();
    let primary = *failed.first()?;
    let failed_steps: Vec<String> = failed.iter().map(|s| s.name.clone()).collect();

    let win_start = primary.end_ms.saturating_sub(10_000);
    let win_end = primary.end_ms.saturating_add(1_000);
    let trailing: Vec<&Sample1Hz> = samples
        .iter()
        .filter(|s| s.t_ms >= win_start && s.t_ms <= win_end)
        .collect();

    let (avg_cores, peak_mem, min_avail, peak_swap, min_root, max_psi_mem, avg_steal) =
        if trailing.is_empty() {
            (
                primary.avg_active_cores,
                primary.peak_mem_used_mib,
                primary.min_mem_avail_mib,
                primary.peak_swap_used_mib,
                primary.min_root_avail_mib,
                primary.psi_mem_full_max_pct,
                primary.cpu_steal_pct,
            )
        } else {
            let n = trailing.len() as f64;
            let avg_c = trailing.iter().map(|s| s.active_cores).sum::<f64>() / n;
            let avg_st = trailing.iter().map(|s| s.cpu_steal_pct).sum::<f64>() / n;
            let p_mem = trailing.iter().map(|s| s.mem_used_mib).max().unwrap_or(0);
            let m_avail = trailing.iter().map(|s| s.mem_avail_mib).min().unwrap_or(0);
            let p_swap = trailing.iter().map(|s| s.swap_used_mib).max().unwrap_or(0);
            let m_root = trailing.iter().map(|s| s.root_avail_mib).min();
            let psi = trailing
                .iter()
                .filter_map(|s| s.psi_mem_full_pct)
                .reduce(f64::max);
            (avg_c, p_mem, m_avail, p_swap, m_root, psi, avg_st)
        };

    let cgroup_oom = cgroup.and_then(|c| c.mem_oom_kill_events).unwrap_or(0);
    let root_inodes_exhausted = mounts
        .iter()
        .any(|m| m.path == "/" && m.min_avail_inodes == Some(0));

    let (likely_cause, diagnosis) = if total_oom_kills > 0 || cgroup_oom > 0 {
        (
            "kernel_oom_kill",
            format!(
                "OOM killer fired (kernel: {total_oom_kills}, cgroup: {cgroup_oom}) during `{}` (min {min_avail} MiB avail, peak {peak_mem} MiB used).",
                primary.name,
            ),
        )
    } else if root_inodes_exhausted {
        (
            "inode_exhaustion",
            format!(
                "Root filesystem ran out of free inodes (0 available) before `{}` failed.",
                primary.name,
            ),
        )
    } else if min_root.is_some_and(|v| v <= 512) {
        (
            "disk_exhaustion",
            format!(
                "Root filesystem dropped to {} MiB free right before `{}` failed.",
                min_root.unwrap_or(0),
                primary.name
            ),
        )
    } else if (min_avail > 0 && min_avail <= 512)
        || max_psi_mem.is_some_and(|p| p >= 5.0)
        || peak_swap >= 512
    {
        (
            "oom_or_memory_pressure",
            format!(
                "Memory headroom collapsed (min {min_avail} MiB avail, peak {peak_mem} MiB used, swap {peak_swap} MiB, mem PSI full {:.1}%) near failure.",
                max_psi_mem.unwrap_or(0.0),
            ),
        )
    } else if primary.duration_ms >= 30_000 && avg_cores < 0.15 {
        (
            "hang_or_idle_timeout",
            format!(
                "`{}` ran {:.1}s with only {:.2} avg active cores in its final 10s — check for a stalled network call, lock wait, or hung test.",
                primary.name,
                primary.duration_ms as f64 / 1000.0,
                avg_cores,
            ),
        )
    } else if avg_steal >= 15.0 {
        (
            "cpu_steal_contention",
            format!(
                "Hypervisor CPU steal averaged {avg_steal:.1}% in the final 10s of `{}`.",
                primary.name
            ),
        )
    } else {
        (
            "application_failure",
            format!(
                "No RAM/disk/hang signature in the final 10s of `{}` (avg {:.2} cores, peak {peak_mem} MiB RAM, min {} MiB `/` free).",
                primary.name,
                avg_cores,
                min_root.unwrap_or(0),
            ),
        )
    };

    Some(FailureAutopsy {
        failed_steps,
        primary_failed_step: primary.name.clone(),
        primary_failed_duration_ms: primary.duration_ms,
        likely_cause: likely_cause.to_string(),
        diagnosis,
        trailing_avg_active_cores: round2(avg_cores),
        trailing_peak_mem_mib: peak_mem,
        trailing_min_mem_avail_mib: min_avail,
        trailing_peak_swap_mib: peak_swap,
        trailing_min_root_avail_mib: min_root,
        trailing_psi_mem_full_max_pct: max_psi_mem.map(round2),
        kernel_oom_kills: (total_oom_kills > 0).then_some(total_oom_kills),
        cgroup_oom_kills: (cgroup_oom > 0).then_some(cgroup_oom),
    })
}

/// Parses an RFC-3339 UTC/offset timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`) into Unix ms.
#[must_use]
pub fn parse_rfc3339_utc_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 20 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = &s[19..];
    let mut ms: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let mut padded = [b'0'; 3];
        for (i, ch) in frac.bytes().take(3).enumerate() {
            padded[i] = ch;
        }
        ms = std::str::from_utf8(&padded).ok()?.parse().ok()?;
        rest = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && &rest[3..4] == ":"
    {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + min * 60 + sec - offset_secs;
    if total_secs < 0 {
        return None;
    }
    Some(
        (total_secs as u64)
            .saturating_mul(1000)
            .saturating_add(ms as u64),
    )
}

/// Howard Hinnant `days_from_civil` (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[derive(Default)]
struct DiskDevAccum {
    read_kib: u64,
    write_kib: u64,
    read_ops: u64,
    write_ops: u64,
    io_ms: u64,
    read_ms: u64,
    write_ms: u64,
}

/// Aggregates per-device block I/O totals and average R/W latencies across the supplied samples.
#[must_use]
pub fn aggregate_disk_devices(samples: &[&Sample1Hz], mounts: &[MountInfo]) -> Vec<DiskDevSummary> {
    let mut totals: BTreeMap<String, DiskDevAccum> = BTreeMap::new();
    for s in samples {
        for d in &s.disk_devs {
            let entry = totals.entry(d.dev.clone()).or_default();
            entry.read_kib = entry.read_kib.saturating_add(d.read_kib);
            entry.write_kib = entry.write_kib.saturating_add(d.write_kib);
            entry.read_ops = entry.read_ops.saturating_add(d.read_ops);
            entry.write_ops = entry.write_ops.saturating_add(d.write_ops);
            entry.io_ms = entry.io_ms.saturating_add(d.io_ms);
            entry.read_ms = entry.read_ms.saturating_add(d.read_ms);
            entry.write_ms = entry.write_ms.saturating_add(d.write_ms);
        }
    }
    totals
        .into_iter()
        .map(|(device, acc)| DiskDevSummary {
            transport: resolve_dev_transport(&device, mounts),
            device,
            read_mib: round2(acc.read_kib as f64 / 1024.0),
            write_mib: round2(acc.write_kib as f64 / 1024.0),
            read_ops: acc.read_ops,
            write_ops: acc.write_ops,
            io_ms: acc.io_ms,
            avg_read_ms: (acc.read_ops > 0 && acc.read_ms > 0)
                .then(|| round2(acc.read_ms as f64 / acc.read_ops as f64)),
            avg_write_ms: (acc.write_ops > 0 && acc.write_ms > 0)
                .then(|| round2(acc.write_ms as f64 / acc.write_ops as f64)),
        })
        .collect()
}

/// Summarizes native linker usage (`ld`, `ld.bfd`, `ld.gold`, `lld`, `ld.lld`, `mold`, `rust-lld`)
/// and detected `-j<N>` parallelism flags from redacted process spans.
#[must_use]
pub fn build_linker_summary(spans: &[ProcessSpan]) -> Option<LinkerSummary> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut jobs_flags: Vec<String> = Vec::new();
    let mut invocations = 0u32;
    let mut total_dur_ms = 0u64;
    let mut total_cpu_ms = 0u64;
    let mut peak_rss_mib = 0u64;

    for sp in spans {
        let comm_low = sp.comm.to_ascii_lowercase();
        let argv_low = sp.argv_redacted.to_ascii_lowercase();
        let is_linker_comm = matches!(
            comm_low.as_str(),
            "ld" | "ld.bfd" | "ld.gold" | "lld" | "ld.lld" | "mold" | "rust-lld"
        );
        if is_linker_comm {
            invocations = invocations.saturating_add(1);
            total_dur_ms = total_dur_ms.saturating_add(sp.duration_ms);
            total_cpu_ms = total_cpu_ms.saturating_add(sp.cpu_ms);
            peak_rss_mib = peak_rss_mib.max(sp.peak_rss_mib);
            *counts.entry(comm_low).or_insert(0) += sp.duration_ms.max(1);
        } else if let Some(idx) = argv_low.find("-fuse-ld=") {
            let rest = &argv_low[idx + "-fuse-ld=".len()..];
            let name = rest.split_whitespace().next().unwrap_or(rest);
            if matches!(name, "lld" | "mold" | "gold" | "bfd") {
                *counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }
        for tok in sp.argv_redacted.split_whitespace() {
            if let Some(n) = tok.strip_prefix("-j") {
                if !n.is_empty()
                    && n.len() <= 4
                    && n.bytes().all(|b| b.is_ascii_digit())
                    && !jobs_flags.iter().any(|f| f == tok)
                    && jobs_flags.len() < 8
                {
                    jobs_flags.push(tok.to_string());
                }
            }
        }
    }

    if counts.is_empty() && jobs_flags.is_empty() {
        return None;
    }
    let dominant_linker = counts
        .iter()
        .max_by_key(|(_, w)| **w)
        .map(|(k, _)| k.clone());
    let detected_linkers: Vec<String> = counts.into_keys().collect();
    Some(LinkerSummary {
        detected_linkers,
        dominant_linker,
        link_invocations: invocations,
        link_duration_ms: total_dur_ms,
        link_cpu_ms: total_cpu_ms,
        link_peak_rss_mib: peak_rss_mib,
        detected_jobs_flags: jobs_flags,
    })
}

/// Builds a deduplicated inventory of GitHub Actions and their pinning status from step windows.
#[must_use]
pub fn build_action_inventory(windows: &[StepWindow]) -> Vec<ActionRefInfo> {
    let mut seen: BTreeMap<String, Option<String>> = BTreeMap::new();
    for w in windows {
        let Some(ref slug) = w.action_slug else {
            continue;
        };
        if slug.eq_ignore_ascii_case("warmstash/xray") {
            continue;
        }
        seen.entry(slug.clone())
            .or_insert_with(|| w.action_ref.clone());
    }
    seen.into_iter()
        .map(|(slug, ref_label)| {
            let is_sha_pinned = ref_label.as_deref() == Some("sha-pinned");
            ActionRefInfo {
                slug,
                ref_label,
                is_sha_pinned,
            }
        })
        .collect()
}

/// Aggregates per-interface network I/O totals across the supplied samples.
#[must_use]
pub fn aggregate_net_interfaces(samples: &[&Sample1Hz]) -> Vec<NetIfaceSummary> {
    let mut totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for s in samples {
        for n in &s.net_ifaces {
            let entry = totals.entry(n.iface.clone()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(n.rx_kib);
            entry.1 = entry.1.saturating_add(n.tx_kib);
        }
    }
    totals
        .into_iter()
        .map(|(iface, (rx_kib, tx_kib))| NetIfaceSummary {
            iface,
            rx_mib: round2(rx_kib as f64 / 1024.0),
            tx_mib: round2(tx_kib as f64 / 1024.0),
        })
        .collect()
}

fn resolve_dev_transport(device: &str, mounts: &[MountInfo]) -> DiskTransport {
    if let Some(m) = mounts
        .iter()
        .find(|m| m.parent_block_dev.as_deref() == Some(device))
    {
        return m.transport;
    }
    if device.starts_with("nvme") {
        DiskTransport::Nvme
    } else if device.starts_with("ublk") {
        DiskTransport::Ublk
    } else if device.starts_with("vd") {
        DiskTransport::Virtio
    } else if device.starts_with("sd") || device.starts_with("xvd") {
        DiskTransport::ScsiOrVirtual
    } else {
        DiskTransport::Unknown
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

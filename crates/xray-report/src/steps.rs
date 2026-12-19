//! Step boundary alignment (GitHub Jobs API onto `Runner.Worker` windows) and sample rollups.

use xray_protocol::{
    ApiStepRecord, ApiStepsInput, BottleneckBadge, Sample1Hz, StepNameSource, StepSummary,
    StepWindow,
};

use crate::badges::classify_bottleneck_badge;
use crate::buckets::classify_step_bucket;

const ALIGN_TOLERANCE_MS: i64 = 2_500;

/// Inputs for `align_and_rollup_steps`.
#[derive(Debug)]
pub struct AlignStepsInput<'a> {
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    pub sample_interval_ms: u64,
    pub logical_cpus: u32,
    pub step_windows: &'a [StepWindow],
    pub api_steps: Option<&'a ApiStepsInput>,
    pub samples: &'a [Sample1Hz],
}

#[derive(Debug)]
struct AlignedStep {
    api_step_number: Option<u32>,
    name: String,
    name_source: StepNameSource,
    action_slug: Option<String>,
    conclusion: Option<String>,
    start_ms: u64,
    end_ms: u64,
    observed_commands: Vec<String>,
}

/// Aligns optional API step metadata onto `Runner.Worker` windows and rolls up 1 Hz samples.
#[must_use]
pub fn align_and_rollup_steps(input: &AlignStepsInput<'_>) -> (StepNameSource, Vec<StepSummary>) {
    let job_dur_ms = input.ended_at_ms.saturating_sub(input.started_at_ms);

    let (source, aligned) = if let Some(api) = input.api_steps.filter(|a| !a.steps.is_empty()) {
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
            }],
        )
    } else {
        (StepNameSource::Fallback, Vec::new())
    };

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
            )
        })
        .collect();

    (source, summaries)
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
                name: rec.name.clone(),
                name_source: StepNameSource::GithubApi,
                action_slug: None,
                conclusion: rec.conclusion.clone(),
                start_ms: s_ms,
                end_ms: e_ms.max(s_ms),
                observed_commands: Vec::new(),
            });
        } else {
            matchable_api.push((rec, rel_bounds));
        }
    }

    let mut matched_window_for_api: Vec<Option<usize>> = vec![None; matchable_api.len()];
    let mut used_windows = vec![false; windows.len()];

    // Pass 1: maximum timestamp overlap within ±2,500 ms tolerance.
    for (ai, (_rec, bounds)) in matchable_api.iter().enumerate() {
        let Some((a_start, a_end)) = *bounds else {
            continue;
        };
        let mut best: Option<(i64, usize)> = None;
        for (wi, win) in windows.iter().enumerate() {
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
        && !windows.is_empty()
        && matchable_api.len() == windows.len()
    {
        for (ai, slot) in matched_window_for_api.iter_mut().enumerate() {
            *slot = Some(ai);
            used_windows[ai] = true;
        }
    }

    let mut out = synthetic_rows;
    for (ai, (rec, bounds)) in matchable_api.into_iter().enumerate() {
        if let Some(wi) = matched_window_for_api[ai] {
            let win = &windows[wi];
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
            });
        } else {
            let (s_ms, e_ms) = bounds.unwrap_or((0, 0));
            out.push(AlignedStep {
                api_step_number: Some(rec.number),
                name: rec.name.clone(),
                name_source: StepNameSource::GithubApi,
                action_slug: None,
                conclusion: rec.conclusion.clone(),
                start_ms: s_ms,
                end_ms: e_ms.max(s_ms),
                observed_commands: Vec::new(),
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
            }
        })
        .collect()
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
    name.to_ascii_lowercase().contains("warmstash/xray")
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
) -> StepSummary {
    let duration_ms = st.end_ms.saturating_sub(st.start_ms);
    let bucket = classify_step_bucket(&st.name, st.action_slug.as_deref(), &st.observed_commands);

    let step_samples: Vec<&Sample1Hz> = samples
        .iter()
        .filter(|s| s.t_ms >= st.start_ms && s.t_ms <= st.end_ms)
        .collect();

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
        max_single_core_pct: 0.0,
        cpu_user_pct: 0.0,
        cpu_sys_pct: 0.0,
        cpu_iowait_pct: 0.0,
        cpu_steal_pct: 0.0,
        peak_mem_used_mib: 0,
        min_mem_avail_mib: 0,
        peak_swap_used_mib: 0,
        psi_cpu_some_avg_pct: None,
        psi_mem_some_avg_pct: None,
        psi_mem_full_max_pct: None,
        psi_io_some_avg_pct: None,
        psi_io_full_max_pct: None,
        disk_read_mib: 0.0,
        disk_write_mib: 0.0,
        disk_io_util_avg_pct: 0.0,
        net_rx_mib: 0.0,
        net_tx_mib: 0.0,
        bottleneck_badge: BottleneckBadge::None,
        observed_commands: st.observed_commands,
    };

    if !step_samples.is_empty() {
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

        summary.avg_active_cores = round2(sum_active / n);
        summary.p95_active_cores = round2(active_vals[p95_idx]);
        summary.max_single_core_pct = round2(max_core);
        summary.cpu_user_pct = round2(sum_user / n);
        summary.cpu_sys_pct = round2(sum_sys / n);
        summary.cpu_iowait_pct = round2(sum_iowait / n);
        summary.cpu_steal_pct = round2(sum_steal / n);
        summary.peak_mem_used_mib = peak_mem;
        summary.min_mem_avail_mib = if min_avail == u64::MAX { 0 } else { min_avail };
        summary.peak_swap_used_mib = peak_swap;
        summary.psi_cpu_some_avg_pct =
            (psi_cpu_n > 0).then(|| round2(psi_cpu_sum / f64::from(psi_cpu_n)));
        summary.psi_mem_some_avg_pct =
            (psi_mem_some_n > 0).then(|| round2(psi_mem_some_sum / f64::from(psi_mem_some_n)));
        summary.psi_mem_full_max_pct = psi_mem_full_max.map(round2);
        summary.psi_io_some_avg_pct =
            (psi_io_some_n > 0).then(|| round2(psi_io_some_sum / f64::from(psi_io_some_n)));
        summary.psi_io_full_max_pct = psi_io_full_max.map(round2);
        summary.disk_read_mib = round2(sum_disk_r * interval_s / 1024.0);
        summary.disk_write_mib = round2(sum_disk_w * interval_s / 1024.0);
        summary.disk_io_util_avg_pct = round2(sum_disk_util / n);
        summary.net_rx_mib = round2(sum_net_rx * interval_s / 1024.0);
        summary.net_tx_mib = round2(sum_net_tx * interval_s / 1024.0);
        summary.bottleneck_badge = classify_bottleneck_badge(&summary, logical_cpus);
    }

    summary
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

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

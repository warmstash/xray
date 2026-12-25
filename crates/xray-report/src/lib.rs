//! Bounded workspace forensics, step alignment, Amdahl analysis, deterministic rules,
//! and Markdown summary rendering for `warmstash/xray`.

pub mod badges;
pub mod buckets;
pub mod diff;
pub mod forensics;
pub mod html;
pub mod markdown;
pub mod providers;
pub mod rules;
pub mod skus;
pub mod steps;

use std::collections::BTreeMap;
use std::path::PathBuf;

use thiserror::Error;
use xray_protocol::{
    has_group, preset_groups, AnnotationEntry, ApiStepsInput, CgroupLimits, CollectorGroup,
    InitState, PlacementHintsInput, RunContext, RunContextInput, Sample1Hz, SamplerRunOutput,
    StageMarker, ToolTraces, WorkspaceForensics, XrayReport, SCHEMA_VERSION,
};

pub use badges::{badge_display_label, classify_bottleneck_badge};
pub use buckets::{bucket_display_label, bucket_stage_code, classify_step_bucket, compute_amdahl};
pub use diff::{
    diff_report_inputs, diff_reports, render_diff_markdown, DiffReportInput, ReportDiff, StepDiff,
};
pub use forensics::{
    reconcile_forensics_with_steps, run_tool_traces, run_workspace_forensics,
    run_workspace_forensics_ext,
};
pub use html::{render_html_report, render_html_report_from_json};
pub use markdown::render_markdown_summary;
pub use providers::{
    detect_runner_provider, infer_cloud_from_asn, resolve_machine_placement, PlacementResolveInput,
    ProviderDetectInput, RunnerProviderDetection,
};
pub use rules::evaluate_findings;
pub use skus::{lookup_sku_info, SkuReference};
pub use steps::{
    aggregate_disk_devices, aggregate_net_interfaces, align_and_rollup_steps,
    build_action_inventory, build_linker_summary, compute_failure_autopsy,
    compute_failure_autopsy_ext, parse_rfc3339_utc_ms, reconcile_spans_and_build_tool_rollups,
    AlignStepsInput,
};

/// Errors produced by `xray-report` operations.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Complete input bundle for constructing a canonical `XrayReport`.
#[derive(Debug)]
pub struct BuildReportInput {
    pub init: InitState,
    pub sampler_output: SamplerRunOutput,
    pub samples: Vec<Sample1Hz>,
    pub forensics: Option<WorkspaceForensics>,
    pub api_steps: Option<ApiStepsInput>,
    pub markers: Vec<StageMarker>,
    pub annotations: BTreeMap<String, String>,
    pub context: RunContextInput,
    pub post_ended_at_utc: Option<String>,
    pub placement_hints: Option<PlacementHintsInput>,
    pub tool_traces: Option<ToolTraces>,
}

const MAX_ANNOTATIONS: usize = 64;
const MAX_ANNOTATION_KEY_CHARS: usize = 64;
const MAX_ANNOTATION_VAL_CHARS: usize = 256;

/// Parses optional `annotations.jsonl` (JSONL `AnnotationEntry` or `key=value` lines).
#[must_use]
pub fn parse_annotations_text(text: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pair = if let Ok(entry) = serde_json::from_slice::<AnnotationEntry>(trimmed.as_bytes())
        {
            Some((entry.key, entry.value))
        } else {
            trimmed
                .split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        };
        let Some((raw_k, raw_v)) = pair else {
            continue;
        };
        let key = sanitize_annotation_field(&raw_k, MAX_ANNOTATION_KEY_CHARS);
        if key.is_empty() {
            continue;
        }
        if !out.contains_key(&key) && out.len() >= MAX_ANNOTATIONS {
            continue;
        }
        let val = sanitize_annotation_field(&raw_v, MAX_ANNOTATION_VAL_CHARS);
        out.insert(key, val);
    }
    out
}

fn sanitize_annotation_field(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string();
    redact_embedded_secrets(&cleaned)
}

/// Redacts common credential/token patterns in free-form step names, markers, and annotations.
pub(crate) fn redact_embedded_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_bearer = false;
    for (idx, chunk) in input.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let lower = chunk.to_ascii_lowercase();
        let trimmed_tok = chunk
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | ']' | '['));
        let tok_lower = trimmed_tok.to_ascii_lowercase();
        let is_secret = prev_bearer
            || has_secret_prefix_at_boundary(&tok_lower)
            || (tok_lower.starts_with("basic ") && chunk.len() > 16);
        prev_bearer = lower == "bearer";
        if is_secret {
            out.push_str("[REDACTED]");
        } else {
            out.push_str(chunk);
        }
    }
    out
}

fn has_secret_prefix_at_boundary(tok_lower: &str) -> bool {
    const UNAMBIGUOUS_PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "glpat-",
        "glc_",
        "npm_",
        "pypi-",
        "whsec_",
    ];
    let bytes = tok_lower.as_bytes();
    for i in 0..bytes.len() {
        if i > 0
            && !matches!(
                bytes[i - 1],
                b'=' | b':'
                    | b'/'
                    | b'@'
                    | b'?'
                    | b'&'
                    | b','
                    | b';'
                    | b'"'
                    | b'\''
                    | b'('
                    | b'['
                    | b'{'
            )
        {
            continue;
        }
        let rest = &tok_lower[i..];
        if UNAMBIGUOUS_PREFIXES
            .iter()
            .any(|p| rest.starts_with(p) && rest.len() >= p.len() + 4)
        {
            return true;
        }
        if (rest.starts_with("sk-") && rest.len() >= 12)
            || ((rest.starts_with("xoxb-")
                || rest.starts_with("xoxp-")
                || rest.starts_with("xoxa-")
                || rest.starts_with("xoxr-")
                || rest.starts_with("xoxs-"))
                && rest.len() >= 10)
            || (rest.starts_with("xox") && rest.len() >= 14)
            || (rest.starts_with("eyj") && rest.len() >= 16 && rest.contains('.'))
            || ((rest.starts_with("akia") || rest.starts_with("asia")) && rest.len() >= 16)
            || (rest.starts_with("aiza") && rest.len() >= 20)
        {
            return true;
        }
    }
    false
}

const MAX_STAGE_MARKERS: usize = 256;
const MAX_STAGE_MARKER_CHARS: usize = 128;

/// Parses optional `markers.jsonl` (either JSONL `{"ts_ms":...,"name":"..."}` or `<ts_ms>\t<name>`).
#[must_use]
pub fn parse_markers_text(text: &str) -> Vec<StageMarker> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= MAX_STAGE_MARKERS {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(m) = serde_json::from_slice::<StageMarker>(trimmed.as_bytes()) {
            let label = sanitize_annotation_field(&m.name, MAX_STAGE_MARKER_CHARS);
            if !label.is_empty() {
                out.push(StageMarker {
                    ts_ms: m.ts_ms,
                    name: label,
                });
            }
            continue;
        }
        if let Some((ts_s, name)) = trimmed.split_once('\t') {
            if let Ok(ts_ms) = ts_s.trim().parse::<u64>() {
                let label = sanitize_annotation_field(name, MAX_STAGE_MARKER_CHARS);
                if !label.is_empty() {
                    out.push(StageMarker { ts_ms, name: label });
                }
            }
        }
    }
    out
}

/// Assembles a complete canonical `XrayReport` (step alignment, Amdahl, forensics reconcile, rules).
#[must_use]
pub fn build_report(input: BuildReportInput) -> XrayReport {
    let effective_groups = if input.init.telemetry_groups.is_empty() {
        preset_groups(input.init.telemetry_level)
    } else {
        input.init.telemetry_groups.clone()
    };
    let enable_placement = has_group(&effective_groups, CollectorGroup::Placement);
    let enable_github = has_group(&effective_groups, CollectorGroup::Github);
    let enable_processes = has_group(&effective_groups, CollectorGroup::Processes);
    let enable_network = has_group(&effective_groups, CollectorGroup::Network);

    let mut storage = input.init.storage;
    for end in &input.sampler_output.mount_avail {
        if let Some(m) = storage.mounts.iter_mut().find(|m| m.path == end.path) {
            m.min_avail_mib = m.min_avail_mib.min(end.min_avail_mib);
            m.end_avail_mib = end.end_avail_mib;
            if let Some(min_i) = end.min_avail_inodes {
                m.min_avail_inodes = Some(m.min_avail_inodes.map_or(min_i, |cur| cur.min(min_i)));
            }
            if end.end_avail_inodes.is_some() {
                m.end_avail_inodes = end.end_avail_inodes;
            }
        }
    }

    let cgroup = merge_cgroup_limits(input.init.cgroup, input.sampler_output.cgroup_end);

    let started_ms = input.sampler_output.started_at_ms;
    let ended_ms = input.sampler_output.ended_at_ms.max(started_ms);
    let job_duration_ms = ended_ms.saturating_sub(started_ms);

    let (step_name_source, steps) = align_and_rollup_steps(&AlignStepsInput {
        started_at_ms: started_ms,
        ended_at_ms: ended_ms,
        sample_interval_ms: input.sampler_output.collector_meta.sample_interval_ms,
        logical_cpus: input.init.hardware.logical_cpus,
        step_windows: &input.sampler_output.step_windows,
        api_steps: input.api_steps.as_ref(),
        markers: &input.markers,
        samples: &input.samples,
        mounts: &storage.mounts,
    });

    let sample_refs: Vec<&Sample1Hz> = input.samples.iter().collect();
    let disk_devices = aggregate_disk_devices(&sample_refs, &storage.mounts);
    let net_interfaces = aggregate_net_interfaces(&sample_refs);

    let mut process_spans = input.sampler_output.process_spans;
    let tool_rollups = reconcile_spans_and_build_tool_rollups(&mut process_spans, &steps);
    let linker_summary = if enable_processes {
        build_linker_summary(&process_spans)
    } else {
        None
    };
    let action_inventory = if enable_processes {
        build_action_inventory(&input.sampler_output.step_windows)
    } else {
        Vec::new()
    };
    let failure_autopsy = compute_failure_autopsy_ext(
        &steps,
        &input.samples,
        input.sampler_output.total_oom_kills,
        cgroup.as_ref(),
        &storage.mounts,
    );
    let amdahl = compute_amdahl(&steps, job_duration_ms);

    let mut forensics = input.forensics;
    let mut collector_meta = input.sampler_output.collector_meta;
    if let Some(ref mut wf) = forensics {
        reconcile_forensics_with_steps(wf, &steps, input.init.pre_started_at_ms);
        collector_meta.forensics_ms = wf.scan_duration_ms;
    }

    let runner_labels = if input.context.runner_labels.is_empty() {
        input
            .api_steps
            .as_ref()
            .map_or_else(Vec::new, |a| a.runner_labels.clone())
    } else {
        input.context.runner_labels
    };
    let runner_group = input.context.runner_group.or_else(|| {
        input
            .api_steps
            .as_ref()
            .and_then(|a| a.runner_group.clone())
    });
    let detected = if input.context.runner_provider.is_some() {
        None
    } else {
        detect_runner_provider(&ProviderDetectInput {
            annotations: &input.annotations,
            runner_labels: &runner_labels,
            provider_env_hints: &input.context.provider_env_hints,
            runner_name: input.context.runner_name.as_deref(),
            runner_environment: input.context.runner_environment.as_deref(),
            hardware: &input.init.hardware,
        })
    };
    let (runner_provider, runner_provider_confidence, runner_provider_evidence) =
        if let Some(provider) = input.context.runner_provider {
            (
                Some(provider),
                input.context.runner_provider_confidence,
                input.context.runner_provider_evidence,
            )
        } else if let Some(d) = detected {
            (Some(d.provider), Some(d.confidence), d.evidence)
        } else {
            (None, None, Vec::new())
        };

    let mut hardware = input.init.hardware;
    let placement = if enable_placement {
        let p = resolve_machine_placement(&PlacementResolveInput {
            annotations: &input.annotations,
            placement_hints: input.placement_hints.as_ref(),
            local_placement: input.init.local_placement.as_ref(),
            provider_region_hints: &input.context.provider_region_hints,
            runner_labels: &runner_labels,
            runner_provider: runner_provider.as_deref(),
            hardware: &hardware,
        });
        if let Some(ref pl) = p {
            if hardware.region_hint.is_none() {
                hardware.region_hint.clone_from(&pl.region);
            }
            if hardware.asn_hint.is_none() {
                hardware.asn_hint = pl.asn;
            }
        }
        p
    } else {
        None
    };

    let network_health = if enable_network {
        let mut nh = input.sampler_output.network_health;
        if let Some(hints) = input.placement_hints.as_ref() {
            if !hints.passive_rtts.is_empty() {
                let target = nh.get_or_insert_with(Default::default);
                target.passive_rtts.clone_from(&hints.passive_rtts);
            }
        }
        nh
    } else {
        None
    };

    // Extract queue wait, setup overhead, and critical-path metrics from the single Jobs API response.
    let (
        job_id,
        job_html_url,
        runner_id,
        runner_group_id,
        queue_wait_ms,
        setup_job_ms,
        workflow_job_count,
        workflow_failed_jobs,
        workflow_critical_path_share,
    ) = if enable_github {
        if let Some(api) = input.api_steps.as_ref() {
            let created_ms = api.created_at.as_deref().and_then(parse_rfc3339_utc_ms);
            let started_api_ms = api.started_at.as_deref().and_then(parse_rfc3339_utc_ms);
            let queue_wait = match (created_ms, started_api_ms) {
                (Some(c), Some(s)) if s >= c => Some(s - c),
                _ => None,
            };
            let setup_ms = api
                .steps
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case("Set up job"))
                .and_then(|s| s.started_at.as_deref().and_then(parse_rfc3339_utc_ms))
                .and_then(|s_ms| {
                    (input.init.pre_started_at_ms >= s_ms)
                        .then_some(input.init.pre_started_at_ms - s_ms)
                });
            let crit_share = match (api.workflow_earliest_start_ms, api.workflow_latest_end_ms) {
                (Some(e), Some(l)) if l > e => {
                    let wf_span = l - e;
                    Some(
                        ((job_duration_ms as f64 / wf_span as f64).clamp(0.0, 1.0) * 1000.0)
                            .round()
                            / 1000.0,
                    )
                }
                _ => None,
            };
            (
                api.job_id,
                api.job_html_url.clone(),
                api.runner_id,
                api.runner_group_id,
                queue_wait,
                setup_ms,
                api.workflow_job_count,
                api.workflow_failed_jobs,
                crit_share,
            )
        } else {
            (None, None, None, None, None, None, None, None, None)
        }
    } else {
        (None, None, None, None, None, None, None, None, None)
    };

    let git_sha = input
        .context
        .git_sha
        .or_else(|| input.api_steps.as_ref().and_then(|a| a.head_sha.clone()));
    let git_head_ref = input
        .context
        .git_head_ref
        .or_else(|| input.api_steps.as_ref().and_then(|a| a.head_branch.clone()));

    let job_name = input
        .context
        .job_name
        .or_else(|| input.api_steps.and_then(|a| a.job_name));

    let mut report = XrayReport {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: input.init.xray_version,
        telemetry_level: input.init.telemetry_level,
        telemetry_groups: input.init.telemetry_groups,
        run_context: RunContext {
            repository: input.context.repository,
            repository_id: None,
            workflow: input.context.workflow,
            job_id_hint: input.context.job_id_hint,
            job_name,
            run_id: input.context.run_id,
            run_attempt: input.context.run_attempt,
            event_name: input.context.event_name,
            git_ref: input.context.git_ref,
            runner_name: input.context.runner_name,
            runner_os: input.context.runner_os,
            runner_arch: input.context.runner_arch,
            runner_image_os: input.context.runner_image_os,
            runner_image_version: input.context.runner_image_version,
            runner_environment: input.context.runner_environment,
            runner_labels,
            runner_group,
            runner_provider,
            runner_provider_confidence,
            runner_provider_evidence,
            git_sha,
            git_base_ref: input.context.git_base_ref,
            git_head_ref,
            git_ref_type: input.context.git_ref_type,
            workflow_ref: input.context.workflow_ref,
            run_number: input.context.run_number,
            actor_kind: input.context.actor_kind,
            job_id,
            job_html_url,
            runner_id,
            runner_group_id,
            queue_wait_ms,
            setup_job_ms,
            workflow_job_count,
            workflow_failed_jobs,
            workflow_critical_path_share,
            repository_visibility: input.context.repository_visibility,
            action_inventory,
            step_name_source,
            pre_started_at_utc: input.init.pre_started_at_utc,
            post_ended_at_utc: input.post_ended_at_utc,
            job_duration_ms,
        },
        hardware,
        placement,
        cgroup,
        storage,
        samples: input.samples,
        steps,
        process_spans,
        workspace_forensics: forensics,
        amdahl: Some(amdahl),
        tool_rollups,
        linker_summary,
        network_health,
        tool_traces: input.tool_traces,
        failure_autopsy,
        disk_devices,
        net_interfaces,
        annotations: input.annotations,
        findings: Vec::new(),
        collector_meta,
    };

    report.findings = evaluate_findings(&report);
    report
}

fn merge_cgroup_limits(
    start: Option<CgroupLimits>,
    end: Option<CgroupLimits>,
) -> Option<CgroupLimits> {
    match (start, end) {
        (None, None) => None,
        (Some(s), None) => Some(s),
        (None, Some(e)) => Some(e),
        (Some(s), Some(e)) => Some(CgroupLimits {
            version: e.version.max(s.version),
            in_container: s.in_container || e.in_container,
            cpu_quota_cores: e.cpu_quota_cores.or(s.cpu_quota_cores),
            mem_limit_mib: e.mem_limit_mib.or(s.mem_limit_mib),
            cpu_throttled_periods: match (s.cpu_throttled_periods, e.cpu_throttled_periods) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
            cpu_throttled_ms: match (s.cpu_throttled_ms, e.cpu_throttled_ms) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
            mem_peak_mib: e.mem_peak_mib.or(s.mem_peak_mib),
            mem_oom_events: match (s.mem_oom_events, e.mem_oom_events) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
            mem_oom_kill_events: match (s.mem_oom_kill_events, e.mem_oom_kill_events) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
            mem_high_events: match (s.mem_high_events, e.mem_high_events) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
            mem_max_events: match (s.mem_max_events, e.mem_max_events) {
                (Some(a), Some(b)) => Some(b.saturating_sub(a)),
                (None, x) | (x, None) => x,
            },
        }),
    }
}

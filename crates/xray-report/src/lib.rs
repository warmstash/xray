//! Bounded workspace forensics, step alignment, Amdahl analysis, deterministic rules,
//! and Markdown summary rendering for `warmstash/xray`.

pub mod badges;
pub mod buckets;
pub mod forensics;
pub mod markdown;
pub mod rules;
pub mod skus;
pub mod steps;

use std::path::PathBuf;

use thiserror::Error;
use xray_protocol::{
    ApiStepsInput, InitState, RunContext, RunContextInput, Sample1Hz, SamplerRunOutput,
    WorkspaceForensics, XrayReport, SCHEMA_VERSION,
};

pub use badges::{badge_display_label, classify_bottleneck_badge};
pub use buckets::{bucket_display_label, classify_step_bucket, compute_amdahl};
pub use forensics::{reconcile_forensics_with_steps, run_workspace_forensics};
pub use markdown::render_markdown_summary;
pub use rules::evaluate_findings;
pub use skus::{lookup_sku_info, SkuReference};
pub use steps::{align_and_rollup_steps, parse_rfc3339_utc_ms, AlignStepsInput};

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
    pub context: RunContextInput,
    pub post_ended_at_utc: Option<String>,
}

/// Assembles a complete canonical `XrayReport` (step alignment, Amdahl, forensics reconcile, rules).
#[must_use]
pub fn build_report(input: BuildReportInput) -> XrayReport {
    let mut storage = input.init.storage;
    for end in &input.sampler_output.mount_avail {
        if let Some(m) = storage.mounts.iter_mut().find(|m| m.path == end.path) {
            m.min_avail_mib = m.min_avail_mib.min(end.min_avail_mib);
            m.end_avail_mib = end.end_avail_mib;
        }
    }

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
        samples: &input.samples,
    });

    let amdahl = compute_amdahl(&steps, job_duration_ms);

    let mut forensics = input.forensics;
    let mut collector_meta = input.sampler_output.collector_meta;
    if let Some(ref mut wf) = forensics {
        reconcile_forensics_with_steps(wf, &steps, input.init.pre_started_at_ms);
        collector_meta.forensics_ms = wf.scan_duration_ms;
    }

    let job_name = input
        .context
        .job_name
        .or_else(|| input.api_steps.and_then(|a| a.job_name));

    let mut report = XrayReport {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: input.init.xray_version,
        telemetry_level: input.init.telemetry_level,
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
            step_name_source,
            pre_started_at_utc: input.init.pre_started_at_utc,
            post_ended_at_utc: input.post_ended_at_utc,
            job_duration_ms,
        },
        hardware: input.init.hardware,
        storage,
        samples: input.samples,
        steps,
        process_spans: input.sampler_output.process_spans,
        workspace_forensics: forensics,
        amdahl: Some(amdahl),
        findings: Vec::new(),
        collector_meta,
    };

    report.findings = evaluate_findings(&report);
    report
}

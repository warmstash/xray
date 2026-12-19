//! `warmstash/xray` CLI binary (`init`, `sample`, `forensics`, and `report`).
//!
//! Uses a tiny zero-dependency argument parser to keep the compressed release binary well under
//! the 400 KiB `.zst` budget.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use xray_protocol::{
    ApiStepsInput, BottleneckBadge, CollectorMeta, RunContextInput, Sample1Hz, SamplerRunOutput,
    TelemetryLevel, WorkspaceForensics, SCHEMA_VERSION,
};
use xray_report::{
    build_report, render_markdown_summary, run_workspace_forensics, BuildReportInput,
};
use xray_sampler::hardware::utc_now_ms;
use xray_sampler::proc_parsers::format_rfc3339_utc_ms;
use xray_sampler::{
    capture_init_state, load_init_state, run_sampler_daemon, write_json_atomic, DaemonConfig,
};

const TOP_USAGE: &str = "\
warmstash/xray job-local runner flight recorder

Usage:
  xray <COMMAND> [OPTIONS]

Commands:
  init       Capture hardware/storage fingerprint and Runner.Worker PID
  sample     Run background /proc, PSI, disk, net, and process-tree sampling
  forensics  Run bounded read-only workspace forensics (<100 ms budget)
  report     Build canonical xray-report.json and Markdown summary

Options:
  -h, --help     Print help
  -V, --version  Print version
";

const INIT_USAGE: &str = "\
Usage: xray init --state-dir <DIR> [--workspace <DIR>] [--telemetry-level standard|minimal]
";
const SAMPLE_USAGE: &str = "\
Usage: xray sample --state-dir <DIR> [--interval-ms <MS>] [--proc-interval-ms <MS>]
                   [--telemetry-level standard|minimal] [--watch-pid <PID>]
                   [--max-duration-ms <MS>]
";
const FORENSICS_USAGE: &str = "\
Usage: xray forensics --state-dir <DIR> [--workspace <DIR>] [--telemetry-level standard|minimal]
";
const REPORT_USAGE: &str = "\
Usage: xray report --state-dir <DIR> [--out-json <PATH>] [--out-md <PATH>]
                   [--api-steps <PATH>] [--context-json <PATH>]
                   [--summary-title <STR>] [--workspace <DIR>] [--run-forensics]
";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help(&'static str),
    Version,
    Init {
        state_dir: PathBuf,
        workspace: Option<PathBuf>,
        telemetry_level: TelemetryLevel,
    },
    Sample {
        state_dir: PathBuf,
        interval_ms: u64,
        proc_interval_ms: u64,
        telemetry_level: Option<TelemetryLevel>,
        watch_pid: Option<u32>,
        max_duration_ms: Option<u64>,
    },
    Forensics {
        state_dir: PathBuf,
        workspace: Option<PathBuf>,
        telemetry_level: TelemetryLevel,
    },
    Report(ReportArgs),
}

#[derive(Debug, PartialEq, Eq)]
struct ReportArgs {
    state_dir: PathBuf,
    out_json: Option<PathBuf>,
    out_md: Option<PathBuf>,
    api_steps: Option<PathBuf>,
    context_json: Option<PathBuf>,
    summary_title: Option<String>,
    workspace: Option<PathBuf>,
    run_forensics: bool,
}

#[derive(Debug, Serialize)]
struct InitSummary<'a> {
    cpu_model: &'a str,
    logical_cpus: u32,
    root_disk: Option<&'a str>,
    kernel_release: &'a str,
    runner_worker_pid: Option<u32>,
    init_path: String,
}

#[derive(Debug, Serialize)]
struct ForensicsSummary {
    scanned: bool,
    scan_duration_ms: u64,
    truncated: bool,
    forensics_path: String,
}

#[derive(Debug, Serialize)]
struct ReportCliSummary {
    report_json_path: String,
    report_md_path: String,
    avg_active_cores: f64,
    peak_mem_used_mib: u64,
    min_root_avail_mib: Option<u64>,
    net_rx_mib: f64,
    net_tx_mib: f64,
    top_bottleneck: String,
    findings_count: usize,
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let action = match parse_cli_args(&raw_args) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("xray error: {msg}\n\n{TOP_USAGE}");
            return ExitCode::from(2);
        }
    };

    let result = match action {
        CliAction::Help(text) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        CliAction::Version => {
            println!("xray {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        CliAction::Init {
            state_dir,
            workspace,
            telemetry_level,
        } => run_init(&state_dir, workspace.as_deref(), telemetry_level),
        CliAction::Sample {
            state_dir,
            interval_ms,
            proc_interval_ms,
            telemetry_level,
            watch_pid,
            max_duration_ms,
        } => run_sample(
            &state_dir,
            interval_ms,
            proc_interval_ms,
            telemetry_level,
            watch_pid,
            max_duration_ms,
        ),
        CliAction::Forensics {
            state_dir,
            workspace,
            telemetry_level,
        } => run_forensics(&state_dir, workspace.as_deref(), telemetry_level),
        CliAction::Report(args) => run_report(args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xray error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_cli_args(args: &[String]) -> Result<CliAction, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err("missing subcommand".to_string());
    };
    match first {
        "-h" | "--help" => Ok(CliAction::Help(TOP_USAGE)),
        "-V" | "--version" => Ok(CliAction::Version),
        "init" => parse_init(&args[1..]),
        "sample" => parse_sample(&args[1..]),
        "forensics" => parse_forensics(&args[1..]),
        "report" => parse_report(&args[1..]),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

fn next_flag_value<'a>(
    flag: &str,
    inline: Option<&'a str>,
    iter: &mut std::slice::Iter<'a, String>,
) -> Result<&'a str, String> {
    if let Some(val) = inline {
        return Ok(val);
    }
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    match arg.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (arg, None),
    }
}

fn parse_telemetry_level(val: &str) -> Result<TelemetryLevel, String> {
    match val {
        "standard" => Ok(TelemetryLevel::Standard),
        "minimal" => Ok(TelemetryLevel::Minimal),
        other => Err(format!(
            "invalid --telemetry-level '{other}' (expected 'standard' or 'minimal')"
        )),
    }
}

fn parse_u64(flag: &str, val: &str) -> Result<u64, String> {
    val.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: '{val}'"))
}

fn parse_u32(flag: &str, val: &str) -> Result<u32, String> {
    val.parse::<u32>()
        .map_err(|_| format!("invalid integer for {flag}: '{val}'"))
}

fn parse_init(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut telemetry_level = TelemetryLevel::Standard;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(INIT_USAGE)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--telemetry-level" => {
                telemetry_level = parse_telemetry_level(next_flag_value(flag, inline, &mut iter)?)?;
            }
            other => return Err(format!("unknown option '{other}' for init")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Init {
        state_dir,
        workspace,
        telemetry_level,
    })
}

fn parse_sample(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut interval_ms = 1000u64;
    let mut proc_interval_ms = 250u64;
    let mut telemetry_level = None;
    let mut watch_pid = None;
    let mut max_duration_ms = None;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(SAMPLE_USAGE)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--interval-ms" => {
                interval_ms = parse_u64(flag, next_flag_value(flag, inline, &mut iter)?)?;
            }
            "--proc-interval-ms" => {
                proc_interval_ms = parse_u64(flag, next_flag_value(flag, inline, &mut iter)?)?;
            }
            "--telemetry-level" => {
                telemetry_level = Some(parse_telemetry_level(next_flag_value(
                    flag, inline, &mut iter,
                )?)?);
            }
            "--watch-pid" => {
                watch_pid = Some(parse_u32(flag, next_flag_value(flag, inline, &mut iter)?)?);
            }
            "--max-duration-ms" => {
                max_duration_ms = Some(parse_u64(flag, next_flag_value(flag, inline, &mut iter)?)?);
            }
            other => return Err(format!("unknown option '{other}' for sample")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Sample {
        state_dir,
        interval_ms,
        proc_interval_ms,
        telemetry_level,
        watch_pid,
        max_duration_ms,
    })
}

fn parse_forensics(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut telemetry_level = TelemetryLevel::Standard;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(FORENSICS_USAGE)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--telemetry-level" => {
                telemetry_level = parse_telemetry_level(next_flag_value(flag, inline, &mut iter)?)?;
            }
            other => return Err(format!("unknown option '{other}' for forensics")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Forensics {
        state_dir,
        workspace,
        telemetry_level,
    })
}

fn parse_report(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut out_json = None;
    let mut out_md = None;
    let mut api_steps = None;
    let mut context_json = None;
    let mut summary_title = None;
    let mut workspace = None;
    let mut run_forensics = false;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(REPORT_USAGE)),
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--out-json" => {
                out_json = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--out-md" => {
                out_md = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--api-steps" => {
                api_steps = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--context-json" => {
                context_json = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--summary-title" => {
                summary_title = Some(next_flag_value(flag, inline, &mut iter)?.to_string());
            }
            "--workspace" => {
                workspace = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--run-forensics" => {
                if inline.is_some() {
                    return Err("--run-forensics does not accept a value".to_string());
                }
                run_forensics = true;
            }
            other => return Err(format!("unknown option '{other}' for report")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Report(ReportArgs {
        state_dir,
        out_json,
        out_md,
        api_steps,
        context_json,
        summary_title,
        workspace,
        run_forensics,
    }))
}

fn run_init(
    state_dir: &Path,
    workspace: Option<&Path>,
    telemetry_level: TelemetryLevel,
) -> Result<(), Box<dyn std::error::Error>> {
    let init = capture_init_state(workspace, telemetry_level, env!("CARGO_PKG_VERSION"))?;
    let init_path = state_dir.join("init.json");
    write_json_atomic(&init_path, &init)?;

    let root_disk = init
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/")
        .and_then(|m| m.parent_block_dev.as_deref());

    let summary = InitSummary {
        cpu_model: &init.hardware.cpu_model,
        logical_cpus: init.hardware.logical_cpus,
        root_disk,
        kernel_release: &init.hardware.kernel_release,
        runner_worker_pid: init.runner_worker_pid,
        init_path: init_path.to_string_lossy().into_owned(),
    };
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn run_sample(
    state_dir: &Path,
    interval_ms: u64,
    proc_interval_ms: u64,
    telemetry_level_override: Option<TelemetryLevel>,
    watch_pid: Option<u32>,
    max_duration_ms: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let init_path = state_dir.join("init.json");
    let init_state = if init_path.exists() {
        load_init_state(&init_path)?
    } else {
        let fallback_level = telemetry_level_override.unwrap_or(TelemetryLevel::Standard);
        let init = capture_init_state(None, fallback_level, env!("CARGO_PKG_VERSION"))?;
        write_json_atomic(&init_path, &init)?;
        init
    };

    let telemetry_level = telemetry_level_override.unwrap_or(init_state.telemetry_level);
    let _output = run_sampler_daemon(&DaemonConfig {
        state_dir: state_dir.to_path_buf(),
        init_state,
        sample_interval_ms: interval_ms,
        proc_poll_interval_ms: proc_interval_ms,
        telemetry_level,
        watch_pid,
        max_duration_ms,
    })?;
    Ok(())
}

fn run_forensics(
    state_dir: &Path,
    workspace: Option<&Path>,
    telemetry_level: TelemetryLevel,
) -> Result<(), Box<dyn std::error::Error>> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let forensics = run_workspace_forensics(workspace, home.as_deref(), telemetry_level);
    let out_path = state_dir.join("forensics.json");
    write_json_atomic(&out_path, &forensics)?;

    let summary = ForensicsSummary {
        scanned: forensics.scanned,
        scan_duration_ms: forensics.scan_duration_ms,
        truncated: forensics.truncated,
        forensics_path: out_path.to_string_lossy().into_owned(),
    };
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn run_report(args: ReportArgs) -> Result<(), Box<dyn std::error::Error>> {
    let init = load_init_state(&args.state_dir.join("init.json"))?;
    let (samples, sample_parse_warnings) =
        load_samples_defensive(&args.state_dir.join("samples.jsonl"));
    let mut warnings = sample_parse_warnings;

    let meta_path = args.state_dir.join("sampler-meta.json");
    let mut sampler_output = if meta_path.exists() {
        let bytes = fs::read(&meta_path)?;
        match serde_json::from_slice::<SamplerRunOutput>(&bytes) {
            Ok(out) => out,
            Err(err) => {
                warnings.push(format!("failed parsing sampler-meta.json: {err}"));
                fallback_sampler_output(init.pre_started_at_ms, &samples)
            }
        }
    } else {
        warnings.push("sampler-meta.json missing; rendered from partial trace".to_string());
        fallback_sampler_output(init.pre_started_at_ms, &samples)
    };
    sampler_output.collector_meta.warnings.extend(warnings);

    let forensics_path = args.state_dir.join("forensics.json");
    let forensics: Option<WorkspaceForensics> = if forensics_path.exists() {
        fs::read(&forensics_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    } else if args.run_forensics {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Some(run_workspace_forensics(
            args.workspace.as_deref(),
            home.as_deref(),
            init.telemetry_level,
        ))
    } else {
        None
    };

    let api_steps: Option<ApiStepsInput> = if let Some(ref p) = args.api_steps {
        match fs::read(p).and_then(|b| {
            serde_json::from_slice::<ApiStepsInput>(&b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                sampler_output
                    .collector_meta
                    .warnings
                    .push(format!("ignored --api-steps: {err}"));
                None
            }
        }
    } else {
        None
    };

    let mut context: RunContextInput = if let Some(ref p) = args.context_json {
        fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    } else {
        RunContextInput::default()
    };
    overlay_gha_env(&mut context);

    let post_ended_at_utc = Some(format_rfc3339_utc_ms(utc_now_ms()));
    let report = build_report(BuildReportInput {
        init,
        sampler_output,
        samples,
        forensics,
        api_steps,
        context,
        post_ended_at_utc,
    });
    let markdown = render_markdown_summary(&report, args.summary_title.as_deref());

    let out_json = args
        .out_json
        .unwrap_or_else(|| args.state_dir.join("xray-report.json"));
    let out_md = args
        .out_md
        .unwrap_or_else(|| args.state_dir.join("xray-summary.md"));
    write_json_atomic(&out_json, &report)?;
    write_text_atomic(&out_md, &markdown)?;

    let interval_s = report.collector_meta.sample_interval_ms.max(1) as f64 / 1000.0;
    let avg_active_cores = if report.samples.is_empty() {
        0.0
    } else {
        round2(
            report.samples.iter().map(|s| s.active_cores).sum::<f64>()
                / report.samples.len() as f64,
        )
    };
    let peak_mem_used_mib = report
        .samples
        .iter()
        .map(|s| s.mem_used_mib)
        .max()
        .unwrap_or(0);
    let min_root_avail_mib = report
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/")
        .map(|m| m.min_avail_mib);
    let net_rx_mib = round2(
        report
            .samples
            .iter()
            .map(|s| s.net_rx_kib_s as f64 * interval_s / 1024.0)
            .sum::<f64>(),
    );
    let net_tx_mib = round2(
        report
            .samples
            .iter()
            .map(|s| s.net_tx_kib_s as f64 * interval_s / 1024.0)
            .sum::<f64>(),
    );
    let top_bottleneck = report
        .steps
        .iter()
        .filter(|s| s.bottleneck_badge != BottleneckBadge::None)
        .max_by_key(|s| s.duration_ms)
        .map_or_else(
            || "none".to_string(),
            |s| bottleneck_snake_case(s.bottleneck_badge).to_string(),
        );

    let summary = ReportCliSummary {
        report_json_path: out_json.to_string_lossy().into_owned(),
        report_md_path: out_md.to_string_lossy().into_owned(),
        avg_active_cores,
        peak_mem_used_mib,
        min_root_avail_mib,
        net_rx_mib,
        net_tx_mib,
        top_bottleneck,
        findings_count: report.findings.len(),
    };
    println!("{}", serde_json::to_string(&summary)?);
    Ok(())
}

fn load_samples_defensive(path: &Path) -> (Vec<Sample1Hz>, Vec<String>) {
    let mut warnings = Vec::new();
    let Ok(text) = fs::read_to_string(path) else {
        warnings.push("samples.jsonl missing or unreadable".to_string());
        return (Vec::new(), warnings);
    };
    let mut samples = Vec::new();
    let mut bad_lines = 0u64;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<Sample1Hz>(trimmed) {
            Ok(s) => samples.push(s),
            Err(_) => bad_lines += 1,
        }
    }
    if bad_lines > 0 {
        warnings.push(format!(
            "skipped {bad_lines} malformed or truncated line(s) in samples.jsonl"
        ));
    }
    (samples, warnings)
}

fn fallback_sampler_output(started_at_ms: u64, samples: &[Sample1Hz]) -> SamplerRunOutput {
    let ended_at_ms = samples
        .last()
        .map_or_else(utc_now_ms, |s| started_at_ms.saturating_add(s.t_ms));
    SamplerRunOutput {
        schema_version: SCHEMA_VERSION.to_string(),
        started_at_ms,
        ended_at_ms,
        step_windows: Vec::new(),
        process_spans: Vec::new(),
        mount_avail: Vec::new(),
        collector_meta: CollectorMeta {
            sample_interval_ms: 1000,
            proc_poll_interval_ms: 250,
            samples_collected: samples.len() as u64,
            samples_dropped: 0,
            process_spans_total: 0,
            process_spans_capped: false,
            sampler_cpu_ms: 0,
            sampler_cpu_pct: 0.0,
            sampler_peak_rss_kib: 0,
            forensics_ms: 0,
            warnings: Vec::new(),
        },
    }
}

/// Overlays only fixed allowlisted GitHub Actions metadata environment variables.
fn overlay_gha_env(ctx: &mut RunContextInput) {
    let fill = |slot: &mut Option<String>, key: &str| {
        if slot.is_none() {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    *slot = Some(trimmed.to_string());
                }
            }
        }
    };
    fill(&mut ctx.repository, "GITHUB_REPOSITORY");
    fill(&mut ctx.workflow, "GITHUB_WORKFLOW");
    fill(&mut ctx.job_id_hint, "GITHUB_JOB");
    if ctx.run_id.is_none() {
        ctx.run_id = std::env::var("GITHUB_RUN_ID")
            .ok()
            .and_then(|v| v.trim().parse().ok());
    }
    if ctx.run_attempt.is_none() {
        ctx.run_attempt = std::env::var("GITHUB_RUN_ATTEMPT")
            .ok()
            .and_then(|v| v.trim().parse().ok());
    }
    fill(&mut ctx.event_name, "GITHUB_EVENT_NAME");
    fill(&mut ctx.git_ref, "GITHUB_REF");
    fill(&mut ctx.runner_name, "RUNNER_NAME");
    fill(&mut ctx.runner_os, "RUNNER_OS");
    fill(&mut ctx.runner_arch, "RUNNER_ARCH");
    fill(&mut ctx.runner_image_os, "ImageOS");
    fill(&mut ctx.runner_image_version, "ImageVersion");
}

fn write_text_atomic(path: &Path, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, text)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(Box::new(err));
    }
    Ok(())
}

const fn bottleneck_snake_case(b: BottleneckBadge) -> &'static str {
    match b {
        BottleneckBadge::MemoryPsiPressure => "memory_psi_pressure",
        BottleneckBadge::DiskIoBound => "disk_io_bound",
        BottleneckBadge::CpuSaturatedMulti => "cpu_saturated_multi",
        BottleneckBadge::SingleCoreBound => "single_core_bound",
        BottleneckBadge::NetworkMirrorBound => "network_mirror_bound",
        BottleneckBadge::IdleExternalWait => "idle_external_wait",
        BottleneckBadge::BalancedLight => "balanced_light",
        BottleneckBadge::None => "none",
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn parses_all_four_subcommands_and_eq_syntax() {
        assert_eq!(
            parse_cli_args(&s(&[
                "init",
                "--state-dir=/tmp/st",
                "--workspace",
                "/ws",
                "--telemetry-level=minimal"
            ]))
            .unwrap(),
            CliAction::Init {
                state_dir: PathBuf::from("/tmp/st"),
                workspace: Some(PathBuf::from("/ws")),
                telemetry_level: TelemetryLevel::Minimal,
            }
        );

        assert_eq!(
            parse_cli_args(&s(&[
                "sample",
                "--state-dir",
                "/tmp/st",
                "--interval-ms=500",
                "--proc-interval-ms",
                "125",
                "--watch-pid=42",
                "--max-duration-ms=3000"
            ]))
            .unwrap(),
            CliAction::Sample {
                state_dir: PathBuf::from("/tmp/st"),
                interval_ms: 500,
                proc_interval_ms: 125,
                telemetry_level: None,
                watch_pid: Some(42),
                max_duration_ms: Some(3000),
            }
        );

        assert_eq!(
            parse_cli_args(&s(&[
                "forensics",
                "--state-dir",
                "/tmp/st",
                "--workspace=/repo"
            ]))
            .unwrap(),
            CliAction::Forensics {
                state_dir: PathBuf::from("/tmp/st"),
                workspace: Some(PathBuf::from("/repo")),
                telemetry_level: TelemetryLevel::Standard,
            }
        );

        assert_eq!(
            parse_cli_args(&s(&[
                "report",
                "--state-dir=/tmp/st",
                "--out-json",
                "/tmp/r.json",
                "--out-md=/tmp/r.md",
                "--api-steps",
                "/tmp/steps.json",
                "--context-json=/tmp/ctx.json",
                "--summary-title=My Title",
                "--workspace",
                "/repo",
                "--run-forensics"
            ]))
            .unwrap(),
            CliAction::Report(ReportArgs {
                state_dir: PathBuf::from("/tmp/st"),
                out_json: Some(PathBuf::from("/tmp/r.json")),
                out_md: Some(PathBuf::from("/tmp/r.md")),
                api_steps: Some(PathBuf::from("/tmp/steps.json")),
                context_json: Some(PathBuf::from("/tmp/ctx.json")),
                summary_title: Some("My Title".to_string()),
                workspace: Some(PathBuf::from("/repo")),
                run_forensics: true,
            })
        );
    }

    #[test]
    fn handles_help_version_missing_state_dir_and_unknown_flags() {
        assert_eq!(
            parse_cli_args(&s(&["--help"])).unwrap(),
            CliAction::Help(TOP_USAGE)
        );
        assert_eq!(
            parse_cli_args(&s(&["report", "--help"])).unwrap(),
            CliAction::Help(REPORT_USAGE)
        );
        assert_eq!(
            parse_cli_args(&s(&["--version"])).unwrap(),
            CliAction::Version
        );
        assert!(parse_cli_args(&s(&["init"])).is_err());
        assert!(parse_cli_args(&s(&["sample", "--state-dir", "/tmp", "--bogus"])).is_err());
        assert!(
            parse_cli_args(&s(&["report", "--state-dir", "/tmp", "--run-forensics=1"])).is_err()
        );
        assert!(parse_cli_args(&s(&["unknown"])).is_err());
    }
}

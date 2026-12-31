//! `warmstash/xray` CLI binary (`init`, `sample`, `forensics`, `mark`, `diff`, and `report`).
//!
//! Uses a tiny zero-dependency argument parser to keep the compressed release binary well under
//! the 600 KiB `.zst` budget.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use xray_protocol::{
    has_group, preset_groups, resolve_collector_groups, AnnotationEntry, ApiStepsInput,
    BottleneckBadge, CollectorGroup, CollectorMeta, DiskTransport, PlacementHintsInput,
    RunContextInput, Sample1Hz, SamplerRunOutput, StageMarker, TelemetryLevel, WorkspaceForensics,
    SCHEMA_VERSION,
};
use xray_report::{
    build_report, diff_report_inputs, parse_annotations_text, parse_markers_text,
    render_diff_markdown, render_html_report_from_json, render_markdown_summary, run_tool_traces,
    run_workspace_forensics_ext, BuildReportInput, DiffReportInput,
};
use xray_sampler::hardware::{ensure_private_state_dir, utc_now_ms, write_bytes_atomic_private};
use xray_sampler::proc_parsers::format_rfc3339_utc_ms;
use xray_sampler::{
    capture_init_state_with_groups, load_init_state, run_sampler_daemon, write_json_atomic,
    DaemonConfig,
};

const XRAY_VERSION: &str = match option_env!("XRAY_VERSION") {
    Some(v) => {
        if v.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            v
        }
    }
    None => env!("CARGO_PKG_VERSION"),
};

const TOP_USAGE: &str = "\
warmstash/xray job-local runner flight recorder

Usage:
  xray <COMMAND> [OPTIONS]

Commands:
  init       Capture hardware/storage fingerprint and Runner.Worker PID
  sample     Run background /proc, PSI, disk, net, and process-tree sampling
  forensics  Run bounded read-only workspace forensics (<100 ms budget)
  mark       Append a timestamped sub-stage marker to $XRAY_MARKER_FILE
  annotate   Append structured key=value metadata to $XRAY_ANNOTATIONS_FILE
  diff       Compare two xray-report.json files (SKU-aware)
  report     Build canonical xray-report.json, Markdown summary, and HTML timeline

Options:
  -h, --help     Print help
  -V, --version  Print version
";

const INIT_USAGE: &str = "\
Usage: xray init --state-dir <DIR> [--workspace <DIR>] [--telemetry-level minimal|lite|standard|deep] [--collect <SPEC>]
";
const SAMPLE_USAGE: &str = "\
Usage: xray sample --state-dir <DIR> [--interval-ms <MS>] [--proc-interval-ms <MS>]
                   [--telemetry-level minimal|lite|standard|deep] [--collect <SPEC>]
                   [--watch-pid <PID>] [--max-duration-ms <MS>]
";
const FORENSICS_USAGE: &str = "\
Usage: xray forensics --state-dir <DIR> [--workspace <DIR>] [--telemetry-level minimal|lite|standard|deep] [--collect <SPEC>]
";
const MARK_USAGE: &str = "\
Usage: xray mark <LABEL> [--file <PATH>]
";
const ANNOTATE_USAGE: &str = "\
Usage: xray annotate <KEY=VALUE>... [--file <PATH>]
";
const DIFF_USAGE: &str = "\
Usage: xray diff <BASE_JSON> <HEAD_JSON> [--format md|json] [--out <PATH>]
";
const REPORT_USAGE: &str = "\
Usage: xray report --state-dir <DIR> [--out-json <PATH>] [--out-md <PATH>] [--out-html <PATH>]
                   [--markers <PATH>] [--annotations <PATH>] [--api-steps <PATH>]
                   [--placement-json <PATH>] [--context-json <PATH>] [--summary-title <STR>]
                   [--workspace <DIR>] [--run-forensics]
";

#[derive(Debug, PartialEq, Eq)]
enum DiffFormat {
    Markdown,
    Json,
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help(&'static str),
    Version,
    Init {
        state_dir: PathBuf,
        workspace: Option<PathBuf>,
        telemetry_level: TelemetryLevel,
        collect: Option<String>,
    },
    Sample {
        state_dir: PathBuf,
        interval_ms: u64,
        proc_interval_ms: u64,
        telemetry_level: Option<TelemetryLevel>,
        collect: Option<String>,
        watch_pid: Option<u32>,
        max_duration_ms: Option<u64>,
    },
    Forensics {
        state_dir: PathBuf,
        workspace: Option<PathBuf>,
        telemetry_level: TelemetryLevel,
        collect: Option<String>,
    },
    Mark {
        label: String,
        file: Option<PathBuf>,
    },
    Annotate {
        pairs: Vec<(String, String)>,
        file: Option<PathBuf>,
    },
    Diff {
        base_json: PathBuf,
        head_json: PathBuf,
        format: DiffFormat,
        out: Option<PathBuf>,
    },
    Report(ReportArgs),
}

#[derive(Debug, PartialEq, Eq)]
struct ReportArgs {
    state_dir: PathBuf,
    out_json: Option<PathBuf>,
    out_md: Option<PathBuf>,
    out_html: Option<PathBuf>,
    markers: Option<PathBuf>,
    annotations: Option<PathBuf>,
    api_steps: Option<PathBuf>,
    placement_json: Option<PathBuf>,
    context_json: Option<PathBuf>,
    summary_title: Option<String>,
    workspace: Option<PathBuf>,
    run_forensics: bool,
}

#[derive(Debug, Serialize)]
struct InitSummary<'a> {
    cpu_model: &'a str,
    cpu_sku_key: Option<&'a str>,
    cpu_sku_tier: Option<&'a str>,
    logical_cpus: u32,
    root_disk: Option<&'a str>,
    root_disk_transport: &'static str,
    has_ephemeral_mnt: bool,
    kernel_release: &'a str,
    runner_worker_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_provider: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_region: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_zone: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_type: Option<&'a str>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    report_html_path: Option<String>,
    avg_active_cores: f64,
    peak_mem_used_mib: u64,
    min_root_avail_mib: Option<u64>,
    net_rx_mib: f64,
    net_tx_mib: f64,
    top_bottleneck: String,
    findings_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    runner_zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_wait_ms: Option<u64>,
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
            println!("xray {XRAY_VERSION}");
            return ExitCode::SUCCESS;
        }
        CliAction::Init {
            state_dir,
            workspace,
            telemetry_level,
            collect,
        } => run_init(
            &state_dir,
            workspace.as_deref(),
            telemetry_level,
            collect.as_deref(),
        ),
        CliAction::Sample {
            state_dir,
            interval_ms,
            proc_interval_ms,
            telemetry_level,
            collect,
            watch_pid,
            max_duration_ms,
        } => run_sample(
            &state_dir,
            interval_ms,
            proc_interval_ms,
            telemetry_level,
            collect.as_deref(),
            watch_pid,
            max_duration_ms,
        ),
        CliAction::Forensics {
            state_dir,
            workspace,
            telemetry_level,
            collect,
        } => run_forensics(
            &state_dir,
            workspace.as_deref(),
            telemetry_level,
            collect.as_deref(),
        ),
        CliAction::Mark { label, file } => run_mark(&label, file.as_deref()),
        CliAction::Annotate { pairs, file } => run_annotate(&pairs, file.as_deref()),
        CliAction::Diff {
            base_json,
            head_json,
            format,
            out,
        } => run_diff(&base_json, &head_json, &format, out.as_deref()),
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
        "mark" => parse_mark(&args[1..]),
        "annotate" => parse_annotate(&args[1..]),
        "diff" => parse_diff(&args[1..]),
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
        "minimal" => Ok(TelemetryLevel::Minimal),
        "lite" => Ok(TelemetryLevel::Lite),
        "standard" => Ok(TelemetryLevel::Standard),
        "deep" => Ok(TelemetryLevel::Deep),
        other => Err(format!(
            "invalid --telemetry-level '{other}' (expected 'minimal', 'lite', 'standard', or 'deep')"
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
    let mut collect: Option<String> = None;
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
            "--collect" => {
                collect = Some(next_flag_value(flag, inline, &mut iter)?.to_string());
            }
            other => return Err(format!("unknown option '{other}' for init")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Init {
        state_dir,
        workspace,
        telemetry_level,
        collect,
    })
}

fn parse_sample(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut interval_ms = 1000u64;
    let mut proc_interval_ms = 250u64;
    let mut telemetry_level = None;
    let mut collect: Option<String> = None;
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
            "--collect" => {
                collect = Some(next_flag_value(flag, inline, &mut iter)?.to_string());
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
        collect,
        watch_pid,
        max_duration_ms,
    })
}

fn parse_forensics(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut telemetry_level = TelemetryLevel::Standard;
    let mut collect: Option<String> = None;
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
            "--collect" => {
                collect = Some(next_flag_value(flag, inline, &mut iter)?.to_string());
            }
            other => return Err(format!("unknown option '{other}' for forensics")),
        }
    }

    let state_dir = state_dir.ok_or_else(|| "missing required --state-dir".to_string())?;
    Ok(CliAction::Forensics {
        state_dir,
        workspace,
        telemetry_level,
        collect,
    })
}

fn parse_mark(args: &[String]) -> Result<CliAction, String> {
    let mut label: Option<String> = None;
    let mut file: Option<PathBuf> = None;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(MARK_USAGE)),
            "--file" => {
                file = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for mark"));
            }
            positional => {
                if label.is_some() {
                    return Err("mark accepts exactly one <LABEL> argument".to_string());
                }
                label = Some(positional.to_string());
            }
        }
    }

    let label = label
        .filter(|l| !l.trim().is_empty())
        .ok_or_else(|| "missing required <LABEL> for mark".to_string())?;
    Ok(CliAction::Mark { label, file })
}

fn parse_annotate(args: &[String]) -> Result<CliAction, String> {
    let mut pairs = Vec::new();
    let mut file: Option<PathBuf> = None;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        if flag == "-h" || flag == "--help" {
            return Ok(CliAction::Help(ANNOTATE_USAGE));
        }
        if flag == "--file" {
            file = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            continue;
        }
        if raw.starts_with('-') {
            return Err(format!("unknown option '{raw}' for annotate"));
        }
        let Some((k, v)) = raw.split_once('=') else {
            return Err(format!("invalid annotation '{raw}' (expected KEY=VALUE)"));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(format!("empty annotation key in '{raw}'"));
        }
        pairs.push((key.to_string(), v.to_string()));
    }

    if pairs.is_empty() {
        return Err("annotate requires at least one KEY=VALUE argument".to_string());
    }
    Ok(CliAction::Annotate { pairs, file })
}

fn parse_diff(args: &[String]) -> Result<CliAction, String> {
    let mut positionals: Vec<PathBuf> = Vec::new();
    let mut format = DiffFormat::Markdown;
    let mut out: Option<PathBuf> = None;
    let mut iter = args.iter();

    while let Some(raw) = iter.next() {
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => return Ok(CliAction::Help(DIFF_USAGE)),
            "--format" => {
                let v = next_flag_value(flag, inline, &mut iter)?;
                format = match v {
                    "md" | "markdown" => DiffFormat::Markdown,
                    "json" => DiffFormat::Json,
                    other => {
                        return Err(format!(
                            "invalid --format '{other}' (expected 'md' or 'json')"
                        ));
                    }
                };
            }
            "--out" => {
                out = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for diff"));
            }
            positional => positionals.push(PathBuf::from(positional)),
        }
    }

    if positionals.len() != 2 {
        return Err("diff requires <BASE_JSON> and <HEAD_JSON>".to_string());
    }
    let head_json = positionals.remove(1);
    let base_json = positionals.remove(0);
    Ok(CliAction::Diff {
        base_json,
        head_json,
        format,
        out,
    })
}

fn parse_report(args: &[String]) -> Result<CliAction, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut out_json = None;
    let mut out_md = None;
    let mut out_html = None;
    let mut markers = None;
    let mut annotations = None;
    let mut api_steps = None;
    let mut placement_json = None;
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
            "--out-html" => {
                out_html = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--markers" => {
                markers = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--annotations" => {
                annotations = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--api-steps" => {
                api_steps = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
            }
            "--placement-json" => {
                placement_json = Some(PathBuf::from(next_flag_value(flag, inline, &mut iter)?));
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
        out_html,
        markers,
        annotations,
        api_steps,
        placement_json,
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
    collect: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let groups = resolve_collector_groups(telemetry_level, collect)?;
    let init = capture_init_state_with_groups(workspace, telemetry_level, &groups, XRAY_VERSION)?;
    let init_path = state_dir.join("init.json");
    write_json_atomic(&init_path, &init)?;

    let root_mount = init.storage.mounts.iter().find(|m| m.path == "/");
    let root_disk = root_mount.and_then(|m| m.parent_block_dev.as_deref());
    let root_disk_transport = root_mount.map_or("unknown", |m| transport_str(m.transport));
    let has_ephemeral_mnt = init
        .storage
        .mounts
        .iter()
        .any(|m| m.path == "/mnt" && m.is_ephemeral);

    let summary = InitSummary {
        cpu_model: &init.hardware.cpu_model,
        cpu_sku_key: init.hardware.cpu_sku_key.as_deref(),
        cpu_sku_tier: init.hardware.cpu_sku_tier.as_deref(),
        logical_cpus: init.hardware.logical_cpus,
        root_disk,
        root_disk_transport,
        has_ephemeral_mnt,
        kernel_release: &init.hardware.kernel_release,
        runner_worker_pid: init.runner_worker_pid,
        cloud_provider: init
            .local_placement
            .as_ref()
            .and_then(|p| p.cloud_provider.as_deref()),
        runner_region: init
            .local_placement
            .as_ref()
            .and_then(|p| p.region.as_deref()),
        runner_zone: init
            .local_placement
            .as_ref()
            .and_then(|p| p.availability_zone.as_deref()),
        instance_type: init
            .local_placement
            .as_ref()
            .and_then(|p| p.instance_type.as_deref()),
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
    collect: Option<&str>,
    watch_pid: Option<u32>,
    max_duration_ms: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let init_path = state_dir.join("init.json");
    let init_state = if init_path.exists() {
        load_init_state(&init_path)?
    } else {
        let fallback_level = telemetry_level_override.unwrap_or(TelemetryLevel::Standard);
        let fallback_groups = resolve_collector_groups(fallback_level, collect)?;
        let init =
            capture_init_state_with_groups(None, fallback_level, &fallback_groups, XRAY_VERSION)?;
        write_json_atomic(&init_path, &init)?;
        init
    };

    let telemetry_level = telemetry_level_override.unwrap_or(init_state.telemetry_level);
    let telemetry_groups = if collect.is_some() {
        resolve_collector_groups(telemetry_level, collect)?
    } else if !init_state.telemetry_groups.is_empty() {
        init_state.telemetry_groups.clone()
    } else {
        preset_groups(telemetry_level)
    };
    let _output = run_sampler_daemon(&DaemonConfig {
        state_dir: state_dir.to_path_buf(),
        init_state,
        sample_interval_ms: interval_ms,
        proc_poll_interval_ms: proc_interval_ms,
        telemetry_level,
        telemetry_groups,
        watch_pid,
        max_duration_ms,
    })?;
    Ok(())
}

fn run_forensics(
    state_dir: &Path,
    workspace: Option<&Path>,
    telemetry_level: TelemetryLevel,
    collect: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let groups = resolve_collector_groups(telemetry_level, collect)?;
    let enable_ws = has_group(&groups, CollectorGroup::Workspace);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let tool_cache = std::env::var_os("RUNNER_TOOL_CACHE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let forensics = run_workspace_forensics_ext(
        workspace,
        home.as_deref(),
        tool_cache.as_deref(),
        telemetry_level,
        enable_ws,
    );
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

fn run_mark(label: &str, file: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let target = file.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("XRAY_MARKER_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(path) = target else {
        eprintln!("xray mark: XRAY_MARKER_FILE not set; skipping marker '{label}'");
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let marker = StageMarker {
        ts_ms: utc_now_ms(),
        name: label.trim().to_string(),
    };
    let mut line = serde_json::to_string(&marker)?;
    line.push('\n');
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

fn run_annotate(
    pairs: &[(String, String)],
    file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = file.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("XRAY_ANNOTATIONS_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let Some(path) = target else {
        eprintln!("xray annotate: XRAY_ANNOTATIONS_FILE not set; skipping annotations");
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let ts_ms = utc_now_ms();
    let mut buf = String::new();
    for (key, value) in pairs {
        let entry = AnnotationEntry {
            ts_ms,
            key: key.clone(),
            value: value.clone(),
        };
        buf.push_str(&serde_json::to_string(&entry)?);
        buf.push('\n');
    }
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(buf.as_bytes())?;
    Ok(())
}

fn run_diff(
    base_path: &Path,
    head_path: &Path,
    format: &DiffFormat,
    out_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let base: DiffReportInput = serde_json::from_slice(&fs::read(base_path)?)?;
    let head: DiffReportInput = serde_json::from_slice(&fs::read(head_path)?)?;
    let diff = diff_report_inputs(&base, &head);
    let rendered = match format {
        DiffFormat::Markdown => render_diff_markdown(&diff),
        DiffFormat::Json => serde_json::to_string(&diff)?,
    };
    if let Some(path) = out_path {
        write_text_atomic(path, &rendered)?;
    } else {
        println!("{rendered}");
    }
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

    let eff_groups = if init.telemetry_groups.is_empty() {
        preset_groups(init.telemetry_level)
    } else {
        init.telemetry_groups.clone()
    };
    let forensics_path = args.state_dir.join("forensics.json");
    let forensics: Option<WorkspaceForensics> = if forensics_path.exists() {
        fs::read(&forensics_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
    } else if args.run_forensics {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let tool_cache = std::env::var_os("RUNNER_TOOL_CACHE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Some(run_workspace_forensics_ext(
            args.workspace.as_deref(),
            home.as_deref(),
            tool_cache.as_deref(),
            init.telemetry_level,
            has_group(&eff_groups, CollectorGroup::Workspace),
        ))
    } else {
        None
    };

    let placement_hints: Option<PlacementHintsInput> = args.placement_json.as_ref().and_then(|p| {
        fs::read(p)
            .ok()
            .and_then(|b| serde_json::from_slice::<PlacementHintsInput>(&b).ok())
    });

    let ws_for_tools = args.workspace.clone().or_else(|| {
        std::env::var_os("GITHUB_WORKSPACE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    let runner_temp = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let empty_cache_dirs = Vec::new();
    let cache_dirs_ref = forensics
        .as_ref()
        .map_or(empty_cache_dirs.as_slice(), |f| f.cache_dirs.as_slice());
    let tool_traces = run_tool_traces(
        ws_for_tools.as_deref(),
        runner_temp.as_deref(),
        &sampler_output.process_spans,
        cache_dirs_ref,
        has_group(&eff_groups, CollectorGroup::Tools),
    );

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

    let markers_path = args
        .markers
        .clone()
        .unwrap_or_else(|| args.state_dir.join("markers.jsonl"));
    let markers = if markers_path.exists() {
        fs::read_to_string(&markers_path).map_or_default(|t| parse_markers_text(&t))
    } else {
        Vec::new()
    };

    let annotations_path = args
        .annotations
        .clone()
        .unwrap_or_else(|| args.state_dir.join("annotations.jsonl"));
    let annotations: BTreeMap<String, String> = if annotations_path.exists() {
        fs::read_to_string(&annotations_path).map_or_default(|t| parse_annotations_text(&t))
    } else {
        BTreeMap::new()
    };

    let post_ended_at_utc = Some(format_rfc3339_utc_ms(utc_now_ms()));
    let report = build_report(BuildReportInput {
        init,
        sampler_output,
        samples,
        forensics,
        api_steps,
        markers,
        annotations,
        context,
        post_ended_at_utc,
        placement_hints,
        tool_traces,
    });
    let markdown = render_markdown_summary(&report, args.summary_title.as_deref());

    let out_json = args
        .out_json
        .unwrap_or_else(|| args.state_dir.join("xray-report.json"));
    let out_md = args
        .out_md
        .unwrap_or_else(|| args.state_dir.join("xray-summary.md"));
    let report_json = serde_json::to_string(&report)?;
    write_text_atomic(&out_json, &report_json)?;
    write_text_atomic(&out_md, &markdown)?;
    let report_html_path = if let Some(ref html_path) = args.out_html {
        let html = render_html_report_from_json(&report_json, args.summary_title.as_deref());
        write_text_atomic(html_path, &html)?;
        Some(html_path.to_string_lossy().into_owned())
    } else {
        None
    };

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
        report_html_path,
        avg_active_cores,
        peak_mem_used_mib,
        min_root_avail_mib,
        net_rx_mib,
        net_tx_mib,
        top_bottleneck,
        findings_count: report.findings.len(),
        runner_provider: report.run_context.runner_provider.clone(),
        cloud_provider: report
            .placement
            .as_ref()
            .and_then(|p| p.cloud_provider.clone()),
        runner_region: report.placement.as_ref().and_then(|p| p.region.clone()),
        runner_zone: report
            .placement
            .as_ref()
            .and_then(|p| p.availability_zone.clone()),
        instance_type: report
            .placement
            .as_ref()
            .and_then(|p| p.instance_type.clone()),
        queue_wait_ms: report.run_context.queue_wait_ms,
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
        match serde_json::from_slice::<Sample1Hz>(trimmed.as_bytes()) {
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
        cgroup_end: None,
        network_health: None,
        total_oom_kills: 0,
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
    // Record ONLY key presence (never values) for allowlisted non-secret runner provider markers.
    const PROVIDER_ENV_KEYS: &[&str] = &[
        "BLACKSMITH_ENV",
        "BLACKSMITH_REGION",
        "STICKYDISK_MOUNT",
        "NSC_CACHE_PATH",
        "NSC_RUNNER_ID",
        "RUNS_ON_RUNNER_NAME",
        "RUNS_ON_INSTANCE_TYPE",
        "RUNS_ON_AWS_REGION",
        "WARPBUILD_RUNNER_VER",
        "WARPBUILD_RUNNER_ID",
        "WARP_CACHE_URL",
        "UBICLOUD_RUNNER_ID",
        "UBICLOUD_PROJECT",
        "DEPOT_RUNNER_ID",
        "DEPOT_BUILD_ID",
        "TENKI_RUNNER_ID",
        "BUILDJET_RUNNER_ID",
        "CIRRUS_RUNNER_ID",
        "CODEBUILD_BUILD_ID",
        "CODEBUILD_BUILD_ARN",
        "CODEBUILD_SRC_DIR",
        "CODEBUILD_INITIATOR",
        "ACTIONS_RUNNER_POD_NAME",
        "KUBERNETES_SERVICE_HOST",
        "SPRINTERS_JOB_ID",
        "FLY_MACHINE_ID",
        "FLY_ALLOC_ID",
        "FLY_APP_NAME",
        "ORKA_VM_NAME",
        "TART_VM_NAME",
        "ECS_CONTAINER_METADATA_URI_V4",
        "ECS_CONTAINER_METADATA_URI",
        "NOMAD_ALLOC_ID",
    ];
    const PROVIDER_REGION_KEYS: &[&str] = &[
        "BLACKSMITH_REGION",
        "RUNS_ON_AWS_REGION",
        "RUNS_ON_INSTANCE_TYPE",
        "WARPBUILD_REGION",
        "NSC_REGION",
        "DEPOT_REGION",
        "UBICLOUD_REGION",
        "SPRINTERS_REGION",
        "FLY_REGION",
        "NOMAD_REGION",
    ];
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
    fill(&mut ctx.runner_environment, "RUNNER_ENVIRONMENT");

    for key in PROVIDER_ENV_KEYS {
        if std::env::var_os(key).is_some() && !ctx.provider_env_hints.iter().any(|h| h == key) {
            ctx.provider_env_hints.push((*key).to_string());
        }
    }
    if matches!(
        std::env::var("ACT").ok().as_deref().map(str::trim),
        Some("true" | "1")
    ) && !ctx.provider_env_hints.iter().any(|h| h == "ACT")
    {
        ctx.provider_env_hints.push("ACT".to_string());
    }
    for key in PROVIDER_REGION_KEYS {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed != "1"
                && (2..=48).contains(&trimmed.len())
                && trimmed.as_bytes()[0].is_ascii_alphanumeric()
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                ctx.provider_region_hints
                    .entry((*key).to_string())
                    .or_insert_with(|| trimmed.to_string());
            }
        }
    }
    let is_aws_runner = ctx
        .provider_env_hints
        .iter()
        .any(|h| h.starts_with("CODEBUILD_") || h.starts_with("ECS_CONTAINER_METADATA_URI"));
    if is_aws_runner {
        for key in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim();
                if trimmed != "1"
                    && (2..=48).contains(&trimmed.len())
                    && trimmed.as_bytes()[0].is_ascii_alphanumeric()
                    && trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                {
                    ctx.provider_region_hints
                        .entry(key.to_string())
                        .or_insert_with(|| trimmed.to_string());
                }
            }
        }
    }
    fill(&mut ctx.git_sha, "GITHUB_SHA");
    fill(&mut ctx.git_base_ref, "GITHUB_BASE_REF");
    fill(&mut ctx.git_head_ref, "GITHUB_HEAD_REF");
    fill(&mut ctx.git_ref_type, "GITHUB_REF_TYPE");
    fill(&mut ctx.workflow_ref, "GITHUB_WORKFLOW_REF");
    if ctx.run_number.is_none() {
        ctx.run_number = std::env::var("GITHUB_RUN_NUMBER")
            .ok()
            .and_then(|v| v.trim().parse().ok());
    }
    // Classify actor as `bot` vs `human` without retaining usernames.
    if ctx.actor_kind.is_none() {
        if let Ok(actor) = std::env::var("GITHUB_ACTOR") {
            let low = actor.trim().to_ascii_lowercase();
            if !low.is_empty() {
                let kind = if low.ends_with("[bot]")
                    || matches!(low.as_str(), "dependabot" | "renovate" | "github-actions")
                {
                    "bot"
                } else {
                    "human"
                };
                ctx.actor_kind = Some(kind.to_string());
            }
        }
    }
}

fn write_text_atomic(path: &Path, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_state_dir(parent)?;
        }
    }
    write_bytes_atomic_private(path, text.as_bytes())?;
    Ok(())
}

const fn transport_str(t: DiskTransport) -> &'static str {
    match t {
        DiskTransport::Nvme => "nvme",
        DiskTransport::Virtio => "virtio",
        DiskTransport::ScsiOrVirtual => "scsi_or_virtual",
        DiskTransport::Ublk => "ublk",
        DiskTransport::Tmpfs => "tmpfs",
        DiskTransport::Unknown => "unknown",
    }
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
                collect: None,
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
                collect: None,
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
                collect: None,
            }
        );

        assert_eq!(
            parse_cli_args(&s(&[
                "report",
                "--state-dir=/tmp/st",
                "--out-json",
                "/tmp/r.json",
                "--out-md=/tmp/r.md",
                "--out-html=/tmp/r.html",
                "--markers",
                "/tmp/m.jsonl",
                "--annotations=/tmp/a.jsonl",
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
                out_html: Some(PathBuf::from("/tmp/r.html")),
                markers: Some(PathBuf::from("/tmp/m.jsonl")),
                annotations: Some(PathBuf::from("/tmp/a.jsonl")),
                api_steps: Some(PathBuf::from("/tmp/steps.json")),
                placement_json: None,
                context_json: Some(PathBuf::from("/tmp/ctx.json")),
                summary_title: Some("My Title".to_string()),
                workspace: Some(PathBuf::from("/repo")),
                run_forensics: true,
            })
        );

        assert_eq!(
            parse_cli_args(&s(&["mark", "compile phase", "--file=/tmp/m.jsonl"])).unwrap(),
            CliAction::Mark {
                label: "compile phase".to_string(),
                file: Some(PathBuf::from("/tmp/m.jsonl")),
            }
        );

        assert_eq!(
            parse_cli_args(&s(&[
                "annotate",
                "cache_hit=true",
                "restored_key=k=v",
                "--file=/tmp/a.jsonl"
            ]))
            .unwrap(),
            CliAction::Annotate {
                pairs: vec![
                    ("cache_hit".to_string(), "true".to_string()),
                    ("restored_key".to_string(), "k=v".to_string()),
                ],
                file: Some(PathBuf::from("/tmp/a.jsonl")),
            }
        );
        assert!(parse_cli_args(&s(&["annotate", "noequals"])).is_err());
        assert!(parse_cli_args(&s(&["annotate", "=empty"])).is_err());
        assert!(parse_cli_args(&s(&["annotate"])).is_err());

        assert_eq!(
            parse_cli_args(&s(&[
                "diff",
                "a.json",
                "b.json",
                "--format=json",
                "--out",
                "d.json"
            ]))
            .unwrap(),
            CliAction::Diff {
                base_json: PathBuf::from("a.json"),
                head_json: PathBuf::from("b.json"),
                format: DiffFormat::Json,
                out: Some(PathBuf::from("d.json")),
            }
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

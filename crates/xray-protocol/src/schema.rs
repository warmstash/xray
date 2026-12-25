//! Canonical report schema matching `docs/specs/xray-v1.md` section 2.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Telemetry collection preset level.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLevel {
    /// Hardware, storage, cgroup, and aggregate 1 Hz metrics only (zero cmdlines, workspace reads, API, or IMDS).
    Minimal,
    /// System metrics plus machine placement and GitHub run/step context (no 4 Hz process scan or workspace scan).
    Lite,
    /// Full hardware, 1 Hz `/proc`, placement, GitHub context, redacted spans, network health, and workspace forensics.
    #[default]
    Standard,
    /// Standard preset plus ecosystem build-tool traces (`ccache`, `sccache`, Turbo, Cargo timings, WarmStash handoff).
    Deep,
}

/// Orthogonal collector group toggled via presets or `--collect` overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorGroup {
    System,
    Placement,
    Github,
    Processes,
    Network,
    Workspace,
    Tools,
}

impl CollectorGroup {
    /// Canonical lowercase identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Placement => "placement",
            Self::Github => "github",
            Self::Processes => "processes",
            Self::Network => "network",
            Self::Workspace => "workspace",
            Self::Tools => "tools",
        }
    }

    /// Parses a collector group token (case-insensitive, `-` and `_` equivalent).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "system" => Some(Self::System),
            "placement" => Some(Self::Placement),
            "github" => Some(Self::Github),
            "processes" => Some(Self::Processes),
            "network" => Some(Self::Network),
            "workspace" => Some(Self::Workspace),
            "tools" => Some(Self::Tools),
            _ => None,
        }
    }
}

/// Returns the canonical ordered group list for a `TelemetryLevel` preset.
#[must_use]
pub fn preset_groups(level: TelemetryLevel) -> Vec<CollectorGroup> {
    match level {
        TelemetryLevel::Minimal => vec![CollectorGroup::System],
        TelemetryLevel::Lite => vec![
            CollectorGroup::System,
            CollectorGroup::Placement,
            CollectorGroup::Github,
        ],
        TelemetryLevel::Standard => vec![
            CollectorGroup::System,
            CollectorGroup::Placement,
            CollectorGroup::Github,
            CollectorGroup::Processes,
            CollectorGroup::Network,
            CollectorGroup::Workspace,
        ],
        TelemetryLevel::Deep => vec![
            CollectorGroup::System,
            CollectorGroup::Placement,
            CollectorGroup::Github,
            CollectorGroup::Processes,
            CollectorGroup::Network,
            CollectorGroup::Workspace,
            CollectorGroup::Tools,
        ],
    }
}

/// Resolves effective collector groups from a preset and optional `--collect` spec.
///
/// Accepts either all delta tokens (`+tools,-workspace`) applied onto `preset`, or all bare
/// group names (`system,placement,github`). Rejects mixed delta + bare tokens and unknown names.
/// Always retains `CollectorGroup::System`.
pub fn resolve_collector_groups(
    preset: TelemetryLevel,
    collect_spec: Option<&str>,
) -> Result<Vec<CollectorGroup>, String> {
    let Some(raw) = collect_spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(preset_groups(preset));
    };
    let tokens: Vec<&str> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return Ok(preset_groups(preset));
    }

    let mut has_delta = false;
    let mut has_bare = false;
    for tok in &tokens {
        if tok.starts_with('+') || tok.starts_with('-') {
            has_delta = true;
        } else {
            has_bare = true;
        }
    }
    if has_delta && has_bare {
        return Err(
            "cannot mix delta tokens (+/-) with explicit group names in collect spec".to_string(),
        );
    }

    let mut groups: Vec<CollectorGroup> = if has_delta {
        preset_groups(preset)
    } else {
        vec![CollectorGroup::System]
    };

    for tok in tokens {
        if has_delta {
            let (adding, name) = if let Some(n) = tok.strip_prefix('+') {
                (true, n)
            } else {
                (false, tok.strip_prefix('-').unwrap_or(tok))
            };
            let group = CollectorGroup::parse(name)
                .ok_or_else(|| format!("unknown collector group '{name}'"))?;
            if adding {
                if !groups.contains(&group) {
                    groups.push(group);
                }
            } else if group != CollectorGroup::System {
                groups.retain(|g| *g != group);
            }
        } else {
            let group = CollectorGroup::parse(tok)
                .ok_or_else(|| format!("unknown collector group '{tok}'"))?;
            if !groups.contains(&group) {
                groups.push(group);
            }
        }
    }

    if !groups.contains(&CollectorGroup::System) {
        groups.push(CollectorGroup::System);
    }
    groups.sort();
    groups.dedup();
    Ok(groups)
}

/// Returns `true` when `target` is enabled in `groups`.
#[must_use]
pub fn has_group(groups: &[CollectorGroup], target: CollectorGroup) -> bool {
    groups.contains(&target)
}

/// Returns effective collector groups for a report, falling back to `preset_groups(telemetry_level)`
/// for legacy reports without explicit `telemetry_groups`.
#[must_use]
pub fn effective_groups(report: &XrayReport) -> Vec<CollectorGroup> {
    if report.telemetry_groups.is_empty() {
        preset_groups(report.telemetry_level)
    } else {
        report.telemetry_groups.clone()
    }
}

/// Origin of step boundaries and labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepNameSource {
    GithubApi,
    RunnerWorker,
    Fallback,
}

/// Backing storage transport classification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskTransport {
    Nvme,
    Virtio,
    ScsiOrVirtual,
    Ublk,
    Tmpfs,
    #[default]
    Unknown,
}

/// Canonical workflow phase bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseBucket {
    Setup,
    Checkout,
    OsToolchain,
    CacheRestore,
    CacheSave,
    CacheLifecycle,
    Dependencies,
    Build,
    LintTypecheck,
    Test,
    PostCleanup,
    Other,
}

/// Primary bottleneck classification for a step (`>= 3s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BottleneckBadge {
    MemoryPsiPressure,
    DiskIoBound,
    CpuSaturatedMulti,
    SingleCoreBound,
    NetworkMirrorBound,
    IdleExternalWait,
    BalancedLight,
    None,
}

/// Severity level for deterministic findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Critical,
    Warning,
    Tip,
    Info,
}

/// Kind of `Runner.Worker` direct child window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepWindowKind {
    JsAction,
    LocalAction,
    ShellRun,
    DockerAction,
    Other,
}

/// Top-level canonical `xray-report.json` payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct XrayReport {
    pub schema_version: String,
    pub xray_version: String,
    #[serde(default)]
    pub telemetry_level: TelemetryLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_groups: Vec<CollectorGroup>,
    pub run_context: RunContext,
    pub hardware: HardwareFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placement: Option<MachinePlacement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<CgroupLimits>,
    pub storage: StorageTopology,
    #[serde(default)]
    pub samples: Vec<Sample1Hz>,
    #[serde(default)]
    pub steps: Vec<StepSummary>,
    #[serde(default)]
    pub process_spans: Vec<ProcessSpan>,
    #[serde(default)]
    pub workspace_forensics: Option<WorkspaceForensics>,
    #[serde(default)]
    pub amdahl: Option<AmdahlSummary>,
    #[serde(default)]
    pub tool_rollups: Vec<ToolRollup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linker_summary: Option<LinkerSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_health: Option<NetworkHealthSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_traces: Option<ToolTraces>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_autopsy: Option<FailureAutopsy>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_devices: Vec<DiskDevSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_interfaces: Vec<NetIfaceSummary>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    pub collector_meta: CollectorMeta,
}

/// Workflow and runner execution metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunContext {
    #[serde(default)]
    pub repository: Option<String>,
    #[serde(default)]
    pub repository_id: Option<u64>,
    #[serde(default)]
    pub workflow: Option<String>,
    #[serde(default)]
    pub job_id_hint: Option<String>,
    #[serde(default)]
    pub job_name: Option<String>,
    #[serde(default)]
    pub run_id: Option<u64>,
    #[serde(default)]
    pub run_attempt: Option<u32>,
    #[serde(default)]
    pub event_name: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub runner_name: Option<String>,
    #[serde(default)]
    pub runner_os: Option<String>,
    #[serde(default)]
    pub runner_arch: Option<String>,
    #[serde(default)]
    pub runner_image_os: Option<String>,
    #[serde(default)]
    pub runner_image_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_environment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runner_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_provider_confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runner_provider_evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_base_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_head_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_ref_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_html_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_group_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_wait_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_job_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_job_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_failed_jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_critical_path_share: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_visibility: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_inventory: Vec<ActionRefInfo>,
    pub step_name_source: StepNameSource,
    pub pre_started_at_utc: String,
    #[serde(default)]
    pub post_ended_at_utc: Option<String>,
    #[serde(default)]
    pub job_duration_ms: u64,
}

/// Runner hardware, kernel, and virtualization identity captured once at `init`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareFingerprint {
    pub os_family: String,
    pub arch: String,
    #[serde(default)]
    pub cpu_vendor: Option<String>,
    pub cpu_model: String,
    #[serde(default)]
    pub cpu_sku_key: Option<String>,
    #[serde(default)]
    pub cpu_sku_tier: Option<String>,
    #[serde(default)]
    pub cpu_reference_index: Option<f64>,
    pub logical_cpus: u32,
    #[serde(default)]
    pub physical_cores: Option<u32>,
    #[serde(default)]
    pub hypervisor: Option<String>,
    #[serde(default)]
    pub dmi_sys_vendor: Option<String>,
    #[serde(default)]
    pub dmi_product_name: Option<String>,
    #[serde(default)]
    pub dmi_bios_version: Option<String>,
    pub kernel_release: String,
    #[serde(default)]
    pub kernel_advisories: Vec<String>,
    pub mem_total_mib: u64,
    #[serde(default)]
    pub swap_total_mib: u64,
    #[serde(default)]
    pub erofs_loaded: bool,
    #[serde(default)]
    pub overlay_loaded: bool,
    #[serde(default)]
    pub psi_available: bool,
    #[serde(default)]
    pub region_hint: Option<String>,
    #[serde(default)]
    pub asn_hint: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dmi_chassis_asset_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dmi_board_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cpu_isa_flags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_l2_cache_kib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_l3_cache_kib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numa_nodes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smt_active: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_max_mhz: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_cur_mhz: Option<u32>,
    #[serde(default)]
    pub in_container: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_cloud_flavor: Option<String>,
}

/// Storage mount and host network interface topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageTopology {
    #[serde(default)]
    pub mounts: Vec<MountInfo>,
    #[serde(default)]
    pub workspace_mount_path: Option<String>,
    #[serde(default)]
    pub workspace_dev_id: Option<u64>,
    #[serde(default)]
    pub tmp_dev_id: Option<u64>,
    #[serde(default)]
    pub shm_dev_id: Option<u64>,
    #[serde(default)]
    pub cross_device_workspace_tmp: bool,
    #[serde(default)]
    pub network_interfaces: Vec<String>,
}

/// Mount point backing device and capacity headroom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountInfo {
    pub path: String,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub parent_block_dev: Option<String>,
    pub dev_id: u64,
    #[serde(default)]
    pub fs_type: Option<String>,
    pub transport: DiskTransport,
    #[serde(default)]
    pub is_ephemeral: bool,
    pub total_mib: u64,
    pub start_avail_mib: u64,
    pub min_avail_mib: u64,
    pub end_avail_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotational: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduler: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mount_options: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_nr_requests: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inodes_total: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_avail_inodes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_avail_inodes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_avail_inodes: Option<u64>,
}

/// Per-device block I/O delta captured inside a single sampling interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDevSample {
    pub dev: String,
    pub read_kib: u64,
    pub write_kib: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub io_ms: u64,
    #[serde(default)]
    pub read_ms: u64,
    #[serde(default)]
    pub write_ms: u64,
}

/// Per-interface network byte delta captured inside a single sampling interval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetIfaceSample {
    pub iface: String,
    pub rx_kib: u64,
    pub tx_kib: u64,
}

/// Aggregated per-device block I/O summary across a step or full job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskDevSummary {
    pub device: String,
    #[serde(default)]
    pub transport: DiskTransport,
    pub read_mib: f64,
    pub write_mib: f64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub io_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_read_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avg_write_ms: Option<f64>,
}

/// Aggregated per-interface network I/O summary across a step or full job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetIfaceSummary {
    pub iface: String,
    pub rx_mib: f64,
    pub tx_mib: f64,
}

/// Single 1 Hz system resource sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample1Hz {
    pub t_ms: u64,
    pub active_cores: f64,
    pub cpu_user_pct: f64,
    pub cpu_sys_pct: f64,
    pub cpu_iowait_pct: f64,
    pub cpu_steal_pct: f64,
    #[serde(default)]
    pub per_core_busy_pct: Vec<f64>,
    pub mem_used_mib: u64,
    pub mem_avail_mib: u64,
    pub mem_cached_mib: u64,
    pub mem_dirty_mib: u64,
    #[serde(default)]
    pub mem_shmem_mib: u64,
    #[serde(default)]
    pub mem_writeback_mib: u64,
    pub swap_used_mib: u64,
    #[serde(default)]
    pub psi_cpu_some_pct: Option<f64>,
    #[serde(default)]
    pub psi_mem_some_pct: Option<f64>,
    #[serde(default)]
    pub psi_mem_full_pct: Option<f64>,
    #[serde(default)]
    pub psi_io_some_pct: Option<f64>,
    #[serde(default)]
    pub psi_io_full_pct: Option<f64>,
    pub disk_read_kib_s: u64,
    pub disk_write_kib_s: u64,
    pub disk_read_iops: u64,
    pub disk_write_iops: u64,
    pub disk_io_util_pct: f64,
    pub net_rx_kib_s: u64,
    pub net_tx_kib_s: u64,
    pub root_avail_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_avail_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnt_avail_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_devs: Vec<DiskDevSample>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_ifaces: Vec<NetIfaceSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procs_running: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procs_blocked: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctxt_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forks_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oom_kills_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pswpin_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pswpout_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pgmajfault_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocstall_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd_allocated: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd_max: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_throttled_ms_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_mem_current_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_retrans_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_out_segs_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_in_errs_delta: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sockets_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_inuse: Option<u64>,
}

/// Per-step rolled-up resource summary and bottleneck classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepSummary {
    pub index: usize,
    #[serde(default)]
    pub api_step_number: Option<u32>,
    pub name: String,
    pub name_source: StepNameSource,
    pub bucket: PhaseBucket,
    #[serde(default)]
    pub conclusion: Option<String>,
    pub start_ms: u64,
    pub end_ms: u64,
    pub duration_ms: u64,
    pub sample_count: u32,
    pub avg_active_cores: f64,
    pub p95_active_cores: f64,
    #[serde(default)]
    pub cpu_core_seconds: f64,
    pub max_single_core_pct: f64,
    pub cpu_user_pct: f64,
    pub cpu_sys_pct: f64,
    pub cpu_iowait_pct: f64,
    pub cpu_steal_pct: f64,
    #[serde(default)]
    pub start_mem_used_mib: u64,
    pub peak_mem_used_mib: u64,
    #[serde(default)]
    pub peak_mem_delta_mib: i64,
    pub min_mem_avail_mib: u64,
    pub peak_swap_used_mib: u64,
    #[serde(default)]
    pub peak_mem_shmem_mib: u64,
    #[serde(default)]
    pub peak_mem_dirty_mib: u64,
    #[serde(default)]
    pub psi_cpu_some_avg_pct: Option<f64>,
    #[serde(default)]
    pub psi_mem_some_avg_pct: Option<f64>,
    #[serde(default)]
    pub psi_mem_full_max_pct: Option<f64>,
    #[serde(default)]
    pub psi_io_some_avg_pct: Option<f64>,
    #[serde(default)]
    pub psi_io_full_max_pct: Option<f64>,
    pub disk_read_mib: f64,
    pub disk_write_mib: f64,
    #[serde(default)]
    pub disk_read_ops: u64,
    #[serde(default)]
    pub disk_write_ops: u64,
    #[serde(default)]
    pub disk_io_ms: u64,
    pub disk_io_util_avg_pct: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_devices: Vec<DiskDevSummary>,
    #[serde(default)]
    pub disk_space_delta_mib: i64,
    #[serde(default)]
    pub peak_disk_space_delta_mib: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_root_avail_mib: Option<u64>,
    pub net_rx_mib: f64,
    pub net_tx_mib: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub net_interfaces: Vec<NetIfaceSummary>,
    pub bottleneck_badge: BottleneckBadge,
    #[serde(default)]
    pub observed_commands: Vec<String>,
    #[serde(default)]
    pub is_substage: bool,
    #[serde(default)]
    pub skipped: bool,
}

/// Allowlist-redacted child process span.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSpan {
    #[serde(default)]
    pub step_index: Option<usize>,
    pub pid: u32,
    pub ppid: u32,
    pub start_ms: u64,
    pub end_ms: u64,
    pub duration_ms: u64,
    pub comm: String,
    pub argv_redacted: String,
    pub cpu_ms: u64,
    pub peak_rss_mib: u64,
    pub read_mib: f64,
    pub write_mib: f64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
}

/// Bounded post-job workspace forensic probe results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceForensics {
    pub scanned: bool,
    pub scan_duration_ms: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub git: Option<GitForensics>,
    #[serde(default)]
    pub mtime: Option<MtimeForensics>,
    #[serde(default)]
    pub cache_dirs: Vec<CacheDirInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_cache_versions: Vec<String>,
}

/// Git repository depth probe summary.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitForensics {
    pub is_repo: bool,
    pub is_shallow: bool,
    #[serde(default)]
    pub commit_count_capped: Option<u64>,
    #[serde(default)]
    pub fetch_depth_zero_suspected: bool,
    #[serde(default)]
    pub checkout_step_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lfs_bytes: Option<u64>,
    #[serde(default)]
    pub has_submodules: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracked_file_count: Option<u64>,
}

/// Tracked-file `mtime` uniformity probe summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MtimeForensics {
    pub files_sampled: u32,
    #[serde(default)]
    pub dominant_window_epoch_s: Option<i64>,
    pub fraction_within_5s: f64,
    #[serde(default)]
    pub uniform_reset_detected: bool,
}

/// Observed size metadata for a fixed, well-known cache or output directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheDirInfo {
    pub path_label: String,
    pub kind: String,
    pub exists: bool,
    pub bytes: u64,
    pub file_count: u64,
    #[serde(default)]
    pub truncated: bool,
}

/// Amdahl phase breakdown summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AmdahlSummary {
    pub total_wall_ms: u64,
    #[serde(default)]
    pub buckets: Vec<AmdahlBucket>,
}

/// Single bucket row within the Amdahl breakdown and per-stage footprint rollup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AmdahlBucket {
    pub bucket: PhaseBucket,
    pub label: String,
    pub duration_ms: u64,
    pub fraction: f64,
    #[serde(default)]
    pub zero_ceiling_speedup: Option<f64>,
    #[serde(default)]
    pub step_count: u32,
    #[serde(default)]
    pub avg_active_cores: f64,
    #[serde(default)]
    pub cpu_core_seconds: f64,
    #[serde(default)]
    pub peak_mem_used_mib: u64,
    #[serde(default)]
    pub peak_mem_delta_mib: i64,
    #[serde(default)]
    pub peak_mem_shmem_mib: u64,
    #[serde(default)]
    pub disk_space_delta_mib: i64,
    #[serde(default)]
    pub disk_read_mib: f64,
    #[serde(default)]
    pub disk_write_mib: f64,
    #[serde(default)]
    pub disk_io_ms: u64,
    #[serde(default)]
    pub net_rx_mib: f64,
    #[serde(default)]
    pub net_tx_mib: f64,
}

/// Aggregated resource footprint for a tool binary (`comm`) within a step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolRollup {
    #[serde(default)]
    pub step_index: Option<usize>,
    pub comm: String,
    #[serde(default)]
    pub sample_argv: String,
    pub invocations: u32,
    pub total_duration_ms: u64,
    pub total_cpu_ms: u64,
    pub peak_rss_mib: u64,
    pub total_read_mib: f64,
    pub total_write_mib: f64,
}

/// Automated trailing-window diagnosis when one or more steps fail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailureAutopsy {
    #[serde(default)]
    pub failed_steps: Vec<String>,
    pub primary_failed_step: String,
    pub primary_failed_duration_ms: u64,
    pub likely_cause: String,
    pub diagnosis: String,
    pub trailing_avg_active_cores: f64,
    pub trailing_peak_mem_mib: u64,
    pub trailing_min_mem_avail_mib: u64,
    pub trailing_peak_swap_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_min_root_avail_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trailing_psi_mem_full_max_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_oom_kills: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_oom_kills: Option<u64>,
}

/// Physical cloud placement, region/zone, instance SKU, and egress network attribution.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachinePlacement {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Container cgroup v1/v2 limits, CPU throttling, and memory event counters.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupLimits {
    pub version: u8,
    #[serde(default)]
    pub in_container: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota_cores: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_limit_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttled_periods: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttled_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_peak_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_oom_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_oom_kill_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_high_events: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_max_events: Option<u64>,
}

/// Passive HTTP timing captured during existing wrapper calls (zero extra probes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassiveRttSample {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ms: Option<u64>,
    pub ttfb_ms: u64,
    pub total_ms: u64,
}

/// Aggregate TCP health, socket fan-out, link speed, and passive HTTP RTTs.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkHealthSummary {
    #[serde(default)]
    pub tcp_retrans_segs: u64,
    #[serde(default)]
    pub tcp_out_segs: u64,
    #[serde(default)]
    pub tcp_retrans_pct: f64,
    #[serde(default)]
    pub tcp_in_errs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_sockets_used: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peak_tcp_inuse: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_speed_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nic_mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive_rtts: Vec<PassiveRttSample>,
}

/// Native linker choice, timing, peak RSS, and build parallelism rollup.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkerSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detected_linkers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dominant_linker: Option<String>,
    #[serde(default)]
    pub link_invocations: u32,
    #[serde(default)]
    pub link_duration_ms: u64,
    #[serde(default)]
    pub link_cpu_ms: u64,
    #[serde(default)]
    pub link_peak_rss_mib: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detected_jobs_flags: Vec<String>,
}

/// Observed GitHub Action slug and version pinning status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRefInfo {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_label: Option<String>,
    #[serde(default)]
    pub is_sha_pinned: bool,
}

/// Aggregate compiler cache hit/miss counters (`ccache` or `sccache`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompilerCacheStats {
    pub tool: String,
    pub hits: u64,
    pub misses: u64,
    pub hit_rate_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_size_mib: Option<f64>,
}

/// Aggregate Turborepo run summary counters parsed from `.turbo/runs/*.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurboTraceSummary {
    pub runs_parsed: u32,
    pub total_tasks: u32,
    pub local_hits: u32,
    pub remote_hits: u32,
    pub misses: u32,
}

/// Lightweight summary of Cargo HTML timing reports present in `target/cargo-timings/`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoTimingsSummary {
    pub reports_found: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units_compiled: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_duration_ms: Option<u64>,
}

/// Optional local correlation handoff written by `warmstash/cache`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmstashCacheHandoff {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hit_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_files: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cf_colo: Option<String>,
}

/// Deep build-tool trace bundle collected when the `tools` group is enabled.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolTraces {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ccache: Option<CompilerCacheStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sccache: Option<CompilerCacheStats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turbo: Option<TurboTraceSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_timings: Option<CargoTimingsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmstash_cache: Option<WarmstashCacheHandoff>,
}

/// Deterministic diagnostic finding (`XRAY-001` through `XRAY-018`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: FindingSeverity,
    pub title: String,
    pub summary: String,
    #[serde(default)]
    pub evidence: Map<String, Value>,
    pub recommendation: String,
}

/// Self-overhead and collector health telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollectorMeta {
    pub sample_interval_ms: u64,
    pub proc_poll_interval_ms: u64,
    pub samples_collected: u64,
    pub samples_dropped: u64,
    pub process_spans_total: u64,
    #[serde(default)]
    pub process_spans_capped: bool,
    pub sampler_cpu_ms: u64,
    pub sampler_cpu_pct: f64,
    pub sampler_peak_rss_kib: u64,
    #[serde(default)]
    pub forensics_ms: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collector_group_presets_and_delta_specs() {
        assert_eq!(
            preset_groups(TelemetryLevel::Minimal),
            vec![CollectorGroup::System]
        );
        assert_eq!(
            preset_groups(TelemetryLevel::Lite),
            vec![
                CollectorGroup::System,
                CollectorGroup::Placement,
                CollectorGroup::Github,
            ]
        );
        assert_eq!(
            resolve_collector_groups(
                TelemetryLevel::Standard,
                Some("-workspace,-processes,+tools")
            )
            .unwrap(),
            vec![
                CollectorGroup::System,
                CollectorGroup::Placement,
                CollectorGroup::Github,
                CollectorGroup::Network,
                CollectorGroup::Tools,
            ]
        );
        // `system` cannot be removed.
        assert_eq!(
            resolve_collector_groups(TelemetryLevel::Minimal, Some("-system")).unwrap(),
            vec![CollectorGroup::System]
        );
        // Explicit list always includes `system`.
        assert_eq!(
            resolve_collector_groups(TelemetryLevel::Standard, Some("placement, github")).unwrap(),
            vec![
                CollectorGroup::System,
                CollectorGroup::Placement,
                CollectorGroup::Github,
            ]
        );
        // Mixed delta and bare tokens rejected.
        assert!(
            resolve_collector_groups(TelemetryLevel::Standard, Some("placement,+tools")).is_err()
        );
        assert!(resolve_collector_groups(TelemetryLevel::Standard, Some("+bogus")).is_err());
    }
}

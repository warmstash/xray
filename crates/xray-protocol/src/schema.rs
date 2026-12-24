//! Canonical report schema matching `docs/specs/xray-v1.md` section 2.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Telemetry collection privacy level.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryLevel {
    /// Full hardware, 1 Hz `/proc`, allowlist-redacted spans, and workspace forensics.
    #[default]
    Standard,
    /// Hardware, storage, and aggregate 1 Hz metrics only (zero `cmdline` or workspace reads).
    Minimal,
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
    pub run_context: RunContext,
    pub hardware: HardwareFingerprint,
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub step_name_source: StepNameSource,
    pub pre_started_at_utc: String,
    #[serde(default)]
    pub post_ended_at_utc: Option<String>,
    #[serde(default)]
    pub job_duration_ms: u64,
}

/// Runner hardware, kernel, and virtualization identity captured once at `init`.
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
}

/// Git repository depth probe summary.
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
}

/// Deterministic diagnostic finding (`XRAY-001` through `XRAY-013`).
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

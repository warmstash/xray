//! On-disk handoff state structs shared between `xray init`, `xray sample`, and later phases.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{
    CgroupLimits, CollectorGroup, CollectorMeta, HardwareFingerprint, MachinePlacement,
    NetworkHealthSummary, PassiveRttSample, ProcessSpan, StepWindowKind, StorageTopology,
    TelemetryLevel,
};

/// Unique Linux process identity tuple (guards against PID reuse).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PidIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
}

/// Output of `xray init`, written atomically to `<state_dir>/init.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InitState {
    pub schema_version: String,
    pub xray_version: String,
    #[serde(default)]
    pub telemetry_level: TelemetryLevel,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_groups: Vec<CollectorGroup>,
    pub pre_started_at_utc: String,
    pub pre_started_at_ms: u64,
    #[serde(default)]
    pub runner_worker_pid: Option<u32>,
    #[serde(default)]
    pub excluded_pids: Vec<PidIdentity>,
    pub hardware: HardwareFingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<CgroupLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_placement: Option<MachinePlacement>,
    pub storage: StorageTopology,
}

/// Synthetic step boundary derived from direct children of `Runner.Worker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepWindow {
    pub index: usize,
    pub pid: u32,
    pub start_time_ticks: u64,
    pub label: String,
    #[serde(default)]
    pub action_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_ref: Option<String>,
    pub kind: StepWindowKind,
    pub start_ms: u64,
    #[serde(default)]
    pub end_ms: Option<u64>,
    #[serde(default)]
    pub observed_commands: Vec<String>,
}

/// Minimum and ending available headroom recorded for a tracked mount point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountAvailEnd {
    pub path: String,
    pub min_avail_mib: u64,
    pub end_avail_mib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_avail_inodes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_avail_inodes: Option<u64>,
}

/// Output of `xray sample`, written atomically to `<state_dir>/sampler-meta.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SamplerRunOutput {
    pub schema_version: String,
    pub started_at_ms: u64,
    pub ended_at_ms: u64,
    #[serde(default)]
    pub step_windows: Vec<StepWindow>,
    #[serde(default)]
    pub process_spans: Vec<ProcessSpan>,
    #[serde(default)]
    pub mount_avail: Vec<MountAvailEnd>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup_end: Option<CgroupLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_health: Option<NetworkHealthSummary>,
    #[serde(default)]
    pub total_oom_kills: u64,
    pub collector_meta: CollectorMeta,
}

/// Step metadata record supplied optionally from the GitHub Actions Jobs API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiStepRecord {
    pub number: u32,
    pub name: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub started_at_ms: Option<u64>,
    #[serde(default)]
    pub completed_at_ms: Option<u64>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
}

/// Wrapper payload for `--api-steps` passed into `xray report`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiStepsInput {
    #[serde(default)]
    pub job_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_html_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_group_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_job_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_failed_jobs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_earliest_start_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_latest_end_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runner_labels: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner_group: Option<String>,
    #[serde(default)]
    pub steps: Vec<ApiStepRecord>,
}

/// Optional placement hints written by the Node wrapper (`--placement-json`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacementHintsInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imds: Option<MachinePlacement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdn_cf_colo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdn_asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdn_country: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passive_rtts: Vec<PassiveRttSample>,
}

/// Optional intra-step marker written by `xray mark <LABEL>` to split monolithic `run:` steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageMarker {
    pub ts_ms: u64,
    pub name: String,
}

/// Optional structured key-value annotation written by `xray annotate key=value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnotationEntry {
    pub ts_ms: u64,
    pub key: String,
    pub value: String,
}

/// Optional run-context metadata supplied via `--context-json` to `xray report`.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunContextInput {
    #[serde(default)]
    pub repository: Option<String>,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_env_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_region_hints: BTreeMap<String, String>,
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
    pub repository_visibility: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{json, Map};

    use super::*;
    use crate::schema::{
        AmdahlBucket, AmdahlSummary, BottleneckBadge, CacheDirInfo, DiskDevSample, DiskDevSummary,
        DiskTransport, Finding, FindingSeverity, GitForensics, MountInfo, MtimeForensics,
        NetIfaceSample, NetIfaceSummary, PhaseBucket, RunContext, Sample1Hz, StepNameSource,
        StepSummary, WorkspaceForensics, XrayReport,
    };
    use crate::SCHEMA_VERSION;

    fn sample_hardware() -> HardwareFingerprint {
        HardwareFingerprint {
            os_family: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_vendor: Some("GenuineIntel".to_string()),
            cpu_model: "Intel(R) Xeon(R) Platinum 8573C".to_string(),
            cpu_sku_key: Some("xeon-8573c".to_string()),
            cpu_sku_tier: Some("fast".to_string()),
            cpu_reference_index: Some(1.0),
            logical_cpus: 4,
            physical_cores: Some(2),
            hypervisor: Some("Microsoft Hyper-V".to_string()),
            dmi_sys_vendor: Some("Microsoft Corporation".to_string()),
            dmi_product_name: Some("Virtual Machine".to_string()),
            dmi_bios_version: Some("Hyper-V UEFI Release v4.1".to_string()),
            kernel_release: "6.11.0-1018-azure".to_string(),
            kernel_advisories: Vec::new(),
            mem_total_mib: 15_984,
            swap_total_mib: 4_096,
            erofs_loaded: false,
            overlay_loaded: true,
            psi_available: true,
            region_hint: None,
            asn_hint: None,
            dmi_chassis_asset_tag: None,
            dmi_board_vendor: None,
            cpu_isa_flags: Vec::new(),
            cpu_l2_cache_kib: None,
            cpu_l3_cache_kib: None,
            numa_nodes: None,
            smt_active: None,
            cpu_max_mhz: None,
            cpu_cur_mhz: None,
            in_container: false,
            kernel_cloud_flavor: None,
        }
    }

    fn sample_storage() -> StorageTopology {
        StorageTopology {
            mounts: vec![MountInfo {
                path: "/".to_string(),
                device: Some("/dev/root".to_string()),
                parent_block_dev: Some("sda".to_string()),
                dev_id: 2049,
                fs_type: Some("ext4".to_string()),
                transport: DiskTransport::ScsiOrVirtual,
                is_ephemeral: false,
                total_mib: 73_728,
                start_avail_mib: 58_112,
                min_avail_mib: 49_820,
                end_avail_mib: 50_110,
                rotational: Some(false),
                scheduler: Some("mq-deadline".to_string()),
                mount_options: Vec::new(),
                block_model: None,
                queue_nr_requests: None,
                inodes_total: None,
                start_avail_inodes: None,
                min_avail_inodes: None,
                end_avail_inodes: None,
            }],
            workspace_mount_path: Some("/".to_string()),
            workspace_dev_id: Some(2049),
            tmp_dev_id: Some(2049),
            shm_dev_id: Some(27),
            cross_device_workspace_tmp: false,
            network_interfaces: vec!["eth0".to_string()],
        }
    }

    #[test]
    fn xray_report_round_trips_canonical_field_names() {
        let mut evidence = Map::new();
        evidence.insert("step_name".to_string(), json!("Typecheck"));
        evidence.insert("avg_active_cores".to_string(), json!(1.08));

        let report = XrayReport {
            schema_version: SCHEMA_VERSION.to_string(),
            xray_version: "0.1.0".to_string(),
            telemetry_level: TelemetryLevel::Standard,
            telemetry_groups: Vec::new(),
            run_context: RunContext {
                repository: Some("owner/repo".to_string()),
                repository_id: None,
                workflow: Some("CI".to_string()),
                job_id_hint: Some("build-linux".to_string()),
                job_name: Some("Build (ubuntu-24.04)".to_string()),
                run_id: Some(1_234_567_890),
                run_attempt: Some(1),
                event_name: Some("pull_request".to_string()),
                git_ref: Some("refs/pull/42/merge".to_string()),
                runner_name: Some("GitHub Actions 100001234".to_string()),
                runner_os: Some("Linux".to_string()),
                runner_arch: Some("X64".to_string()),
                runner_image_os: Some("ubuntu24".to_string()),
                runner_image_version: Some("20261215.1.0".to_string()),
                runner_environment: Some("github-hosted".to_string()),
                runner_labels: vec!["ubuntu-24.04".to_string()],
                runner_group: Some("GitHub Actions".to_string()),
                runner_provider: Some("github-hosted".to_string()),
                runner_provider_confidence: Some("high".to_string()),
                runner_provider_evidence: vec!["label:ubuntu-24.04".to_string()],
                git_sha: None,
                git_base_ref: None,
                git_head_ref: None,
                git_ref_type: None,
                workflow_ref: None,
                run_number: None,
                actor_kind: None,
                job_id: None,
                job_html_url: None,
                runner_id: None,
                runner_group_id: None,
                queue_wait_ms: None,
                setup_job_ms: None,
                workflow_job_count: None,
                workflow_failed_jobs: None,
                workflow_critical_path_share: None,
                repository_visibility: None,
                action_inventory: Vec::new(),
                step_name_source: StepNameSource::GithubApi,
                pre_started_at_utc: "2026-12-19T12:00:00.120Z".to_string(),
                post_ended_at_utc: Some("2026-12-19T12:04:12.840Z".to_string()),
                job_duration_ms: 252_720,
            },
            hardware: sample_hardware(),
            placement: None,
            cgroup: None,
            storage: sample_storage(),
            samples: vec![Sample1Hz {
                t_ms: 1000,
                active_cores: 3.42,
                cpu_user_pct: 76.1,
                cpu_sys_pct: 8.4,
                cpu_iowait_pct: 1.0,
                cpu_steal_pct: 0.0,
                per_core_busy_pct: vec![91.2, 88.0, 84.5, 78.3],
                mem_used_mib: 3412,
                mem_avail_mib: 12_572,
                mem_cached_mib: 2180,
                mem_dirty_mib: 64,
                mem_shmem_mib: 512,
                mem_writeback_mib: 8,
                swap_used_mib: 0,
                psi_cpu_some_pct: Some(4.2),
                psi_mem_some_pct: Some(0.0),
                psi_mem_full_pct: Some(0.0),
                psi_io_some_pct: Some(1.8),
                psi_io_full_pct: Some(0.3),
                disk_read_kib_s: 12_480,
                disk_write_kib_s: 48_920,
                disk_read_iops: 310,
                disk_write_iops: 620,
                disk_io_util_pct: 34.5,
                net_rx_kib_s: 8120,
                net_tx_kib_s: 410,
                root_avail_mib: 57_980,
                workspace_avail_mib: None,
                mnt_avail_mib: None,
                disk_devs: vec![DiskDevSample {
                    dev: "nvme0n1".to_string(),
                    read_kib: 12_480,
                    write_kib: 48_920,
                    read_ops: 310,
                    write_ops: 620,
                    io_ms: 345,
                    read_ms: 0,
                    write_ms: 0,
                }],
                net_ifaces: vec![NetIfaceSample {
                    iface: "eth0".to_string(),
                    rx_kib: 8120,
                    tx_kib: 410,
                }],
                procs_running: None,
                procs_blocked: None,
                ctxt_per_s: None,
                forks_per_s: None,
                oom_kills_delta: None,
                pswpin_per_s: None,
                pswpout_per_s: None,
                pgmajfault_per_s: None,
                allocstall_delta: None,
                fd_allocated: None,
                fd_max: None,
                cgroup_throttled_ms_delta: None,
                cgroup_mem_current_mib: None,
                tcp_retrans_delta: None,
                tcp_out_segs_delta: None,
                tcp_in_errs_delta: None,
                sockets_used: None,
                tcp_inuse: None,
            }],
            steps: vec![StepSummary {
                index: 4,
                api_step_number: Some(5),
                name: "Typecheck".to_string(),
                name_source: StepNameSource::GithubApi,
                bucket: PhaseBucket::LintTypecheck,
                conclusion: Some("success".to_string()),
                start_ms: 84_100,
                end_ms: 139_400,
                duration_ms: 55_300,
                sample_count: 55,
                avg_active_cores: 1.08,
                p95_active_cores: 1.22,
                cpu_core_seconds: 59.72,
                max_single_core_pct: 99.4,
                cpu_user_pct: 25.1,
                cpu_sys_pct: 1.9,
                cpu_iowait_pct: 0.4,
                cpu_steal_pct: 0.0,
                start_mem_used_mib: 3100,
                peak_mem_used_mib: 4210,
                peak_mem_delta_mib: 1110,
                min_mem_avail_mib: 11_774,
                peak_swap_used_mib: 0,
                peak_mem_shmem_mib: 512,
                peak_mem_dirty_mib: 64,
                psi_cpu_some_avg_pct: Some(0.4),
                psi_mem_some_avg_pct: Some(0.0),
                psi_mem_full_max_pct: Some(0.0),
                psi_io_some_avg_pct: Some(0.3),
                psi_io_full_max_pct: Some(0.1),
                disk_read_mib: 42.3,
                disk_write_mib: 11.8,
                disk_read_ops: 310,
                disk_write_ops: 620,
                disk_io_ms: 345,
                disk_io_util_avg_pct: 1.2,
                disk_devices: vec![DiskDevSummary {
                    device: "nvme0n1".to_string(),
                    transport: DiskTransport::Nvme,
                    read_mib: 42.3,
                    write_mib: 11.8,
                    read_ops: 310,
                    write_ops: 620,
                    io_ms: 345,
                    avg_read_ms: None,
                    avg_write_ms: None,
                }],
                disk_space_delta_mib: 120,
                peak_disk_space_delta_mib: 150,
                min_root_avail_mib: Some(57_830),
                net_rx_mib: 0.4,
                net_tx_mib: 0.2,
                net_interfaces: vec![NetIfaceSummary {
                    iface: "eth0".to_string(),
                    rx_mib: 0.4,
                    tx_mib: 0.2,
                }],
                bottleneck_badge: BottleneckBadge::SingleCoreBound,
                observed_commands: vec!["pnpm exec tsc".to_string()],
                is_substage: false,
                skipped: false,
            }],
            process_spans: vec![ProcessSpan {
                step_index: Some(4),
                pid: 4812,
                ppid: 4799,
                start_ms: 84_350,
                end_ms: 139_100,
                duration_ms: 54_750,
                comm: "node".to_string(),
                argv_redacted: "tsc --noEmit".to_string(),
                cpu_ms: 53_900,
                peak_rss_mib: 2140,
                read_mib: 38.0,
                write_mib: 4.2,
                truncated: false,
                threads: None,
            }],
            workspace_forensics: Some(WorkspaceForensics {
                scanned: true,
                scan_duration_ms: 38,
                truncated: false,
                git: Some(GitForensics {
                    is_repo: true,
                    is_shallow: false,
                    commit_count_capped: Some(1001),
                    fetch_depth_zero_suspected: true,
                    checkout_step_ms: Some(24_100),
                    pack_bytes: None,
                    lfs_bytes: None,
                    has_submodules: false,
                    tracked_file_count: None,
                }),
                mtime: Some(MtimeForensics {
                    files_sampled: 500,
                    dominant_window_epoch_s: Some(1_766_145_612),
                    fraction_within_5s: 0.992,
                    uniform_reset_detected: true,
                }),
                cache_dirs: vec![CacheDirInfo {
                    path_label: ".eslintcache".to_string(),
                    kind: "eslint_cache".to_string(),
                    exists: true,
                    bytes: 184_320,
                    file_count: 1,
                    truncated: false,
                }],
                stack_tags: Vec::new(),
                tool_cache_versions: Vec::new(),
            }),
            amdahl: Some(AmdahlSummary {
                total_wall_ms: 252_720,
                buckets: vec![AmdahlBucket {
                    bucket: PhaseBucket::LintTypecheck,
                    label: "Lint/Typecheck".to_string(),
                    duration_ms: 55_300,
                    fraction: 0.2188,
                    zero_ceiling_speedup: Some(1.28),
                    step_count: 1,
                    avg_active_cores: 1.08,
                    cpu_core_seconds: 59.72,
                    peak_mem_used_mib: 4210,
                    peak_mem_delta_mib: 1110,
                    peak_mem_shmem_mib: 512,
                    disk_space_delta_mib: 120,
                    disk_read_mib: 42.3,
                    disk_write_mib: 11.8,
                    disk_io_ms: 345,
                    net_rx_mib: 0.4,
                    net_tx_mib: 0.2,
                }],
            }),
            tool_rollups: Vec::new(),
            linker_summary: None,
            network_health: None,
            tool_traces: None,
            failure_autopsy: None,
            disk_devices: vec![DiskDevSummary {
                device: "nvme0n1".to_string(),
                transport: DiskTransport::Nvme,
                read_mib: 42.3,
                write_mib: 11.8,
                read_ops: 310,
                write_ops: 620,
                io_ms: 345,
                avg_read_ms: None,
                avg_write_ms: None,
            }],
            net_interfaces: vec![NetIfaceSummary {
                iface: "eth0".to_string(),
                rx_mib: 0.4,
                tx_mib: 0.2,
            }],
            annotations: BTreeMap::from([("cache_hit".to_string(), "true".to_string())]),
            findings: vec![Finding {
                id: "XRAY-001".to_string(),
                severity: FindingSeverity::Warning,
                title: "Single-core bound job leaves CPU capacity idle".to_string(),
                summary: "Typecheck used 1.08 / 4.0 active cores on average.".to_string(),
                evidence,
                recommendation: "Avoid upgrading to larger multi-core runners.".to_string(),
            }],
            collector_meta: CollectorMeta {
                sample_interval_ms: 1000,
                proc_poll_interval_ms: 250,
                samples_collected: 252,
                samples_dropped: 0,
                process_spans_total: 48,
                process_spans_capped: false,
                sampler_cpu_ms: 390,
                sampler_cpu_pct: 0.15,
                sampler_peak_rss_kib: 6144,
                forensics_ms: 38,
                warnings: Vec::new(),
            },
        };

        let val = serde_json::to_value(&report).unwrap();
        assert_eq!(val["schema_version"], "1.0");
        assert_eq!(val["telemetry_level"], "standard");
        assert_eq!(val["run_context"]["step_name_source"], "github_api");
        assert_eq!(val["storage"]["mounts"][0]["transport"], "scsi_or_virtual");
        assert_eq!(val["steps"][0]["bucket"], "lint_typecheck");
        assert_eq!(val["steps"][0]["bottleneck_badge"], "single_core_bound");
        assert_eq!(val["findings"][0]["severity"], "warning");
        assert_eq!(val["storage"]["mounts"][0]["rotational"], false);
        assert_eq!(val["storage"]["mounts"][0]["scheduler"], "mq-deadline");
        assert_eq!(val["samples"][0]["mem_shmem_mib"], 512);
        assert_eq!(val["samples"][0]["disk_devs"][0]["dev"], "nvme0n1");
        assert_eq!(val["samples"][0]["net_ifaces"][0]["iface"], "eth0");
        assert_eq!(val["disk_devices"][0]["io_ms"], 345);
        assert_eq!(val["net_interfaces"][0]["rx_mib"], 0.4);
        assert_eq!(val["annotations"]["cache_hit"], "true");

        let decoded: XrayReport = serde_json::from_value(val).unwrap();
        assert_eq!(decoded, report);
    }

    #[test]
    fn forward_compatible_deserialization_handles_extra_and_omitted_fields() {
        let minimal = json!({
            "schema_version": "1.0",
            "xray_version": "0.1.0",
            "future_top_level_field": { "enabled": true },
            "run_context": {
                "step_name_source": "runner_worker",
                "pre_started_at_utc": "2026-12-19T12:00:00.000Z"
            },
            "hardware": {
                "os_family": "linux",
                "arch": "aarch64",
                "cpu_model": "ARM Neoverse-N1",
                "logical_cpus": 4,
                "kernel_release": "7.0.0-1017-oracle",
                "mem_total_mib": 24000,
                "unknown_hw_tag": 42
            },
            "storage": {},
            "collector_meta": {
                "sample_interval_ms": 1000,
                "proc_poll_interval_ms": 250,
                "samples_collected": 0,
                "samples_dropped": 0,
                "process_spans_total": 0,
                "sampler_cpu_ms": 0,
                "sampler_cpu_pct": 0.0,
                "sampler_peak_rss_kib": 0
            }
        });

        let report: XrayReport = serde_json::from_value(minimal).unwrap();
        assert_eq!(report.telemetry_level, TelemetryLevel::Standard);
        assert_eq!(report.samples, []);
        assert_eq!(report.steps, []);
        assert_eq!(report.findings, []);
        assert!(report.hardware.region_hint.is_none());
        assert_eq!(report.tool_rollups, []);
        assert!(report.failure_autopsy.is_none());
        assert_eq!(
            report.run_context.step_name_source,
            StepNameSource::RunnerWorker
        );
        assert!(report.run_context.runner_provider.is_none());
        assert_eq!(report.run_context.runner_labels, Vec::<String>::new());
        assert!(report.run_context.runner_environment.is_none());
        assert!(report.run_context.runner_group.is_none());
        assert_eq!(
            report.run_context.runner_provider_evidence,
            Vec::<String>::new()
        );
    }

    #[test]
    fn handoff_state_structs_round_trip() {
        let init = InitState {
            schema_version: SCHEMA_VERSION.to_string(),
            xray_version: "0.1.0".to_string(),
            telemetry_level: TelemetryLevel::Minimal,
            telemetry_groups: Vec::new(),
            pre_started_at_utc: "2026-12-19T12:00:00.000Z".to_string(),
            pre_started_at_ms: 1_766_145_600_000,
            runner_worker_pid: Some(1234),
            excluded_pids: vec![PidIdentity {
                pid: 1250,
                start_time_ticks: 99_100,
            }],
            hardware: sample_hardware(),
            cgroup: None,
            local_placement: None,
            storage: sample_storage(),
        };
        let init_json = serde_json::to_string(&init).unwrap();
        let init_decoded: InitState = serde_json::from_str(&init_json).unwrap();
        assert_eq!(init_decoded, init);

        let sampler_out = SamplerRunOutput {
            schema_version: SCHEMA_VERSION.to_string(),
            started_at_ms: 1_766_145_600_000,
            ended_at_ms: 1_766_145_610_000,
            step_windows: vec![StepWindow {
                index: 0,
                pid: 2000,
                start_time_ticks: 100_000,
                label: "actions/checkout".to_string(),
                action_slug: Some("actions/checkout".to_string()),
                action_ref: None,
                kind: StepWindowKind::JsAction,
                start_ms: 100,
                end_ms: Some(5200),
                observed_commands: vec!["git fetch".to_string()],
            }],
            process_spans: Vec::new(),
            mount_avail: vec![MountAvailEnd {
                path: "/".to_string(),
                min_avail_mib: 40_000,
                end_avail_mib: 40_100,
                min_avail_inodes: None,
                end_avail_inodes: None,
            }],
            cgroup_end: None,
            network_health: None,
            total_oom_kills: 0,
            collector_meta: CollectorMeta {
                sample_interval_ms: 1000,
                proc_poll_interval_ms: 250,
                samples_collected: 10,
                samples_dropped: 0,
                process_spans_total: 0,
                process_spans_capped: false,
                sampler_cpu_ms: 12,
                sampler_cpu_pct: 0.12,
                sampler_peak_rss_kib: 3072,
                forensics_ms: 0,
                warnings: Vec::new(),
            },
        };
        let out_json = serde_json::to_string(&sampler_out).unwrap();
        let out_decoded: SamplerRunOutput = serde_json::from_str(&out_json).unwrap();
        assert_eq!(out_decoded, sampler_out);
    }

    #[test]
    fn api_steps_and_run_context_input_round_trip() {
        let api_steps = ApiStepsInput {
            job_name: Some("Build (ubuntu-24.04)".to_string()),
            runner_labels: vec!["blacksmith-4vcpu-ubuntu-2404".to_string()],
            runner_group: Some("Blacksmith".to_string()),
            steps: vec![ApiStepRecord {
                number: 2,
                name: "Checkout".to_string(),
                status: Some("completed".to_string()),
                conclusion: Some("success".to_string()),
                started_at_ms: Some(1_766_145_601_000),
                completed_at_ms: Some(1_766_145_610_000),
                started_at: Some("2025-12-19T12:00:01.000Z".to_string()),
                completed_at: Some("2025-12-19T12:00:10.000Z".to_string()),
            }],
            ..ApiStepsInput::default()
        };
        let encoded = serde_json::to_string(&api_steps).unwrap();
        let decoded: ApiStepsInput = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, api_steps);

        let ctx = RunContextInput {
            repository: Some("warmstash/xray".to_string()),
            workflow: Some("CI".to_string()),
            job_id_hint: Some("build-linux".to_string()),
            job_name: Some("Build".to_string()),
            run_id: Some(42),
            run_attempt: Some(1),
            event_name: Some("push".to_string()),
            git_ref: Some("refs/heads/main".to_string()),
            runner_name: Some("GitHub Actions 1".to_string()),
            runner_os: Some("Linux".to_string()),
            runner_arch: Some("X64".to_string()),
            runner_image_os: Some("ubuntu24".to_string()),
            runner_image_version: Some("20261215.1.0".to_string()),
            runner_environment: Some("github-hosted".to_string()),
            runner_labels: vec!["ubuntu-24.04".to_string()],
            runner_group: Some("GitHub Actions".to_string()),
            runner_provider: Some("github-hosted".to_string()),
            runner_provider_confidence: Some("high".to_string()),
            runner_provider_evidence: vec!["env:RUNNER_ENVIRONMENT=github-hosted".to_string()],
            provider_env_hints: vec!["BLACKSMITH_ENV".to_string()],
            ..RunContextInput::default()
        };
        let ctx_json = serde_json::to_string(&ctx).unwrap();
        let ctx_decoded: RunContextInput = serde_json::from_str(&ctx_json).unwrap();
        assert_eq!(ctx_decoded, ctx);

        let empty_ctx: RunContextInput = serde_json::from_str("{}").unwrap();
        assert_eq!(empty_ctx, RunContextInput::default());
    }
}

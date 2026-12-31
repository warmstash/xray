//! Comprehensive unit & integration tests for `xray-report`:
//! bucketing, Amdahl ceiling, bottleneck badges, all 8 rules + negative guards,
//! step alignment, bounded workspace forensics, and golden Markdown snapshot/escaping.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use xray_protocol::{
    ApiStepRecord, ApiStepsInput, BottleneckBadge, CacheDirInfo, CollectorMeta, DiskTransport,
    FindingSeverity, GitForensics, HardwareFingerprint, InitState, MountAvailEnd, MountInfo,
    MtimeForensics, PhaseBucket, ProcessSpan, RunContextInput, Sample1Hz, SamplerRunOutput,
    StepNameSource, StepSummary, StepWindow, StepWindowKind, StorageTopology, TelemetryLevel,
    ToolRollup, WorkspaceForensics, SCHEMA_VERSION,
};
use xray_report::{
    align_and_rollup_steps, build_report, classify_bottleneck_badge, classify_step_bucket,
    compute_amdahl, compute_failure_autopsy, detect_runner_provider, diff_reports,
    evaluate_findings, lookup_sku_info, parse_annotations_text, parse_markers_text,
    parse_rfc3339_utc_ms, reconcile_forensics_with_steps, reconcile_spans_and_build_tool_rollups,
    render_diff_markdown, render_html_report, render_markdown_summary, run_workspace_forensics,
    AlignStepsInput, BuildReportInput, ProviderDetectInput,
};

fn base_hw(logical_cpus: u32, mem_total_mib: u64) -> HardwareFingerprint {
    HardwareFingerprint {
        os_family: "linux".to_string(),
        arch: "x86_64".to_string(),
        cpu_vendor: Some("GenuineIntel".to_string()),
        cpu_model: "Intel(R) Xeon(R) Platinum 8573C".to_string(),
        cpu_sku_key: Some("xeon-8573c".to_string()),
        cpu_sku_tier: Some("fast".to_string()),
        cpu_reference_index: None,
        logical_cpus,
        physical_cores: Some((logical_cpus / 2).max(1)),
        hypervisor: Some("Microsoft Hyper-V".to_string()),
        dmi_sys_vendor: Some("Microsoft Corporation".to_string()),
        dmi_product_name: Some("Virtual Machine".to_string()),
        dmi_bios_version: Some("UEFI".to_string()),
        kernel_release: "6.11.0-1018-azure".to_string(),
        kernel_advisories: Vec::new(),
        mem_total_mib,
        swap_total_mib: 4096,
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

fn base_storage() -> StorageTopology {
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
            start_avail_mib: 58_000,
            min_avail_mib: 50_000,
            end_avail_mib: 50_100,
            rotational: None,
            scheduler: None,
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

fn make_sample(t_ms: u64, active_cores: f64, mem_used_mib: u64, mem_avail_mib: u64) -> Sample1Hz {
    Sample1Hz {
        t_ms,
        active_cores,
        cpu_user_pct: 25.0,
        cpu_sys_pct: 2.0,
        cpu_iowait_pct: 0.5,
        cpu_steal_pct: 0.0,
        per_core_busy_pct: vec![95.0, 5.0, 2.0, 1.0],
        mem_used_mib,
        mem_avail_mib,
        mem_cached_mib: 2000,
        mem_dirty_mib: 16,
        mem_shmem_mib: 0,
        mem_writeback_mib: 0,
        swap_used_mib: 0,
        psi_cpu_some_pct: Some(0.4),
        psi_mem_some_pct: Some(0.0),
        psi_mem_full_pct: Some(0.0),
        psi_io_some_pct: Some(0.3),
        psi_io_full_pct: Some(0.1),
        disk_read_kib_s: 1024,
        disk_write_kib_s: 2048,
        disk_read_iops: 10,
        disk_write_iops: 20,
        disk_io_util_pct: 2.0,
        net_rx_kib_s: 0,
        net_tx_kib_s: 0,
        root_avail_mib: 50_000,
        workspace_avail_mib: None,
        mnt_avail_mib: None,
        disk_devs: Vec::new(),
        net_ifaces: Vec::new(),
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
    }
}

fn make_step(index: usize, name: &str, bucket: PhaseBucket, duration_ms: u64) -> StepSummary {
    StepSummary {
        index,
        api_step_number: Some((index + 1) as u32),
        name: name.to_string(),
        name_source: StepNameSource::GithubApi,
        bucket,
        conclusion: Some("success".to_string()),
        start_ms: 0,
        end_ms: duration_ms,
        duration_ms,
        sample_count: (duration_ms / 1000).max(1) as u32,
        avg_active_cores: 1.0,
        p95_active_cores: 1.2,
        cpu_core_seconds: duration_ms as f64 / 1000.0,
        max_single_core_pct: 95.0,
        cpu_user_pct: 25.0,
        cpu_sys_pct: 2.0,
        cpu_iowait_pct: 0.5,
        cpu_steal_pct: 0.0,
        start_mem_used_mib: 1500,
        peak_mem_used_mib: 2000,
        peak_mem_delta_mib: 500,
        min_mem_avail_mib: 14_000,
        peak_swap_used_mib: 0,
        peak_mem_shmem_mib: 0,
        peak_mem_dirty_mib: 16,
        psi_cpu_some_avg_pct: Some(0.4),
        psi_mem_some_avg_pct: Some(0.0),
        psi_mem_full_max_pct: Some(0.0),
        psi_io_some_avg_pct: Some(0.3),
        psi_io_full_max_pct: Some(0.1),
        disk_read_mib: 10.0,
        disk_write_mib: 10.0,
        disk_read_ops: 0,
        disk_write_ops: 0,
        disk_io_ms: 0,
        disk_io_util_avg_pct: 2.0,
        disk_devices: Vec::new(),
        disk_space_delta_mib: 0,
        peak_disk_space_delta_mib: 0,
        min_root_avail_mib: Some(50_000),
        net_rx_mib: 0.0,
        net_tx_mib: 0.0,
        net_interfaces: Vec::new(),
        bottleneck_badge: BottleneckBadge::SingleCoreBound,
        observed_commands: Vec::new(),
        is_substage: false,
        skipped: false,
    }
}

fn empty_report(logical_cpus: u32, mem_total_mib: u64) -> xray_protocol::XrayReport {
    let init = InitState {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: "0.1.0".to_string(),
        telemetry_level: TelemetryLevel::Standard,
        telemetry_groups: Vec::new(),
        pre_started_at_utc: "2026-12-19T12:00:00.000Z".to_string(),
        pre_started_at_ms: 1_797_681_600_000,
        runner_worker_pid: None,
        excluded_pids: Vec::new(),
        hardware: base_hw(logical_cpus, mem_total_mib),
        cgroup: None,
        local_placement: None,
        storage: base_storage(),
    };
    let sampler_output = SamplerRunOutput {
        schema_version: SCHEMA_VERSION.to_string(),
        started_at_ms: 1_797_681_600_000,
        ended_at_ms: 1_797_681_700_000,
        step_windows: Vec::new(),
        process_spans: Vec::new(),
        mount_avail: Vec::new(),
        cgroup_end: None,
        network_health: None,
        total_oom_kills: 0,
        collector_meta: CollectorMeta {
            sample_interval_ms: 1000,
            proc_poll_interval_ms: 250,
            samples_collected: 0,
            samples_dropped: 0,
            process_spans_total: 0,
            process_spans_capped: false,
            sampler_cpu_ms: 10,
            sampler_cpu_pct: 0.1,
            sampler_peak_rss_kib: 2192,
            forensics_ms: 0,
            warnings: Vec::new(),
        },
    };
    build_report(BuildReportInput {
        init,
        sampler_output,
        samples: Vec::new(),
        forensics: None,
        api_steps: None,
        markers: Vec::new(),
        annotations: BTreeMap::new(),
        context: RunContextInput::default(),
        post_ended_at_utc: Some("2026-12-19T12:01:40.000Z".to_string()),
        placement_hints: None,
        tool_traces: None,
    })
}

#[test]
fn sku_lookup_returns_curated_entries() {
    let info = lookup_sku_info(Some("xeon-8573c")).expect("xeon-8573c exists");
    assert_eq!(info.class_label, "fast (Emerald Rapids)");
    assert!(lookup_sku_info(Some("unknown-sku")).is_none());
    assert!(lookup_sku_info(None).is_none());
}

#[test]
fn canonical_bucketing_covers_all_10_buckets_and_precedence() {
    assert_eq!(
        classify_step_bucket("Set up job", None, &[]),
        PhaseBucket::Setup
    );
    assert_eq!(
        classify_step_bucket("Checkout repo", Some("actions/checkout"), &[]),
        PhaseBucket::Checkout
    );
    assert_eq!(
        classify_step_bucket("Post Checkout repo", Some("actions/checkout"), &[]),
        PhaseBucket::PostCleanup
    );
    assert_eq!(
        classify_step_bucket("Post Setup ccache cache", None, &[]),
        PhaseBucket::CacheSave
    );
    assert_eq!(
        classify_step_bucket("Setup ccache cache", None, &[]),
        PhaseBucket::CacheRestore
    );
    assert_eq!(
        classify_step_bucket("Install Linux dependencies", None, &[]),
        PhaseBucket::OsToolchain
    );
    assert_eq!(
        classify_step_bucket("Install dependencies", None, &[]),
        PhaseBucket::Dependencies
    );
    assert_eq!(
        classify_step_bucket("Build packages", None, &[]),
        PhaseBucket::Build
    );
    assert_eq!(
        classify_step_bucket("Run eslint & typecheck", None, &[]),
        PhaseBucket::LintTypecheck
    );
    assert_eq!(
        classify_step_bucket("Run unit tests", None, &[]),
        PhaseBucket::Test
    );
    assert_eq!(
        classify_step_bucket("Complete job", None, &[]),
        PhaseBucket::PostCleanup
    );
    assert_eq!(
        classify_step_bucket("Custom step", None, &[]),
        PhaseBucket::Other
    );
    // Opaque `run:` fallback via observed_commands.
    assert_eq!(
        classify_step_bucket("run: shell", None, &["cargo test --workspace".to_string()]),
        PhaseBucket::Test
    );
    assert_eq!(
        classify_step_bucket("run: shell", None, &["apt-get install -y".to_string()]),
        PhaseBucket::OsToolchain
    );

    let steps = vec![
        make_step(0, "Build", PhaseBucket::Build, 80_000),
        make_step(1, "Cache", PhaseBucket::CacheLifecycle, 20_000),
    ];
    let amdahl = compute_amdahl(&steps, 100_000);
    assert_eq!(amdahl.total_wall_ms, 100_000);
    assert_eq!(amdahl.buckets[0].bucket, PhaseBucket::Build);
    assert_eq!(amdahl.buckets[0].zero_ceiling_speedup, Some(5.0));
    assert_eq!(amdahl.buckets[1].zero_ceiling_speedup, Some(1.25));
}

#[test]
fn bottleneck_badges_respect_priority_and_3s_gate() {
    // < 3s always yields None.
    let short = make_step(0, "Quick", PhaseBucket::Build, 2_500);
    assert_eq!(classify_bottleneck_badge(&short, 4), BottleneckBadge::None);

    // 1. Memory/PSI beats CPU saturation.
    let mut mem = make_step(0, "Compile", PhaseBucket::Build, 10_000);
    mem.avg_active_cores = 3.9;
    mem.psi_mem_full_max_pct = Some(3.0);
    assert_eq!(
        classify_bottleneck_badge(&mem, 4),
        BottleneckBadge::MemoryPsiPressure
    );

    // 2. Disk I/O Bound.
    let mut disk = make_step(0, "Unpack", PhaseBucket::Build, 10_000);
    disk.psi_io_some_avg_pct = Some(12.0);
    disk.avg_active_cores = 3.5;
    assert_eq!(
        classify_bottleneck_badge(&disk, 4),
        BottleneckBadge::DiskIoBound
    );

    // 3. CPU-Saturated (Multi-Core).
    let mut cpu = make_step(0, "Build", PhaseBucket::Build, 10_000);
    cpu.avg_active_cores = 3.2;
    assert_eq!(
        classify_bottleneck_badge(&cpu, 4),
        BottleneckBadge::CpuSaturatedMulti
    );

    // 4. Single-Core Bound.
    let mut sc = make_step(0, "Typecheck", PhaseBucket::LintTypecheck, 10_000);
    sc.avg_active_cores = 1.05;
    sc.max_single_core_pct = 98.0;
    assert_eq!(
        classify_bottleneck_badge(&sc, 4),
        BottleneckBadge::SingleCoreBound
    );

    // 5. Network/Mirror Bound.
    let mut net = make_step(0, "Apt", PhaseBucket::OsToolchain, 10_000);
    net.avg_active_cores = 0.5;
    net.max_single_core_pct = 40.0;
    net.net_rx_mib = 80.0;
    assert_eq!(
        classify_bottleneck_badge(&net, 4),
        BottleneckBadge::NetworkMirrorBound
    );

    // 6. Idle/External Wait.
    let mut idle = make_step(0, "Wait", PhaseBucket::Other, 10_000);
    idle.avg_active_cores = 0.1;
    idle.max_single_core_pct = 15.0;
    idle.disk_io_util_avg_pct = 5.0;
    idle.net_rx_mib = 1.0;
    assert_eq!(
        classify_bottleneck_badge(&idle, 4),
        BottleneckBadge::IdleExternalWait
    );

    // 7. Balanced/Light fallback.
    let mut bal = make_step(0, "Mix", PhaseBucket::Build, 10_000);
    bal.avg_active_cores = 2.1;
    bal.max_single_core_pct = 70.0;
    assert_eq!(
        classify_bottleneck_badge(&bal, 4),
        BottleneckBadge::BalancedLight
    );
}

#[test]
fn rules_001_through_008_trigger_and_guard_properly() {
    // XRAY-001: 4-core trigger vs high-RAM guard vs 2-core downgrade.
    let mut r1 = empty_report(4, 16_000);
    r1.steps = vec![make_step(
        0,
        "Typecheck",
        PhaseBucket::LintTypecheck,
        45_000,
    )];
    r1.samples = (0..45)
        .map(|i| make_sample((i + 1) * 1000, 1.1, 3_000, 13_000))
        .collect();
    let f1 = evaluate_findings(&r1);
    assert!(f1
        .iter()
        .any(|f| f.id == "XRAY-001" && f.severity == FindingSeverity::Warning));

    let mut r1_high_mem = r1.clone();
    r1_high_mem.samples[10].mem_used_mib = 12_000; // >60% of 16,000
    assert!(!evaluate_findings(&r1_high_mem)
        .iter()
        .any(|f| f.id == "XRAY-001"));

    let mut r1_two_core = empty_report(2, 8_000);
    r1_two_core.steps = vec![make_step(
        0,
        "Typecheck",
        PhaseBucket::LintTypecheck,
        45_000,
    )];
    r1_two_core.samples = (0..45)
        .map(|i| make_sample((i + 1) * 1000, 1.0, 2_000, 6_000))
        .collect();
    assert!(evaluate_findings(&r1_two_core)
        .iter()
        .any(|f| f.id == "XRAY-001" && f.severity == FindingSeverity::Info));

    // XRAY-002: OS/Toolchain >= 20s and >= 15%.
    let mut r2 = empty_report(4, 16_000);
    r2.steps = vec![
        make_step(0, "Install Linux deps", PhaseBucket::OsToolchain, 25_000),
        make_step(1, "Build", PhaseBucket::Build, 75_000),
    ];
    r2.amdahl = Some(compute_amdahl(&r2.steps, 100_000));
    assert!(evaluate_findings(&r2).iter().any(|f| f.id == "XRAY-002"));
    let mut r2_small = empty_report(4, 16_000);
    r2_small.steps = vec![
        make_step(0, "Install Linux deps", PhaseBucket::OsToolchain, 10_000),
        make_step(1, "Build", PhaseBucket::Build, 90_000),
    ];
    r2_small.amdahl = Some(compute_amdahl(&r2_small.steps, 100_000));
    assert!(!evaluate_findings(&r2_small)
        .iter()
        .any(|f| f.id == "XRAY-002"));

    // XRAY-003: Cache ceiling honesty check (trigger vs no-cache guard).
    let mut r3 = empty_report(4, 16_000);
    r3.steps = vec![
        make_step(0, "Restore cache", PhaseBucket::CacheLifecycle, 5_000),
        make_step(1, "Build", PhaseBucket::Build, 95_000),
    ];
    r3.amdahl = Some(compute_amdahl(&r3.steps, 100_000));
    assert!(evaluate_findings(&r3)
        .iter()
        .any(|f| f.id == "XRAY-003" && f.severity == FindingSeverity::Info));
    let mut r3_no_cache = empty_report(4, 16_000);
    r3_no_cache.steps = vec![make_step(0, "Build", PhaseBucket::Build, 100_000)];
    r3_no_cache.amdahl = Some(compute_amdahl(&r3_no_cache.steps, 100_000));
    assert!(!evaluate_findings(&r3_no_cache)
        .iter()
        .any(|f| f.id == "XRAY-003"));

    // XRAY-004: fetch-depth: 0 suspected.
    let mut r4 = empty_report(4, 16_000);
    r4.workspace_forensics = Some(WorkspaceForensics {
        scanned: true,
        scan_duration_ms: 20,
        truncated: false,
        git: Some(GitForensics {
            is_repo: true,
            is_shallow: false,
            commit_count_capped: Some(500),
            fetch_depth_zero_suspected: true,
            checkout_step_ms: Some(12_000),
            pack_bytes: None,
            lfs_bytes: None,
            has_submodules: false,
            tracked_file_count: None,
        }),
        mtime: None,
        cache_dirs: Vec::new(),
        stack_tags: Vec::new(),
        tool_cache_versions: Vec::new(),
    });
    assert!(evaluate_findings(&r4).iter().any(|f| f.id == "XRAY-004"));

    // XRAY-005: mtime reset triggers ONLY when mtime-sensitive native tool ran.
    let mut r5 = empty_report(4, 16_000);
    r5.workspace_forensics = Some(WorkspaceForensics {
        scanned: true,
        scan_duration_ms: 20,
        truncated: false,
        git: None,
        mtime: Some(MtimeForensics {
            files_sampled: 200,
            dominant_window_epoch_s: Some(1_797_681_605),
            fraction_within_5s: 0.95,
            uniform_reset_detected: true,
        }),
        cache_dirs: Vec::new(),
        stack_tags: Vec::new(),
        tool_cache_versions: Vec::new(),
    });
    // JS-only guard: does NOT fire without native build tool.
    r5.process_spans = vec![ProcessSpan {
        step_index: Some(0),
        pid: 100,
        ppid: 1,
        start_ms: 100,
        end_ms: 5000,
        duration_ms: 4900,
        comm: "node".to_string(),
        argv_redacted: "eslint --cache".to_string(),
        cpu_ms: 4000,
        peak_rss_mib: 200,
        read_mib: 1.0,
        write_mib: 1.0,
        truncated: false,
        threads: None,
    }];
    assert!(!evaluate_findings(&r5).iter().any(|f| f.id == "XRAY-005"));
    r5.process_spans[0].comm = "cargo".to_string();
    r5.process_spans[0].argv_redacted = "cargo build".to_string();
    assert!(evaluate_findings(&r5).iter().any(|f| f.id == "XRAY-005"));

    // XRAY-006: triggers on uncached .eslintcache, suppressed when truncated or high RX.
    let mut r6 = empty_report(4, 16_000);
    r6.steps = vec![make_step(0, "Lint", PhaseBucket::LintTypecheck, 30_000)];
    r6.workspace_forensics = Some(WorkspaceForensics {
        scanned: true,
        scan_duration_ms: 15,
        truncated: false,
        git: None,
        mtime: None,
        cache_dirs: vec![CacheDirInfo {
            path_label: ".eslintcache".to_string(),
            kind: "eslint_cache".to_string(),
            exists: true,
            bytes: 4096,
            file_count: 1,
            truncated: false,
        }],
        stack_tags: Vec::new(),
        tool_cache_versions: Vec::new(),
    });
    assert!(evaluate_findings(&r6).iter().any(|f| f.id == "XRAY-006"));
    r6.workspace_forensics.as_mut().unwrap().truncated = true;
    assert!(!evaluate_findings(&r6).iter().any(|f| f.id == "XRAY-006"));
    r6.workspace_forensics.as_mut().unwrap().truncated = false;
    let mut cache_step = make_step(1, "Restore cache", PhaseBucket::CacheLifecycle, 5_000);
    cache_step.net_rx_mib = 25.0;
    r6.steps.push(cache_step);
    assert!(!evaluate_findings(&r6).iter().any(|f| f.id == "XRAY-006"));

    // XRAY-007: warning vs critical vs empty-mount guard.
    let mut r7 = empty_report(4, 16_000);
    r7.samples = vec![make_sample(1000, 1.0, 15_200, 800)];
    assert!(evaluate_findings(&r7)
        .iter()
        .any(|f| f.id == "XRAY-007" && f.severity == FindingSeverity::Warning));
    r7.samples[0].mem_avail_mib = 300;
    assert!(evaluate_findings(&r7)
        .iter()
        .any(|f| f.id == "XRAY-007" && f.severity == FindingSeverity::Critical));
    let mut r7_empty = empty_report(4, 0);
    r7_empty.storage.mounts.clear();
    assert!(!evaluate_findings(&r7_empty)
        .iter()
        .any(|f| f.id == "XRAY-007"));

    // XRAY-008: quiet on light job; fires on heavy writes with unused /mnt NVMe or kernel advisory.
    let mut r8 = empty_report(4, 16_000);
    r8.storage.mounts.push(MountInfo {
        path: "/mnt".to_string(),
        device: Some("/dev/nvme0n1p1".to_string()),
        parent_block_dev: Some("nvme0n1".to_string()),
        dev_id: 66305,
        fs_type: Some("ext4".to_string()),
        transport: DiskTransport::Nvme,
        is_ephemeral: true,
        total_mib: 100_000,
        start_avail_mib: 95_000,
        min_avail_mib: 95_000,
        end_avail_mib: 95_000,
        rotational: None,
        scheduler: None,
        mount_options: Vec::new(),
        block_model: None,
        queue_nr_requests: None,
        inodes_total: None,
        start_avail_inodes: None,
        min_avail_inodes: None,
        end_avail_inodes: None,
    });
    r8.samples = vec![make_sample(1000, 1.0, 2000, 14_000)];
    assert!(!evaluate_findings(&r8).iter().any(|f| f.id == "XRAY-008"));
    r8.samples[0].disk_io_util_pct = 40.0;
    assert!(evaluate_findings(&r8).iter().any(|f| f.id == "XRAY-008"));
    r8.samples[0].disk_io_util_pct = 1.0;
    r8.hardware
        .kernel_advisories
        .push("Linux 7.0.0 advisory".to_string());
    assert!(evaluate_findings(&r8).iter().any(|f| f.id == "XRAY-008"));
}

#[test]
fn step_alignment_overlays_api_names_and_falls_back() {
    let base_ms = parse_rfc3339_utc_ms("2026-12-19T12:00:00.000Z").expect("valid rfc3339");
    let windows = vec![
        StepWindow {
            index: 0,
            pid: 101,
            start_time_ticks: 10,
            label: "actions/checkout".to_string(),
            action_slug: Some("actions/checkout".to_string()),
            action_ref: None,
            kind: StepWindowKind::JsAction,
            start_ms: 1_000,
            end_ms: Some(11_000),
            observed_commands: vec!["git fetch".to_string()],
        },
        StepWindow {
            index: 1,
            pid: 102,
            start_time_ticks: 20,
            label: "run: shell".to_string(),
            action_slug: None,
            action_ref: None,
            kind: StepWindowKind::ShellRun,
            start_ms: 12_000,
            end_ms: Some(22_000),
            observed_commands: vec!["cargo test --workspace".to_string()],
        },
    ];
    let api = ApiStepsInput {
        job_name: Some("CI".to_string()),
        runner_labels: Vec::new(),
        runner_group: None,
        ..ApiStepsInput::default()
    };
    let mut api = api;
    api.steps = vec![
        ApiStepRecord {
            number: 1,
            name: "Set up job".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms),
            completed_at_ms: Some(base_ms + 900),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 2,
            name: "Pre warmstash/xray@v1".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 900),
            completed_at_ms: Some(base_ms + 1_000),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 3,
            name: "Checkout repo".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 1_200),
            completed_at_ms: Some(base_ms + 10_800),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 4,
            name: "Run tests".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 12_100),
            completed_at_ms: Some(base_ms + 21_900),
            started_at: None,
            completed_at: None,
        },
    ];
    let samples: Vec<Sample1Hz> = (1..=22)
        .map(|i| make_sample(i * 1000, 1.0, 2000, 14_000))
        .collect();

    let (src, steps) = align_and_rollup_steps(&AlignStepsInput {
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 23_000,
        sample_interval_ms: 1000,
        logical_cpus: 4,
        step_windows: &windows,
        api_steps: Some(&api),
        markers: &[],
        samples: &samples,
        mounts: &[],
    });
    assert_eq!(src, StepNameSource::GithubApi);
    assert!(!steps.iter().any(|s| s.name.contains("warmstash/xray")));
    let test_step = steps
        .iter()
        .find(|s| s.name == "Run tests")
        .expect("aligned");
    assert_eq!(test_step.start_ms, 12_000);
    assert_eq!(test_step.end_ms, 22_000);
    assert_eq!(test_step.bucket, PhaseBucket::Test);
    assert_eq!(test_step.observed_commands, vec!["cargo test --workspace"]);

    // RunnerWorker-only fallback enriches `run: shell`.
    let (rw_src, rw_steps) = align_and_rollup_steps(&AlignStepsInput {
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 23_000,
        sample_interval_ms: 1000,
        logical_cpus: 4,
        step_windows: &windows,
        api_steps: None,
        markers: &[],
        samples: &samples,
        mounts: &[],
    });
    assert_eq!(rw_src, StepNameSource::RunnerWorker);
    assert_eq!(rw_steps[1].name, "run: cargo test --workspace");

    // Empty-window fallback.
    let (fb_src, fb_steps) = align_and_rollup_steps(&AlignStepsInput {
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 5_000,
        sample_interval_ms: 1000,
        logical_cpus: 4,
        step_windows: &[],
        api_steps: None,
        markers: &[],
        samples: &samples[..5],
        mounts: &[],
    });
    assert_eq!(fb_src, StepNameSource::Fallback);
    assert_eq!(fb_steps.len(), 1);
    assert_eq!(fb_steps[0].name, "Job execution");
}

#[test]
fn workspace_forensics_probes_git_eslintcache_and_respects_minimal() {
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos();
    let root = std::env::temp_dir().join(format!("xray-forensics-test-{uniq}"));
    let _ = fs::remove_dir_all(&root);
    let repo = root.join("repo");
    fs::create_dir_all(repo.join("apps/web")).unwrap();
    fs::write(repo.join("apps/web/.eslintcache"), vec![b'x'; 2048]).unwrap();

    // Minimal mode skips completely.
    let min = run_workspace_forensics(Some(&repo), None, TelemetryLevel::Minimal);
    assert!(!min.scanned);
    assert_eq!(min.cache_dirs, []);

    // Create a non-shallow git repo with 60 tracked files written right now (uniform mtime).
    let ok = Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo)
        .status()
        .expect("git init")
        .success();
    assert!(ok);
    for i in 0..60 {
        fs::write(repo.join(format!("f{i}.txt")), "hello\n").unwrap();
    }
    let _ = Command::new("git")
        .args(["config", "user.email", "test@example.com"])
        .current_dir(&repo)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "Test"])
        .current_dir(&repo)
        .status();
    let _ = Command::new("git")
        .args(["add", "."])
        .current_dir(&repo)
        .status();
    let _ = Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(&repo)
        .status();

    let mut wf = run_workspace_forensics(Some(&repo), None, TelemetryLevel::Standard);
    assert!(wf.scanned);
    assert!(
        wf.scan_duration_ms < 100,
        "expected <100ms forensics, got {}ms",
        wf.scan_duration_ms
    );
    let git = wf.git.as_ref().expect("git probed");
    assert!(git.is_repo);
    assert!(!git.is_shallow);
    assert_eq!(git.commit_count_capped, Some(1));

    let mtime = wf.mtime.as_ref().expect("mtime probed");
    assert_eq!(mtime.files_sampled, 61);
    assert!(mtime.fraction_within_5s >= 0.99);

    // Nested `.eslintcache` is reported ONLY under fixed label `.eslintcache`.
    let eslint = wf
        .cache_dirs
        .iter()
        .find(|d| d.kind == "eslint_cache")
        .expect("eslintcache found");
    assert_eq!(eslint.path_label, ".eslintcache");
    assert_eq!(eslint.bytes, 2048);

    // Reconciling with a Checkout step occurring right now marks `uniform_reset_detected`.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64;
    let steps = vec![make_step(0, "Checkout", PhaseBucket::Checkout, 8_000)];
    reconcile_forensics_with_steps(&mut wf, &steps, now_ms.saturating_sub(2_000));
    assert!(wf.mtime.as_ref().unwrap().uniform_reset_detected);

    // Shallow marker detection.
    fs::write(
        repo.join(".git/shallow"),
        "0000000000000000000000000000000000000000\n",
    )
    .unwrap();
    let shallow_wf = run_workspace_forensics(Some(&repo), None, TelemetryLevel::Standard);
    assert!(shallow_wf.git.unwrap().is_shallow);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn golden_markdown_snapshot_and_xss_escaping() {
    let base_ms = 1_797_681_600_000u64;
    let init = InitState {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: "0.1.0".to_string(),
        telemetry_level: TelemetryLevel::Standard,
        telemetry_groups: Vec::new(),
        pre_started_at_utc: "2026-12-19T12:00:00.000Z".to_string(),
        pre_started_at_ms: base_ms,
        runner_worker_pid: Some(10),
        excluded_pids: Vec::new(),
        hardware: base_hw(4, 16_000),
        cgroup: None,
        local_placement: None,
        storage: base_storage(),
    };
    let sampler_output = SamplerRunOutput {
        schema_version: SCHEMA_VERSION.to_string(),
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 100_000,
        step_windows: Vec::new(),
        process_spans: vec![ProcessSpan {
            step_index: Some(2),
            pid: 500,
            ppid: 100,
            start_ms: 40_000,
            end_ms: 95_000,
            duration_ms: 55_000,
            comm: "node".to_string(),
            argv_redacted: "tsc --noEmit".to_string(),
            cpu_ms: 53_000,
            peak_rss_mib: 2048,
            read_mib: 10.0,
            write_mib: 2.0,
            truncated: false,
            threads: None,
        }],
        mount_avail: vec![MountAvailEnd {
            path: "/".to_string(),
            min_avail_mib: 49_800,
            end_avail_mib: 50_000,
            min_avail_inodes: None,
            end_avail_inodes: None,
        }],
        cgroup_end: None,
        network_health: None,
        total_oom_kills: 0,
        collector_meta: CollectorMeta {
            sample_interval_ms: 1000,
            proc_poll_interval_ms: 250,
            samples_collected: 100,
            samples_dropped: 0,
            process_spans_total: 1,
            process_spans_capped: false,
            sampler_cpu_ms: 85,
            sampler_cpu_pct: 0.09,
            sampler_peak_rss_kib: 2192,
            forensics_ms: 12,
            warnings: Vec::new(),
        },
    };
    let mut api_steps = ApiStepsInput {
        job_name: Some("CI".to_string()),
        ..ApiStepsInput::default()
    };
    api_steps.steps = vec![
        ApiStepRecord {
            number: 1,
            name: "Install Linux dependencies".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms),
            completed_at_ms: Some(base_ms + 30_000),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 2,
            name: "Restore cache".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 30_000),
            completed_at_ms: Some(base_ms + 35_000),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 3,
            name: "Typecheck".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 35_000),
            completed_at_ms: Some(base_ms + 100_000),
            started_at: None,
            completed_at: None,
        },
    ];
    let samples: Vec<Sample1Hz> = (1..=100)
        .map(|i| make_sample(i * 1000, if i <= 30 { 0.8 } else { 1.1 }, 3200, 12_800))
        .collect();

    let report = build_report(BuildReportInput {
        init,
        sampler_output,
        samples,
        forensics: None,
        api_steps: Some(api_steps),
        markers: Vec::new(),
        annotations: BTreeMap::new(),
        context: RunContextInput {
            runner_image_os: Some("ubuntu24".to_string()),
            runner_image_version: Some("20261215.1.0".to_string()),
            ..RunContextInput::default()
        },
        post_ended_at_utc: Some("2026-12-19T12:01:40.000Z".to_string()),
        placement_hints: None,
        tool_traces: None,
    });

    let md = render_markdown_summary(&report, None);
    assert!(
        md.len() < 35 * 1024,
        "summary exceeded 35 KiB: {}",
        md.len()
    );
    assert!(!md.contains('\x1b'), "ANSI escape leaked into summary");

    let golden_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/golden_summary.md");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        fs::create_dir_all(golden_path.parent().unwrap()).unwrap();
        fs::write(&golden_path, &md).unwrap();
    }
    let expected =
        fs::read_to_string(&golden_path).expect("tests/fixtures/golden_summary.md must exist");
    assert_eq!(md, expected);

    // Verify escaping of malicious step names (pipes, backticks, HTML tags, ANSI codes).
    let mut hostile = report;
    hostile.steps[2].name =
        "Evil | `step` <script>alert(1)</script> \x1b[31mRED\x1b[0m".to_string();
    let hostile_md = render_markdown_summary(&hostile, None);
    assert!(!hostile_md.contains("<script>"));
    assert!(!hostile_md.contains('\x1b'));
    assert!(hostile_md.contains("Evil \\| 'step' &lt;script&gt;alert(1)&lt;/script&gt; RED"));
}

#[test]
fn custom_xray_names_markers_storage_deltas_and_tool_rollups() {
    let base_ms = 1_797_681_600_000u64;
    let mut api = ApiStepsInput {
        job_name: Some("E2E".to_string()),
        ..ApiStepsInput::default()
    };
    api.steps = vec![
        ApiStepRecord {
            number: 1,
            name: "Pre WarmStash X-Ray".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms),
            completed_at_ms: Some(base_ms + 1_000),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 2,
            name: "WarmStash X-Ray".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 1_000),
            completed_at_ms: Some(base_ms + 1_500),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 3,
            name: "Monolith job".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 2_000),
            completed_at_ms: Some(base_ms + 12_000),
            started_at: None,
            completed_at: None,
        },
        ApiStepRecord {
            number: 4,
            name: "Post WarmStash X-Ray".to_string(),
            status: Some("completed".to_string()),
            conclusion: Some("success".to_string()),
            started_at_ms: Some(base_ms + 12_000),
            completed_at_ms: Some(base_ms + 13_000),
            started_at: None,
            completed_at: None,
        },
    ];
    let markers = parse_markers_text(&format!(
        "{{\"ts_ms\":{},\"name\":\"alloc-build\"}}\n{}\tcleanup\n",
        base_ms + 4_000,
        base_ms + 8_000
    ));
    assert_eq!(markers.len(), 2);

    let mut samples = Vec::new();
    for t in 1..=12u64 {
        let mut s = make_sample(
            t * 1000,
            if t <= 8 { 2.0 } else { 0.5 },
            2000 + t * 50,
            14_000,
        );
        s.root_avail_mib = if t <= 4 {
            50_000
        } else if t <= 8 {
            49_500
        } else {
            49_950
        };
        samples.push(s);
    }

    let (_src, steps) = align_and_rollup_steps(&AlignStepsInput {
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 13_000,
        sample_interval_ms: 1000,
        logical_cpus: 4,
        step_windows: &[],
        api_steps: Some(&api),
        markers: &markers,
        samples: &samples,
        mounts: &[],
    });
    assert!(!steps
        .iter()
        .any(|s| s.name.to_ascii_lowercase().contains("x-ray")));
    let alloc = steps
        .iter()
        .find(|s| s.name.contains("alloc-build"))
        .expect("alloc stage");
    let clean = steps
        .iter()
        .find(|s| s.name.contains("cleanup"))
        .expect("cleanup stage");
    assert!(alloc.is_substage && alloc.disk_space_delta_mib >= 400);
    assert!(clean.is_substage && clean.disk_space_delta_mib <= -400);
    assert!(alloc.cpu_core_seconds > 5.0);

    let mut spans = vec![
        ProcessSpan {
            step_index: Some(0),
            pid: 1,
            ppid: 0,
            start_ms: 4_500,
            end_ms: 7_500,
            duration_ms: 3_000,
            comm: "cc1plus".to_string(),
            argv_redacted: "cc1plus a.cpp".to_string(),
            cpu_ms: 2_800,
            peak_rss_mib: 300,
            read_mib: 12.0,
            write_mib: 20.0,
            truncated: false,
            threads: None,
        },
        ProcessSpan {
            step_index: Some(0),
            pid: 2,
            ppid: 0,
            start_ms: 4_600,
            end_ms: 7_600,
            duration_ms: 3_000,
            comm: "cc1plus".to_string(),
            argv_redacted: "cc1plus b.cpp".to_string(),
            cpu_ms: 2_500,
            peak_rss_mib: 450,
            read_mib: 8.0,
            write_mib: 15.0,
            truncated: false,
            threads: None,
        },
    ];
    let rollups = reconcile_spans_and_build_tool_rollups(&mut spans, &steps);
    assert_eq!(spans[0].step_index, Some(alloc.index));
    assert_eq!(rollups.len(), 1);
    assert_eq!(rollups[0].invocations, 2);
    assert_eq!(rollups[0].total_cpu_ms, 5_300);
    assert_eq!(rollups[0].peak_rss_mib, 450);
    assert!((rollups[0].total_write_mib - 35.0).abs() < 0.01);
}

#[test]
fn failure_autopsy_classifies_oom_disk_hang_and_app_failure() {
    let mut step = make_step(0, "Ninja build", PhaseBucket::Build, 45_000);
    step.conclusion = Some("failure".to_string());

    let mut oom_s = make_sample(44_000, 3.0, 15_700, 250);
    oom_s.psi_mem_full_pct = Some(9.5);
    assert_eq!(
        compute_failure_autopsy(&[step.clone()], &[oom_s])
            .unwrap()
            .likely_cause,
        "oom_or_memory_pressure"
    );

    let mut disk_s = make_sample(44_000, 1.0, 2_000, 14_000);
    disk_s.root_avail_mib = 128;
    assert_eq!(
        compute_failure_autopsy(&[step.clone()], &[disk_s])
            .unwrap()
            .likely_cause,
        "disk_exhaustion"
    );

    let hang_s = make_sample(44_000, 0.02, 2_000, 14_000);
    assert_eq!(
        compute_failure_autopsy(&[step.clone()], &[hang_s])
            .unwrap()
            .likely_cause,
        "hang_or_idle_timeout"
    );

    let app_s = make_sample(44_000, 2.0, 4_000, 12_000);
    assert_eq!(
        compute_failure_autopsy(&[step], &[app_s])
            .unwrap()
            .likely_cause,
        "application_failure"
    );
}

#[test]
fn rules_009_through_013_trigger_and_guard_properly() {
    // XRAY-009: CPU steal contention.
    let mut r9 = empty_report(4, 16_000);
    let mut s9 = make_step(0, "Build", PhaseBucket::Build, 30_000);
    s9.cpu_steal_pct = 14.0;
    r9.steps = vec![s9];
    r9.samples = vec![make_sample(1000, 2.0, 3000, 13_000)];
    assert!(evaluate_findings(&r9).iter().any(|f| f.id == "XRAY-009"));
    r9.steps[0].cpu_steal_pct = 1.0;
    assert!(!evaluate_findings(&r9).iter().any(|f| f.id == "XRAY-009"));

    // XRAY-010: Swap thrashing >= 256 MiB.
    let mut r10 = empty_report(4, 16_000);
    r10.samples = vec![make_sample(1000, 2.0, 14_000, 2_000)];
    r10.steps = vec![make_step(0, "Link", PhaseBucket::Build, 20_000)];
    r10.tool_rollups = vec![ToolRollup {
        step_index: Some(0),
        comm: "ld".to_string(),
        sample_argv: "ld".to_string(),
        invocations: 1,
        total_duration_ms: 10_000,
        total_cpu_ms: 9_000,
        peak_rss_mib: 6_000,
        total_read_mib: 100.0,
        total_write_mib: 200.0,
    }];
    assert!(!evaluate_findings(&r10).iter().any(|f| f.id == "XRAY-010"));
    r10.samples[0].swap_used_mib = 512;
    assert!(evaluate_findings(&r10).iter().any(|f| f.id == "XRAY-010"));

    // XRAY-011: Unused ephemeral /mnt scratch disk.
    let mut r11 = empty_report(4, 16_000);
    r11.storage.mounts.push(MountInfo {
        path: "/mnt".to_string(),
        device: Some("/dev/sdb1".to_string()),
        parent_block_dev: Some("sdb".to_string()),
        dev_id: 2065,
        fs_type: Some("ext4".to_string()),
        transport: DiskTransport::ScsiOrVirtual,
        is_ephemeral: true,
        total_mib: 100_000,
        start_avail_mib: 90_000,
        min_avail_mib: 89_500,
        end_avail_mib: 89_500,
        rotational: None,
        scheduler: None,
        mount_options: Vec::new(),
        block_model: None,
        queue_nr_requests: None,
        inodes_total: None,
        start_avail_inodes: None,
        min_avail_inodes: None,
        end_avail_inodes: None,
    });
    let mut w_sample = make_sample(1000, 2.0, 3000, 13_000);
    w_sample.disk_write_kib_s = 3 * 1024 * 1024; // 3 GiB in 1s
    r11.samples = vec![w_sample];
    assert!(evaluate_findings(&r11).iter().any(|f| f.id == "XRAY-011"));

    // XRAY-012: Runner right-sizing tip on saturated build >= 90s.
    let mut r12 = empty_report(4, 16_000);
    let mut b12 = make_step(0, "Ninja build", PhaseBucket::Build, 120_000);
    b12.avg_active_cores = 3.6;
    r12.steps = vec![b12];
    r12.amdahl = Some(compute_amdahl(&r12.steps, 120_000));
    r12.samples = (1..=120)
        .map(|i| make_sample(i * 1000, 3.6, 4000, 12_000))
        .collect();
    assert!(evaluate_findings(&r12)
        .iter()
        .any(|f| f.id == "XRAY-012" && f.severity == FindingSeverity::Tip));

    // XRAY-013: Slow / heavy cache save.
    let mut r13 = empty_report(4, 16_000);
    let mut cr = make_step(0, "Restore cache", PhaseBucket::CacheRestore, 5_000);
    cr.net_rx_mib = 100.0;
    let mut cs = make_step(1, "Post Cache", PhaseBucket::CacheSave, 25_000);
    cs.net_tx_mib = 800.0;
    r13.steps = vec![cr, cs];
    r13.amdahl = Some(compute_amdahl(&r13.steps, 100_000));
    assert!(evaluate_findings(&r13).iter().any(|f| f.id == "XRAY-013"));
}

#[test]
fn shmem_per_device_io_and_annotations_round_trip_and_render_safely() {
    use xray_protocol::{DiskDevSample, NetIfaceSample};

    let base_ms = 1_797_681_600_000u64;
    let mut s1 = make_sample(1_000, 2.0, 4_000, 12_000);
    s1.mem_shmem_mib = 512;
    s1.mem_dirty_mib = 48;
    s1.disk_devs = vec![DiskDevSample {
        dev: "nvme0n1".to_string(),
        read_kib: 10_240,
        write_kib: 20_480,
        read_ops: 100,
        write_ops: 200,
        io_ms: 150,
        read_ms: 0,
        write_ms: 0,
    }];
    s1.net_ifaces = vec![NetIfaceSample {
        iface: "eth0".to_string(),
        rx_kib: 4_096,
        tx_kib: 2_048,
    }];

    let mut s2 = make_sample(2_000, 2.0, 4_500, 11_500);
    s2.mem_shmem_mib = 1_024;
    s2.mem_dirty_mib = 96;
    s2.disk_devs = vec![DiskDevSample {
        dev: "sda".to_string(),
        read_kib: 2_048,
        write_kib: 4_096,
        read_ops: 20,
        write_ops: 40,
        io_ms: 80,
        read_ms: 0,
        write_ms: 0,
    }];
    s2.net_ifaces = vec![NetIfaceSample {
        iface: "eth0".to_string(),
        rx_kib: 1_024,
        tx_kib: 512,
    }];

    let annotations = parse_annotations_text(
        "{\"ts_ms\":1,\"key\":\"cache_hit\",\"value\":\"true\"}\n\
         evil_key=a|`b\x1b[31m\n\
         cache_hit=false\n\
         badline\n",
    );
    assert_eq!(
        annotations.get("cache_hit").map(String::as_str),
        Some("false")
    );
    assert_eq!(
        annotations.get("evil_key").map(String::as_str),
        Some("a|`b[31m")
    );

    let init = InitState {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: "0.3.0".to_string(),
        telemetry_level: TelemetryLevel::Standard,
        telemetry_groups: Vec::new(),
        pre_started_at_utc: "2026-12-19T12:00:00.000Z".to_string(),
        pre_started_at_ms: base_ms,
        runner_worker_pid: None,
        excluded_pids: Vec::new(),
        hardware: base_hw(4, 16_000),
        cgroup: None,
        local_placement: None,
        storage: StorageTopology {
            mounts: vec![MountInfo {
                path: "/".to_string(),
                device: Some("/dev/root".to_string()),
                parent_block_dev: Some("sda".to_string()),
                dev_id: 2049,
                fs_type: Some("ext4".to_string()),
                transport: DiskTransport::ScsiOrVirtual,
                is_ephemeral: false,
                total_mib: 73_728,
                start_avail_mib: 58_000,
                min_avail_mib: 50_000,
                end_avail_mib: 50_100,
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
        },
    };
    let sampler_output = SamplerRunOutput {
        schema_version: SCHEMA_VERSION.to_string(),
        started_at_ms: base_ms,
        ended_at_ms: base_ms + 3_000,
        step_windows: vec![StepWindow {
            index: 0,
            pid: 100,
            start_time_ticks: 1,
            label: "Build".to_string(),
            action_slug: None,
            action_ref: None,
            kind: StepWindowKind::ShellRun,
            start_ms: 0,
            end_ms: Some(3_000),
            observed_commands: Vec::new(),
        }],
        process_spans: Vec::new(),
        mount_avail: Vec::new(),
        cgroup_end: None,
        network_health: None,
        total_oom_kills: 0,
        collector_meta: CollectorMeta {
            sample_interval_ms: 1000,
            proc_poll_interval_ms: 250,
            samples_collected: 2,
            samples_dropped: 0,
            process_spans_total: 0,
            process_spans_capped: false,
            sampler_cpu_ms: 5,
            sampler_cpu_pct: 0.1,
            sampler_peak_rss_kib: 4096,
            forensics_ms: 0,
            warnings: Vec::new(),
        },
    };
    let report = build_report(BuildReportInput {
        init,
        sampler_output,
        samples: vec![s1, s2],
        forensics: None,
        api_steps: None,
        markers: Vec::new(),
        annotations,
        context: RunContextInput::default(),
        post_ended_at_utc: Some("2026-12-19T12:00:03.000Z".to_string()),
        placement_hints: None,
        tool_traces: None,
    });

    assert_eq!(report.steps[0].peak_mem_shmem_mib, 1_024);
    assert_eq!(report.steps[0].peak_mem_dirty_mib, 96);
    assert_eq!(report.steps[0].disk_read_ops, 120);
    assert_eq!(report.steps[0].disk_write_ops, 240);
    assert_eq!(report.steps[0].disk_io_ms, 230);
    assert!((report.steps[0].disk_read_mib - 12.0).abs() < 0.01);
    assert!((report.steps[0].net_rx_mib - 5.0).abs() < 0.01);
    assert_eq!(report.disk_devices.len(), 2);
    assert_eq!(report.disk_devices[0].device, "nvme0n1");
    assert_eq!(report.disk_devices[0].transport, DiskTransport::Nvme);
    assert_eq!(report.net_interfaces[0].iface, "eth0");

    let md = render_markdown_summary(&report, None);
    assert!(md.contains("Annotations:"));
    assert!(md.contains("cache_hit=false"));
    assert!(md.contains("evil_key=a\\|'b"));
    assert!(!md.contains('\x1b'));
    assert!(md.contains("SSD, sched=mq-deadline"));
    assert!(md.contains("Per-Device Disk I/O"));
    assert!(md.contains("`nvme0n1`"));
    assert!(md.contains("`150 ms`"));
}

#[test]
fn diff_reports_and_html_report_are_safe_and_sku_aware() {
    let mut base = empty_report(4, 16_000);
    base.hardware.cpu_sku_key = Some("xeon-8573c".to_string());
    base.hardware.cpu_reference_index = Some(1.0);
    base.run_context.job_duration_ms = 100_000;
    base.steps = vec![make_step(0, "Build", PhaseBucket::Build, 80_000)];
    base.samples = vec![make_sample(1000, 2.0, 3000, 13_000)];

    let mut head = base.clone();
    head.hardware.cpu_sku_key = Some("epyc-7763".to_string());
    head.hardware.cpu_reference_index = Some(0.8);
    head.run_context.job_duration_ms = 125_000;
    head.steps[0].duration_ms = 105_000;
    head.steps[0].peak_mem_used_mib = 4200;

    let diff = diff_reports(&base, &head);
    assert!(diff.sku_mismatch);
    assert_eq!(diff.wall_delta_ms, 25_000);
    assert_eq!(diff.normalized_head_wall_ms, Some(100_000));
    let diff_md = render_diff_markdown(&diff);
    assert!(diff_md.contains("CPU SKU mismatch"));
    assert!(diff_md.contains("SKU-Normalized Wall-Clock"));

    // HTML escaping + zero external URLs.
    head.steps[0].name = "Build </script><script>alert(1)</script>".to_string();
    let html = render_html_report(&head, Some("X-Ray <Title>"));
    assert!(html.contains("&lt;Title&gt;"));
    assert!(!html.contains("</script><script>alert(1)"));
    assert!(!html.contains("http://") && !html.contains("https://"));
}

#[test]
fn runner_provider_detection_and_provider_mismatch_diff() {
    let hw_aws = {
        let mut h = base_hw(4, 16_000);
        h.dmi_sys_vendor = Some("Amazon EC2".to_string());
        h.dmi_product_name = Some("c7i.xlarge".to_string());
        h.hypervisor = Some("AWS Nitro".to_string());
        h
    };
    let hw_azure = base_hw(4, 16_000);
    let empty_ann = BTreeMap::new();

    // All empty -> None (preserves legacy / golden summaries).
    assert!(detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &[],
        provider_env_hints: &[],
        runner_name: None,
        runner_environment: None,
        hardware: &hw_azure,
    })
    .is_none());

    // Priority 1: explicit annotation overrides labels & runner_name.
    let ann = BTreeMap::from([("runner_provider".to_string(), "Blacksmith".to_string())]);
    let det_ann = detect_runner_provider(&ProviderDetectInput {
        annotations: &ann,
        runner_labels: &["ubuntu-24.04".to_string()],
        provider_env_hints: &[],
        runner_name: Some("GitHub Actions 123"),
        runner_environment: Some("github-hosted"),
        hardware: &hw_azure,
    })
    .unwrap();
    assert_eq!(det_ann.provider, "blacksmith");
    assert_eq!(det_ann.confidence, "high");

    // Priority 2: labels for every major third-party provider & standard GHA.
    let label_cases = [
        ("blacksmith-4vcpu-ubuntu-2404", "blacksmith"),
        ("nscloud-ubuntu-2404-4x16", "namespace"),
        ("runs-on=4cpu-linux-x64", "runs-on"),
        ("warpbuild-ubuntu-2404-x64", "warpbuild"),
        ("ubicloud-standard-4", "ubicloud"),
        ("depot-ubuntu-24.04", "depot"),
        ("tenki-linux-4c", "tenki"),
        ("buildjet-4vcpu-ubuntu-2204", "buildjet"),
        ("cirrus-linux-4c", "cirrus"),
        ("ubuntu-24.04-arm", "github-hosted"),
    ];
    for (label, expected) in label_cases {
        let env = if label == "ubuntu-24.04-arm" {
            Some("github-hosted")
        } else {
            Some("self-hosted")
        };
        let det = detect_runner_provider(&ProviderDetectInput {
            annotations: &empty_ann,
            runner_labels: &[label.to_string()],
            provider_env_hints: &[],
            runner_name: None,
            runner_environment: env,
            hardware: &hw_azure,
        })
        .unwrap();
        assert_eq!(det.provider, expected, "label={label}");
    }

    // Self-hosted env with a custom `ubuntu-*` label must NOT misclassify as github-hosted.
    let det_self_ubuntu = detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &["ubuntu-24.04".to_string()],
        provider_env_hints: &[],
        runner_name: Some("i-0abcdef1234567890"),
        runner_environment: Some("self-hosted"),
        hardware: &hw_aws,
    })
    .unwrap();
    assert_eq!(det_self_ubuntu.provider, "self-hosted-aws");

    // Priority 3: env-key presence hints.
    let det_env_hint = detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &["self-hosted".to_string()],
        provider_env_hints: &["WARPBUILD_RUNNER_ID".to_string()],
        runner_name: Some("custom-vm-1"),
        runner_environment: Some("self-hosted"),
        hardware: &hw_azure,
    })
    .unwrap();
    assert_eq!(det_env_hint.provider, "warpbuild");
    assert_eq!(det_env_hint.evidence, vec!["env_key:WARPBUILD_RUNNER_ID"]);

    // Priority 4: runner_name.
    let det_name = detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &[],
        provider_env_hints: &[],
        runner_name: Some("GitHub Actions 100001234"),
        runner_environment: None,
        hardware: &hw_azure,
    })
    .unwrap();
    assert_eq!(det_name.provider, "github-hosted");

    // Priority 5: RUNNER_ENVIRONMENT=github-hosted.
    let det_gh_env = detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &[],
        provider_env_hints: &[],
        runner_name: None,
        runner_environment: Some("github-hosted"),
        hardware: &hw_azure,
    })
    .unwrap();
    assert_eq!(det_gh_env.provider, "github-hosted");

    // Priority 6: self-hosted + cloud DMI hint.
    let det_aws = detect_runner_provider(&ProviderDetectInput {
        annotations: &empty_ann,
        runner_labels: &["self-hosted".to_string(), "ubuntu-24.04".to_string()],
        provider_env_hints: &[],
        runner_name: Some("i-0123456789abcdef0"),
        runner_environment: Some("self-hosted"),
        hardware: &hw_aws,
    })
    .unwrap();
    assert_eq!(det_aws.provider, "self-hosted-aws");
    assert_eq!(det_aws.confidence, "medium");

    // Extended SKU lookup.
    assert!(lookup_sku_info(Some("ryzen-9-7950x")).is_some());
    assert!(lookup_sku_info(Some("epyc-9454")).is_some());
    assert!(lookup_sku_info(Some("graviton-4")).is_some());

    // Markdown shows Runner Provider when present, and diff flags mismatch.
    let mut base = empty_report(4, 16_000);
    base.run_context.runner_provider = Some("github-hosted".to_string());
    base.run_context.runner_provider_confidence = Some("high".to_string());
    base.run_context.runner_group = Some("GitHub Actions".to_string());
    base.run_context.job_duration_ms = 90_000;
    let md = render_markdown_summary(&base, None);
    assert!(md.contains("Runner Provider:** `github-hosted`"));
    assert!(md.contains("group `GitHub Actions`"));

    let mut head = base.clone();
    head.run_context.runner_provider = Some("blacksmith".to_string());
    head.run_context.job_duration_ms = 60_000;
    let diff = diff_reports(&base, &head);
    assert!(diff.provider_mismatch);
    assert_eq!(diff.base_runner_provider.as_deref(), Some("github-hosted"));
    assert_eq!(diff.head_runner_provider.as_deref(), Some("blacksmith"));
    let diff_md = render_diff_markdown(&diff);
    assert!(diff_md.contains("Runner provider mismatch"));
}

#[test]
fn markdown_truncation_respects_utf8_boundaries_and_redacts_markers() {
    let mut rep = empty_report(4, 16_000);
    rep.run_context.job_duration_ms = 60_000;
    // Populate > 256 KiB of multi-byte UTF-8 characters so truncate lands mid-codepoint if naive.
    let multibyte = "› — · ▁▂▃▄▅▆▇█ ".repeat(2000);
    for i in 0..8 {
        rep.findings.push(xray_protocol::Finding {
            id: format!("TEST-{i}"),
            severity: FindingSeverity::Info,
            title: format!("Multi-byte finding {i}"),
            summary: multibyte.clone(),
            recommendation: multibyte.clone(),
            evidence: serde_json::Map::new(),
        });
    }
    let md = render_markdown_summary(&rep, Some("Title <script>alert(1)</script>"));
    assert!(md.contains("Report truncated"));
    assert!(!md.contains("<script>"));

    let markers = parse_markers_text(concat!(
        "1000\tbuild ghp_1234567890abcdef\n",
        "2000\tmem-and-disk-alloc\n",
        "3000\tdisk-cleanup\n",
        "4000\ttask-runner deploy-to-asia\n",
        "5000\tcall sk-proj-1234567890abcdef\n",
        "6000\tOPENAI_KEY=sk-1234567890abcdef\n",
        "7000\thttps://ghp_SECRET1234@github.com/org/repo\n",
        "8000\tAuthorization: Bearer tok12345\n",
        "9000\tslack xoxb-1234567890-secret\n",
        "10000\tjwt eyJhbGciOiJIUzI1NiJ9.payload.sig\n",
    ));
    assert_eq!(markers.len(), 10);
    assert!(!markers[0].name.contains("ghp_"));
    assert!(markers[0].name.contains("[REDACTED]"));
    assert_eq!(markers[1].name, "mem-and-disk-alloc");
    assert_eq!(markers[2].name, "disk-cleanup");
    assert_eq!(markers[3].name, "task-runner deploy-to-asia");
    assert_eq!(markers[4].name, "call [REDACTED]");
    assert_eq!(markers[5].name, "[REDACTED]");
    assert_eq!(markers[6].name, "[REDACTED]");
    assert_eq!(markers[7].name, "Authorization: Bearer [REDACTED]");
    assert_eq!(markers[8].name, "slack [REDACTED]");
    assert_eq!(markers[9].name, "jwt [REDACTED]");
}

#[test]
fn placement_precedence_and_rules_014_through_018_and_diff_region() {
    use xray_protocol::{
        CgroupLimits, CollectorGroup, LinkerSummary, MachinePlacement, NetworkHealthSummary,
        PlacementHintsInput,
    };
    use xray_report::{resolve_machine_placement, PlacementResolveInput};

    let hw = base_hw(4, 16_000);
    let mut env_hints = BTreeMap::new();
    env_hints.insert("RUNS_ON_AWS_REGION".to_string(), "eu-west-1".to_string());
    env_hints.insert(
        "RUNS_ON_INSTANCE_TYPE".to_string(),
        "c7i.xlarge".to_string(),
    );

    let local = MachinePlacement {
        cloud_provider: Some("aws".to_string()),
        region: Some("us-west-2".to_string()),
        availability_zone: Some("us-west-2a".to_string()),
        region_source: Some("cloud_init".to_string()),
        confidence: Some("high".to_string()),
        evidence: vec!["cloud_init:aws".to_string()],
        ..MachinePlacement::default()
    };
    let hints = PlacementHintsInput {
        imds: Some(MachinePlacement {
            cloud_provider: Some("aws".to_string()),
            region: Some("us-east-2".to_string()),
            availability_zone: Some("us-east-2b".to_string()),
            availability_zone_id: Some("use2-az2".to_string()),
            instance_type: Some("c7a.2xlarge".to_string()),
            capacity_type: Some("spot".to_string()),
            evidence: vec!["imds:aws-v2".to_string()],
            ..MachinePlacement::default()
        }),
        cdn_cf_colo: Some("iad".to_string()),
        cdn_asn: Some(16509),
        cdn_country: Some("us".to_string()),
        passive_rtts: Vec::new(),
    };
    let mut anns = BTreeMap::new();
    // IMDS beats cloud-init and env.
    let resolved = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: Some(&hints),
        local_placement: Some(&local),
        provider_region_hints: &env_hints,
        runner_labels: &[],
        runner_provider: Some("runs-on"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(resolved.region.as_deref(), Some("us-east-2"));
    assert_eq!(resolved.availability_zone.as_deref(), Some("us-east-2b"));
    assert_eq!(resolved.capacity_type.as_deref(), Some("spot"));
    assert_eq!(resolved.cf_colo.as_deref(), Some("IAD"));
    assert_eq!(resolved.asn, Some(16509));
    assert_eq!(resolved.region_source.as_deref(), Some("imds"));

    // Explicit annotation beats IMDS.
    anns.insert("region".to_string(), "ap-southeast-1".to_string());
    let ann_resolved = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: Some(&hints),
        local_placement: Some(&local),
        provider_region_hints: &env_hints,
        runner_labels: &[],
        runner_provider: Some("runs-on"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(ann_resolved.region.as_deref(), Some("ap-southeast-1"));
    assert_eq!(ann_resolved.region_source.as_deref(), Some("annotation"));

    // Rules XRAY-014..018.
    let mut rep = empty_report(4, 16_000);
    rep.telemetry_groups = vec![
        CollectorGroup::System,
        CollectorGroup::Github,
        CollectorGroup::Processes,
        CollectorGroup::Network,
    ];
    rep.run_context.job_duration_ms = 100_000;
    rep.run_context.queue_wait_ms = Some(90_000);
    rep.cgroup = Some(CgroupLimits {
        version: 2,
        in_container: true,
        cpu_quota_cores: Some(2.0),
        mem_limit_mib: Some(4096),
        cpu_throttled_ms: Some(15_000),
        mem_oom_kill_events: Some(1),
        ..CgroupLimits::default()
    });
    rep.network_health = Some(NetworkHealthSummary {
        tcp_retrans_segs: 30,
        tcp_out_segs: 1000,
        tcp_retrans_pct: 3.0,
        ..NetworkHealthSummary::default()
    });
    rep.linker_summary = Some(LinkerSummary {
        detected_linkers: vec!["ld".to_string()],
        dominant_linker: Some("ld".to_string()),
        link_invocations: 2,
        link_duration_ms: 20_000,
        link_peak_rss_mib: 3000,
        ..LinkerSummary::default()
    });
    rep.storage.mounts[0].inodes_total = Some(1_000_000);
    rep.storage.mounts[0].min_avail_inodes = Some(5_000);
    let ids: Vec<String> = evaluate_findings(&rep).into_iter().map(|f| f.id).collect();
    for expected in ["XRAY-014", "XRAY-015", "XRAY-016", "XRAY-017", "XRAY-018"] {
        assert!(
            ids.iter().any(|id| id == expected),
            "missing {expected} in {ids:?}"
        );
    }

    // Region mismatch in diff.
    let mut head = rep.clone();
    rep.placement = Some(MachinePlacement {
        region: Some("eastus".to_string()),
        ..MachinePlacement::default()
    });
    head.placement = Some(MachinePlacement {
        region: Some("westus2".to_string()),
        ..MachinePlacement::default()
    });
    let diff = diff_reports(&rep, &head);
    assert!(diff.region_mismatch);
    assert!(render_diff_markdown(&diff).contains("Runner region mismatch"));
}

#[test]
fn markdown_summary_explains_fallback_step_source_causes() {
    use xray_protocol::CollectorGroup;
    let mut rep = empty_report(4, 16_000);
    let mut fallback_step = make_step(0, "Job execution", PhaseBucket::Other, 30_000);
    fallback_step.name_source = StepNameSource::Fallback;
    rep.steps = vec![fallback_step];
    rep.run_context.step_name_source = StepNameSource::Fallback;

    rep.telemetry_groups = vec![CollectorGroup::System, CollectorGroup::Network];
    let md_both_off = render_markdown_summary(&rep, None);
    assert!(md_both_off.contains("> [!NOTE]"));
    assert!(md_both_off.contains("disabled both `github` and `processes`"));

    rep.telemetry_groups = vec![CollectorGroup::System, CollectorGroup::Processes];
    let md_no_github = render_markdown_summary(&rep, None);
    assert!(md_no_github.contains("> [!NOTE]"));
    assert!(md_no_github.contains("`github` collector group is disabled"));

    rep.telemetry_groups = vec![
        CollectorGroup::System,
        CollectorGroup::Github,
        CollectorGroup::Processes,
    ];
    let md_api_empty = render_markdown_summary(&rep, None);
    assert!(md_api_empty.contains("> [!NOTE]"));
    assert!(md_api_empty.contains("actions: read"));
    assert!(md_api_empty.contains("fetch-step-names: true"));

    rep.run_context.step_name_source = StepNameSource::GithubApi;
    let md_api_ok = render_markdown_summary(&rep, None);
    assert!(!md_api_ok.contains("> [!NOTE]"));
}

#[test]
fn detects_aws_codebuild_and_k8s_arc_and_scopes_aws_region() {
    use xray_report::resolve_machine_placement;
    use xray_report::PlacementResolveInput;

    let hw = base_hw(4, 16_000);
    let anns = BTreeMap::new();

    // CodeBuild runner label detection.
    let cb_label = detect_runner_provider(&ProviderDetectInput {
        annotations: &anns,
        runner_labels: &["codebuild-myproject-123".to_string()],
        provider_env_hints: &[],
        runner_name: None,
        runner_environment: Some("self-hosted"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(cb_label.provider, "aws-codebuild");

    // CodeBuild env detection + scoped AWS_REGION.
    let cb_env = detect_runner_provider(&ProviderDetectInput {
        annotations: &anns,
        runner_labels: &[],
        provider_env_hints: &["CODEBUILD_BUILD_ID".to_string()],
        runner_name: None,
        runner_environment: None,
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(cb_env.provider, "aws-codebuild");

    let mut aws_hints = BTreeMap::new();
    aws_hints.insert("AWS_REGION".to_string(), "us-west-2".to_string());
    let cb_place = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: None,
        local_placement: None,
        provider_region_hints: &aws_hints,
        runner_labels: &[],
        runner_provider: Some("aws-codebuild"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(cb_place.cloud_provider.as_deref(), Some("aws"));
    assert_eq!(cb_place.region.as_deref(), Some("us-west-2"));
    assert_eq!(cb_place.region_source.as_deref(), Some("provider_env"));

    // Non-CodeBuild runner must NOT attribute AWS_REGION as runner placement.
    let gh_place = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: None,
        local_placement: None,
        provider_region_hints: &aws_hints,
        runner_labels: &[],
        runner_provider: Some("github-hosted"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(gh_place.cloud_provider.as_deref(), Some("azure"));
    assert_eq!(gh_place.region, None);

    // Kubernetes ARC env detection.
    let arc_env = detect_runner_provider(&ProviderDetectInput {
        annotations: &anns,
        runner_labels: &[],
        provider_env_hints: &["ACTIONS_RUNNER_POD_NAME".to_string()],
        runner_name: None,
        runner_environment: None,
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(arc_env.provider, "k8s-arc");
}

#[test]
fn detects_extended_runner_providers_and_self_hosted_clouds() {
    use xray_report::{resolve_machine_placement, PlacementResolveInput};

    let hw = base_hw(4, 16_000);
    let anns = BTreeMap::new();

    for (label, expected) in [
        ("actuated-4cpu", "actuated"),
        ("sprinters-m7g-xlarge", "sprinters"),
        ("hyperenv-c7i-2xlarge", "hyperenv"),
        ("stepsecurity-ubuntu-24.04", "stepsecurity"),
        ("step-security-runner", "stepsecurity"),
        ("garm-pool-linux", "garm"),
        ("fly-iad-4c", "fly"),
        ("orka-macos-15", "orka"),
        ("tart-macos-15", "tart"),
    ] {
        let got = detect_runner_provider(&ProviderDetectInput {
            annotations: &anns,
            runner_labels: &[label.to_string()],
            provider_env_hints: &[],
            runner_name: None,
            runner_environment: Some("self-hosted"),
            hardware: &hw,
        })
        .unwrap();
        assert_eq!(got.provider, expected, "label={label}");
    }

    for (env_key, expected) in [
        ("SPRINTERS_JOB_ID", "sprinters"),
        ("FLY_MACHINE_ID", "fly"),
        ("ORKA_VM_NAME", "orka"),
        ("TART_VM_NAME", "tart"),
        ("ECS_CONTAINER_METADATA_URI_V4", "aws-ecs"),
        ("NOMAD_ALLOC_ID", "nomad"),
        ("ACT", "local-act"),
    ] {
        let got = detect_runner_provider(&ProviderDetectInput {
            annotations: &anns,
            runner_labels: &[],
            provider_env_hints: &[env_key.to_string()],
            runner_name: None,
            runner_environment: None,
            hardware: &hw,
        })
        .unwrap();
        assert_eq!(got.provider, expected, "env={env_key}");
    }

    let mut sp_hints = BTreeMap::new();
    sp_hints.insert("SPRINTERS_REGION".to_string(), "us-east-1".to_string());
    let sp_place = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: None,
        local_placement: None,
        provider_region_hints: &sp_hints,
        runner_labels: &[],
        runner_provider: Some("sprinters"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(sp_place.cloud_provider.as_deref(), Some("aws"));
    assert_eq!(sp_place.region.as_deref(), Some("us-east-1"));

    let mut ecs_hints = BTreeMap::new();
    ecs_hints.insert("AWS_REGION".to_string(), "eu-west-1".to_string());
    let ecs_place = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: None,
        local_placement: None,
        provider_region_hints: &ecs_hints,
        runner_labels: &[],
        runner_provider: Some("aws-ecs"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(ecs_place.cloud_provider.as_deref(), Some("aws"));
    assert_eq!(ecs_place.region.as_deref(), Some("eu-west-1"));

    let mut fly_hints = BTreeMap::new();
    fly_hints.insert("FLY_REGION".to_string(), "iad".to_string());
    let fly_place = resolve_machine_placement(&PlacementResolveInput {
        annotations: &anns,
        placement_hints: None,
        local_placement: None,
        provider_region_hints: &fly_hints,
        runner_labels: &[],
        runner_provider: Some("fly"),
        hardware: &hw,
    })
    .unwrap();
    assert_eq!(fly_place.region.as_deref(), Some("iad"));

    for (vendor, expected_provider) in [
        ("OracleCloud.com", "self-hosted-oci"),
        ("DigitalOcean", "self-hosted-digitalocean"),
        ("OVHcloud", "self-hosted-ovh"),
        ("Vultr", "self-hosted-vultr"),
        ("Scaleway", "self-hosted-scaleway"),
        ("Linode", "self-hosted-linode"),
    ] {
        let mut cloud_hw = base_hw(4, 16_000);
        cloud_hw.dmi_sys_vendor = Some(vendor.to_string());
        cloud_hw.dmi_product_name = Some("VPS".to_string());
        cloud_hw.hypervisor = None;
        let got = detect_runner_provider(&ProviderDetectInput {
            annotations: &anns,
            runner_labels: &["self-hosted".to_string()],
            provider_env_hints: &[],
            runner_name: None,
            runner_environment: Some("self-hosted"),
            hardware: &cloud_hw,
        })
        .unwrap();
        assert_eq!(got.provider, expected_provider, "vendor={vendor}");
    }
}

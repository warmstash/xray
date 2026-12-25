//! Background 1 Hz `/proc` + PSI + disk + net sampler daemon with clean `SIGTERM` flush.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use xray_protocol::{
    has_group, preset_groups, CollectorGroup, CollectorMeta, InitState, MountAvailEnd,
    NetworkHealthSummary, Sample1Hz, SamplerRunOutput, TelemetryLevel, SCHEMA_VERSION,
};

use crate::hardware::{
    ensure_private_state_dir, is_allowed_whole_block_dev, read_allowed_whole_block_devs,
    read_cgroup_limits, read_cgroup_tick, read_stacked_dm_devs, stat_mount_space_ext, utc_now_ms,
    write_bytes_atomic_private, write_json_atomic,
};
use crate::proc_parsers::{
    compute_cpu_delta, compute_disk_delta_with_stacked, compute_net_delta, compute_psi_pct,
    compute_sched_rates, parse_diskstats, parse_net_dev, parse_proc_file_nr, parse_proc_meminfo,
    parse_proc_net_snmp, parse_proc_net_sockstat, parse_proc_stat, parse_proc_vmstat, parse_psi,
    round2, CpuStatSnapshot, DiskDevStat, NetDevStat, PsiSample, TcpSnmpSnapshot, VmStatSnapshot,
};
use crate::process_tree::ProcessTreeTracker;
use crate::SamplerError;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Configuration for `run_sampler_daemon`.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub init_state: InitState,
    pub sample_interval_ms: u64,
    pub proc_poll_interval_ms: u64,
    pub telemetry_level: TelemetryLevel,
    pub telemetry_groups: Vec<CollectorGroup>,
    pub watch_pid: Option<u32>,
    pub max_duration_ms: Option<u64>,
}

struct PidFileGuard(PathBuf);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct MountTracker {
    workspace_mount: Option<String>,
    mnt_mount: Option<String>,
    min_avail: HashMap<String, u64>,
    end_avail: HashMap<String, u64>,
    min_inodes: HashMap<String, u64>,
    end_inodes: HashMap<String, u64>,
}

impl MountTracker {
    fn record(&mut self, path: &str, avail_mib: u64, inodes_avail: Option<u64>) {
        let entry = self.min_avail.entry(path.to_string()).or_insert(avail_mib);
        *entry = (*entry).min(avail_mib);
        self.end_avail.insert(path.to_string(), avail_mib);
        if let Some(ino) = inodes_avail {
            let ie = self.min_inodes.entry(path.to_string()).or_insert(ino);
            *ie = (*ie).min(ino);
            self.end_inodes.insert(path.to_string(), ino);
        }
    }
}

struct SystemBaseline {
    taken_at: Instant,
    cpu: CpuStatSnapshot,
    psi_cpu: Option<PsiSample>,
    psi_mem: Option<PsiSample>,
    psi_io: Option<PsiSample>,
    disk: HashMap<String, DiskDevStat>,
    net: HashMap<String, NetDevStat>,
    vmstat: VmStatSnapshot,
    cgroup_throttled_usec: Option<u64>,
    snmp: Option<TcpSnmpSnapshot>,
}

#[derive(Default)]
struct NetHealthAccum {
    enable_network: bool,
    total_retrans: u64,
    total_out_segs: u64,
    total_in_errs: u64,
    peak_sockets: Option<u64>,
    peak_tcp_inuse: Option<u64>,
    nic_speed_mbps: Option<u32>,
    nic_mtu: Option<u32>,
}

/// Runs the background sampling daemon until `SIGTERM`, `SIGINT`, or `max_duration_ms`.
pub fn run_sampler_daemon(config: &DaemonConfig) -> Result<SamplerRunOutput, SamplerError> {
    install_signal_handlers()?;
    STOP_REQUESTED.store(false, Ordering::SeqCst);

    ensure_private_state_dir(&config.state_dir)?;

    let pid_path = config.state_dir.join("sampler.pid");
    write_pid_file_atomic(&pid_path, std::process::id())?;
    let _pid_guard = PidFileGuard(pid_path);

    let samples_path = config.state_dir.join("samples.jsonl");
    let samples_file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&samples_path)
            .map_err(|source| SamplerError::Io {
                path: samples_path.clone(),
                source,
            })?
    };
    let mut writer = BufWriter::new(samples_file);

    let sample_interval = Duration::from_millis(config.sample_interval_ms.clamp(250, 5_000));
    let proc_interval = Duration::from_millis(
        config
            .proc_poll_interval_ms
            .clamp(100, config.sample_interval_ms.clamp(250, 5_000)),
    );
    let max_duration = config.max_duration_ms.map(Duration::from_millis);

    let mut whole_devs = read_allowed_whole_block_devs();
    let mut stacked_devs = read_stacked_dm_devs(&whole_devs);
    let mut seen_disk_names = read_diskstats_device_names();
    let root_dev_id = config
        .init_state
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/")
        .map(|m| m.dev_id);
    let workspace_mount = config
        .init_state
        .storage
        .workspace_mount_path
        .as_deref()
        .filter(|p| *p != "/")
        .and_then(|wp| {
            let dev = config
                .init_state
                .storage
                .mounts
                .iter()
                .find(|m| m.path == wp)
                .map(|m| m.dev_id);
            if dev.is_some() && dev != root_dev_id {
                Some(wp.to_string())
            } else {
                None
            }
        });
    let mnt_mount = config
        .init_state
        .storage
        .mounts
        .iter()
        .find(|m| m.path == "/mnt" && Some(m.dev_id) != root_dev_id)
        .map(|m| m.path.clone());
    let started_at_ms = utc_now_ms();
    let start_instant = Instant::now();
    let mut warnings = Vec::new();

    let effective_groups = if config.telemetry_groups.is_empty() {
        preset_groups(config.telemetry_level)
    } else {
        config.telemetry_groups.clone()
    };
    let enable_processes = has_group(&effective_groups, CollectorGroup::Processes);
    let enable_network = has_group(&effective_groups, CollectorGroup::Network);

    let min_mount_avail: HashMap<String, u64> = config
        .init_state
        .storage
        .mounts
        .iter()
        .map(|m| (m.path.clone(), m.start_avail_mib))
        .collect();
    let end_mount_avail: HashMap<String, u64> = config
        .init_state
        .storage
        .mounts
        .iter()
        .map(|m| (m.path.clone(), m.start_avail_mib))
        .collect();
    let min_mount_inodes: HashMap<String, u64> = config
        .init_state
        .storage
        .mounts
        .iter()
        .filter_map(|m| m.start_avail_inodes.map(|i| (m.path.clone(), i)))
        .collect();
    let end_mount_inodes = min_mount_inodes.clone();

    let mut mounts = MountTracker {
        workspace_mount,
        mnt_mount,
        min_avail: min_mount_avail,
        end_avail: end_mount_avail,
        min_inodes: min_mount_inodes,
        end_inodes: end_mount_inodes,
    };
    let mut baseline = capture_baseline(&whole_devs, start_instant, enable_network);
    if baseline.psi_cpu.is_none() && baseline.psi_mem.is_none() && baseline.psi_io.is_none() {
        warnings.push("PSI (/proc/pressure/*) unavailable on this kernel".to_string());
    }

    let (nic_speed_mbps, nic_mtu) = if enable_network {
        read_primary_nic_attrs(&config.init_state.storage.network_interfaces)
    } else {
        (None, None)
    };
    let mut net_accum = NetHealthAccum {
        enable_network,
        nic_speed_mbps,
        nic_mtu,
        ..NetHealthAccum::default()
    };
    let mut total_oom_kills = 0u64;

    let tracker_level = if enable_processes {
        TelemetryLevel::Standard
    } else {
        TelemetryLevel::Minimal
    };
    let mut tracker = ProcessTreeTracker::new(
        tracker_level,
        config.init_state.runner_worker_pid,
        config.watch_pid,
        &config.init_state.excluded_pids,
    );

    let mut samples_collected = 0u64;
    let mut samples_dropped = 0u64;
    let mut line_buf = Vec::with_capacity(1024);
    let mut next_sample_at = start_instant + sample_interval;
    let mut next_proc_at = start_instant;

    loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            break;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(start_instant);
        if max_duration.is_some_and(|limit| elapsed >= limit) {
            break;
        }

        if now >= next_proc_at {
            tracker.poll(elapsed.as_millis() as u64);
            while next_proc_at <= now {
                next_proc_at += proc_interval;
            }
        }

        if now >= next_sample_at {
            let (sample, new_base) = take_sample(
                &baseline,
                &mut whole_devs,
                &mut stacked_devs,
                &mut seen_disk_names,
                start_instant,
                now,
                &mut mounts,
                &mut net_accum,
                &mut total_oom_kills,
            );
            baseline = new_base;
            if write_sample_line(&mut writer, &mut line_buf, &sample).is_ok() {
                samples_collected = samples_collected.saturating_add(1);
                if samples_collected.is_multiple_of(5) {
                    let _ = writer.flush();
                }
            } else {
                samples_dropped = samples_dropped.saturating_add(1);
            }
            while next_sample_at <= now {
                next_sample_at += sample_interval;
            }
        }

        let wake = next_sample_at.min(next_proc_at);
        let remaining = wake.saturating_duration_since(Instant::now());
        if !remaining.is_zero() {
            interruptible_sleep(remaining);
        }
    }

    // Flush one final sample if enough time elapsed since the previous baseline.
    let end_instant = Instant::now();
    if end_instant.duration_since(baseline.taken_at) >= Duration::from_millis(200) {
        let (sample, _new_base) = take_sample(
            &baseline,
            &mut whole_devs,
            &mut stacked_devs,
            &mut seen_disk_names,
            start_instant,
            end_instant,
            &mut mounts,
            &mut net_accum,
            &mut total_oom_kills,
        );
        if write_sample_line(&mut writer, &mut line_buf, &sample).is_ok() {
            samples_collected = samples_collected.saturating_add(1);
        } else {
            samples_dropped = samples_dropped.saturating_add(1);
        }
    }
    if let Err(err) = writer.flush() {
        warnings.push(format!("failed flushing samples.jsonl: {err}"));
    }

    // Capture ending free headroom & inodes on all tracked mounts.
    for m in &config.init_state.storage.mounts {
        if let Some(ms) = stat_mount_space_ext(Path::new(&m.path)) {
            mounts.record(&m.path, ms.avail_mib, ms.inodes_avail);
        }
    }

    let cgroup_end = read_cgroup_limits(config.init_state.hardware.in_container);
    let network_health = if enable_network {
        let tcp_retrans_pct = if net_accum.total_out_segs > 0 {
            round2(
                ((net_accum.total_retrans as f64 / net_accum.total_out_segs as f64) * 100.0)
                    .clamp(0.0, 100.0),
            )
        } else {
            0.0
        };
        Some(NetworkHealthSummary {
            tcp_retrans_segs: net_accum.total_retrans,
            tcp_out_segs: net_accum.total_out_segs,
            tcp_retrans_pct,
            tcp_in_errs: net_accum.total_in_errs,
            peak_sockets_used: net_accum.peak_sockets,
            peak_tcp_inuse: net_accum.peak_tcp_inuse,
            nic_speed_mbps: net_accum.nic_speed_mbps,
            nic_mtu: net_accum.nic_mtu,
            passive_rtts: Vec::new(),
        })
    } else {
        None
    };

    let total_elapsed_ms = end_instant.duration_since(start_instant).as_millis() as u64;
    let ended_at_ms = utc_now_ms();
    let (step_windows, process_spans, process_spans_total, process_spans_capped) =
        tracker.finish(total_elapsed_ms);

    let (sampler_cpu_ms, sampler_peak_rss_kib) = self_rusage();
    let sampler_cpu_pct = if total_elapsed_ms > 0 {
        ((sampler_cpu_ms as f64 / total_elapsed_ms as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    let mut mount_avail: Vec<MountAvailEnd> = config
        .init_state
        .storage
        .mounts
        .iter()
        .map(|m| MountAvailEnd {
            path: m.path.clone(),
            min_avail_mib: mounts
                .min_avail
                .get(&m.path)
                .copied()
                .unwrap_or(m.start_avail_mib),
            end_avail_mib: mounts
                .end_avail
                .get(&m.path)
                .copied()
                .unwrap_or(m.start_avail_mib),
            min_avail_inodes: mounts.min_inodes.get(&m.path).copied(),
            end_avail_inodes: mounts.end_inodes.get(&m.path).copied(),
        })
        .collect();
    mount_avail.sort_by(|a, b| a.path.cmp(&b.path));

    let output = SamplerRunOutput {
        schema_version: SCHEMA_VERSION.to_string(),
        started_at_ms,
        ended_at_ms,
        step_windows,
        process_spans,
        mount_avail,
        cgroup_end,
        network_health,
        total_oom_kills,
        collector_meta: CollectorMeta {
            sample_interval_ms: sample_interval.as_millis() as u64,
            proc_poll_interval_ms: proc_interval.as_millis() as u64,
            samples_collected,
            samples_dropped,
            process_spans_total,
            process_spans_capped,
            sampler_cpu_ms,
            sampler_cpu_pct,
            sampler_peak_rss_kib,
            forensics_ms: 0,
            warnings,
        },
    };

    write_json_atomic(&config.state_dir.join("sampler-meta.json"), &output)?;
    Ok(output)
}

fn capture_baseline(
    whole_devs: &std::collections::HashSet<String>,
    now: Instant,
    enable_network: bool,
) -> SystemBaseline {
    let cpu = fs::read_to_string("/proc/stat").map_or_default(|t| parse_proc_stat(&t));
    let psi_cpu = fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .and_then(|t| parse_psi(&t));
    let psi_mem = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .and_then(|t| parse_psi(&t));
    let psi_io = fs::read_to_string("/proc/pressure/io")
        .ok()
        .and_then(|t| parse_psi(&t));
    let disk =
        fs::read_to_string("/proc/diskstats").map_or_default(|t| parse_diskstats(&t, whole_devs));
    let net = fs::read_to_string("/proc/net/dev").map_or_default(|t| parse_net_dev(&t));
    let vmstat = fs::read_to_string("/proc/vmstat").map_or_default(|t| parse_proc_vmstat(&t));
    let (cgroup_throttled_usec, _) = read_cgroup_tick();
    let snmp = if enable_network {
        fs::read_to_string("/proc/net/snmp")
            .ok()
            .and_then(|t| parse_proc_net_snmp(&t))
    } else {
        None
    };

    SystemBaseline {
        taken_at: now,
        cpu,
        psi_cpu,
        psi_mem,
        psi_io,
        disk,
        net,
        vmstat,
        cgroup_throttled_usec,
        snmp,
    }
}

fn read_primary_nic_attrs(ifaces: &[String]) -> (Option<u32>, Option<u32>) {
    let Some(primary) = ifaces.first() else {
        return (None, None);
    };
    let speed = fs::read_to_string(format!("/sys/class/net/{primary}/speed"))
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
        .filter(|&v| v > 0)
        .map(|v| v as u32);
    let mtu = fs::read_to_string(format!("/sys/class/net/{primary}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v > 0);
    (speed, mtu)
}

fn read_diskstats_device_names() -> std::collections::HashSet<String> {
    let mut names = std::collections::HashSet::new();
    if let Ok(text) = fs::read_to_string("/proc/diskstats") {
        for line in text.lines() {
            if let Some(name) = line.split_whitespace().nth(2) {
                names.insert(name.to_string());
            }
        }
    }
    names
}

fn discover_new_block_devs(
    text: &str,
    whole_devs: &mut std::collections::HashSet<String>,
    stacked_devs: &mut std::collections::HashSet<String>,
    seen_disk_names: &mut std::collections::HashSet<String>,
) -> std::collections::HashSet<String> {
    let mut newly_attached = std::collections::HashSet::new();
    let mut added_any = false;
    for line in text.lines() {
        let Some(name) = line.split_whitespace().nth(2) else {
            continue;
        };
        if seen_disk_names.contains(name) {
            continue;
        }
        seen_disk_names.insert(name.to_string());
        if is_allowed_whole_block_dev(name) && whole_devs.insert(name.to_string()) {
            newly_attached.insert(name.to_string());
            added_any = true;
        }
    }
    if added_any {
        *stacked_devs = read_stacked_dm_devs(whole_devs);
    }
    newly_attached
}

#[allow(clippy::too_many_arguments)]
fn take_sample(
    prev: &SystemBaseline,
    whole_devs: &mut std::collections::HashSet<String>,
    stacked_devs: &mut std::collections::HashSet<String>,
    seen_disk_names: &mut std::collections::HashSet<String>,
    start_instant: Instant,
    now: Instant,
    mounts: &mut MountTracker,
    net_accum: &mut NetHealthAccum,
    total_oom_kills: &mut u64,
) -> (Sample1Hz, SystemBaseline) {
    let diskstats_text = fs::read_to_string("/proc/diskstats").unwrap_or_default();
    let newly_attached =
        discover_new_block_devs(&diskstats_text, whole_devs, stacked_devs, seen_disk_names);
    let vmstat = fs::read_to_string("/proc/vmstat").map_or_default(|t| parse_proc_vmstat(&t));
    let (cgroup_throttled_usec, cgroup_mem_current_mib) = read_cgroup_tick();
    let snmp = if net_accum.enable_network {
        fs::read_to_string("/proc/net/snmp")
            .ok()
            .and_then(|t| parse_proc_net_snmp(&t))
    } else {
        None
    };
    let curr = SystemBaseline {
        taken_at: now,
        cpu: fs::read_to_string("/proc/stat").map_or_default(|t| parse_proc_stat(&t)),
        psi_cpu: fs::read_to_string("/proc/pressure/cpu")
            .ok()
            .and_then(|t| parse_psi(&t)),
        psi_mem: fs::read_to_string("/proc/pressure/memory")
            .ok()
            .and_then(|t| parse_psi(&t)),
        psi_io: fs::read_to_string("/proc/pressure/io")
            .ok()
            .and_then(|t| parse_psi(&t)),
        disk: parse_diskstats(&diskstats_text, whole_devs),
        net: fs::read_to_string("/proc/net/dev").map_or_default(|t| parse_net_dev(&t)),
        vmstat,
        cgroup_throttled_usec,
        snmp,
    };
    let interval_ms = now.duration_since(prev.taken_at).as_millis() as u64;
    let interval_s = (interval_ms.max(1) as f64) / 1000.0;
    let t_ms = now.duration_since(start_instant).as_millis() as u64;

    let cpu_delta = compute_cpu_delta(&prev.cpu, &curr.cpu);
    let (ctxt_per_s, forks_per_s) = compute_sched_rates(&prev.cpu, &curr.cpu, interval_ms);
    let mem = fs::read_to_string("/proc/meminfo").map_or_default(|t| parse_proc_meminfo(&t));

    let oom_d = curr.vmstat.oom_kill.saturating_sub(prev.vmstat.oom_kill);
    *total_oom_kills = total_oom_kills.saturating_add(oom_d);
    let pswpin_per_s =
        (curr.vmstat.pswpin.saturating_sub(prev.vmstat.pswpin) as f64 / interval_s).round() as u64;
    let pswpout_per_s = (curr.vmstat.pswpout.saturating_sub(prev.vmstat.pswpout) as f64
        / interval_s)
        .round() as u64;
    let pgmajfault_per_s = (curr
        .vmstat
        .pgmajfault
        .saturating_sub(prev.vmstat.pgmajfault) as f64
        / interval_s)
        .round() as u64;
    let allocstall_d = curr
        .vmstat
        .allocstall
        .saturating_sub(prev.vmstat.allocstall);
    let (fd_allocated, fd_max) = fs::read_to_string("/proc/sys/fs/file-nr")
        .ok()
        .and_then(|t| parse_proc_file_nr(&t))
        .map_or((None, None), |(a, m)| (Some(a), Some(m)));
    let cgroup_throttled_ms_delta = match (prev.cgroup_throttled_usec, curr.cgroup_throttled_usec) {
        (Some(p), Some(c)) => {
            let ms = c.saturating_sub(p) / 1000;
            (ms > 0).then_some(ms)
        }
        _ => None,
    };

    let (tcp_retrans_delta, tcp_out_segs_delta, tcp_in_errs_delta, sockets_used, tcp_inuse) =
        if net_accum.enable_network {
            let (rt, os, ie) = match (prev.snmp, curr.snmp) {
                (Some(p), Some(c)) => {
                    let dr = c.retrans_segs.saturating_sub(p.retrans_segs);
                    let do_s = c.out_segs.saturating_sub(p.out_segs);
                    let di = c.in_errs.saturating_sub(p.in_errs);
                    net_accum.total_retrans = net_accum.total_retrans.saturating_add(dr);
                    net_accum.total_out_segs = net_accum.total_out_segs.saturating_add(do_s);
                    net_accum.total_in_errs = net_accum.total_in_errs.saturating_add(di);
                    ((dr > 0).then_some(dr), Some(do_s), (di > 0).then_some(di))
                }
                _ => (None, None, None),
            };
            let ss = fs::read_to_string("/proc/net/sockstat")
                .map_or_default(|t| parse_proc_net_sockstat(&t));
            if let Some(s) = ss.sockets_used {
                net_accum.peak_sockets = Some(net_accum.peak_sockets.map_or(s, |cur| cur.max(s)));
            }
            if let Some(t) = ss.tcp_inuse {
                net_accum.peak_tcp_inuse =
                    Some(net_accum.peak_tcp_inuse.map_or(t, |cur| cur.max(t)));
            }
            (rt, os, ie, ss.sockets_used, ss.tcp_inuse)
        } else {
            (None, None, None, None, None)
        };

    let psi_cpu_some_pct = match (prev.psi_cpu, curr.psi_cpu) {
        (Some(p), Some(c)) => Some(compute_psi_pct(
            p.some_total_us,
            c.some_total_us,
            interval_ms,
        )),
        _ => None,
    };
    let psi_mem_some_pct = match (prev.psi_mem, curr.psi_mem) {
        (Some(p), Some(c)) => Some(compute_psi_pct(
            p.some_total_us,
            c.some_total_us,
            interval_ms,
        )),
        _ => None,
    };
    let psi_mem_full_pct = match (
        prev.psi_mem.and_then(|p| p.full_total_us),
        curr.psi_mem.and_then(|c| c.full_total_us),
    ) {
        (Some(p), Some(c)) => Some(compute_psi_pct(p, c, interval_ms)),
        _ => None,
    };
    let psi_io_some_pct = match (prev.psi_io, curr.psi_io) {
        (Some(p), Some(c)) => Some(compute_psi_pct(
            p.some_total_us,
            c.some_total_us,
            interval_ms,
        )),
        _ => None,
    };
    let psi_io_full_pct = match (
        prev.psi_io.and_then(|p| p.full_total_us),
        curr.psi_io.and_then(|c| c.full_total_us),
    ) {
        (Some(p), Some(c)) => Some(compute_psi_pct(p, c, interval_ms)),
        _ => None,
    };

    let disk_delta = compute_disk_delta_with_stacked(
        &prev.disk,
        &curr.disk,
        interval_ms,
        stacked_devs,
        &newly_attached,
    );
    let net_delta = compute_net_delta(&prev.net, &curr.net, interval_ms);

    let root_avail_mib = stat_mount_space_ext(Path::new("/")).map_or(0, |ms| {
        mounts.record("/", ms.avail_mib, ms.inodes_avail);
        ms.avail_mib
    });

    let wp_path = mounts.workspace_mount.clone();
    let workspace_avail_mib = wp_path.as_deref().and_then(|wp| {
        let ms = stat_mount_space_ext(Path::new(wp))?;
        mounts.record(wp, ms.avail_mib, ms.inodes_avail);
        Some(ms.avail_mib)
    });
    let mp_path = mounts.mnt_mount.clone();
    let mnt_avail_mib = mp_path.as_deref().and_then(|mp| {
        if wp_path.as_deref() == Some(mp) {
            return workspace_avail_mib;
        }
        let ms = stat_mount_space_ext(Path::new(mp))?;
        mounts.record(mp, ms.avail_mib, ms.inodes_avail);
        Some(ms.avail_mib)
    });

    let sample = Sample1Hz {
        t_ms,
        active_cores: cpu_delta.active_cores,
        cpu_user_pct: cpu_delta.user_pct,
        cpu_sys_pct: cpu_delta.sys_pct,
        cpu_iowait_pct: cpu_delta.iowait_pct,
        cpu_steal_pct: cpu_delta.steal_pct,
        per_core_busy_pct: cpu_delta.per_core_busy_pct,
        mem_used_mib: mem.mem_used_mib,
        mem_avail_mib: mem.mem_avail_mib,
        mem_cached_mib: mem.mem_cached_mib,
        mem_dirty_mib: mem.mem_dirty_mib,
        mem_shmem_mib: mem.mem_shmem_mib,
        mem_writeback_mib: mem.mem_writeback_mib,
        swap_used_mib: mem.swap_used_mib,
        psi_cpu_some_pct,
        psi_mem_some_pct,
        psi_mem_full_pct,
        psi_io_some_pct,
        psi_io_full_pct,
        disk_read_kib_s: disk_delta.read_kib_s,
        disk_write_kib_s: disk_delta.write_kib_s,
        disk_read_iops: disk_delta.read_iops,
        disk_write_iops: disk_delta.write_iops,
        disk_io_util_pct: disk_delta.io_util_pct,
        net_rx_kib_s: net_delta.rx_kib_s,
        net_tx_kib_s: net_delta.tx_kib_s,
        root_avail_mib,
        workspace_avail_mib,
        mnt_avail_mib,
        disk_devs: disk_delta.devices,
        net_ifaces: net_delta.ifaces,
        procs_running: cpu_delta.procs_running,
        procs_blocked: cpu_delta.procs_blocked,
        ctxt_per_s,
        forks_per_s,
        oom_kills_delta: (oom_d > 0).then_some(oom_d),
        pswpin_per_s: Some(pswpin_per_s),
        pswpout_per_s: Some(pswpout_per_s),
        pgmajfault_per_s: Some(pgmajfault_per_s),
        allocstall_delta: (allocstall_d > 0).then_some(allocstall_d),
        fd_allocated,
        fd_max,
        cgroup_throttled_ms_delta,
        cgroup_mem_current_mib,
        tcp_retrans_delta,
        tcp_out_segs_delta,
        tcp_in_errs_delta,
        sockets_used,
        tcp_inuse,
    };

    (sample, curr)
}

fn write_sample_line(
    writer: &mut BufWriter<File>,
    line_buf: &mut Vec<u8>,
    sample: &Sample1Hz,
) -> Result<(), SamplerError> {
    line_buf.clear();
    serde_json::to_writer(&mut *line_buf, sample)?;
    line_buf.push(b'\n');
    writer
        .write_all(line_buf)
        .map_err(|source| SamplerError::Io {
            path: PathBuf::from("samples.jsonl"),
            source,
        })
}

fn write_pid_file_atomic(path: &Path, pid: u32) -> Result<(), SamplerError> {
    let text = format!("{pid}\n");
    write_bytes_atomic_private(path, text.as_bytes())
}

fn interruptible_sleep(dur: Duration) {
    let ts = libc::timespec {
        tv_sec: dur.as_secs().min(i64::MAX as u64) as i64,
        tv_nsec: i64::from(dur.subsec_nanos()),
    };
    // SAFETY: `ts` is a valid initialized `timespec`. Because signal handlers are installed
    // without `SA_RESTART`, `nanosleep` returns early with `EINTR` on SIGTERM/SIGINT.
    unsafe {
        libc::nanosleep(&raw const ts, std::ptr::null_mut());
    }
}

fn install_signal_handlers() -> Result<(), SamplerError> {
    // SAFETY: Zeroed `sigaction` struct is initialized with an async-signal-safe handler
    // that only writes to an `AtomicBool`. No `SA_RESTART` is set.
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = handle_stop_signal as *const () as usize;
        act.sa_flags = 0;
        libc::sigemptyset(&raw mut act.sa_mask);
        if libc::sigaction(libc::SIGTERM, &raw const act, std::ptr::null_mut()) != 0 {
            return Err(SamplerError::Signal(std::io::Error::last_os_error()));
        }
        if libc::sigaction(libc::SIGINT, &raw const act, std::ptr::null_mut()) != 0 {
            return Err(SamplerError::Signal(std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

fn self_rusage() -> (u64, u64) {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `usage` points to writable `libc::rusage`.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return (0, 0);
    }
    // SAFETY: `getrusage` returned 0 and populated `usage`.
    let usage = unsafe { usage.assume_init() };
    let user_ms = (usage.ru_utime.tv_sec.max(0) as u64)
        .saturating_mul(1000)
        .saturating_add(usage.ru_utime.tv_usec.max(0) as u64 / 1000);
    let sys_ms = (usage.ru_stime.tv_sec.max(0) as u64)
        .saturating_mul(1000)
        .saturating_add(usage.ru_stime.tv_usec.max(0) as u64 / 1000);
    // On Linux `ru_maxrss` is reported in KiB.
    let peak_rss_kib = usage.ru_maxrss.max(0) as u64;
    (user_ms.saturating_add(sys_ms), peak_rss_kib)
}

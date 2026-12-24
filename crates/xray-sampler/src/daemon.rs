//! Background 1 Hz `/proc` + PSI + disk + net sampler daemon with clean `SIGTERM` flush.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use xray_protocol::{
    CollectorMeta, InitState, MountAvailEnd, Sample1Hz, SamplerRunOutput, TelemetryLevel,
    SCHEMA_VERSION,
};

use crate::hardware::{
    is_allowed_whole_block_dev, read_allowed_whole_block_devs, read_stacked_dm_devs,
    stat_mount_space, utc_now_ms, write_json_atomic,
};
use crate::proc_parsers::{
    compute_cpu_delta, compute_disk_delta_with_stacked, compute_net_delta, compute_psi_pct,
    parse_diskstats, parse_net_dev, parse_proc_meminfo, parse_proc_stat, parse_psi,
    CpuStatSnapshot, DiskDevStat, NetDevStat, PsiSample,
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
}

impl MountTracker {
    fn record(&mut self, path: &str, avail_mib: u64) {
        let entry = self.min_avail.entry(path.to_string()).or_insert(avail_mib);
        *entry = (*entry).min(avail_mib);
        self.end_avail.insert(path.to_string(), avail_mib);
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
}

/// Runs the background sampling daemon until `SIGTERM`, `SIGINT`, or `max_duration_ms`.
pub fn run_sampler_daemon(config: &DaemonConfig) -> Result<SamplerRunOutput, SamplerError> {
    install_signal_handlers()?;
    STOP_REQUESTED.store(false, Ordering::SeqCst);

    fs::create_dir_all(&config.state_dir).map_err(|source| SamplerError::Io {
        path: config.state_dir.clone(),
        source,
    })?;

    let pid_path = config.state_dir.join("sampler.pid");
    write_pid_file_atomic(&pid_path, std::process::id())?;
    let _pid_guard = PidFileGuard(pid_path);

    let samples_path = config.state_dir.join("samples.jsonl");
    let samples_file = File::create(&samples_path).map_err(|source| SamplerError::Io {
        path: samples_path.clone(),
        source,
    })?;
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

    let mut mounts = MountTracker {
        workspace_mount,
        mnt_mount,
        min_avail: min_mount_avail,
        end_avail: end_mount_avail,
    };
    let mut baseline = capture_baseline(&whole_devs, start_instant);
    if baseline.psi_cpu.is_none() && baseline.psi_mem.is_none() && baseline.psi_io.is_none() {
        warnings.push("PSI (/proc/pressure/*) unavailable on this kernel".to_string());
    }

    let mut tracker = ProcessTreeTracker::new(
        config.telemetry_level,
        config.init_state.runner_worker_pid,
        config.watch_pid,
        &config.init_state.excluded_pids,
    );

    let mut samples_collected = 0u64;
    let mut samples_dropped = 0u64;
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
            );
            baseline = new_base;
            if write_sample_line(&mut writer, &sample).is_ok() {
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
        );
        if write_sample_line(&mut writer, &sample).is_ok() {
            samples_collected = samples_collected.saturating_add(1);
        } else {
            samples_dropped = samples_dropped.saturating_add(1);
        }
    }
    if let Err(err) = writer.flush() {
        warnings.push(format!("failed flushing samples.jsonl: {err}"));
    }

    // Capture ending free headroom on all tracked mounts.
    for m in &config.init_state.storage.mounts {
        if let Some((_, _, avail_mib)) = stat_mount_space(Path::new(&m.path)) {
            mounts.record(&m.path, avail_mib);
        }
    }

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

    SystemBaseline {
        taken_at: now,
        cpu,
        psi_cpu,
        psi_mem,
        psi_io,
        disk,
        net,
    }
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

fn take_sample(
    prev: &SystemBaseline,
    whole_devs: &mut std::collections::HashSet<String>,
    stacked_devs: &mut std::collections::HashSet<String>,
    seen_disk_names: &mut std::collections::HashSet<String>,
    start_instant: Instant,
    now: Instant,
    mounts: &mut MountTracker,
) -> (Sample1Hz, SystemBaseline) {
    let diskstats_text = fs::read_to_string("/proc/diskstats").unwrap_or_default();
    let newly_attached =
        discover_new_block_devs(&diskstats_text, whole_devs, stacked_devs, seen_disk_names);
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
    };
    let interval_ms = now.duration_since(prev.taken_at).as_millis() as u64;
    let t_ms = now.duration_since(start_instant).as_millis() as u64;

    let cpu_delta = compute_cpu_delta(&prev.cpu, &curr.cpu);
    let mem = fs::read_to_string("/proc/meminfo").map_or_default(|t| parse_proc_meminfo(&t));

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

    let root_avail_mib = stat_mount_space(Path::new("/")).map_or(0, |(_, _, avail)| avail);
    mounts.record("/", root_avail_mib);

    let wp_path = mounts.workspace_mount.clone();
    let workspace_avail_mib = wp_path.as_deref().and_then(|wp| {
        let avail = stat_mount_space(Path::new(wp)).map(|(_, _, a)| a)?;
        mounts.record(wp, avail);
        Some(avail)
    });
    let mp_path = mounts.mnt_mount.clone();
    let mnt_avail_mib = mp_path.as_deref().and_then(|mp| {
        if wp_path.as_deref() == Some(mp) {
            return workspace_avail_mib;
        }
        let avail = stat_mount_space(Path::new(mp)).map(|(_, _, a)| a)?;
        mounts.record(mp, avail);
        Some(avail)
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
    };

    (sample, curr)
}

fn write_sample_line(writer: &mut BufWriter<File>, sample: &Sample1Hz) -> Result<(), SamplerError> {
    serde_json::to_writer(&mut *writer, sample)?;
    writer.write_all(b"\n").map_err(|source| SamplerError::Io {
        path: PathBuf::from("samples.jsonl"),
        source,
    })
}

fn write_pid_file_atomic(path: &Path, pid: u32) -> Result<(), SamplerError> {
    let tmp = path.with_extension(format!("tmp.{pid}"));
    fs::write(&tmp, format!("{pid}\n")).map_err(|source| SamplerError::Io {
        path: tmp.clone(),
        source,
    })?;
    fs::rename(&tmp, path).map_err(|source| {
        let _ = fs::remove_file(&tmp);
        SamplerError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn interruptible_sleep(dur: Duration) {
    let ts = libc::timespec {
        tv_sec: dur.as_secs() as libc::time_t,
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

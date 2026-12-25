//! Pure, deterministic parsers and delta calculators for Linux `/proc` and `/sys` files.

use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use xray_protocol::{CgroupLimits, DiskDevSample, DiskTransport, MachinePlacement, NetIfaceSample};

/// Cumulative CPU jiffies from a `/proc/stat` line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuTimes {
    fn total(self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    fn busy(self) -> u64 {
        self.total()
            .saturating_sub(self.idle)
            .saturating_sub(self.iowait)
    }

    fn delta_from(self, prev: Self) -> Self {
        Self {
            user: self.user.saturating_sub(prev.user),
            nice: self.nice.saturating_sub(prev.nice),
            system: self.system.saturating_sub(prev.system),
            idle: self.idle.saturating_sub(prev.idle),
            iowait: self.iowait.saturating_sub(prev.iowait),
            irq: self.irq.saturating_sub(prev.irq),
            softirq: self.softirq.saturating_sub(prev.softirq),
            steal: self.steal.saturating_sub(prev.steal),
        }
    }
}

/// Snapshot of aggregate, per-core, scheduler, and fork counters from `/proc/stat`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CpuStatSnapshot {
    pub aggregate: CpuTimes,
    pub cores: Vec<CpuTimes>,
    pub procs_running: Option<u32>,
    pub procs_blocked: Option<u32>,
    pub ctxt: Option<u64>,
    pub processes: Option<u64>,
}

/// Computed CPU utilization and scheduler deltas over a sampling interval.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct CpuDelta {
    pub active_cores: f64,
    pub user_pct: f64,
    pub sys_pct: f64,
    pub iowait_pct: f64,
    pub steal_pct: f64,
    pub per_core_busy_pct: Vec<f64>,
    pub procs_running: Option<u32>,
    pub procs_blocked: Option<u32>,
    pub ctxt_per_s: Option<u64>,
    pub forks_per_s: Option<u64>,
}

/// Parses `/proc/stat` aggregate (`cpu`), per-core (`cpu0..N`), `procs_running`, `procs_blocked`,
/// `ctxt`, and `processes` lines.
#[must_use]
pub fn parse_proc_stat(text: &str) -> CpuStatSnapshot {
    let mut snap = CpuStatSnapshot::default();
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let Some(label) = cols.next() else {
            continue;
        };
        if label == "cpu" {
            snap.aggregate = parse_cpu_cols(cols);
        } else if let Some(rest) = label.strip_prefix("cpu") {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                snap.cores.push(parse_cpu_cols(cols));
            }
        } else if label == "procs_running" {
            snap.procs_running = cols.next().and_then(|s| s.parse::<u32>().ok());
        } else if label == "procs_blocked" {
            snap.procs_blocked = cols.next().and_then(|s| s.parse::<u32>().ok());
        } else if label == "ctxt" {
            snap.ctxt = cols.next().and_then(|s| s.parse::<u64>().ok());
        } else if label == "processes" {
            snap.processes = cols.next().and_then(|s| s.parse::<u64>().ok());
        }
    }
    snap
}

fn parse_cpu_cols<'a>(mut cols: impl Iterator<Item = &'a str>) -> CpuTimes {
    let next_u64 = |it: &mut dyn Iterator<Item = &'a str>| -> u64 {
        it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)
    };
    CpuTimes {
        user: next_u64(&mut cols),
        nice: next_u64(&mut cols),
        system: next_u64(&mut cols),
        idle: next_u64(&mut cols),
        iowait: next_u64(&mut cols),
        irq: next_u64(&mut cols),
        softirq: next_u64(&mut cols),
        steal: next_u64(&mut cols),
    }
}

/// Computes CPU percentages and active core count between two `/proc/stat` snapshots.
#[must_use]
pub fn compute_cpu_delta(prev: &CpuStatSnapshot, curr: &CpuStatSnapshot) -> CpuDelta {
    let d = curr.aggregate.delta_from(prev.aggregate);
    let total = d.total();
    let logical_cpus = curr.cores.len().max(1) as f64;
    let per_core_busy_pct: Vec<f64> = curr
        .cores
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let p = prev.cores.get(i).copied().unwrap_or_default();
            let cd = c.delta_from(p);
            let ct = cd.total();
            if ct == 0 {
                0.0
            } else {
                round2(((cd.busy() as f64 / ct as f64) * 100.0).clamp(0.0, 100.0))
            }
        })
        .collect();

    if total == 0 {
        return CpuDelta {
            per_core_busy_pct,
            ..CpuDelta::default()
        };
    }

    let tf = total as f64;
    let active_cores = round2(((d.busy() as f64 / tf) * logical_cpus).clamp(0.0, logical_cpus));
    let user_pct =
        round2((((d.user.saturating_add(d.nice)) as f64 / tf) * 100.0).clamp(0.0, 100.0));
    let sys_pct = round2(
        (((d.system.saturating_add(d.irq).saturating_add(d.softirq)) as f64 / tf) * 100.0)
            .clamp(0.0, 100.0),
    );
    let iowait_pct = round2(((d.iowait as f64 / tf) * 100.0).clamp(0.0, 100.0));
    let steal_pct = round2(((d.steal as f64 / tf) * 100.0).clamp(0.0, 100.0));

    CpuDelta {
        active_cores,
        user_pct,
        sys_pct,
        iowait_pct,
        steal_pct,
        per_core_busy_pct,
        procs_running: curr.procs_running,
        procs_blocked: curr.procs_blocked,
        ctxt_per_s: None,
        forks_per_s: None,
    }
}

/// Computes `ctxt_per_s` and `forks_per_s` from two `/proc/stat` snapshots.
#[must_use]
pub fn compute_sched_rates(
    prev: &CpuStatSnapshot,
    curr: &CpuStatSnapshot,
    interval_ms: u64,
) -> (Option<u64>, Option<u64>) {
    if interval_ms == 0 {
        return (None, None);
    }
    let interval_s = interval_ms as f64 / 1000.0;
    let ctxt = match (prev.ctxt, curr.ctxt) {
        (Some(p), Some(c)) => Some((c.saturating_sub(p) as f64 / interval_s).round() as u64),
        _ => None,
    };
    let forks = match (prev.processes, curr.processes) {
        (Some(p), Some(c)) => Some((c.saturating_sub(p) as f64 / interval_s).round() as u64),
        _ => None,
    };
    (ctxt, forks)
}

/// Memory metrics parsed from `/proc/meminfo` (values in MiB).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemSnapshot {
    pub mem_total_mib: u64,
    pub mem_used_mib: u64,
    pub mem_avail_mib: u64,
    pub mem_cached_mib: u64,
    pub mem_dirty_mib: u64,
    pub mem_shmem_mib: u64,
    pub mem_writeback_mib: u64,
    pub swap_total_mib: u64,
    pub swap_used_mib: u64,
}

/// Parses `/proc/meminfo` using `MemTotal - MemAvailable` (with older-kernel fallback).
#[must_use]
pub fn parse_proc_meminfo(text: &str) -> MemSnapshot {
    let mut mem_total_kib = 0u64;
    let mut mem_free_kib = 0u64;
    let mut mem_avail_kib: Option<u64> = None;
    let mut buffers_kib = 0u64;
    let mut cached_kib = 0u64;
    let mut dirty_kib = 0u64;
    let mut shmem_kib = 0u64;
    let mut writeback_kib = 0u64;
    let mut swap_total_kib = 0u64;
    let mut swap_free_kib = 0u64;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal" => mem_total_kib = val,
            "MemFree" => mem_free_kib = val,
            "MemAvailable" => mem_avail_kib = Some(val),
            "Buffers" => buffers_kib = val,
            "Cached" => cached_kib = val,
            "Dirty" => dirty_kib = val,
            "Shmem" => shmem_kib = val,
            "Writeback" => writeback_kib = val,
            "SwapTotal" => swap_total_kib = val,
            "SwapFree" => swap_free_kib = val,
            _ => {}
        }
    }

    let cached_total_kib = cached_kib.saturating_add(buffers_kib);
    let avail_kib = mem_avail_kib.unwrap_or_else(|| mem_free_kib.saturating_add(cached_total_kib));
    let used_kib = mem_total_kib.saturating_sub(avail_kib);
    let swap_used_kib = swap_total_kib.saturating_sub(swap_free_kib);

    MemSnapshot {
        mem_total_mib: mem_total_kib >> 10,
        mem_used_mib: used_kib >> 10,
        mem_avail_mib: avail_kib >> 10,
        mem_cached_mib: cached_total_kib >> 10,
        mem_dirty_mib: dirty_kib >> 10,
        mem_shmem_mib: shmem_kib >> 10,
        mem_writeback_mib: writeback_kib >> 10,
        swap_total_mib: swap_total_kib >> 10,
        swap_used_mib: swap_used_kib >> 10,
    }
}

/// Cumulative microsecond stall counters from `/proc/pressure/{cpu,memory,io}`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PsiSample {
    pub some_total_us: u64,
    pub full_total_us: Option<u64>,
}

/// Parses `some` and optional `full` `total=<us>` counters from a PSI file.
#[must_use]
pub fn parse_psi(text: &str) -> Option<PsiSample> {
    let mut some_total_us = None;
    let mut full_total_us = None;

    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let Some(kind) = cols.next() else {
            continue;
        };
        let total = cols.find_map(|tok| tok.strip_prefix("total=")?.parse::<u64>().ok());
        match kind {
            "some" => some_total_us = total,
            "full" => full_total_us = total,
            _ => {}
        }
    }

    Some(PsiSample {
        some_total_us: some_total_us?,
        full_total_us,
    })
}

/// Computes exact interval PSI stall percentage (`0.0..=100.0`).
#[must_use]
pub fn compute_psi_pct(prev_us: u64, curr_us: u64, interval_ms: u64) -> f64 {
    if interval_ms == 0 {
        return 0.0;
    }
    let delta_us = curr_us.saturating_sub(prev_us);
    let interval_us = interval_ms.saturating_mul(1000) as f64;
    round2(((delta_us as f64 / interval_us) * 100.0).clamp(0.0, 100.0))
}

/// Cumulative block device counters from `/proc/diskstats`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DiskDevStat {
    pub reads_completed: u64,
    pub sectors_read: u64,
    pub read_ms: u64,
    pub writes_completed: u64,
    pub sectors_written: u64,
    pub write_ms: u64,
    pub io_ms: u64,
}

/// Aggregated disk rates, utilization, and active per-device deltas across whole block devices.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct DiskDelta {
    pub read_kib_s: u64,
    pub write_kib_s: u64,
    pub read_iops: u64,
    pub write_iops: u64,
    pub io_util_pct: f64,
    pub devices: Vec<DiskDevSample>,
}

/// Parses `/proc/diskstats`, keeping only whole block devices present in `allowed_whole_devs`.
#[must_use]
pub fn parse_diskstats<S: std::hash::BuildHasher>(
    text: &str,
    allowed_whole_devs: &HashSet<String, S>,
) -> HashMap<String, DiskDevStat> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 13 {
            continue;
        }
        let name = cols[2];
        if !allowed_whole_devs.contains(name) {
            continue;
        }
        let parse_col = |idx: usize| -> u64 { cols[idx].parse::<u64>().unwrap_or(0) };
        out.insert(
            name.to_string(),
            DiskDevStat {
                reads_completed: parse_col(3),
                sectors_read: parse_col(5),
                read_ms: parse_col(6),
                writes_completed: parse_col(7),
                sectors_written: parse_col(9),
                write_ms: parse_col(10),
                io_ms: parse_col(12),
            },
        );
    }
    out
}

/// Computes aggregated disk throughput, IOPS, and max per-device utilization.
#[must_use]
pub fn compute_disk_delta<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    prev: &HashMap<String, DiskDevStat, S1>,
    curr: &HashMap<String, DiskDevStat, S2>,
    interval_ms: u64,
) -> DiskDelta {
    let empty_stacked: HashSet<String> = HashSet::new();
    let empty_new: HashSet<String> = HashSet::new();
    compute_disk_delta_with_stacked(prev, curr, interval_ms, &empty_stacked, &empty_new)
}

/// Computes aggregated disk throughput, IOPS, and max per-device utilization while keeping
/// `stacked_devs` (e.g. `dm-*` over NVMe slaves) out of aggregate totals and treating
/// `newly_attached` devices (e.g. dynamic `ublkb*`) as starting from zero counters.
#[must_use]
pub fn compute_disk_delta_with_stacked<
    S1: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
    S3: std::hash::BuildHasher,
    S4: std::hash::BuildHasher,
>(
    prev: &HashMap<String, DiskDevStat, S1>,
    curr: &HashMap<String, DiskDevStat, S2>,
    interval_ms: u64,
    stacked_devs: &HashSet<String, S3>,
    newly_attached: &HashSet<String, S4>,
) -> DiskDelta {
    if interval_ms == 0 {
        return DiskDelta::default();
    }
    let interval_s = interval_ms as f64 / 1000.0;
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    let mut reads = 0u64;
    let mut writes = 0u64;
    let mut max_util_pct = 0.0f64;
    let mut devices = Vec::new();
    let zero_stat = DiskDevStat::default();

    for (dev, c) in curr {
        let p = if let Some(prev_stat) = prev.get(dev) {
            prev_stat
        } else if newly_attached.contains(dev) {
            &zero_stat
        } else {
            continue;
        };
        let d_reads = c.reads_completed.saturating_sub(p.reads_completed);
        let d_writes = c.writes_completed.saturating_sub(p.writes_completed);
        let d_read_sectors = c.sectors_read.saturating_sub(p.sectors_read);
        let d_write_sectors = c.sectors_written.saturating_sub(p.sectors_written);
        let d_read_ms = c.read_ms.saturating_sub(p.read_ms);
        let d_write_ms = c.write_ms.saturating_sub(p.write_ms);
        let dio_ms = c.io_ms.saturating_sub(p.io_ms);
        if !stacked_devs.contains(dev) {
            reads = reads.saturating_add(d_reads);
            writes = writes.saturating_add(d_writes);
            read_sectors = read_sectors.saturating_add(d_read_sectors);
            write_sectors = write_sectors.saturating_add(d_write_sectors);
            let util = ((dio_ms as f64 / interval_ms as f64) * 100.0).clamp(0.0, 100.0);
            if util > max_util_pct {
                max_util_pct = util;
            }
        }
        let d_read_kib = d_read_sectors / 2;
        let d_write_kib = d_write_sectors / 2;
        if d_read_kib > 0 || d_write_kib > 0 || d_reads > 0 || d_writes > 0 || dio_ms > 0 {
            devices.push(DiskDevSample {
                dev: dev.clone(),
                read_kib: d_read_kib,
                write_kib: d_write_kib,
                read_ops: d_reads,
                write_ops: d_writes,
                io_ms: dio_ms,
                read_ms: d_read_ms,
                write_ms: d_write_ms,
            });
        }
    }
    devices.sort_by(|a, b| a.dev.cmp(&b.dev));

    // Standard Linux sector size in `/proc/diskstats` is 512 bytes (2 sectors = 1 KiB).
    let read_kib = read_sectors / 2;
    let write_kib = write_sectors / 2;

    DiskDelta {
        read_kib_s: (read_kib as f64 / interval_s).round() as u64,
        write_kib_s: (write_kib as f64 / interval_s).round() as u64,
        read_iops: (reads as f64 / interval_s).round() as u64,
        write_iops: (writes as f64 / interval_s).round() as u64,
        io_util_pct: round2(max_util_pct),
        devices,
    }
}

/// Cumulative RX/TX byte counters from `/proc/net/dev`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetDevStat {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Aggregated RX/TX KiB/s rates and active per-interface deltas across non-virtual host NICs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetDelta {
    pub rx_kib_s: u64,
    pub tx_kib_s: u64,
    pub ifaces: Vec<NetIfaceSample>,
}

/// Returns `true` for loopback and container/virtual bridge interfaces.
#[must_use]
pub fn is_excluded_net_iface(name: &str) -> bool {
    name == "lo"
        || name.starts_with("docker")
        || name.starts_with("br-")
        || name.starts_with("veth")
        || name.starts_with("virbr")
        || name.starts_with("tun")
        || name.starts_with("tap")
}

/// Parses `/proc/net/dev`, skipping loopback and container virtual interfaces.
#[must_use]
pub fn parse_net_dev(text: &str) -> HashMap<String, NetDevStat> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let Some((raw_iface, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = raw_iface.trim();
        if iface.is_empty() || is_excluded_net_iface(iface) {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let rx_bytes = cols[0].parse::<u64>().unwrap_or(0);
        let tx_bytes = cols[8].parse::<u64>().unwrap_or(0);
        out.insert(iface.to_string(), NetDevStat { rx_bytes, tx_bytes });
    }
    out
}

/// Computes network KiB/s rates, ignoring newly appearing interfaces until next tick.
#[must_use]
pub fn compute_net_delta<S1: std::hash::BuildHasher, S2: std::hash::BuildHasher>(
    prev: &HashMap<String, NetDevStat, S1>,
    curr: &HashMap<String, NetDevStat, S2>,
    interval_ms: u64,
) -> NetDelta {
    if interval_ms == 0 {
        return NetDelta::default();
    }
    let interval_s = interval_ms as f64 / 1000.0;
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    let mut ifaces = Vec::new();
    for (iface, c) in curr {
        let Some(p) = prev.get(iface) else {
            continue;
        };
        let d_rx = c.rx_bytes.saturating_sub(p.rx_bytes);
        let d_tx = c.tx_bytes.saturating_sub(p.tx_bytes);
        rx_bytes = rx_bytes.saturating_add(d_rx);
        tx_bytes = tx_bytes.saturating_add(d_tx);
        let rx_kib = d_rx / 1024;
        let tx_kib = d_tx / 1024;
        if rx_kib > 0 || tx_kib > 0 {
            ifaces.push(NetIfaceSample {
                iface: iface.clone(),
                rx_kib,
                tx_kib,
            });
        }
    }
    ifaces.sort_by(|a, b| a.iface.cmp(&b.iface));
    NetDelta {
        rx_kib_s: ((rx_bytes as f64 / 1024.0) / interval_s).round() as u64,
        tx_kib_s: ((tx_bytes as f64 / 1024.0) / interval_s).round() as u64,
        ifaces,
    }
}

/// Extracts the active Linux block I/O scheduler name from `/sys/block/<dev>/queue/scheduler`.
#[must_use]
pub fn parse_block_scheduler(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let (Some(open), Some(close)) = (trimmed.find('['), trimmed.find(']')) {
        if close > open + 1 {
            let active = trimmed[open + 1..close].trim();
            if !active.is_empty() {
                return Some(active.to_string());
            }
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Parsed fields from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidStat {
    pub pid: u32,
    pub comm: String,
    pub ppid: u32,
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub starttime_ticks: u64,
    pub rss_pages: u64,
}

/// Parses `/proc/<pid>/stat` safely even when `comm` contains spaces or `)`.
#[must_use]
pub fn parse_proc_pid_stat(text: &str) -> Option<PidStat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close <= open {
        return None;
    }
    let pid = text[..open].trim().parse::<u32>().ok()?;
    let comm = text[open + 1..close].to_string();
    let after: Vec<&str> = text[close + 1..].split_whitespace().collect();
    // After `(comm)`: 0=state, 1=ppid, 11=utime, 12=stime, 19=starttime, 21=rss.
    if after.len() <= 21 {
        return None;
    }
    let parse_u64 = |idx: usize| -> Option<u64> { after[idx].parse::<u64>().ok() };
    Some(PidStat {
        pid,
        comm,
        ppid: after[1].parse::<u32>().ok()?,
        utime_ticks: parse_u64(11)?,
        stime_ticks: parse_u64(12)?,
        starttime_ticks: parse_u64(19)?,
        rss_pages: parse_u64(21)?,
    })
}

/// Parsed byte counters from `/proc/<pid>/io`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PidIo {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Parses `read_bytes` and `write_bytes` from `/proc/<pid>/io`.
#[must_use]
pub fn parse_proc_pid_io(text: &str) -> Option<PidIo> {
    let mut read_bytes = None;
    let mut write_bytes = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let parsed = v.trim().parse::<u64>().ok();
        match k.trim() {
            "read_bytes" => read_bytes = parsed,
            "write_bytes" => write_bytes = parsed,
            _ => {}
        }
    }
    Some(PidIo {
        read_bytes: read_bytes?,
        write_bytes: write_bytes?,
    })
}

/// Parsed CPU identity from `/proc/cpuinfo` (supports x86 and `aarch64`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    pub vendor: Option<String>,
    pub model: String,
    pub logical_cpus: u32,
    pub physical_cores: Option<u32>,
    pub isa_flags: Vec<String>,
}

const ALLOWED_ISA_FLAGS: &[&str] = &[
    "avx2", "avx512f", "aes", "sha_ni", "neon", "asimd", "sve", "sve2", "sha1", "sha2",
];

/// Parses `/proc/cpuinfo` on both x86 (`model name`) and `aarch64` (`CPU implementer` + `CPU part`).
#[must_use]
pub fn parse_cpuinfo(text: &str) -> CpuInfo {
    let mut vendor: Option<String> = None;
    let mut model: Option<String> = None;
    let mut logical_cpus = 0u32;
    let mut physical_cores: Option<u32> = None;
    let mut arm_implementer: Option<String> = None;
    let mut arm_part: Option<String> = None;
    let mut isa_flags: Vec<String> = Vec::new();

    for line in text.lines() {
        let Some((raw_k, raw_v)) = line.split_once(':') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "processor" => logical_cpus = logical_cpus.saturating_add(1),
            "vendor_id" if vendor.is_none() => vendor = Some(val.to_string()),
            "model name" | "Model" if model.is_none() => model = Some(val.to_string()),
            "cpu cores" if physical_cores.is_none() => physical_cores = val.parse::<u32>().ok(),
            "CPU implementer" if arm_implementer.is_none() => {
                arm_implementer = Some(val.to_ascii_lowercase());
            }
            "CPU part" if arm_part.is_none() => arm_part = Some(val.to_ascii_lowercase()),
            "flags" | "Features" if isa_flags.is_empty() => {
                for tok in val.split_whitespace() {
                    let low = tok.to_ascii_lowercase();
                    if ALLOWED_ISA_FLAGS.contains(&low.as_str()) && !isa_flags.contains(&low) {
                        isa_flags.push(low);
                    }
                }
                isa_flags.sort();
            }
            _ => {}
        }
    }

    let resolved_model = model.unwrap_or_else(|| {
        if let (Some(imp), Some(part)) = (arm_implementer.as_deref(), arm_part.as_deref()) {
            let synthesized = synthesize_arm_model(imp, part);
            if vendor.is_none() && imp == "0x41" {
                vendor = Some("ARM".to_string());
            }
            synthesized
        } else {
            "unknown".to_string()
        }
    });

    CpuInfo {
        vendor,
        model: resolved_model,
        logical_cpus,
        physical_cores,
        isa_flags,
    }
}

fn synthesize_arm_model(implementer: &str, part: &str) -> String {
    match (implementer, part) {
        ("0x41", "0xd0c") => "ARM Neoverse-N1".to_string(),
        ("0x41", "0xd49") => "ARM Neoverse-N2".to_string(),
        ("0x41", "0xd4f") => "ARM Neoverse-V2".to_string(),
        ("0x41", "0xd40") => "ARM Neoverse-V1".to_string(),
        _ => format!("ARM ({implementer}:{part})"),
    }
}

/// Curated SKU classification derived from `docs/specs/xray-v1.md` section 4.3.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct SkuClassification {
    pub sku_key: Option<String>,
    pub sku_tier: Option<String>,
    pub reference_index: Option<f64>,
    pub kernel_advisories: Vec<String>,
}

/// Classifies a runner CPU model and kernel release against the static v1 reference table.
#[must_use]
pub fn classify_cpu_sku(cpu_model: &str, kernel_release: &str) -> SkuClassification {
    let low = cpu_model.to_ascii_lowercase();
    let (sku_key, sku_tier) = if low.contains("6975p-c") {
        (Some("xeon-6975p-c"), Some("fast"))
    } else if low.contains("8573c") {
        (Some("xeon-8573c"), Some("fast"))
    } else if low.contains("8488c") {
        (Some("xeon-8488c"), Some("fast"))
    } else if low.contains("8375c") {
        (Some("xeon-8375c"), Some("baseline"))
    } else if low.contains("8259cl") {
        (Some("xeon-8259cl"), Some("baseline"))
    } else if low.contains("epyc 9v74") {
        (Some("epyc-9v74"), Some("fast"))
    } else if low.contains("epyc 9654") {
        (Some("epyc-9654"), Some("fast"))
    } else if low.contains("epyc 9554") {
        (Some("epyc-9554"), Some("fast"))
    } else if low.contains("epyc 9454") {
        (Some("epyc-9454"), Some("fast"))
    } else if low.contains("epyc 9354") {
        (Some("epyc-9354"), Some("fast"))
    } else if low.contains("epyc 9r14") {
        (Some("epyc-9r14"), Some("fast"))
    } else if low.contains("epyc 7763") {
        (Some("epyc-7763"), Some("baseline"))
    } else if low.contains("epyc 7r13") {
        (Some("epyc-7r13"), Some("baseline"))
    } else if low.contains("epyc 7543") {
        (Some("epyc-7543"), Some("baseline"))
    } else if low.contains("epyc 7443") {
        (Some("epyc-7443"), Some("baseline"))
    } else if low.contains("epyc 7b13") {
        (Some("epyc-7b13"), Some("baseline"))
    } else if low.contains("ryzen 9 9950x")
        || low.contains("epyc 4564p")
        || low.contains("epyc 4584px")
    {
        (Some("ryzen-9-9950x"), Some("fast-baremetal"))
    } else if low.contains("ryzen 9 7950x")
        || low.contains("ryzen 9 7900")
        || low.contains("ryzen 7 7700")
    {
        (Some("ryzen-9-7950x"), Some("fast-baremetal"))
    } else if low.contains("8370c") {
        (Some("xeon-8370c"), Some("baseline"))
    } else if low.contains("neoverse-n2") || low.contains("cobalt 100") {
        (Some("cobalt-100"), Some("arm64"))
    } else if low.contains("neoverse-v2") {
        (Some("graviton-4"), Some("arm64-fast"))
    } else if low.contains("neoverse-v1") {
        (Some("graviton-3"), Some("arm64-fast"))
    } else if low.contains("neoverse-n1") {
        (Some("graviton-2"), Some("arm64"))
    } else {
        (None, None)
    };

    let mut kernel_advisories = Vec::new();
    if kernel_release.starts_with("7.0.0") {
        kernel_advisories.push(
            "Linux 7.0.0 kernel detected: observed loop/EROFS buffered-read regression on hosted runners."
                .to_string(),
        );
    }

    SkuClassification {
        sku_key: sku_key.map(str::to_string),
        sku_tier: sku_tier.map(str::to_string),
        reference_index: None,
        kernel_advisories,
    }
}

/// Parses `/proc/filesystems` and returns `(erofs_loaded, overlay_loaded)`.
#[must_use]
pub fn parse_proc_filesystems(text: &str) -> (bool, bool) {
    let mut erofs = false;
    let mut overlay = false;
    for line in text.lines() {
        if let Some(fs) = line.split_whitespace().last() {
            match fs {
                "erofs" => erofs = true,
                "overlay" => overlay = true,
                _ => {}
            }
        }
    }
    (erofs, overlay)
}

/// Entry parsed from `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub options: Vec<String>,
}

/// Parses `/proc/mounts`, unescaping common octal sequences (`\040`, `\011`, `\012`, `\134`).
#[must_use]
pub fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let (Some(device), Some(mount_point), Some(fs_type)) =
            (cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let options = cols.next().map_or_else(Vec::new, |opts| {
            opts.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 40)
                .take(16)
                .map(str::to_string)
                .collect()
        });
        out.push(MountEntry {
            device: unescape_mount_field(device),
            mount_point: unescape_mount_field(mount_point),
            fs_type: unescape_mount_field(fs_type),
            options,
        });
    }
    out
}

/// Cumulative memory reclaim and OOM counters from `/proc/vmstat`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VmStatSnapshot {
    pub oom_kill: u64,
    pub pswpin: u64,
    pub pswpout: u64,
    pub pgmajfault: u64,
    pub allocstall: u64,
}

/// Parses OOM, swap, major fault, and direct-reclaim stall counters from `/proc/vmstat`.
#[must_use]
pub fn parse_proc_vmstat(text: &str) -> VmStatSnapshot {
    let mut snap = VmStatSnapshot::default();
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let (Some(k), Some(v_s)) = (cols.next(), cols.next()) else {
            continue;
        };
        let Ok(v) = v_s.parse::<u64>() else {
            continue;
        };
        match k {
            "oom_kill" => snap.oom_kill = v,
            "pswpin" => snap.pswpin = v,
            "pswpout" => snap.pswpout = v,
            "pgmajfault" => snap.pgmajfault = v,
            "allocstall_normal" | "allocstall_movable" | "allocstall_dma32" | "allocstall_dma" => {
                snap.allocstall = snap.allocstall.saturating_add(v);
            }
            _ => {}
        }
    }
    snap
}

/// Parses `(allocated, max)` open file descriptors from `/proc/sys/fs/file-nr`.
#[must_use]
pub fn parse_proc_file_nr(text: &str) -> Option<(u64, u64)> {
    let mut cols = text.split_whitespace();
    let allocated = cols.next()?.parse::<u64>().ok()?;
    let _free = cols.next()?;
    let max = cols.next()?.parse::<u64>().ok()?;
    Some((allocated, max))
}

/// Cumulative TCP counters from `/proc/net/snmp`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TcpSnmpSnapshot {
    pub out_segs: u64,
    pub retrans_segs: u64,
    pub in_errs: u64,
}

/// Parses `OutSegs`, `RetransSegs`, and `InErrs` from `/proc/net/snmp`.
#[must_use]
pub fn parse_proc_net_snmp(text: &str) -> Option<TcpSnmpSnapshot> {
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(hdr_rest) = line.strip_prefix("Tcp:") {
            let Some(val_line) = lines.next() else {
                break;
            };
            let Some(val_rest) = val_line.strip_prefix("Tcp:") else {
                continue;
            };
            let headers: Vec<&str> = hdr_rest.split_whitespace().collect();
            let values: Vec<&str> = val_rest.split_whitespace().collect();
            let mut snap = TcpSnmpSnapshot::default();
            for (i, h) in headers.iter().enumerate() {
                if let Some(v) = values.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    match *h {
                        "OutSegs" => snap.out_segs = v,
                        "RetransSegs" => snap.retrans_segs = v,
                        "InErrs" => snap.in_errs = v,
                        _ => {}
                    }
                }
            }
            return Some(snap);
        }
    }
    None
}

/// Aggregate socket counts from `/proc/net/sockstat` (zero IP addresses).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SockStatSnapshot {
    pub sockets_used: Option<u64>,
    pub tcp_inuse: Option<u64>,
}

/// Parses `sockets: used` and `TCP: inuse` from `/proc/net/sockstat`.
#[must_use]
pub fn parse_proc_net_sockstat(text: &str) -> SockStatSnapshot {
    let mut snap = SockStatSnapshot::default();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "sockets:" && cols[1] == "used" {
            snap.sockets_used = cols[2].parse::<u64>().ok();
        } else if cols.len() >= 3 && cols[0] == "TCP:" && cols[1] == "inuse" {
            snap.tcp_inuse = cols[2].parse::<u64>().ok();
        }
    }
    snap
}

/// Parses `Threads:` count from `/proc/<pid>/status`.
#[must_use]
pub fn parse_proc_pid_threads(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("Threads:")?.trim().parse::<u32>().ok())
}

/// Validates a safe cloud region/zone/instance token (strict ASCII, no whitespace or slashes).
#[must_use]
pub fn is_safe_placement_token(s: &str) -> bool {
    let len = s.len();
    (2..=48).contains(&len)
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Extracts cloud provider, region, and optional zone from `/etc/resolv.conf` search domains.
/// Strictly discards any GCP project ID segment.
#[must_use]
pub fn parse_resolv_conf_placement(
    text: &str,
) -> Option<(&'static str, Option<String>, Option<String>, &'static str)> {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("search ")
            .or_else(|| trimmed.strip_prefix("domain "))
        else {
            continue;
        };
        for domain in rest.split_whitespace() {
            let low = domain.trim_end_matches('.').to_ascii_lowercase();
            if low == "ec2.internal" {
                return Some((
                    "aws",
                    Some("us-east-1".to_string()),
                    None,
                    "dns:ec2.internal",
                ));
            }
            if let Some(region) = low.strip_suffix(".compute.internal") {
                if is_aws_region(region) {
                    return Some((
                        "aws",
                        Some(region.to_string()),
                        None,
                        "dns:compute.internal",
                    ));
                }
            }
            // GCP zonal DNS: `<zone>.c.<project>.internal` — extract ONLY validated `<zone>`.
            if let Some(after_internal) = low.strip_suffix(".internal") {
                if let Some((zone, rest_c)) = after_internal.split_once(".c.") {
                    if !rest_c.is_empty() && is_gcp_zone(zone) {
                        let region = zone.rsplit_once('-').map(|(r, _)| r.to_string());
                        return Some(("gcp", region, Some(zone.to_string()), "dns:gce-zonal"));
                    }
                }
            }
        }
    }
    None
}

fn is_aws_region(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 3
        && parts[0].len() == 2
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && !parts[1].is_empty()
        && parts[1].bytes().all(|b| b.is_ascii_lowercase())
        && !parts[2].is_empty()
        && parts[2].bytes().all(|b| b.is_ascii_digit())
}

fn is_gcp_zone(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 3
        && !parts[0].is_empty()
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && parts[1].len() >= 2
        && parts[1].bytes().all(|b| b.is_ascii_alphanumeric())
        && parts[1].bytes().any(|b| b.is_ascii_digit())
        && parts[2].len() == 1
        && parts[2].bytes().all(|b| b.is_ascii_lowercase())
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitDoc {
    #[serde(default)]
    v1: Option<CloudInitV1>,
    #[serde(default)]
    ds: Option<CloudInitDs>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitV1 {
    #[serde(default, alias = "cloud-name")]
    cloud_name: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default, alias = "availability-zone")]
    availability_zone: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitDs {
    #[serde(default)]
    meta_data: Option<CloudInitMeta>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitMeta {
    #[serde(default, alias = "instance-type")]
    instance_type: Option<String>,
    #[serde(default)]
    imds: Option<CloudInitImds>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitImds {
    #[serde(default)]
    compute: Option<CloudInitAzureCompute>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudInitAzureCompute {
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    zone: Option<String>,
    #[serde(default, rename = "vmSize")]
    vm_size: Option<String>,
    #[serde(default)]
    priority: Option<String>,
}

/// Parses non-secret placement metadata from `/run/cloud-init/instance-data.json`.
/// Never reads or emits instance IDs, account IDs, private IPs, SSH keys, or user-data.
#[must_use]
pub fn parse_cloud_init_instance_data(text: &str) -> Option<MachinePlacement> {
    let doc: CloudInitDoc = serde_json::from_slice(text.as_bytes()).ok()?;
    let v1 = doc.v1.as_ref();
    let ds_meta = doc.ds.as_ref().and_then(|d| d.meta_data.as_ref());
    let azure_compute = ds_meta
        .and_then(|m| m.imds.as_ref())
        .and_then(|i| i.compute.as_ref());

    let clean_str = |opt: Option<&str>| -> Option<String> {
        let s = opt?.trim();
        (is_safe_placement_token(s) && !s.eq_ignore_ascii_case("none") && s != "n/a")
            .then(|| s.to_string())
    };

    let raw_cloud = clean_str(v1.and_then(|v| v.cloud_name.as_deref()));
    let cloud_provider = raw_cloud
        .as_deref()
        .map(|c| match c.to_ascii_lowercase().as_str() {
            "aws" | "ec2" => "aws".to_string(),
            "azure" => "azure".to_string(),
            "gce" | "gcp" => "gcp".to_string(),
            "oracle" | "oci" => "oci".to_string(),
            "hetzner" => "hetzner".to_string(),
            "digitalocean" => "digitalocean".to_string(),
            other => other.to_string(),
        });

    let region = clean_str(v1.and_then(|v| v.region.as_deref()))
        .or_else(|| clean_str(azure_compute.and_then(|c| c.location.as_deref())))
        .map(|s| s.to_ascii_lowercase());
    let availability_zone = v1
        .and_then(|v| v.availability_zone.as_deref())
        .or_else(|| azure_compute.and_then(|c| c.zone.as_deref()))
        .map(str::trim)
        .filter(|z| {
            !z.is_empty()
                && z.len() <= 48
                && !z.eq_ignore_ascii_case("none")
                && *z != "n/a"
                && z.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        .map(str::to_string);
    let instance_type = clean_str(ds_meta.and_then(|m| m.instance_type.as_deref()))
        .or_else(|| clean_str(azure_compute.and_then(|c| c.vm_size.as_deref())));
    let capacity_type = clean_str(azure_compute.and_then(|c| c.priority.as_deref())).map(|p| {
        if p.eq_ignore_ascii_case("spot") {
            "spot".to_string()
        } else {
            p.to_ascii_lowercase()
        }
    });

    if cloud_provider.is_none()
        && region.is_none()
        && availability_zone.is_none()
        && instance_type.is_none()
    {
        return None;
    }

    let mut evidence = Vec::new();
    if let Some(ref c) = cloud_provider {
        evidence.push(format!("cloud_init:{c}"));
    } else {
        evidence.push("cloud_init".to_string());
    }
    Some(MachinePlacement {
        cloud_provider,
        region_source: region.as_ref().map(|_| "cloud_init".to_string()),
        confidence: Some("high".to_string()),
        region,
        availability_zone,
        instance_type,
        capacity_type,
        evidence,
        ..MachinePlacement::default()
    })
}

/// Parses cgroup v2 `cpu.max` (`<quota> <period>`) into fractional vCPUs (`None` if `"max"`).
#[must_use]
pub fn parse_cgroup_v2_cpu_max(text: &str) -> Option<f64> {
    let mut cols = text.split_whitespace();
    let quota_s = cols.next()?;
    if quota_s == "max" {
        return None;
    }
    let quota = quota_s.parse::<f64>().ok()?;
    let period = cols.next()?.parse::<f64>().ok()?;
    if quota > 0.0 && period > 0.0 {
        Some(round2(quota / period))
    } else {
        None
    }
}

/// Parses cgroup v2 `cpu.stat` (`nr_throttled`, `throttled_usec`).
#[must_use]
pub fn parse_cgroup_v2_cpu_stat(text: &str) -> (Option<u64>, Option<u64>) {
    let mut nr = None;
    let mut usec = None;
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let (Some(k), Some(v_s)) = (cols.next(), cols.next()) else {
            continue;
        };
        let Ok(v) = v_s.parse::<u64>() else {
            continue;
        };
        match k {
            "nr_throttled" => nr = Some(v),
            "throttled_usec" => usec = Some(v),
            _ => {}
        }
    }
    (nr, usec)
}

/// Parses cgroup v2/v1 memory limit in bytes into MiB (`None` if `"max"` or huge sentinel).
#[must_use]
pub fn parse_cgroup_mem_limit_mib(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    // Ignore kernel "unlimited" sentinels (e.g. 2^63 - 4096 on cgroup v1).
    if bytes == 0 || bytes >= (1u64 << 50) {
        return None;
    }
    Some(bytes / (1024 * 1024))
}

/// Parses cgroup v2 `memory.events` (`high`, `max`, `oom`, `oom_kill`).
#[must_use]
pub fn parse_cgroup_v2_mem_events(text: &str) -> CgroupLimits {
    let mut lim = CgroupLimits {
        version: 2,
        ..CgroupLimits::default()
    };
    for line in text.lines() {
        let mut cols = line.split_whitespace();
        let (Some(k), Some(v_s)) = (cols.next(), cols.next()) else {
            continue;
        };
        let Ok(v) = v_s.parse::<u64>() else {
            continue;
        };
        match k {
            "high" => lim.mem_high_events = Some(v),
            "max" => lim.mem_max_events = Some(v),
            "oom" => lim.mem_oom_events = Some(v),
            "oom_kill" => lim.mem_oom_kill_events = Some(v),
            _ => {}
        }
    }
    lim
}

/// Parses Linux online node list (e.g. `"0"`, `"0-3"`, `"0,2"`) into a count.
#[must_use]
pub fn parse_node_online_count(text: &str) -> Option<u32> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut total = 0u32;
    for part in trimmed.split(',') {
        let p = part.trim();
        if let Some((a_s, b_s)) = p.split_once('-') {
            let a = a_s.parse::<u32>().ok()?;
            let b = b_s.parse::<u32>().ok()?;
            if b >= a {
                total = total.saturating_add(b - a + 1);
            }
        } else if p.parse::<u32>().is_ok() {
            total = total.saturating_add(1);
        }
    }
    (total > 0).then_some(total)
}

/// Parses `/sys/devices/system/cpu/cpu0/cache/index*/size` (e.g. `"1024K"`, `"36M"`) into KiB.
#[must_use]
pub fn parse_cache_size_kib(text: &str) -> Option<u64> {
    let t = text.trim();
    if let Some(num) = t.strip_suffix('K').or_else(|| t.strip_suffix('k')) {
        num.parse::<u64>().ok()
    } else if let Some(num) = t.strip_suffix('M').or_else(|| t.strip_suffix('m')) {
        num.parse::<u64>().ok().map(|m| m.saturating_mul(1024))
    } else {
        t.parse::<u64>().ok().map(|b| b / 1024)
    }
}

fn unescape_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Classifies a block device basename into a `DiskTransport`.
#[must_use]
pub fn classify_disk_transport(
    parent_block_dev: Option<&str>,
    fs_type: Option<&str>,
) -> DiskTransport {
    if matches!(fs_type, Some("tmpfs" | "devtmpfs" | "ramfs")) {
        return DiskTransport::Tmpfs;
    }
    match parent_block_dev {
        Some(d) if d.starts_with("nvme") => DiskTransport::Nvme,
        Some(d) if d.starts_with("ublk") => DiskTransport::Ublk,
        Some(d) if d.starts_with("vd") => DiskTransport::Virtio,
        Some(d) if d.starts_with("sd") || d.starts_with("hd") || d.starts_with("xvd") => {
            DiskTransport::ScsiOrVirtual
        }
        _ => DiskTransport::Unknown,
    }
}

/// Formats Unix epoch milliseconds as an ISO-8601/RFC-3339 UTC timestamp string.
#[must_use]
pub fn format_rfc3339_utc_ms(epoch_ms: u64) -> String {
    let secs = epoch_ms / 1000;
    let ms = epoch_ms % 1000;
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Howard Hinnant civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

#[must_use]
pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_stat_delta_and_zero_guard() {
        let s1 = parse_proc_stat(
            "cpu  1000 0 200 2800 0 0 0 0 0 0\n\
             cpu0 500 0 100 400 0 0 0 0 0 0\n\
             cpu1 500 0 100 2400 0 0 0 0 0 0\n",
        );
        let s2 = parse_proc_stat(
            "cpu  1100 0 250 2850 0 0 0 0 0 0\n\
             cpu0 580 0 120 400 0 0 0 0 0 0\n\
             cpu1 520 0 130 2450 0 0 0 0 0 0\n",
        );
        let d = compute_cpu_delta(&s1, &s2);
        assert_eq!(d.active_cores, 1.5);
        assert_eq!(d.user_pct, 50.0);
        assert_eq!(d.sys_pct, 25.0);
        assert_eq!(d.per_core_busy_pct, vec![100.0, 50.0]);

        // Counter wrap / zero delta does not panic or emit NaN.
        let same = compute_cpu_delta(&s2, &s1);
        assert_eq!(same.active_cores, 0.0);
        assert_eq!(same.per_core_busy_pct, vec![0.0, 0.0]);
    }

    #[test]
    fn meminfo_uses_available_and_falls_back() {
        let modern = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:   12288000 kB
Buffers:          512000 kB
Cached:          4096000 kB
Dirty:             65536 kB
Writeback:          8192 kB
Shmem:            262144 kB
SwapTotal:       4194304 kB
SwapFree:        3145728 kB
";
        let m = parse_proc_meminfo(modern);
        assert_eq!(m.mem_total_mib, 16_000);
        assert_eq!(m.mem_avail_mib, 12_000);
        assert_eq!(m.mem_used_mib, 4_000);
        assert_eq!(m.mem_cached_mib, 4_500);
        assert_eq!(m.mem_dirty_mib, 64);
        assert_eq!(m.mem_writeback_mib, 8);
        assert_eq!(m.mem_shmem_mib, 256);
        assert_eq!(m.swap_total_mib, 4_096);
        assert_eq!(m.swap_used_mib, 1_024);

        let old = "\
MemTotal:       4096000 kB
MemFree:        1024000 kB
Buffers:         512000 kB
Cached:          512000 kB
";
        let om = parse_proc_meminfo(old);
        assert_eq!(om.mem_avail_mib, 2_000);
        assert_eq!(om.mem_used_mib, 2_000);
    }

    #[test]
    fn psi_parsing_and_clamping() {
        let cpu_psi = "some avg10=0.01 avg60=0.05 avg300=0.18 total=8217614836\n";
        let p = parse_psi(cpu_psi).unwrap();
        assert_eq!(p.some_total_us, 8_217_614_836);
        assert!(p.full_total_us.is_none());

        let io_psi = "some avg10=1.00 avg60=0.00 avg300=0.00 total=1000\n\
                      full avg10=0.50 avg60=0.00 avg300=0.00 total=500\n";
        let io = parse_psi(io_psi).unwrap();
        assert_eq!(io.full_total_us, Some(500));

        assert_eq!(compute_psi_pct(100_000, 350_000, 1000), 25.0);
        assert_eq!(compute_psi_pct(100_000, 9_000_000, 1000), 100.0);
        assert_eq!(compute_psi_pct(500_000, 100_000, 1000), 0.0);
        assert!(parse_psi("").is_none());
    }

    #[test]
    fn diskstats_excludes_partitions_and_computes_rates() {
        let allowed: HashSet<String> = ["sda"].into_iter().map(str::to_string).collect();
        let d1 = "\
   8       0 sda 100 0 2000 0 50 0 4000 0 0 1000 0 0 0 0 0 0 0
   8       1 sda1 100 0 2000 0 50 0 4000 0 0 1000 0 0 0 0 0 0 0
   7       0 loop0 10 0 200 0 0 0 0 0 0 50 0 0 0 0 0 0 0
";
        let d2 = "\
   8       0 sda 110 0 2400 0 70 0 5000 0 0 1350 0 0 0 0 0 0 0
   8       1 sda1 110 0 2400 0 70 0 5000 0 0 1350 0 0 0 0 0 0 0
   7       0 loop0 20 0 400 0 0 0 0 0 0 90 0 0 0 0 0 0 0
";
        let p1 = parse_diskstats(d1, &allowed);
        let p2 = parse_diskstats(d2, &allowed);
        assert_eq!(p1.len(), 1);
        assert!(p1.contains_key("sda"));
        let delta = compute_disk_delta(&p1, &p2, 1000);
        assert_eq!(delta.read_kib_s, 200);
        assert_eq!(delta.write_kib_s, 500);
        assert_eq!(delta.read_iops, 10);
        assert_eq!(delta.write_iops, 20);
        assert_eq!(delta.io_util_pct, 35.0);
        assert_eq!(delta.devices.len(), 1);
        assert_eq!(delta.devices[0].dev, "sda");
        assert_eq!(delta.devices[0].read_kib, 200);
        assert_eq!(delta.devices[0].write_kib, 500);
        assert_eq!(delta.devices[0].read_ops, 10);
        assert_eq!(delta.devices[0].write_ops, 20);
        assert_eq!(delta.devices[0].io_ms, 350);
    }

    #[test]
    fn diskstats_dedupes_stacked_dm_and_captures_newly_attached_ublk() {
        let prev = HashMap::from([
            (
                "nvme1n1".to_string(),
                DiskDevStat {
                    reads_completed: 10,
                    sectors_read: 200,
                    read_ms: 5,
                    writes_completed: 20,
                    sectors_written: 400,
                    write_ms: 10,
                    io_ms: 100,
                },
            ),
            (
                "dm-0".to_string(),
                DiskDevStat {
                    reads_completed: 10,
                    sectors_read: 200,
                    read_ms: 5,
                    writes_completed: 20,
                    sectors_written: 400,
                    write_ms: 10,
                    io_ms: 100,
                },
            ),
        ]);
        let curr = HashMap::from([
            (
                "nvme1n1".to_string(),
                DiskDevStat {
                    reads_completed: 15,
                    sectors_read: 600,
                    read_ms: 20,
                    writes_completed: 25,
                    sectors_written: 1000,
                    write_ms: 40,
                    io_ms: 220,
                },
            ),
            (
                "dm-0".to_string(),
                DiskDevStat {
                    reads_completed: 15,
                    sectors_read: 600,
                    read_ms: 20,
                    writes_completed: 25,
                    sectors_written: 1000,
                    write_ms: 40,
                    io_ms: 220,
                },
            ),
            (
                "ublkb0".to_string(),
                DiskDevStat {
                    reads_completed: 7,
                    sectors_read: 200,
                    read_ms: 14,
                    writes_completed: 0,
                    sectors_written: 0,
                    write_ms: 0,
                    io_ms: 30,
                },
            ),
        ]);
        let stacked: HashSet<String> = ["dm-0"].into_iter().map(str::to_string).collect();
        let newly_attached: HashSet<String> = ["ublkb0"].into_iter().map(str::to_string).collect();
        let delta = compute_disk_delta_with_stacked(&prev, &curr, 1000, &stacked, &newly_attached);
        // Aggregate counts nvme1n1 (400 read / 600 write sectors) + ublkb0 (200 read sectors), NOT dm-0.
        assert_eq!(delta.read_kib_s, 300);
        assert_eq!(delta.write_kib_s, 300);
        assert_eq!(delta.read_iops, 12);
        assert_eq!(delta.write_iops, 5);
        // All 3 active devices still appear in per-device summary.
        let names: Vec<&str> = delta.devices.iter().map(|d| d.dev.as_str()).collect();
        assert_eq!(names, vec!["dm-0", "nvme1n1", "ublkb0"]);
        assert_eq!(
            classify_disk_transport(Some("ublkb0"), None),
            DiskTransport::Ublk
        );
    }

    #[test]
    fn net_dev_excludes_loopback_and_container_ifaces() {
        let n1 = "\
Inter-|   Receive | Transmit
    lo: 1000 1 0 0 0 0 0 0 1000 1 0 0 0 0 0 0
docker0: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
veth123: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
br-abc: 5000 1 0 0 0 0 0 0 5000 1 0 0 0 0 0 0
enp0s6: 1024 1 0 0 0 0 0 0 2048 1 0 0 0 0 0 0
";
        let n2 = "\
Inter-|   Receive | Transmit
    lo: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
docker0: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
veth123: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
br-abc: 999999 1 0 0 0 0 0 0 999999 1 0 0 0 0 0 0
enp0s6: 11264 1 0 0 0 0 0 0 7168 1 0 0 0 0 0 0
  eth1: 50000 1 0 0 0 0 0 0 50000 1 0 0 0 0 0 0
";
        let p1 = parse_net_dev(n1);
        let p2 = parse_net_dev(n2);
        assert_eq!(p1.len(), 1);
        assert_eq!(p2.len(), 2);
        let d = compute_net_delta(&p1, &p2, 1000);
        // Newly appearing `eth1` does not spike on first sample.
        assert_eq!(d.rx_kib_s, 10);
        assert_eq!(d.tx_kib_s, 5);
        assert_eq!(
            d.ifaces,
            vec![NetIfaceSample {
                iface: "enp0s6".to_string(),
                rx_kib: 10,
                tx_kib: 5,
            }]
        );
    }

    #[test]
    fn parses_block_scheduler() {
        assert_eq!(
            parse_block_scheduler("none [mq-deadline] kyber\n").as_deref(),
            Some("mq-deadline")
        );
        assert_eq!(parse_block_scheduler("none\n").as_deref(), Some("none"));
        assert_eq!(parse_block_scheduler("   "), None);
    }

    #[test]
    fn pid_stat_handles_spaces_and_parens_in_comm() {
        let line =
            "4242 (my (weird) app) S 100 1 1 0 -1 0 0 0 0 0 12 34 0 0 20 0 1 0 555666 1000 256 0\n";
        let st = parse_proc_pid_stat(line).unwrap();
        assert_eq!(st.pid, 4242);
        assert_eq!(st.comm, "my (weird) app");
        assert_eq!(st.ppid, 100);
        assert_eq!(st.utime_ticks, 12);
        assert_eq!(st.stime_ticks, 34);
        assert_eq!(st.starttime_ticks, 555_666);
        assert_eq!(st.rss_pages, 256);
    }

    #[test]
    fn cpuinfo_supports_x86_and_aarch64() {
        let arm = "\
processor\t: 0
CPU implementer\t: 0x41
CPU part\t: 0xd0c
processor\t: 1
CPU implementer\t: 0x41
CPU part\t: 0xd0c
";
        let info = parse_cpuinfo(arm);
        assert_eq!(info.model, "ARM Neoverse-N1");
        assert_eq!(info.vendor.as_deref(), Some("ARM"));
        assert_eq!(info.logical_cpus, 2);

        let n2 = parse_cpuinfo("processor: 0\nCPU implementer: 0x41\nCPU part: 0xd49\n");
        assert_eq!(n2.model, "ARM Neoverse-N2");
        let sku = classify_cpu_sku(&n2.model, "7.0.0-1017-oracle");
        assert_eq!(sku.sku_key.as_deref(), Some("cobalt-100"));
        assert_eq!(sku.kernel_advisories.len(), 1);

        let x86 = "\
processor\t: 0
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Platinum 8573C
cpu cores\t: 2
processor\t: 1
vendor_id\t: GenuineIntel
model name\t: Intel(R) Xeon(R) Platinum 8573C
cpu cores\t: 2
";
        let xinfo = parse_cpuinfo(x86);
        assert_eq!(xinfo.model, "Intel(R) Xeon(R) Platinum 8573C");
        assert_eq!(xinfo.physical_cores, Some(2));
        let xsku = classify_cpu_sku(&xinfo.model, "6.11.0-1018-azure");
        assert_eq!(xsku.sku_key.as_deref(), Some("xeon-8573c"));
        assert_eq!(xsku.sku_tier.as_deref(), Some("fast"));
        assert_eq!(xsku.kernel_advisories, Vec::<String>::new());

        let ryzen = classify_cpu_sku("AMD Ryzen 9 7950X 16-Core Processor", "6.8.0");
        assert_eq!(ryzen.sku_key.as_deref(), Some("ryzen-9-7950x"));
        assert_eq!(ryzen.sku_tier.as_deref(), Some("fast-baremetal"));

        let genoa = classify_cpu_sku("AMD EPYC 9454 48-Core Processor", "6.8.0");
        assert_eq!(genoa.sku_key.as_deref(), Some("epyc-9454"));
        assert_eq!(genoa.sku_tier.as_deref(), Some("fast"));

        let grav4 = classify_cpu_sku("ARM Neoverse-V2", "6.8.0");
        assert_eq!(grav4.sku_key.as_deref(), Some("graviton-4"));
        assert_eq!(grav4.sku_tier.as_deref(), Some("arm64-fast"));

        let grav3 = classify_cpu_sku("ARM Neoverse-V1", "6.8.0");
        assert_eq!(grav3.sku_key.as_deref(), Some("graviton-3"));

        let grav2 = classify_cpu_sku("ARM Neoverse-N1", "6.8.0");
        assert_eq!(grav2.sku_key.as_deref(), Some("graviton-2"));
    }

    #[test]
    fn filesystems_mounts_and_timestamp() {
        let (erofs, overlay) = parse_proc_filesystems("nodev\toverlay\n\text4\n\terofs\n");
        assert!(erofs);
        assert!(overlay);
        let mounts = parse_proc_mounts("/dev/sda1 /my\\040dir ext4 rw 0 0\n");
        assert_eq!(mounts[0].mount_point, "/my dir");
        assert_eq!(
            format_rfc3339_utc_ms(1_766_145_600_120),
            "2025-12-19T12:00:00.120Z"
        );
    }

    #[test]
    fn parses_vmstat_snmp_sockstat_cgroup_resolv_and_cloud_init() {
        let stat = parse_proc_stat(
            "cpu 100 0 50 850 0 0 0 0 0 0\ncpu0 100 0 50 850 0 0 0 0 0 0\nctxt 5000\nprocesses 120\nprocs_running 6\nprocs_blocked 2\n",
        );
        assert_eq!(stat.procs_running, Some(6));
        assert_eq!(stat.procs_blocked, Some(2));
        assert_eq!(stat.ctxt, Some(5000));
        assert_eq!(stat.processes, Some(120));

        let vm = parse_proc_vmstat("oom_kill 3\npswpin 10\npswpout 20\npgmajfault 45\nallocstall_normal 4\nallocstall_movable 2\n");
        assert_eq!(vm.oom_kill, 3);
        assert_eq!(vm.pgmajfault, 45);
        assert_eq!(vm.allocstall, 6);

        assert_eq!(
            parse_proc_file_nr("2048\t0\t1048576\n"),
            Some((2048, 1_048_576))
        );

        let snmp = parse_proc_net_snmp(
            "Tcp: RtoAlgorithm ActiveOpens OutSegs RetransSegs InErrs\nTcp: 1 5 1000 25 3\n",
        )
        .unwrap();
        assert_eq!(snmp.out_segs, 1000);
        assert_eq!(snmp.retrans_segs, 25);
        assert_eq!(snmp.in_errs, 3);

        let sock = parse_proc_net_sockstat("sockets: used 142\nTCP: inuse 31 orphan 0\n");
        assert_eq!(sock.sockets_used, Some(142));
        assert_eq!(sock.tcp_inuse, Some(31));

        assert_eq!(
            parse_proc_pid_threads("Name:\tcargo\nThreads:\t16\n"),
            Some(16)
        );
        assert_eq!(parse_cgroup_v2_cpu_max("400000 100000\n"), Some(4.0));
        assert_eq!(parse_cgroup_v2_cpu_max("max 100000\n"), None);
        assert_eq!(
            parse_cgroup_v2_cpu_stat("nr_throttled 12\nthrottled_usec 5500000\n"),
            (Some(12), Some(5_500_000))
        );
        assert_eq!(parse_cgroup_mem_limit_mib("8589934592\n"), Some(8192));
        assert_eq!(parse_cgroup_mem_limit_mib("max\n"), None);
        let ev = parse_cgroup_v2_mem_events("high 2\nmax 1\noom 1\noom_kill 1\n");
        assert_eq!(ev.mem_oom_kill_events, Some(1));
        assert_eq!(parse_node_online_count("0-1,3\n"), Some(3));
        assert_eq!(parse_cache_size_kib("36M\n"), Some(36 * 1024));

        assert_eq!(
            parse_resolv_conf_placement("search us-west-2.compute.internal\n"),
            Some((
                "aws",
                Some("us-west-2".to_string()),
                None,
                "dns:compute.internal"
            ))
        );
        // GCP project ID MUST be stripped!
        let gcp = parse_resolv_conf_placement("search us-central1-a.c.secret-corp-prod.internal\n");
        assert_eq!(
            gcp,
            Some((
                "gcp",
                Some("us-central1".to_string()),
                Some("us-central1-a".to_string()),
                "dns:gce-zonal"
            ))
        );

        let ci = parse_cloud_init_instance_data(
            r#"{"v1":{"cloud_name":"azure","region":"eastus2","availability_zone":"2"},"ds":{"meta_data":{"instance-id":"secret-vm-id","imds":{"compute":{"vmSize":"Standard_D4s_v5","priority":"Spot"}}}}}"#,
        )
        .unwrap();
        assert_eq!(ci.cloud_provider.as_deref(), Some("azure"));
        assert_eq!(ci.region.as_deref(), Some("eastus2"));
        assert_eq!(ci.availability_zone.as_deref(), Some("2"));
        assert_eq!(ci.instance_type.as_deref(), Some("Standard_D4s_v5"));
        assert_eq!(ci.capacity_type.as_deref(), Some("spot"));
    }
}

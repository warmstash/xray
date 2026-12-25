//! Linux hardware fingerprinting, mount topology resolution, and `Runner.Worker` discovery.

use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use xray_protocol::{
    has_group, preset_groups, CgroupLimits, CollectorGroup, DiskTransport, HardwareFingerprint,
    InitState, MachinePlacement, MountInfo, PidIdentity, StorageTopology, TelemetryLevel,
    SCHEMA_VERSION,
};

use crate::proc_parsers::{
    classify_cpu_sku, classify_disk_transport, format_rfc3339_utc_ms, parse_block_scheduler,
    parse_cache_size_kib, parse_cgroup_mem_limit_mib, parse_cgroup_v2_cpu_max,
    parse_cgroup_v2_cpu_stat, parse_cgroup_v2_mem_events, parse_cloud_init_instance_data,
    parse_cpuinfo, parse_net_dev, parse_node_online_count, parse_proc_filesystems,
    parse_proc_meminfo, parse_proc_mounts, parse_proc_pid_stat, parse_resolv_conf_placement,
    round2,
};
use crate::SamplerError;

/// Returns current wall-clock time as Unix epoch milliseconds.
#[must_use]
pub fn utc_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Returns Linux `CLK_TCK` (ticks/second), defaulting to `100` if unavailable.
#[must_use]
pub fn sys_clk_tck() -> u64 {
    // SAFETY: `sysconf(_SC_CLK_TCK)` is thread-safe and has no memory side effects.
    let val = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if val > 0 {
        val as u64
    } else {
        100
    }
}

/// Returns system page size in bytes, defaulting to `4096` if unavailable.
#[must_use]
pub fn sys_page_size() -> u64 {
    // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and has no memory side effects.
    let val = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if val > 0 {
        val as u64
    } else {
        4096
    }
}

/// Ensures `dir` exists as a non-symlink directory owned by the current effective UID with mode `0o700`.
pub fn ensure_private_state_dir(dir: &Path) -> Result<(), SamplerError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    // SAFETY: `geteuid()` is always safe on Unix.
    let euid = unsafe { libc::geteuid() };
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
            return Err(SamplerError::Io {
                path: dir.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refusing symlink, non-directory, or foreign-owned state directory",
                ),
            });
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|source| SamplerError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|source| SamplerError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

/// Atomically writes `bytes` using a randomly named `0o600` temp file opened with `O_CREAT|O_EXCL|O_NOFOLLOW`.
pub fn write_bytes_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), SamplerError> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_state_dir(parent)?;
        }
    }
    let mut rand_bytes = [0u8; 8];
    let _ = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut rand_bytes));
    let mut suffix = String::with_capacity(16);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp = path.with_extension(format!("tmp.{}.{suffix}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|source| SamplerError::Io {
            path: tmp.clone(),
            source,
        })?;
    if let Err(source) = file.write_all(bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(SamplerError::Io { path: tmp, source });
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|source| {
        let _ = fs::remove_file(&tmp);
        SamplerError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Writes `value` as compact JSON atomically (write private random temp file + `rename`).
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), SamplerError> {
    let bytes = serde_json::to_vec(value)?;
    write_bytes_atomic_private(path, &bytes)
}

/// Loads `InitState` from `<state_dir>/init.json`.
pub fn load_init_state(path: &Path) -> Result<InitState, SamplerError> {
    let bytes = fs::read(path).map_err(|source| SamplerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Captures host hardware, storage topology, cgroup limits, optional local placement,
/// and `Runner.Worker` ancestry for `xray init`.
pub fn capture_init_state(
    workspace: Option<&Path>,
    telemetry_level: TelemetryLevel,
    xray_version: &str,
) -> Result<InitState, SamplerError> {
    let groups = preset_groups(telemetry_level);
    capture_init_state_with_groups(workspace, telemetry_level, &groups, xray_version)
}

/// Captures host hardware and optional group-gated signals for `xray init`.
pub fn capture_init_state_with_groups(
    workspace: Option<&Path>,
    telemetry_level: TelemetryLevel,
    telemetry_groups: &[CollectorGroup],
    xray_version: &str,
) -> Result<InitState, SamplerError> {
    let now_ms = utc_now_ms();
    let cpuinfo_text = read_to_string_opt("/proc/cpuinfo").unwrap_or_default();
    let cpuinfo = parse_cpuinfo(&cpuinfo_text);

    let meminfo_text = read_to_string_opt("/proc/meminfo").unwrap_or_default();
    let mem = parse_proc_meminfo(&meminfo_text);

    let fs_text = read_to_string_opt("/proc/filesystems").unwrap_or_default();
    let (erofs_loaded, overlay_loaded) = parse_proc_filesystems(&fs_text);

    let (kernel_release, arch) = uname_release_and_arch();
    let sku = classify_cpu_sku(&cpuinfo.model, &kernel_release);
    let psi_available = Path::new("/proc/pressure/cpu").exists()
        || Path::new("/proc/pressure/memory").exists()
        || Path::new("/proc/pressure/io").exists();

    // Only read non-identifying DMI fields; NEVER read `*_serial` or `*_uuid`.
    let dmi_sys_vendor = read_trimmed_opt("/sys/class/dmi/id/sys_vendor");
    let dmi_product_name = read_trimmed_opt("/sys/class/dmi/id/product_name");
    let dmi_bios_version = read_trimmed_opt("/sys/class/dmi/id/bios_version");
    let dmi_board_vendor = read_trimmed_opt("/sys/class/dmi/id/board_vendor");
    let dmi_chassis_asset_tag = read_safe_chassis_asset_tag();
    let hypervisor = infer_hypervisor(dmi_sys_vendor.as_deref(), dmi_product_name.as_deref());

    let (cpu_l2_cache_kib, cpu_l3_cache_kib) = read_cpu_cache_sizes();
    let numa_nodes = read_trimmed_opt("/sys/devices/system/node/online")
        .and_then(|s| parse_node_online_count(&s));
    let smt_active =
        read_trimmed_opt("/sys/devices/system/cpu/smt/active").and_then(|v| match v.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        });
    let cpu_max_mhz = read_trimmed_opt("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
        .and_then(|v| v.parse::<u32>().ok())
        .map(|khz| khz / 1000);
    let cpu_cur_mhz = read_trimmed_opt("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
        .and_then(|v| v.parse::<u32>().ok())
        .map(|khz| khz / 1000);

    let in_container = detect_in_container();
    let kernel_cloud_flavor = infer_kernel_cloud_flavor(&kernel_release);
    let cgroup = read_cgroup_limits(in_container);

    let hardware = HardwareFingerprint {
        os_family: "linux".to_string(),
        arch,
        cpu_vendor: cpuinfo.vendor,
        cpu_model: cpuinfo.model,
        cpu_sku_key: sku.sku_key,
        cpu_sku_tier: sku.sku_tier,
        cpu_reference_index: sku.reference_index,
        logical_cpus: cpuinfo.logical_cpus.max(1),
        physical_cores: cpuinfo.physical_cores,
        hypervisor,
        dmi_sys_vendor,
        dmi_product_name,
        dmi_bios_version,
        kernel_release,
        kernel_advisories: sku.kernel_advisories,
        mem_total_mib: mem.mem_total_mib,
        swap_total_mib: mem.swap_total_mib,
        erofs_loaded,
        overlay_loaded,
        psi_available,
        region_hint: None,
        asn_hint: None,
        dmi_chassis_asset_tag,
        dmi_board_vendor,
        cpu_isa_flags: cpuinfo.isa_flags,
        cpu_l2_cache_kib,
        cpu_l3_cache_kib,
        numa_nodes,
        smt_active,
        cpu_max_mhz,
        cpu_cur_mhz,
        in_container,
        kernel_cloud_flavor,
    };

    let storage = capture_storage_topology(workspace);
    let local_placement = if has_group(telemetry_groups, CollectorGroup::Placement) {
        capture_local_placement(&hardware, &storage)
    } else {
        None
    };
    let (runner_worker_pid, excluded_pids) =
        if has_group(telemetry_groups, CollectorGroup::Processes) {
            find_runner_worker_and_exclusions()
        } else {
            (None, Vec::new())
        };

    Ok(InitState {
        schema_version: SCHEMA_VERSION.to_string(),
        xray_version: xray_version.to_string(),
        telemetry_level,
        telemetry_groups: telemetry_groups.to_vec(),
        pre_started_at_utc: format_rfc3339_utc_ms(now_ms),
        pre_started_at_ms: now_ms,
        runner_worker_pid,
        excluded_pids,
        hardware,
        cgroup,
        local_placement,
        storage,
    })
}

/// Returns `true` when `name` is a whole block device (excluding loop/ram/sr/zram) present under `/sys/block`.
#[must_use]
pub fn is_allowed_whole_block_dev(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("sr")
        || name.starts_with("zram")
    {
        return false;
    }
    Path::new("/sys/block").join(name).exists()
}

/// Returns whole block device names under `/sys/block/`, excluding virtual loop/ram/sr/zram devices.
#[must_use]
pub fn read_allowed_whole_block_devs() -> HashSet<String> {
    let mut devs = HashSet::new();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return devs;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_allowed_whole_block_dev(&name) {
            devs.insert(name);
        }
    }
    devs
}

/// Returns `dm-*` devices whose `/sys/block/<dm>/slaves` directory contains any tracked whole block device.
/// Excluding these from aggregate throughput totals avoids double-counting I/O already reported by slaves.
#[must_use]
pub fn read_stacked_dm_devs<S: std::hash::BuildHasher>(
    allowed: &HashSet<String, S>,
) -> HashSet<String> {
    let mut stacked = HashSet::new();
    for name in allowed {
        if !name.starts_with("dm-") {
            continue;
        }
        let slaves_dir = Path::new("/sys/block").join(name).join("slaves");
        let Ok(entries) = fs::read_dir(slaves_dir) else {
            continue;
        };
        let has_tracked_slave = entries.flatten().any(|e| {
            let slave = e.file_name().to_string_lossy().into_owned();
            allowed.contains(&slave)
                || allowed
                    .iter()
                    .any(|cand| cand.len() < slave.len() && slave.starts_with(cand.as_str()))
        });
        if has_tracked_slave {
            stacked.insert(name.clone());
        }
    }
    stacked
}

/// Mount space and inode snapshot returned by a single `stat` + `statvfs` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountSpace {
    pub dev_id: u64,
    pub total_mib: u64,
    pub avail_mib: u64,
    pub inodes_total: Option<u64>,
    pub inodes_avail: Option<u64>,
}

/// Returns `(dev_id, total_mib, avail_mib)` and optional inode counts for `path`.
#[must_use]
pub fn stat_mount_space_ext(path: &Path) -> Option<MountSpace> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated string and `st` points to writable `libc::stat`.
    let rc_st = unsafe { libc::stat(c_path.as_ptr(), st.as_mut_ptr()) };
    if rc_st != 0 {
        return None;
    }
    // SAFETY: `libc::stat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };

    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated string and `vfs` points to writable `libc::statvfs`.
    let rc_vfs = unsafe { libc::statvfs(c_path.as_ptr(), vfs.as_mut_ptr()) };
    if rc_vfs != 0 {
        return None;
    }
    // SAFETY: `libc::statvfs` succeeded and initialized `vfs`.
    let vfs = unsafe { vfs.assume_init() };

    let frag = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    let total_bytes = vfs.f_blocks.saturating_mul(frag);
    let avail_bytes = vfs.f_bavail.saturating_mul(frag);
    let inodes_total = (vfs.f_files > 0).then_some(vfs.f_files);
    let inodes_avail = (vfs.f_files > 0).then_some(vfs.f_favail);
    Some(MountSpace {
        dev_id: st.st_dev,
        total_mib: total_bytes / (1024 * 1024),
        avail_mib: avail_bytes / (1024 * 1024),
        inodes_total,
        inodes_avail,
    })
}

/// Returns `(dev_id, total_mib, avail_mib)` for `path` using `stat` and `statvfs`.
#[must_use]
pub fn stat_mount_space(path: &Path) -> Option<(u64, u64, u64)> {
    stat_mount_space_ext(path).map(|m| (m.dev_id, m.total_mib, m.avail_mib))
}

fn capture_storage_topology(workspace: Option<&Path>) -> StorageTopology {
    let mounts_text = read_to_string_opt("/proc/mounts").unwrap_or_default();
    let proc_mounts = parse_proc_mounts(&mounts_text);

    let mut candidate_paths: Vec<PathBuf> = vec![
        PathBuf::from("/"),
        PathBuf::from("/tmp"),
        PathBuf::from("/mnt"),
        PathBuf::from("/dev/shm"),
    ];
    let ws_path = workspace.filter(|p| p.exists()).map(Path::to_path_buf);

    let mut mounts = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut tmp_dev_id = None;
    let mut shm_dev_id = None;

    for path in candidate_paths.drain(..) {
        if !path.exists() {
            continue;
        }
        let Some(ms) = stat_mount_space_ext(&path) else {
            continue;
        };
        let dev_id = ms.dev_id;
        let total_mib = ms.total_mib;
        let avail_mib = ms.avail_mib;
        let path_str = path.to_string_lossy().into_owned();
        if path_str == "/tmp" {
            tmp_dev_id = Some(dev_id);
        } else if path_str == "/dev/shm" {
            shm_dev_id = Some(dev_id);
        }
        if !seen_paths.insert(path_str.clone()) {
            continue;
        }
        let matched_mount = find_best_mount(&proc_mounts, &path);
        let device = matched_mount.as_ref().map(|m| m.device.clone());
        let fs_type = matched_mount.as_ref().map(|m| m.fs_type.clone());
        let mount_options = matched_mount
            .as_ref()
            .map_or_else(Vec::new, |m| m.options.clone());
        let parent_block_dev = resolve_parent_block_dev(dev_id);
        let transport = classify_disk_transport(parent_block_dev.as_deref(), fs_type.as_deref());
        let is_ephemeral = path_str == "/mnt" && transport == DiskTransport::Nvme;
        let (rotational, scheduler, block_model, queue_nr_requests) =
            parent_block_dev
                .as_deref()
                .map_or((None, None, None, None), |dev| {
                    let rot = read_trimmed_opt(&format!("/sys/block/{dev}/queue/rotational"))
                        .and_then(|v| match v.as_str() {
                            "0" => Some(false),
                            "1" => Some(true),
                            _ => None,
                        });
                    let sched = read_trimmed_opt(&format!("/sys/block/{dev}/queue/scheduler"))
                        .and_then(|s| parse_block_scheduler(&s));
                    let model = read_trimmed_opt(&format!("/sys/block/{dev}/device/model"));
                    let nr_req = read_trimmed_opt(&format!("/sys/block/{dev}/queue/nr_requests"))
                        .and_then(|v| v.parse::<u32>().ok());
                    (rot, sched, model, nr_req)
                });

        mounts.push(MountInfo {
            path: path_str,
            device,
            parent_block_dev,
            dev_id,
            fs_type,
            transport,
            is_ephemeral,
            total_mib,
            start_avail_mib: avail_mib,
            min_avail_mib: avail_mib,
            end_avail_mib: avail_mib,
            rotational,
            scheduler,
            mount_options,
            block_model,
            queue_nr_requests,
            inodes_total: ms.inodes_total,
            start_avail_inodes: ms.inodes_avail,
            min_avail_inodes: ms.inodes_avail,
            end_avail_inodes: ms.inodes_avail,
        });
    }

    let (workspace_mount_path, workspace_dev_id) = if let Some(ref ws) = ws_path {
        let dev = stat_mount_space(ws).map(|(d, _, _)| d);
        let mp = find_best_mount(&proc_mounts, ws).map(|m| m.mount_point);
        (mp, dev)
    } else {
        (None, None)
    };

    let cross_device_workspace_tmp = match (workspace_dev_id, tmp_dev_id) {
        (Some(w), Some(t)) => w != t,
        _ => false,
    };

    let net_text = read_to_string_opt("/proc/net/dev").unwrap_or_default();
    let mut network_interfaces: Vec<String> = parse_net_dev(&net_text).into_keys().collect();
    network_interfaces.sort();

    StorageTopology {
        mounts,
        workspace_mount_path,
        workspace_dev_id,
        tmp_dev_id,
        shm_dev_id,
        cross_device_workspace_tmp,
        network_interfaces,
    }
}

fn find_best_mount(
    mounts: &[crate::proc_parsers::MountEntry],
    path: &Path,
) -> Option<crate::proc_parsers::MountEntry> {
    let path_str = path.to_string_lossy();
    mounts
        .iter()
        .filter(|m| {
            if m.mount_point == "/" {
                return true;
            }
            path_str.as_ref() == m.mount_point
                || path_str
                    .strip_prefix(m.mount_point.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|m| m.mount_point.len())
        .cloned()
}

/// Resolves a POSIX `st_dev` directly via `/sys/dev/block/<major>:<minor>` to the parent
/// whole block device name (handles `/dev/root`, `/dev/sda1`, `/dev/nvme0n1p1`).
fn resolve_parent_block_dev(dev_id: u64) -> Option<String> {
    let major = libc::major(dev_id as libc::dev_t);
    let minor = libc::minor(dev_id as libc::dev_t);
    let sys_link = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let canonical = fs::canonicalize(sys_link).ok()?;

    // Partition entries contain a `partition` marker file; their parent directory is the whole disk.
    let target = if canonical.join("partition").exists() {
        canonical.parent()?
    } else {
        canonical.as_path()
    };
    let name = target.file_name()?.to_string_lossy().into_owned();
    if name.is_empty() || name.starts_with("loop") || name.starts_with("ram") {
        None
    } else {
        Some(name)
    }
}

fn find_runner_worker_and_exclusions() -> (Option<u32>, Vec<PidIdentity>) {
    let mut current = std::process::id();
    let mut chain = Vec::new();
    let mut worker_pid = None;

    for _ in 0..32 {
        let Some(stat_text) = read_to_string_opt(&format!("/proc/{current}/stat")) else {
            break;
        };
        let Some(st) = parse_proc_pid_stat(&stat_text) else {
            break;
        };
        let comm_low = st.comm.to_ascii_lowercase();
        if comm_low.starts_with("runner.worker") {
            worker_pid = Some(st.pid);
            break;
        }
        chain.push(PidIdentity {
            pid: st.pid,
            start_time_ticks: st.starttime_ticks,
        });
        if st.ppid <= 1 || st.ppid == current {
            break;
        }
        current = st.ppid;
    }

    let excluded_pids = if worker_pid.is_some() {
        chain
    } else {
        // Keep only self PID excluded when running outside GitHub Actions.
        chain.into_iter().take(1).collect()
    };
    (worker_pid, excluded_pids)
}

fn uname_release_and_arch() -> (String, String) {
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: `uts` is writable and sized for `libc::utsname`.
    let rc = unsafe { libc::uname(uts.as_mut_ptr()) };
    if rc != 0 {
        return ("unknown".to_string(), std::env::consts::ARCH.to_string());
    }
    // SAFETY: `libc::uname` returned 0 and populated NUL-terminated fields.
    let uts = unsafe { uts.assume_init() };
    // SAFETY: `uts.release` and `uts.machine` are NUL-terminated C strings from the kernel.
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    // SAFETY: `uts.machine` is a NUL-terminated C string from the kernel.
    let arch = unsafe { CStr::from_ptr(uts.machine.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (release, arch)
}

fn infer_hypervisor(vendor: Option<&str>, product: Option<&str>) -> Option<String> {
    let combined =
        format!("{} {}", vendor.unwrap_or(""), product.unwrap_or("")).to_ascii_lowercase();
    if combined.contains("firecracker") {
        Some("Firecracker".to_string())
    } else if combined.contains("cloud-hypervisor") || combined.contains("ubicloud") {
        Some("Cloud Hypervisor".to_string())
    } else if combined.contains("microsoft") {
        Some("Microsoft Hyper-V".to_string())
    } else if combined.contains("amazon") || combined.contains("ec2") {
        Some("AWS Nitro".to_string())
    } else if combined.contains("google") {
        Some("Google Compute Engine".to_string())
    } else if combined.contains("vmware") {
        Some("VMware".to_string())
    } else if combined.contains("xen") {
        Some("Xen".to_string())
    } else if combined.contains("apple") && combined.contains("virtual") {
        Some("Apple Virtualization".to_string())
    } else if combined.contains("qemu")
        || combined.contains("kvm")
        || combined.contains("openstack")
        || combined.contains("hetzner")
        || combined.contains("digitalocean")
        || combined.contains("vultr")
        || combined.contains("oracle")
    {
        Some("KVM/QEMU".to_string())
    } else if combined.contains("dell")
        || combined.contains("supermicro")
        || combined.contains("asrock")
        || combined.contains("asus")
        || combined.contains("gigabyte")
        || combined.contains("lenovo")
        || combined.contains("hpe")
        || combined.contains("hewlett packard")
    {
        Some("Bare Metal".to_string())
    } else {
        None
    }
}

/// Reads current container cgroup v2 or v1 limits and event counters.
#[must_use]
pub fn read_cgroup_limits(in_container: bool) -> Option<CgroupLimits> {
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        let cpu_quota_cores =
            read_trimmed_opt("/sys/fs/cgroup/cpu.max").and_then(|t| parse_cgroup_v2_cpu_max(&t));
        let (cpu_throttled_periods, cpu_throttled_usec) =
            read_trimmed_opt("/sys/fs/cgroup/cpu.stat")
                .map_or((None, None), |t| parse_cgroup_v2_cpu_stat(&t));
        let mem_limit_mib = read_trimmed_opt("/sys/fs/cgroup/memory.max")
            .and_then(|t| parse_cgroup_mem_limit_mib(&t));
        let mem_peak_mib = read_trimmed_opt("/sys/fs/cgroup/memory.peak")
            .and_then(|t| parse_cgroup_mem_limit_mib(&t));
        let mut lim = read_trimmed_opt("/sys/fs/cgroup/memory.events")
            .map_or_else(CgroupLimits::default, |t| parse_cgroup_v2_mem_events(&t));
        lim.version = 2;
        lim.in_container = in_container;
        lim.cpu_quota_cores = cpu_quota_cores;
        lim.mem_limit_mib = mem_limit_mib;
        lim.cpu_throttled_periods = cpu_throttled_periods;
        lim.cpu_throttled_ms = cpu_throttled_usec.map(|us| us / 1000);
        lim.mem_peak_mib = mem_peak_mib;
        return Some(lim);
    }

    // Fallback: cgroup v1.
    let v1_quota = read_trimmed_opt("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&q| q > 0);
    let v1_period = read_trimmed_opt("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&p| p > 0);
    let cpu_quota_cores = match (v1_quota, v1_period) {
        (Some(q), Some(p)) => Some(round2(q as f64 / p as f64)),
        _ => None,
    };
    let mem_limit_mib = read_trimmed_opt("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        .and_then(|t| parse_cgroup_mem_limit_mib(&t));
    let mem_peak_mib = read_trimmed_opt("/sys/fs/cgroup/memory/memory.max_usage_in_bytes")
        .and_then(|t| parse_cgroup_mem_limit_mib(&t));
    if cpu_quota_cores.is_some() || mem_limit_mib.is_some() || in_container {
        return Some(CgroupLimits {
            version: 1,
            in_container,
            cpu_quota_cores,
            mem_limit_mib,
            mem_peak_mib,
            ..CgroupLimits::default()
        });
    }
    None
}

/// Reads current cgroup cumulative `(throttled_usec, mem_current_mib)` cheaply on 1 Hz ticks.
#[must_use]
pub fn read_cgroup_tick() -> (Option<u64>, Option<u64>) {
    if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
        let throttled_usec = read_trimmed_opt("/sys/fs/cgroup/cpu.stat")
            .and_then(|t| parse_cgroup_v2_cpu_stat(&t).1);
        let mem_cur = read_trimmed_opt("/sys/fs/cgroup/memory.current")
            .and_then(|t| t.parse::<u64>().ok())
            .map(|b| b / (1024 * 1024));
        (throttled_usec, mem_cur)
    } else {
        let mem_cur = read_trimmed_opt("/sys/fs/cgroup/memory/memory.usage_in_bytes")
            .and_then(|t| t.parse::<u64>().ok())
            .map(|b| b / (1024 * 1024));
        (None, mem_cur)
    }
}

fn read_safe_chassis_asset_tag() -> Option<String> {
    const KNOWN_CLOUD_TAGS: &[&str] = &[
        "7783-7084-3265-9085-8269-3286-77",
        "oraclecloud.com",
        "hetzner",
        "digitalocean",
        "amazon ec2",
        "google",
    ];
    let raw = read_trimmed_opt("/sys/class/dmi/id/chassis_asset_tag")?;
    let low = raw.to_ascii_lowercase();
    if KNOWN_CLOUD_TAGS.iter().any(|t| low.contains(t)) {
        return Some(raw);
    }
    None
}

fn read_cpu_cache_sizes() -> (Option<u64>, Option<u64>) {
    let mut l2 = None;
    let mut l3 = None;
    let Ok(entries) = fs::read_dir("/sys/devices/system/cpu/cpu0/cache") else {
        return (None, None);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(level) = read_trimmed_opt(&p.join("level").to_string_lossy()) else {
            continue;
        };
        let Some(size) = read_trimmed_opt(&p.join("size").to_string_lossy())
            .and_then(|s| parse_cache_size_kib(&s))
        else {
            continue;
        };
        match level.as_str() {
            "2" if l2.is_none() => l2 = Some(size),
            "3" if l3.is_none() => l3 = Some(size),
            _ => {}
        }
    }
    (l2, l3)
}

fn detect_in_container() -> bool {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return true;
    }
    if let Some(cg) = read_to_string_opt("/proc/1/cgroup") {
        let low = cg.to_ascii_lowercase();
        if low.contains("docker")
            || low.contains("kubepods")
            || low.contains("containerd")
            || low.contains("libpod")
        {
            return true;
        }
    }
    false
}

fn infer_kernel_cloud_flavor(kernel_release: &str) -> Option<String> {
    let low = kernel_release.to_ascii_lowercase();
    if low.contains("-azure") {
        Some("azure".to_string())
    } else if low.contains("-aws") {
        Some("aws".to_string())
    } else if low.contains("-gcp") || low.contains("-gke") {
        Some("gcp".to_string())
    } else if low.contains("-oracle") {
        Some("oci".to_string())
    } else {
        None
    }
}

fn read_capped_to_string(path: &Path, max_bytes: usize) -> Option<String> {
    use std::io::Read;
    let mut file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(max_bytes.min(32_768));
    let mut take = (&mut file).take(max_bytes as u64);
    take.read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn capture_local_placement(
    hw: &HardwareFingerprint,
    storage: &StorageTopology,
) -> Option<MachinePlacement> {
    // 1. World-readable cloud-init metadata (NEVER read instance-data-sensitive.json).
    let mut placement =
        read_capped_to_string(Path::new("/run/cloud-init/instance-data.json"), 262_144)
            .and_then(|text| parse_cloud_init_instance_data(&text))
            .unwrap_or_default();

    // 2. `/etc/resolv.conf` search domain region/zone (zero GCP project leakage).
    if let Some(resolv) = read_capped_to_string(Path::new("/etc/resolv.conf"), 16_384) {
        if let Some((cloud, region, zone, tag)) = parse_resolv_conf_placement(&resolv) {
            if placement.cloud_provider.is_none() {
                placement.cloud_provider = Some(cloud.to_string());
            }
            if placement.region.is_none() && region.is_some() {
                placement.region = region;
                placement.region_source = Some("dns_search".to_string());
                placement
                    .confidence
                    .get_or_insert_with(|| "high".to_string());
            }
            if placement.availability_zone.is_none() && zone.is_some() {
                placement.availability_zone = zone;
            }
            placement.evidence.push(tag.to_string());
        }
    }

    // 3. DMI chassis asset tag, NVMe model, kernel flavor, and AWS Nitro instance type.
    if let Some(ref tag) = hw.dmi_chassis_asset_tag {
        let low = tag.to_ascii_lowercase();
        if low.contains("7783-7084-3265-9085-8269-3286-77") && placement.cloud_provider.is_none() {
            placement.cloud_provider = Some("azure".to_string());
            placement.evidence.push("dmi:azure-asset-tag".to_string());
        } else if low.contains("oraclecloud") && placement.cloud_provider.is_none() {
            placement.cloud_provider = Some("oci".to_string());
            placement.evidence.push("dmi:oci-asset-tag".to_string());
        }
    }
    for m in &storage.mounts {
        if let Some(ref model) = m.block_model {
            let low = model.to_ascii_lowercase();
            if placement.cloud_provider.is_none() {
                if low.contains("microsoft nvme") {
                    placement.cloud_provider = Some("azure".to_string());
                    placement.evidence.push("block:microsoft-nvme".to_string());
                } else if low.contains("amazon ec2 nvme") {
                    placement.cloud_provider = Some("aws".to_string());
                    placement.evidence.push("block:ec2-nvme".to_string());
                } else if low.contains("google ephemeraldisk")
                    || low.contains("google persistentdisk")
                {
                    placement.cloud_provider = Some("gcp".to_string());
                    placement.evidence.push("block:gcp-disk".to_string());
                }
            }
        }
    }
    if placement.cloud_provider.is_none() {
        if let Some(ref flavor) = hw.kernel_cloud_flavor {
            placement.cloud_provider = Some(flavor.clone());
            placement.evidence.push(format!("kernel:{flavor}"));
        }
    }
    // AWS Nitro exposes exact instance type in `dmi_product_name` (e.g. `c7i.xlarge`).
    if placement.instance_type.is_none() {
        let vendor_low = hw
            .dmi_sys_vendor
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(ref prod) = hw.dmi_product_name {
            if (vendor_low.contains("amazon") || placement.cloud_provider.as_deref() == Some("aws"))
                && prod.contains('.')
                && prod
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                placement.instance_type = Some(prod.clone());
                placement.evidence.push(format!("dmi:instance_type={prod}"));
            }
        }
    }

    if placement.cloud_provider.is_none()
        && placement.region.is_none()
        && placement.availability_zone.is_none()
        && placement.instance_type.is_none()
    {
        None
    } else {
        Some(placement)
    }
}

fn read_to_string_opt(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn read_trimmed_opt(path: &str) -> Option<String> {
    let s = fs::read_to_string(path).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::infer_hypervisor;

    #[test]
    fn infers_extended_hypervisors_and_bare_metal() {
        assert_eq!(
            infer_hypervisor(Some("Amazon EC2"), Some("c7i.xlarge")).as_deref(),
            Some("AWS Nitro")
        );
        assert_eq!(
            infer_hypervisor(Some("AWS"), Some("Firecracker")).as_deref(),
            Some("Firecracker")
        );
        assert_eq!(
            infer_hypervisor(Some("Ubicloud"), Some("cloud-hypervisor")).as_deref(),
            Some("Cloud Hypervisor")
        );
        assert_eq!(
            infer_hypervisor(Some("Hetzner"), Some("vServer")).as_deref(),
            Some("KVM/QEMU")
        );
        assert_eq!(
            infer_hypervisor(Some("Supermicro"), Some("AS-1115CS-TNR")).as_deref(),
            Some("Bare Metal")
        );
        assert_eq!(
            infer_hypervisor(Some("VMware, Inc."), Some("VMware20,1")).as_deref(),
            Some("VMware")
        );
        assert_eq!(infer_hypervisor(None, None), None);
    }
}

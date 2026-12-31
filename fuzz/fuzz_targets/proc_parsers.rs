#![no_main]

use libfuzzer_sys::fuzz_target;
use xray_sampler::proc_parsers::{
    parse_block_scheduler, parse_cache_size_kib, parse_cgroup_mem_limit_mib,
    parse_cgroup_v2_cpu_max, parse_cgroup_v2_cpu_stat, parse_cgroup_v2_mem_events,
    parse_cloud_init_instance_data, parse_cpuinfo, parse_net_dev, parse_node_online_count,
    parse_proc_file_nr, parse_proc_filesystems, parse_proc_meminfo, parse_proc_mounts,
    parse_proc_net_snmp, parse_proc_net_sockstat, parse_proc_pid_io, parse_proc_pid_stat,
    parse_proc_pid_threads, parse_proc_stat, parse_proc_vmstat, parse_psi,
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let _ = parse_proc_stat(text);
    let _ = parse_proc_meminfo(text);
    let _ = parse_psi(text);
    let _ = parse_net_dev(text);
    let _ = parse_block_scheduler(text);
    let _ = parse_proc_pid_stat(text);
    let _ = parse_proc_pid_io(text);
    let _ = parse_cpuinfo(text);
    let _ = parse_proc_filesystems(text);
    let _ = parse_proc_mounts(text);
    let _ = parse_proc_vmstat(text);
    let _ = parse_proc_file_nr(text);
    let _ = parse_proc_net_snmp(text);
    let _ = parse_proc_net_sockstat(text);
    let _ = parse_proc_pid_threads(text);
    let _ = parse_cloud_init_instance_data(text);
    let _ = parse_cgroup_v2_cpu_max(text);
    let _ = parse_cgroup_v2_cpu_stat(text);
    let _ = parse_cgroup_mem_limit_mib(text);
    let _ = parse_cgroup_v2_mem_events(text);
    let _ = parse_node_online_count(text);
    let _ = parse_cache_size_kib(text);
});

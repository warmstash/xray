//! Deterministic per-step bottleneck badge classifier (`docs/specs/xray-v1.md` section 5.2).

use xray_protocol::{BottleneckBadge, PhaseBucket, StepSummary};

/// Display label for a `BottleneckBadge`.
#[must_use]
pub const fn badge_display_label(badge: BottleneckBadge) -> &'static str {
    match badge {
        BottleneckBadge::MemoryPsiPressure => "Memory/PSI Pressure",
        BottleneckBadge::DiskIoBound => "Disk I/O Bound",
        BottleneckBadge::CpuSaturatedMulti => "CPU-Saturated (Multi-Core)",
        BottleneckBadge::SingleCoreBound => "Single-Core Bound",
        BottleneckBadge::NetworkMirrorBound => "Network/Mirror Bound",
        BottleneckBadge::IdleExternalWait => "Idle/External Wait",
        BottleneckBadge::BalancedLight => "Balanced/Light",
        BottleneckBadge::None => "—",
    }
}

/// Classifies the primary bottleneck badge for a rolled-up step (first match wins).
///
/// Steps shorter than `3000 ms` or with `0` samples always return `BottleneckBadge::None`.
#[must_use]
pub fn classify_bottleneck_badge(step: &StepSummary, logical_cpus: u32) -> BottleneckBadge {
    if step.duration_ms < 3_000 || step.sample_count == 0 {
        return BottleneckBadge::None;
    }

    let cpus = f64::from(logical_cpus.max(1));
    let dur_s = (step.duration_ms as f64 / 1000.0).max(0.001);
    let total_net_mib = step.net_rx_mib + step.net_tx_mib;
    let net_rate_mib_s = total_net_mib / dur_s;

    // 1. Memory/PSI Pressure
    if step.psi_mem_full_max_pct.unwrap_or(0.0) >= 2.0
        || step.psi_mem_some_avg_pct.unwrap_or(0.0) >= 5.0
        || step.peak_swap_used_mib >= 256
        || step.min_mem_avail_mib <= 1024
    {
        return BottleneckBadge::MemoryPsiPressure;
    }

    // 2. Disk I/O Bound
    if step.psi_io_some_avg_pct.unwrap_or(0.0) >= 10.0
        || step.cpu_iowait_pct >= 15.0
        || (step.disk_io_util_avg_pct >= 65.0 && step.avg_active_cores < cpus * 0.6)
    {
        return BottleneckBadge::DiskIoBound;
    }

    // 3. CPU-Saturated (Multi-Core)
    if logical_cpus >= 2 && step.avg_active_cores >= cpus * 0.75 {
        return BottleneckBadge::CpuSaturatedMulti;
    }

    // 4. Single-Core Bound
    if logical_cpus >= 2
        && step.max_single_core_pct >= 80.0
        && step.avg_active_cores <= 1.35
        && (step.avg_active_cores / cpus) <= 0.45
    {
        return BottleneckBadge::SingleCoreBound;
    }

    // 5. Network/Mirror Bound
    if (total_net_mib >= 50.0 && net_rate_mib_s >= 5.0)
        || (matches!(
            step.bucket,
            PhaseBucket::OsToolchain
                | PhaseBucket::Dependencies
                | PhaseBucket::Checkout
                | PhaseBucket::CacheLifecycle
                | PhaseBucket::CacheRestore
                | PhaseBucket::CacheSave
        ) && step.avg_active_cores < 0.75
            && step.net_rx_mib >= 20.0)
    {
        return BottleneckBadge::NetworkMirrorBound;
    }

    // 6. Idle/External Wait
    if step.avg_active_cores < 0.35
        && step.cpu_iowait_pct < 5.0
        && step.disk_io_util_avg_pct < 20.0
        && net_rate_mib_s < 2.0
    {
        return BottleneckBadge::IdleExternalWait;
    }

    // 7. Default fallback
    BottleneckBadge::BalancedLight
}

## warmstash/xray · Job Flight Recorder

| Wall-Clock | Active Cores (Avg / p95) | Peak RAM / Min Avail | Disk R / W | Net RX / TX | Min `/` Free | Findings |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1m 40s** (`100.0s`) | **1.01 / 1.10** of `4` | **3.1 GiB** / `12.5 GiB` | `100 MiB` / `200 MiB` | `0 MiB` / `0 MiB` | `48.6 GiB` | `1 warn · 1 tip · 1 info` |

### Runner Hardware & Storage Identity
- **CPU:** `Intel(R) Xeon(R) Platinum 8573C` (`xeon-8573c`, **fast (Emerald Rapids)**) · `4` vCPU (`2` cores) · Microsoft Hyper-V
- **Kernel & Image:** `6.11.0-1018-azure` (`ubuntu24` / `20261215.1.0`) · PSI: `on` · `overlay`: `yes` · `erofs`: `no`
- **Storage:** Workspace `/` on `sda` (`scsi_or_virtual`, `72.0 GiB` total, `48.6 GiB` min free)
- **Step Timing Source:** `github_api` · **Telemetry:** `standard`

### Top Actionable Findings

> [!WARNING]
> **XRAY-001 · Single-core bound job leaves CPU capacity idle** — This 4-core runner averaged 1.01 active cores (p95: 1.10) with 3200 MiB peak RAM. Avoid scaling up runner core count; downsize to a smaller runner tier or split independent single-core steps into parallel jobs.

> [!TIP]
> **XRAY-002 · Amdahl fixed-setup ceiling from OS/toolchain install** — OS/Toolchain Install consumed 30.0s (30.0% of total job wall-clock). Pre-bake OS packages and toolchains into a custom container image (`container:` job option) to eliminate repeated per-run installs.

> [!NOTE]
> **XRAY-003 · Cache lifecycle is no longer the job bottleneck** — Cache Lifecycle is only 5.0s (5.0% of wall time; 0.0s ceiling is 1.05x). Further cache tuning yields minimal return — focus on Lint/Typecheck (65.0s, 65.0%).

### Amdahl Phase Breakdown ("0.0s Ceiling")

| Phase Bucket | Duration | Share | Bar | 0.0s Ceiling |
| :--- | ---: | ---: | :--- | ---: |
| Lint/Typecheck | `65.0s` | `65.0%` | `██████████░░░░░░` | `2.86x` |
| OS/Toolchain Install | `30.0s` | `30.0%` | `█████░░░░░░░░░░░` | `1.43x` |
| Cache Lifecycle | `5.0s` | `5.0%` | `█░░░░░░░░░░░░░░░` | **`1.05x`** |

### Job-Wide Vital Sign Timeline (`1s` buckets downsampled to `48` bins)

```text
CPU   ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃   (max 1.10 / 4.0 cores)
RAM   ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂   (peak 3.1 GiB / 15.6 GiB)
PSI   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (mem full max 0.0%)
DISK  ████████████████████████████████████████████████   (peak 3.0 MiB/s)
NET   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (peak 0.0 MiB/s)
```

### Per-Step Resource X-Ray

| # | Step | Bucket | Duration | Core Utilization | Peak RAM | PSI (mem/io) | Disk R/W | Net RX/TX | Bottleneck |
| ---: | :--- | :--- | ---: | :--- | ---: | ---: | ---: | ---: | :--- |
| 1 | Install Linux dependencies | OS/Toolchain | `30.0s` | `0.80` `██░░░░░░` | `3.1 GiB` | `0.0% / 0.3%` | `30 MiB` / `60 MiB` | `0 MiB` / `0 MiB` | `Single-Core Bound` |
| 2 | Restore cache | Cache | `5.0s` | `1.05` `██░░░░░░` | `3.1 GiB` | `0.0% / 0.3%` | `6 MiB` / `12 MiB` | `0 MiB` / `0 MiB` | `Single-Core Bound` |
| 3 | Typecheck | Lint/Typecheck | `65.0s` | `1.10` `██░░░░░░` | `3.1 GiB` | `0.0% / 0.3%` | `66 MiB` / `132 MiB` | `0 MiB` / `0 MiB` | `Single-Core Bound` |

<details>
<summary>Top Child Process Spans (allowlist-redacted, 1 total)</summary>

| Step | Command (Redacted) | Duration | CPU Time | Peak RSS |
| :--- | :--- | ---: | ---: | ---: |
| Typecheck | `tsc --noEmit` | `55.0s` | `53.0s` | `2.0 GiB` |

</details>

<details>
<summary>Storage Mounts & Network Interfaces</summary>

- `/` → `sda` (`ext4`, `scsi_or_virtual`), `72.0 GiB` total, `56.6 GiB` start / `48.6 GiB` min / `48.8 GiB` end free
- Network interfaces counted: `eth0` (excluded: `lo`, `docker*`, `br-*`, `veth*`)

</details>

<details>
<summary>Collector Self-Overhead & Scope Note</summary>

- `xray v0.1.0` · `100` samples collected (`0` dropped) · Sampler CPU: `85 ms` (`0.09%` of 1 core) · Peak RSS: `2.1 MiB` · Forensics: `12 ms`
- Single-job local report only; live cross-org fleet landing shares and SKU-normalized trends require the deferred cloud tier.

</details>

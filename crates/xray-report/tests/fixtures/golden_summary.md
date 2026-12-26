## warmstash/xray · Job Flight Recorder

| Wall-Clock | Compute | Active Cores (Avg / p95) | Peak RAM / Min Avail | Disk R / W | Net RX / TX | Min `/` Free | Findings |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **1m 40s** (`100.0s`) | **101.0** core-s | **1.01 / 1.10** of `4` | **3.1 GiB** / `12.5 GiB` | `100 MiB` / `200 MiB` | `0 MiB` / `0 MiB` | `48.6 GiB` | `1 warn · 1 tip · 1 info` |

### Runner Identity & Capacity Gauges
- **CPU:** `Intel(R) Xeon(R) Platinum 8573C` (`xeon-8573c`, **fast (Emerald Rapids)**) · `4` vCPU (`2` cores) · Microsoft Hyper-V
- **Kernel & Image:** `6.11.0-1018-azure` (`ubuntu24` / `20261215.1.0`) · PSI: `on` · `overlay`: `yes` · `erofs`: `no`
- **Storage:** Workspace `/` on `sda` (`scsi_or_virtual`, `72.0 GiB` total, `48.6 GiB` min free)
- **Step Source:** `github_api` · **Telemetry:** `standard`

| Resource | Peak Utilization | Headroom |
| :--- | :--- | :--- |
| **CPU** | 🟡 `███░░░░░░░` **28%** | p95 `1.10` / `4` vCPU |
| **RAM** | 🟢 `██░░░░░░░░` **20%** | `3.1 GiB` / `15.6 GiB` (`12.5 GiB` min free) |
| **Disk `/`** | 🟢 `███░░░░░░░` **32%** | `23.4 GiB` / `72.0 GiB` (`48.6 GiB` min free) |

### Top Actionable Findings

> [!WARNING]
> **XRAY-001 · Single-core bound job leaves CPU capacity idle** — This 4-core runner averaged 1.01 active cores (p95: 1.10) with 3200 MiB peak RAM. Avoid scaling up runner core count; downsize to a smaller runner tier or split independent single-core steps into parallel jobs.

> [!TIP]
> **XRAY-002 · Amdahl fixed-setup ceiling from OS/toolchain install** — OS/Toolchain Install consumed 30.0s (30.0% of total job wall-clock). Pre-bake OS packages and toolchains into a custom container image (`container:` job option) to eliminate repeated per-run installs.

> [!NOTE]
> **XRAY-003 · Cache lifecycle is no longer the job bottleneck** — Cache Lifecycle is only 5.0s (5.0% of wall time; 0.0s ceiling is 1.05x). Further cache tuning yields minimal return — focus on Lint/Typecheck (65.0s, 65.0%).


### Visual Stage & Execution Timeline

```mermaid
pie showData
    title Stage Wall-Clock Share (seconds)
    "Lint/Typecheck" : 65.0
    "OS/Toolchain" : 30.0
    "Cache Restore" : 5.0
```

```mermaid
gantt
    title Step Execution Waterfall
    dateFormat x
    axisFormat %M:%S
    section OS/Toolchain
    Install Linux dependencies :s0, 0, 30000
    section Cache Restore
    Restore cache :s1, 30000, 35000
    section Lint/Typecheck
    Typecheck :s2, 35000, 100000
```
_Waterfall key: `crit` (red) = Memory/PSI, Disk I/O, or failed · `active` (blue) = CPU-saturated · default = Single-core/Net/Wait · `done` (muted) = Light/Cache/Setup._

### Stage Footprint Charts

```mermaid
xychart-beta
    title "Compute Cost by Stage (Core-Seconds)"
    x-axis ["Lint", "OS/Tools", "Cache R"]
    y-axis "Core-s" 0 --> 75
    bar [71.50, 24.00, 5.25]
```

```mermaid
xychart-beta
    title "Peak Memory Footprint by Stage (GiB)"
    x-axis ["Lint", "OS/Tools", "Cache R"]
    y-axis "RAM (GiB)" 0 --> 16
    bar [3.12, 3.12, 3.12]
```

### Resource Curves Over Time

```mermaid
xychart-beta
    title "CPU Active Cores Over Time"
    x-axis ["5s", "10s", "15s", "20s", "25s", "30s", "35s", "40s", "45s", "50s", "55s", "60s", "65s", "70s", "75s", "80s", "85s", "90s", "95s", "100s"]
    y-axis "Cores" 0 --> 4
    bar [0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10]
    line [0.80, 0.80, 0.80, 0.80, 0.80, 0.80, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10, 1.10]
```

```mermaid
xychart-beta
    title "Memory Used Over Time (GiB)"
    x-axis ["5s", "10s", "15s", "20s", "25s", "30s", "35s", "40s", "45s", "50s", "55s", "60s", "65s", "70s", "75s", "80s", "85s", "90s", "95s", "100s"]
    y-axis "GiB" 0 --> 16
    bar [3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12]
    line [3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12, 3.12]
```

```mermaid
xychart-beta
    title "Disk I/O & Net Throughput (MiB/s)"
    x-axis ["5s", "10s", "15s", "20s", "25s", "30s", "35s", "40s", "45s", "50s", "55s", "60s", "65s", "70s", "75s", "80s", "85s", "90s", "95s", "100s"]
    y-axis "MiB/s" 0 --> 3
    bar [3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00, 3.00]
    line [0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00, 0.00]
```

_Bars = Disk R+W · Line = Net RX+TX._

### Stage Footprint & Amdahl Breakdown

| Stage | Time & Share | 0.0s Ceiling | CPU (Avg · Core-s) | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| Lint/Typecheck | `█████░░░` `65.0s` (`65%`) | `2.86x` | `1.10` · `71.5s` | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`66 MiB` / `132 MiB`) | `0 MiB` / `0 MiB` |
| OS/Toolchain Install | `██░░░░░░` `30.0s` (`30%`) | `1.43x` | `0.80` · `24.0s` | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`30 MiB` / `60 MiB`) | `0 MiB` / `0 MiB` |
| Cache Restore | `░░░░░░░░` `5.0s` (`5%`) | **`1.05x`** | `1.05` · `5.2s` | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`6 MiB` / `12 MiB`) | `0 MiB` / `0 MiB` |

### Per-Step Resource X-Ray

| # | Step | Stage | Duration | CPU Utilization | Peak RAM (+Δ) | Storage Δ (R / W) | Net (RX / TX) | Bottleneck |
| ---: | :--- | :--- | ---: | :--- | ---: | ---: | ---: | :--- |
| 1 | Install Linux dependencies | OS/Toolchain | `30.0s` | `█░░░░░` `0.80` (`24.0s`) | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`30 MiB` / `60 MiB`) | `0 MiB` / `0 MiB` | 🐌 Single-Core |
| 2 | Restore cache | Cache Restore | `5.0s` | `██░░░░` `1.05` (`5.2s`) | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`6 MiB` / `12 MiB`) | `0 MiB` / `0 MiB` | 🐌 Single-Core |
| 3 | Typecheck | Lint/Typecheck | `65.0s` | `██░░░░` `1.10` (`71.5s`) | `3.1 GiB` (`+0 MiB`) | `+0 MiB` (`66 MiB` / `132 MiB`) | `0 MiB` / `0 MiB` | 🐌 Single-Core |

<details>
<summary>Compact ASCII Vital Sign Sparklines (100 × 1s)</summary>

```text
STAGE OOOOOOOOOOOOOORRLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL   (O=OS/Toolchain R=Cache Restore L=Lint/Typecheck)
      0s                    50s                 1m 40s
CPU   ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃▃   (max 1.10 / 4.0 cores)
RAM   ▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂▂   (peak 3.1 GiB / 15.6 GiB)
SPACE ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (peak +0 MiB / min 48.8 GiB free)
PSI   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (mem full max 0.0%)
DISK  ████████████████████████████████████████████████   (peak 3.0 MiB/s)
NET   ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁   (peak 0.0 MiB/s)
```

</details>

<details>
<summary>Top Tools by Step (1 grouped tool entries)</summary>

| Step | Tool | CPU Share | Peak RSS | Disk R / W |
| :--- | :--- | :--- | ---: | ---: |
| Typecheck | `node` (×1) | `██████` `53.0s` | `2.0 GiB` | `10 MiB` / `2 MiB` |

</details>

<details>
<summary>Top Child Process Spans (allowlist-redacted, 1 total)</summary>

| Step | Command (Redacted) | Duration | CPU Time | Peak RSS | Disk R / W |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Typecheck | `tsc --noEmit` | `55.0s` | `53.0s` | `2.0 GiB` | `10 MiB` / `2 MiB` |

</details>

<details>
<summary>Storage Mounts & Network Interfaces</summary>

- `/` → `sda` (`ext4`, `scsi_or_virtual`), `72.0 GiB` total, `56.6 GiB` start / `48.6 GiB` min / `48.8 GiB` end free
- Network interfaces counted: `eth0` (excluded: `lo`, `docker*`, `br-*`, `veth*`)

</details>

<details>
<summary>Collector Self-Overhead & Scope Note</summary>

- `xray v0.1.0` · `100` samples collected (`0` dropped) · Sampler CPU: `85 ms` (`0.09%` of 1 core) · Peak RSS: `2.1 MiB` · Forensics: `12 ms`
- Single-job summary; view 30-day aggregated trends, runner lottery, and 1 Hz timelines at [app.warmstash.com/xray](https://app.warmstash.com/xray).

</details>

<details>
<summary>Analyze this run with an AI agent (Claude Code, Codex, Antigravity, Cursor)</summary>

- Install the local MCP server: `npx -y @warmstash/mcp install` ([setup guide](https://warmstash.com/mcp/))
- Prompt hint: _"Call `load_xray_reports` on `xray-report.json`, then run `generate_optimization_playbook`."_

</details>

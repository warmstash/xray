//! Process-tree span tracking and `Runner.Worker` direct-child step boundary detection.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;

use xray_protocol::{PidIdentity, ProcessSpan, StepWindow, StepWindowKind, TelemetryLevel};

use crate::hardware::{sys_clk_tck, sys_page_size};
use crate::proc_parsers::{
    parse_proc_pid_io, parse_proc_pid_stat, parse_proc_pid_threads, round2, PidStat,
};
use crate::redactor::{
    extract_action_slug_and_ref, is_shell_run_wrapper, is_xray_action_cmdline, redact_cmdline_bytes,
};

/// Maximum number of spans retained in `SamplerRunOutput`.
const MAX_RETAINED_SPANS: usize = 200;
/// Maximum unique redacted commands stored per `StepWindow`.
const MAX_WINDOW_COMMANDS: usize = 24;
/// Poll `/proc/<pid>/io` on already-active spans every N polls (~1 Hz at 250 ms polling).
const IO_POLL_STRIDE: u64 = 4;

#[derive(Debug, Clone, Copy)]
struct PollCtx {
    step_index: Option<usize>,
    window_id: Option<PidIdentity>,
    now_ms: u64,
    sample_active_io: bool,
}

#[derive(Debug)]
struct ActiveSpan {
    step_index: Option<usize>,
    pid: u32,
    ppid: u32,
    start_ms: u64,
    last_seen_ms: u64,
    comm: String,
    argv_redacted: String,
    cpu_ms: u64,
    peak_rss_mib: u64,
    read_mib: f64,
    write_mib: f64,
    peak_threads: Option<u32>,
}

#[derive(Debug)]
struct ActiveWindow {
    index: usize,
    identity: PidIdentity,
    label: String,
    action_slug: Option<String>,
    action_ref: Option<String>,
    kind: StepWindowKind,
    start_ms: u64,
    end_ms: Option<u64>,
    observed_commands: Vec<String>,
    seen_commands: HashSet<String>,
}

/// Tracks `Runner.Worker` direct children as step windows and descendants as redacted spans.
#[derive(Debug)]
pub struct ProcessTreeTracker {
    telemetry_level: TelemetryLevel,
    runner_worker_pid: Option<u32>,
    watch_pid: Option<u32>,
    self_pid: u32,
    use_proc_children: bool,
    poll_count: u64,
    excluded_pids: HashSet<PidIdentity>,
    ignored_subtrees: HashSet<PidIdentity>,
    clk_tck: u64,
    page_size: u64,
    next_window_index: usize,
    windows: HashMap<PidIdentity, ActiveWindow>,
    active_spans: HashMap<PidIdentity, ActiveSpan>,
    finished_spans: Vec<ProcessSpan>,
    total_spans_seen: u64,
    stat_buf: [u8; 1024],
    children_buf: Vec<u8>,
}

impl ProcessTreeTracker {
    /// Creates a new tracker. In `Minimal` mode all `poll()` calls are strict no-ops.
    #[must_use]
    pub fn new(
        telemetry_level: TelemetryLevel,
        runner_worker_pid: Option<u32>,
        watch_pid: Option<u32>,
        excluded_pids: &[PidIdentity],
    ) -> Self {
        let self_pid = std::process::id();
        let use_proc_children = telemetry_level == TelemetryLevel::Standard
            && Path::new(&format!("/proc/self/task/{self_pid}/children")).exists();

        Self {
            telemetry_level,
            runner_worker_pid,
            watch_pid,
            self_pid,
            use_proc_children,
            poll_count: 0,
            excluded_pids: excluded_pids.iter().copied().collect(),
            ignored_subtrees: HashSet::new(),
            clk_tck: sys_clk_tck(),
            page_size: sys_page_size(),
            next_window_index: 0,
            windows: HashMap::new(),
            active_spans: HashMap::new(),
            finished_spans: Vec::new(),
            total_spans_seen: 0,
            stat_buf: [0u8; 1024],
            children_buf: Vec::with_capacity(256),
        }
    }

    /// Performs one `/proc` poll snapshot. Strictly zero `/proc/<pid>` reads in `Minimal` mode.
    pub fn poll(&mut self, now_ms: u64) {
        if self.telemetry_level == TelemetryLevel::Minimal {
            return;
        }
        let Some(root_pid) = self.runner_worker_pid.or(self.watch_pid) else {
            return;
        };

        let sample_active_io = self.poll_count.is_multiple_of(IO_POLL_STRIDE);
        self.poll_count = self.poll_count.saturating_add(1);

        let mut live_ids = HashSet::new();

        if self.use_proc_children {
            if !self.poll_via_proc_children(root_pid, now_ms, sample_active_io, &mut live_ids) {
                self.use_proc_children = false;
                live_ids.clear();
                self.poll_via_full_scan(root_pid, now_ms, sample_active_io, &mut live_ids);
            }
        } else {
            self.poll_via_full_scan(root_pid, now_ms, sample_active_io, &mut live_ids);
        }

        // Close any step windows whose direct child exited.
        for (id, win) in &mut self.windows {
            if win.end_ms.is_none() && !live_ids.contains(id) {
                win.end_ms = Some(now_ms);
            }
        }

        // Move exited spans into finished_spans.
        let exited: Vec<PidIdentity> = self
            .active_spans
            .keys()
            .filter(|id| !live_ids.contains(id))
            .copied()
            .collect();
        for id in exited {
            if let Some(span) = self.active_spans.remove(&id) {
                self.finished_spans.push(finalize_span(span, now_ms));
            }
        }
    }

    fn poll_via_proc_children(
        &mut self,
        root_pid: u32,
        now_ms: u64,
        sample_active_io: bool,
        live_ids: &mut HashSet<PidIdentity>,
    ) -> bool {
        let mut visited = HashSet::new();
        visited.insert(root_pid);

        let Some(direct_pids) = collect_direct_children(root_pid, &mut self.children_buf) else {
            return false;
        };

        let mut direct_stats = Vec::with_capacity(direct_pids.len());
        for pid in direct_pids {
            if pid == self.self_pid || !visited.insert(pid) {
                continue;
            }
            if let Some(st) = read_pid_stat_buffered(pid, &mut self.stat_buf) {
                direct_stats.push(st);
            }
        }

        if self.runner_worker_pid.is_some() {
            direct_stats.sort_by_key(|s| (s.starttime_ticks, s.pid));
            for child in direct_stats {
                let Some((win_index, win_id)) = self.ensure_window(&child, now_ms) else {
                    continue;
                };
                live_ids.insert(win_id);
                if !self.walk_descendants_via_children(
                    child.pid,
                    PollCtx {
                        step_index: Some(win_index),
                        window_id: Some(win_id),
                        now_ms,
                        sample_active_io,
                    },
                    &mut visited,
                    live_ids,
                ) {
                    return false;
                }
            }
        } else {
            let ctx = PollCtx {
                step_index: None,
                window_id: None,
                now_ms,
                sample_active_io,
            };
            for child in direct_stats {
                let Some(id) = self.record_span(&child, ctx) else {
                    continue;
                };
                live_ids.insert(id);
                if !self.walk_descendants_via_children(child.pid, ctx, &mut visited, live_ids) {
                    return false;
                }
            }
        }

        true
    }

    fn walk_descendants_via_children(
        &mut self,
        start_pid: u32,
        ctx: PollCtx,
        visited: &mut HashSet<u32>,
        live_ids: &mut HashSet<PidIdentity>,
    ) -> bool {
        let mut stack = vec![start_pid];
        while let Some(parent_pid) = stack.pop() {
            let Some(child_pids) = collect_direct_children(parent_pid, &mut self.children_buf)
            else {
                return false;
            };
            for pid in child_pids {
                if pid == self.self_pid || !visited.insert(pid) {
                    continue;
                }
                let Some(st) = read_pid_stat_buffered(pid, &mut self.stat_buf) else {
                    continue;
                };
                let Some(id) = self.record_span(&st, ctx) else {
                    continue;
                };
                live_ids.insert(id);
                stack.push(st.pid);
            }
        }
        true
    }

    fn poll_via_full_scan(
        &mut self,
        root_pid: u32,
        now_ms: u64,
        sample_active_io: bool,
        live_ids: &mut HashSet<PidIdentity>,
    ) {
        let proc_stats = scan_proc_stats(&mut self.stat_buf);
        let mut children_by_ppid: HashMap<u32, Vec<&PidStat>> = HashMap::new();
        for st in &proc_stats {
            children_by_ppid.entry(st.ppid).or_default().push(st);
        }

        let mut visited = HashSet::new();
        visited.insert(root_pid);

        if self.runner_worker_pid.is_some() {
            if let Some(direct_children) = children_by_ppid.get(&root_pid) {
                let mut sorted_children = direct_children.clone();
                sorted_children.sort_by_key(|s| (s.starttime_ticks, s.pid));

                for child in sorted_children {
                    if child.pid == self.self_pid || !visited.insert(child.pid) {
                        continue;
                    }
                    let Some((win_index, win_id)) = self.ensure_window(child, now_ms) else {
                        continue;
                    };
                    live_ids.insert(win_id);
                    self.record_descendants_from_map(
                        child.pid,
                        PollCtx {
                            step_index: Some(win_index),
                            window_id: Some(win_id),
                            now_ms,
                            sample_active_io,
                        },
                        &children_by_ppid,
                        &mut visited,
                        live_ids,
                    );
                }
            }
        } else {
            self.record_descendants_from_map(
                root_pid,
                PollCtx {
                    step_index: None,
                    window_id: None,
                    now_ms,
                    sample_active_io,
                },
                &children_by_ppid,
                &mut visited,
                live_ids,
            );
        }
    }

    fn ensure_window(&mut self, child: &PidStat, now_ms: u64) -> Option<(usize, PidIdentity)> {
        let id = PidIdentity {
            pid: child.pid,
            start_time_ticks: child.starttime_ticks,
        };
        if self.excluded_pids.contains(&id) || self.ignored_subtrees.contains(&id) {
            return None;
        }
        if !self.windows.contains_key(&id) {
            let cmdline = read_proc_cmdline(child.pid).unwrap_or_default();
            if is_xray_action_cmdline(&cmdline) {
                self.ignored_subtrees.insert(id);
                return None;
            }
            let (label, action_slug, action_ref, kind) =
                classify_step_window(&child.comm, &cmdline);
            let index = self.next_window_index;
            self.next_window_index += 1;
            self.windows.insert(
                id,
                ActiveWindow {
                    index,
                    identity: id,
                    label,
                    action_slug,
                    action_ref,
                    kind,
                    start_ms: now_ms,
                    end_ms: None,
                    observed_commands: Vec::new(),
                    seen_commands: HashSet::new(),
                },
            );
        }
        self.windows.get(&id).map(|w| (w.index, id))
    }

    fn record_descendants_from_map(
        &mut self,
        parent_pid: u32,
        ctx: PollCtx,
        children_by_ppid: &HashMap<u32, Vec<&PidStat>>,
        visited: &mut HashSet<u32>,
        live_ids: &mut HashSet<PidIdentity>,
    ) {
        let mut stack = Vec::new();
        if let Some(kids) = children_by_ppid.get(&parent_pid) {
            stack.extend(kids.iter().copied());
        }

        while let Some(st) = stack.pop() {
            if st.pid == self.self_pid || !visited.insert(st.pid) {
                continue;
            }
            let Some(id) = self.record_span(st, ctx) else {
                continue;
            };
            live_ids.insert(id);

            if let Some(next_kids) = children_by_ppid.get(&st.pid) {
                stack.extend(next_kids.iter().copied());
            }
        }
    }

    fn record_span(&mut self, st: &PidStat, ctx: PollCtx) -> Option<PidIdentity> {
        let id = PidIdentity {
            pid: st.pid,
            start_time_ticks: st.starttime_ticks,
        };
        if self.excluded_pids.contains(&id) || self.ignored_subtrees.contains(&id) {
            return None;
        }

        let cpu_ms = st
            .utime_ticks
            .saturating_add(st.stime_ticks)
            .saturating_mul(1000)
            / self.clk_tck.max(1);
        let rss_mib = st.rss_pages.saturating_mul(self.page_size) / (1024 * 1024);

        if let Some(existing) = self.active_spans.get_mut(&id) {
            existing.last_seen_ms = ctx.now_ms;
            existing.cpu_ms = existing.cpu_ms.max(cpu_ms);
            existing.peak_rss_mib = existing.peak_rss_mib.max(rss_mib);
            if ctx.sample_active_io {
                let (read_mib, write_mib) = read_proc_io_mib(st.pid);
                existing.read_mib = existing.read_mib.max(read_mib);
                existing.write_mib = existing.write_mib.max(write_mib);
                if let Some(t) = read_proc_threads(st.pid) {
                    existing.peak_threads = Some(existing.peak_threads.map_or(t, |cur| cur.max(t)));
                }
            }
        } else {
            let cmdline = read_proc_cmdline(st.pid).unwrap_or_default();
            let argv_redacted =
                redact_cmdline_bytes(&cmdline).unwrap_or_else(|| sanitize_comm(&st.comm));
            let (read_mib, write_mib) = read_proc_io_mib(st.pid);
            let peak_threads = read_proc_threads(st.pid);
            self.total_spans_seen = self.total_spans_seen.saturating_add(1);

            if let Some(win_key) = ctx.window_id {
                if let Some(win) = self.windows.get_mut(&win_key) {
                    if win.observed_commands.len() < MAX_WINDOW_COMMANDS
                        && win.seen_commands.insert(argv_redacted.clone())
                    {
                        win.observed_commands.push(argv_redacted.clone());
                    }
                }
            }

            self.active_spans.insert(
                id,
                ActiveSpan {
                    step_index: ctx.step_index,
                    pid: st.pid,
                    ppid: st.ppid,
                    start_ms: ctx.now_ms,
                    last_seen_ms: ctx.now_ms,
                    comm: sanitize_comm(&st.comm),
                    argv_redacted,
                    cpu_ms,
                    peak_rss_mib: rss_mib,
                    read_mib,
                    write_mib,
                    peak_threads,
                },
            );
        }

        Some(id)
    }

    /// Closes open windows/spans and returns capped top spans (`<= 200`).
    #[must_use]
    pub fn finish(mut self, now_ms: u64) -> (Vec<StepWindow>, Vec<ProcessSpan>, u64, bool) {
        let mut windows: Vec<StepWindow> = self
            .windows
            .into_values()
            .map(|w| StepWindow {
                index: w.index,
                pid: w.identity.pid,
                start_time_ticks: w.identity.start_time_ticks,
                label: w.label,
                action_slug: w.action_slug,
                action_ref: w.action_ref,
                kind: w.kind,
                start_ms: w.start_ms,
                end_ms: Some(w.end_ms.unwrap_or(now_ms)),
                observed_commands: w.observed_commands,
            })
            .collect();
        windows.sort_by_key(|w| w.index);

        for (_, span) in self.active_spans.drain() {
            self.finished_spans.push(finalize_span(span, now_ms));
        }

        let (spans, capped) = cap_spans(self.finished_spans, MAX_RETAINED_SPANS);
        (windows, spans, self.total_spans_seen, capped)
    }
}

/// Lists direct child PIDs of `pid` across ALL threads in `/proc/<pid>/task/*/children`.
///
/// Returns `None` only when `children` is unsupported/denied on a live thread, signaling the
/// caller to fall back to a full `/proc` scan.
fn collect_direct_children(pid: u32, buf: &mut Vec<u8>) -> Option<Vec<u32>> {
    let task_dir = format!("/proc/{pid}/task");
    let entries = match fs::read_dir(&task_dir) {
        Ok(e) => e,
        Err(err) if err.kind() == ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };

    let mut children = Vec::new();
    let mut seen = HashSet::new();

    for entry in entries.flatten() {
        let tid_name = entry.file_name();
        let Some(tid_str) = tid_name.to_str() else {
            continue;
        };
        if !tid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let children_path = format!("{task_dir}/{tid_str}/children");
        let mut file = match File::open(&children_path) {
            Ok(f) => f,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::NotFound | ErrorKind::PermissionDenied
                ) =>
            {
                // Distinguish a thread that exited mid-poll from an unsupported `children` file.
                if entry.path().exists() {
                    return None;
                }
                continue;
            }
            Err(_) => continue,
        };

        buf.clear();
        if file.read_to_end(buf).is_err() {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(buf) {
            for tok in text.split_whitespace() {
                if let Ok(child_pid) = tok.parse::<u32>() {
                    if seen.insert(child_pid) {
                        children.push(child_pid);
                    }
                }
            }
        }
    }

    Some(children)
}

fn read_pid_stat_buffered(pid: u32, buf: &mut [u8; 1024]) -> Option<PidStat> {
    let mut file = File::open(format!("/proc/{pid}/stat")).ok()?;
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    let text = std::str::from_utf8(&buf[..filled]).ok()?;
    parse_proc_pid_stat(text)
}

fn finalize_span(span: ActiveSpan, exit_ms: u64) -> ProcessSpan {
    let end_ms = exit_ms.max(span.last_seen_ms).max(span.start_ms);
    let duration_ms = end_ms.saturating_sub(span.start_ms);
    ProcessSpan {
        step_index: span.step_index,
        pid: span.pid,
        ppid: span.ppid,
        start_ms: span.start_ms,
        end_ms,
        duration_ms,
        comm: span.comm,
        argv_redacted: span.argv_redacted,
        cpu_ms: span.cpu_ms,
        peak_rss_mib: span.peak_rss_mib,
        read_mib: round2(span.read_mib),
        write_mib: round2(span.write_mib),
        truncated: false,
        threads: span.peak_threads,
    }
}

fn cap_spans(mut spans: Vec<ProcessSpan>, max_len: usize) -> (Vec<ProcessSpan>, bool) {
    // Prioritize spans >= 500ms wall or >= 250ms CPU, then descending weight.
    spans.sort_by(|a, b| {
        let a_sig = a.duration_ms >= 500 || a.cpu_ms >= 250;
        let b_sig = b.duration_ms >= 500 || b.cpu_ms >= 250;
        b_sig
            .cmp(&a_sig)
            .then_with(|| {
                let aw = a.cpu_ms.saturating_add(a.duration_ms);
                let bw = b.cpu_ms.saturating_add(b.duration_ms);
                bw.cmp(&aw)
            })
            .then_with(|| a.start_ms.cmp(&b.start_ms))
    });
    let capped = spans.len() > max_len;
    if capped {
        spans.truncate(max_len);
    }
    spans.sort_by_key(|s| (s.start_ms, s.pid));
    (spans, capped)
}

fn classify_step_window(
    comm: &str,
    cmdline: &[u8],
) -> (String, Option<String>, Option<String>, StepWindowKind) {
    let low = comm.to_ascii_lowercase();
    if low == "node" || low.starts_with("node") {
        if let Some((slug, action_ref)) = extract_action_slug_and_ref(cmdline) {
            return (
                slug.clone(),
                Some(slug),
                action_ref,
                StepWindowKind::JsAction,
            );
        }
        return (
            "local-action".to_string(),
            None,
            None,
            StepWindowKind::LocalAction,
        );
    }
    if is_shell_run_wrapper(comm, cmdline) {
        return (
            "run: shell".to_string(),
            None,
            None,
            StepWindowKind::ShellRun,
        );
    }
    if low == "docker" {
        return (
            "docker-action".to_string(),
            None,
            None,
            StepWindowKind::DockerAction,
        );
    }
    (sanitize_comm(comm), None, None, StepWindowKind::Other)
}

fn sanitize_comm(comm: &str) -> String {
    let filtered: String = comm
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
        .take(32)
        .collect();
    if filtered.is_empty() {
        "proc".to_string()
    } else if crate::redactor::looks_like_secret_name(&filtered) {
        "[REDACTED]".to_string()
    } else {
        filtered
    }
}

fn scan_proc_stats(stat_buf: &mut [u8; 1024]) -> Vec<PidStat> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(pid) = s.parse::<u32>() {
            if let Some(parsed) = read_pid_stat_buffered(pid, stat_buf) {
                out.push(parsed);
            }
        }
    }
    out
}

fn read_proc_cmdline(pid: u32) -> Option<Vec<u8>> {
    fs::read(format!("/proc/{pid}/cmdline")).ok()
}

fn read_proc_io_mib(pid: u32) -> (f64, f64) {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/io")) else {
        return (0.0, 0.0);
    };
    let Some(io) = parse_proc_pid_io(&text) else {
        return (0.0, 0.0);
    };
    (
        io.read_bytes as f64 / (1024.0 * 1024.0),
        io.write_bytes as f64 / (1024.0 * 1024.0),
    )
}

fn read_proc_threads(pid: u32) -> Option<u32> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_proc_pid_threads(&text)
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn minimal_mode_is_noop() {
        let mut tracker =
            ProcessTreeTracker::new(TelemetryLevel::Minimal, Some(std::process::id()), None, &[]);
        tracker.poll(100);
        let (windows, spans, total, capped) = tracker.finish(200);
        assert_eq!(windows, []);
        assert_eq!(spans, []);
        assert_eq!(total, 0);
        assert!(!capped);
    }

    #[test]
    fn discovers_child_spawned_by_non_main_thread() {
        let mut tracker = ProcessTreeTracker::new(
            TelemetryLevel::Standard,
            None,
            Some(std::process::id()),
            &[],
        );
        let handle = thread::spawn(|| {
            let mut child = Command::new("sleep")
                .arg("0.5")
                .spawn()
                .expect("spawn sleep child");
            let child_pid = child.id();
            thread::sleep(Duration::from_millis(350));
            let _ = child.wait();
            child_pid
        });

        // Give the worker thread a moment to spawn `sleep`, then poll.
        thread::sleep(Duration::from_millis(120));
        tracker.poll(120);
        let child_pid = handle.join().expect("join worker thread");

        let (_windows, spans, total, _capped) = tracker.finish(600);
        assert!(total >= 1, "expected at least 1 span, got {total}");
        assert!(
            spans.iter().any(|s| s.pid == child_pid),
            "expected worker-thread child pid {child_pid} in spans {spans:?}"
        );
    }

    #[test]
    fn span_capping_prioritizes_significant_spans() {
        let mut spans = Vec::new();
        for i in 0..250u32 {
            spans.push(ProcessSpan {
                step_index: None,
                pid: i,
                ppid: 1,
                start_ms: u64::from(i),
                end_ms: u64::from(i) + 10,
                duration_ms: 10,
                comm: "short".to_string(),
                argv_redacted: "short".to_string(),
                cpu_ms: 5,
                peak_rss_mib: 1,
                read_mib: 0.0,
                write_mib: 0.0,
                truncated: false,
                threads: None,
            });
        }
        spans.push(ProcessSpan {
            step_index: None,
            pid: 9999,
            ppid: 1,
            start_ms: 500,
            end_ms: 2500,
            duration_ms: 2000,
            comm: "rustc".to_string(),
            argv_redacted: "rustc".to_string(),
            cpu_ms: 1800,
            peak_rss_mib: 300,
            read_mib: 1.0,
            write_mib: 2.0,
            truncated: false,
            threads: Some(4),
        });

        let (kept, capped) = cap_spans(spans, MAX_RETAINED_SPANS);
        assert!(capped);
        assert_eq!(kept.len(), MAX_RETAINED_SPANS);
        assert!(kept.iter().any(|s| s.pid == 9999));
    }

    #[test]
    fn step_window_classification_matches_spec() {
        let (label, slug, action_ref, kind) = classify_step_window(
            "node20",
            b"node\0/work/_actions/dtolnay/rust-toolchain/master/index.js\0",
        );
        assert_eq!(label, "dtolnay/rust-toolchain");
        assert_eq!(slug.as_deref(), Some("dtolnay/rust-toolchain"));
        assert_eq!(action_ref.as_deref(), Some("master"));
        assert_eq!(kind, StepWindowKind::JsAction);

        let (label, _, _, kind) = classify_step_window("bash", b"bash\0/work/_temp/run.sh\0");
        assert_eq!(label, "run: shell");
        assert_eq!(kind, StepWindowKind::ShellRun);

        let (label, _, _, kind) = classify_step_window("docker", b"docker\0run\0secret\0");
        assert_eq!(label, "docker-action");
        assert_eq!(kind, StepWindowKind::DockerAction);
    }
}

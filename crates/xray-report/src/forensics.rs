//! Bounded post-job workspace forensics (`docs/specs/xray-v1.md` section 4.2).
//!
//! Enforces a strict shared `100 ms` wall-clock deadline, `1 MiB` stdout cap on `git ls-files -z`,
//! `500`-file strided `lstat` sampling, and a `5,000`-entry cap on cache directory walks.

use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use xray_protocol::{
    CacheDirInfo, GitForensics, MtimeForensics, PhaseBucket, StepSummary, TelemetryLevel,
    WorkspaceForensics,
};

const GLOBAL_BUDGET: Duration = Duration::from_millis(100);
const GIT_DEPTH_BUDGET: Duration = Duration::from_millis(25);
const GIT_LS_FILES_BUDGET: Duration = Duration::from_millis(25);
const CACHE_WALK_BUDGET: Duration = Duration::from_millis(50);
const MAX_LS_FILES_BYTES: usize = 1024 * 1024;
const MAX_MTIME_SAMPLES: usize = 500;
const MAX_CACHE_ENTRIES: usize = 5_000;
const ESLINTCACHE_MAX_DEPTH: usize = 3;

/// Runs bounded read-only forensics on `workspace` and `home`.
///
/// Always skips immediately in `TelemetryLevel::Minimal` or when `workspace` is absent.
#[must_use]
pub fn run_workspace_forensics(
    workspace: Option<&Path>,
    home: Option<&Path>,
    telemetry_level: TelemetryLevel,
) -> WorkspaceForensics {
    if telemetry_level == TelemetryLevel::Minimal {
        return WorkspaceForensics {
            scanned: false,
            scan_duration_ms: 0,
            truncated: false,
            git: None,
            mtime: None,
            cache_dirs: Vec::new(),
        };
    }

    let Some(ws) = workspace.filter(|p| p.is_dir()) else {
        return WorkspaceForensics {
            scanned: false,
            scan_duration_ms: 0,
            truncated: false,
            git: None,
            mtime: None,
            cache_dirs: Vec::new(),
        };
    };

    let start = Instant::now();
    let global_deadline = start + GLOBAL_BUDGET;
    let mut truncated = false;

    let (git, mtime) = if let Some(repo_root) = find_git_repo_root(ws) {
        let (git_info, git_trunc) = probe_git_depth(&repo_root, start, global_deadline);
        truncated |= git_trunc;

        let remaining_ms = global_deadline.saturating_duration_since(Instant::now());
        let (mtime_info, mtime_trunc) = if remaining_ms.is_zero() {
            truncated = true;
            (None, true)
        } else {
            let ls_deadline = (Instant::now() + GIT_LS_FILES_BUDGET).min(global_deadline);
            probe_mtime_uniformity(&repo_root, ls_deadline)
        };
        truncated |= mtime_trunc;
        (Some(git_info), mtime_info)
    } else {
        (
            Some(GitForensics {
                is_repo: false,
                is_shallow: false,
                commit_count_capped: None,
                fetch_depth_zero_suspected: false,
                checkout_step_ms: None,
            }),
            None,
        )
    };

    let cache_deadline = (Instant::now() + CACHE_WALK_BUDGET).min(global_deadline);
    let (cache_dirs, cache_trunc) = probe_cache_dirs(ws, home, cache_deadline);
    truncated |= cache_trunc;

    WorkspaceForensics {
        scanned: true,
        scan_duration_ms: start.elapsed().as_millis() as u64,
        truncated,
        git,
        mtime,
        cache_dirs,
    }
}

/// Finalizes step-dependent flags (`fetch_depth_zero_suspected`, `uniform_reset_detected`)
/// once workflow step timings are aligned.
pub fn reconcile_forensics_with_steps(
    forensics: &mut WorkspaceForensics,
    steps: &[StepSummary],
    pre_started_at_ms: u64,
) {
    let checkout_steps: Vec<&StepSummary> = steps
        .iter()
        .filter(|s| s.bucket == PhaseBucket::Checkout)
        .collect();
    let checkout_ms: u64 = checkout_steps
        .iter()
        .fold(0u64, |acc, s| acc.saturating_add(s.duration_ms));

    if let Some(ref mut git) = forensics.git {
        if !checkout_steps.is_empty() {
            git.checkout_step_ms = Some(checkout_ms);
        }
        let commits = git.commit_count_capped.unwrap_or(0);
        git.fetch_depth_zero_suspected =
            git.is_repo && !git.is_shallow && commits >= 100 && checkout_ms >= 5_000;
    }

    if let Some(ref mut mtime) = forensics.mtime {
        let base_s = (pre_started_at_ms / 1000) as i64;
        let near_checkout = mtime.dominant_window_epoch_s.is_some_and(|dom_s| {
            checkout_steps.iter().any(|st| {
                let win_start = base_s + (st.start_ms / 1000) as i64 - 15;
                let win_end = base_s + (st.end_ms / 1000) as i64 + 15;
                dom_s >= win_start && dom_s <= win_end
            })
        });
        mtime.uniform_reset_detected =
            mtime.files_sampled >= 50 && mtime.fraction_within_5s >= 0.85 && near_checkout;
    }
}

fn find_git_repo_root(workspace: &Path) -> Option<PathBuf> {
    if workspace.join(".git").exists() {
        return Some(workspace.to_path_buf());
    }
    let mut subdirs: Vec<PathBuf> = fs::read_dir(workspace)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_str()?;
            if s.starts_with('.') {
                return None;
            }
            let p = e.path();
            if fs::symlink_metadata(&p).ok()?.is_dir() {
                Some(p)
            } else {
                None
            }
        })
        .collect();
    subdirs.sort();
    subdirs.into_iter().find(|d| d.join(".git").exists())
}

fn is_git_shallow(repo_root: &Path) -> bool {
    let dot_git = repo_root.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&dot_git) {
        if meta.is_dir() {
            return dot_git.join("shallow").exists();
        }
        if meta.is_file() {
            if let Ok(content) = fs::read_to_string(&dot_git) {
                if let Some(raw) = content
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("gitdir:"))
                {
                    let gd = PathBuf::from(raw.trim());
                    let resolved = if gd.is_absolute() {
                        gd
                    } else {
                        repo_root.join(gd)
                    };
                    return resolved.join("shallow").exists();
                }
            }
        }
    }
    false
}

fn probe_git_depth(
    repo_root: &Path,
    start: Instant,
    global_deadline: Instant,
) -> (GitForensics, bool) {
    let is_shallow = is_git_shallow(repo_root);
    if is_shallow {
        return (
            GitForensics {
                is_repo: true,
                is_shallow: true,
                commit_count_capped: None,
                fetch_depth_zero_suspected: false,
                checkout_step_ms: None,
            },
            false,
        );
    }

    let deadline = (start + GIT_DEPTH_BUDGET).min(global_deadline);
    let timeout = deadline.saturating_duration_since(Instant::now());
    let (bytes, timed_out, cap_hit) = run_git_bounded(
        repo_root,
        &["rev-list", "--count", "--max-count=1001", "HEAD"],
        64,
        timeout,
    );
    let commit_count_capped = bytes
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    (
        GitForensics {
            is_repo: true,
            is_shallow: false,
            commit_count_capped,
            fetch_depth_zero_suspected: false,
            checkout_step_ms: None,
        },
        timed_out || cap_hit,
    )
}

fn probe_mtime_uniformity(repo_root: &Path, deadline: Instant) -> (Option<MtimeForensics>, bool) {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return (None, true);
    }

    let (maybe_bytes, timed_out, cap_hit) =
        run_git_bounded(repo_root, &["ls-files", "-z"], MAX_LS_FILES_BYTES, timeout);
    let Some(bytes) = maybe_bytes else {
        return (None, timed_out || cap_hit);
    };

    let paths: Vec<&[u8]> = bytes
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .collect();
    if paths.is_empty() {
        return (None, timed_out || cap_hit);
    }

    let step = (paths.len() as f64 / MAX_MTIME_SAMPLES as f64).max(1.0);
    let mut mtimes = Vec::with_capacity(paths.len().min(MAX_MTIME_SAMPLES));
    let mut idx_f = 0.0f64;
    let mut hit_deadline = false;

    while mtimes.len() < MAX_MTIME_SAMPLES {
        if Instant::now() >= deadline {
            hit_deadline = true;
            break;
        }
        let idx = idx_f.floor() as usize;
        let Some(raw_rel) = paths.get(idx) else {
            break;
        };
        if let Ok(rel_str) = std::str::from_utf8(raw_rel) {
            let full = repo_root.join(rel_str);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_file() {
                    if let Ok(modified) = meta.modified() {
                        if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
                            mtimes.push(dur.as_secs() as i64);
                        }
                    }
                }
            }
        }
        let next = idx_f + step;
        if next as usize == idx {
            idx_f += 1.0;
        } else {
            idx_f = next;
        }
    }

    if mtimes.is_empty() {
        return (None, timed_out || cap_hit || hit_deadline);
    }

    mtimes.sort_unstable();
    let (dom_epoch, fraction) = compute_max_5s_window(&mtimes);
    (
        Some(MtimeForensics {
            files_sampled: mtimes.len() as u32,
            dominant_window_epoch_s: dom_epoch,
            fraction_within_5s: fraction,
            uniform_reset_detected: false,
        }),
        timed_out || cap_hit || hit_deadline,
    )
}

/// Computes the exact maximum fraction of sorted timestamps falling inside any 5-second window.
fn compute_max_5s_window(sorted_epochs_s: &[i64]) -> (Option<i64>, f64) {
    if sorted_epochs_s.is_empty() {
        return (None, 0.0);
    }
    let mut left = 0usize;
    let mut best_count = 0usize;
    let mut best_left = 0usize;
    let mut best_right = 0usize;

    for right in 0..sorted_epochs_s.len() {
        while sorted_epochs_s[right].saturating_sub(sorted_epochs_s[left]) > 5 {
            left += 1;
        }
        let count = right - left + 1;
        if count > best_count {
            best_count = count;
            best_left = left;
            best_right = right;
        }
    }

    let median_idx = best_left + (best_right - best_left) / 2;
    let frac = ((best_count as f64 / sorted_epochs_s.len() as f64) * 1000.0).round() / 1000.0;
    (Some(sorted_epochs_s[median_idx]), frac)
}

/// Runs `git -C <repo> <args...>` draining stdout on a worker thread with hard byte + time caps.
///
/// Returns `(stdout_bytes, timed_out, byte_cap_hit)`.
fn run_git_bounded(
    repo_root: &Path,
    args: &[&str],
    max_bytes: usize,
    timeout: Duration,
) -> (Option<Vec<u8>>, bool, bool) {
    if timeout.is_zero() {
        return (None, true, false);
    }
    let Ok(mut child) = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return (None, false, false);
    };

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return (None, false, false);
    };

    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let mut chunk = [0u8; 16_384];
        let mut cap_hit = false;
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = max_bytes.saturating_sub(out.len());
                    if n > room {
                        out.extend_from_slice(&chunk[..room]);
                        cap_hit = true;
                        break;
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
            }
        }
        let _ = tx.send((out, cap_hit));
    });

    if let Ok((bytes, cap_hit)) = rx.recv_timeout(timeout) {
        if cap_hit {
            let _ = child.kill();
            let _ = child.wait();
            (Some(bytes), false, true)
        } else {
            let status_ok = child.wait().is_ok_and(|s| s.success());
            if status_ok {
                (Some(bytes), false, false)
            } else {
                (None, false, false)
            }
        }
    } else {
        let _ = child.kill();
        let _ = child.wait();
        (None, true, false)
    }
}

fn probe_cache_dirs(
    workspace: &Path,
    home: Option<&Path>,
    deadline: Instant,
) -> (Vec<CacheDirInfo>, bool) {
    let mut entries_remaining = MAX_CACHE_ENTRIES;
    let mut any_truncated = false;
    let mut out = Vec::new();

    // 1. Aggregate `.eslintcache` files found up to depth 3 inside workspace under fixed label.
    let (eslint_info, eslint_trunc) =
        scan_eslintcache_files(workspace, &mut entries_remaining, deadline);
    any_truncated |= eslint_trunc;
    if eslint_info.exists {
        out.push(eslint_info);
    }

    // 2. Fixed well-known workspace directories (never emitting arbitrary repo paths).
    let mut targets: Vec<(PathBuf, &'static str, &'static str)> = vec![
        (workspace.join(".next/cache"), ".next/cache", "next_cache"),
        (workspace.join(".turbo"), ".turbo", "turbo_cache"),
        (workspace.join("target"), "target", "cargo_target"),
        (workspace.join("build"), "build", "cmake_build"),
        (
            workspace.join("node_modules/.cache"),
            "node_modules/.cache",
            "node_modules_cache",
        ),
    ];

    if let Some(home_dir) = home {
        targets.push((home_dir.join(".cargo"), "~/.cargo", "cargo_home"));
        targets.push((home_dir.join(".ccache"), "~/.ccache", "ccache"));
        targets.push((
            home_dir.join(".cache/sccache"),
            "~/.cache/sccache",
            "sccache",
        ));
        targets.push((
            home_dir.join(".local/share/pnpm/store"),
            "~/.local/share/pnpm/store",
            "pnpm_store",
        ));
        targets.push((
            home_dir.join(".cache/go-build"),
            "~/.cache/go-build",
            "go_build_cache",
        ));
    }

    for (path, label, kind) in targets {
        if !path.exists() {
            continue;
        }
        let (bytes, file_count, truncated) =
            walk_dir_bounded(&path, &mut entries_remaining, deadline);
        any_truncated |= truncated;
        out.push(CacheDirInfo {
            path_label: label.to_string(),
            kind: kind.to_string(),
            exists: true,
            bytes,
            file_count,
            truncated,
        });
    }

    (out, any_truncated)
}

fn scan_eslintcache_files(
    workspace: &Path,
    entries_remaining: &mut usize,
    deadline: Instant,
) -> (CacheDirInfo, bool) {
    let mut queue = VecDeque::new();
    queue.push_back((workspace.to_path_buf(), 0usize));

    let mut bytes = 0u64;
    let mut file_count = 0u64;
    let mut truncated = false;

    while let Some((dir, depth)) = queue.pop_front() {
        if *entries_remaining == 0 || Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if *entries_remaining == 0 || Instant::now() >= deadline {
                truncated = true;
                break;
            }
            *entries_remaining = entries_remaining.saturating_sub(1);

            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_file() && name_str == ".eslintcache" {
                bytes = bytes.saturating_add(meta.len());
                file_count = file_count.saturating_add(1);
            } else if meta.file_type().is_dir()
                && depth < ESLINTCACHE_MAX_DEPTH
                && !matches!(name_str, ".git" | "node_modules" | "target" | "build")
            {
                queue.push_back((path, depth + 1));
            }
        }
    }

    (
        CacheDirInfo {
            path_label: ".eslintcache".to_string(),
            kind: "eslint_cache".to_string(),
            exists: file_count > 0,
            bytes,
            file_count,
            truncated,
        },
        truncated,
    )
}

fn walk_dir_bounded(
    root: &Path,
    entries_remaining: &mut usize,
    deadline: Instant,
) -> (u64, u64, bool) {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return (0, 0, false);
    };
    if root_meta.file_type().is_file() {
        return (root_meta.len(), 1, false);
    }
    if !root_meta.file_type().is_dir() {
        return (0, 0, false);
    }

    let mut queue = VecDeque::new();
    queue.push_back(root.to_path_buf());
    let mut bytes = 0u64;
    let mut file_count = 0u64;
    let mut truncated = false;

    while let Some(dir) = queue.pop_front() {
        if *entries_remaining == 0 || Instant::now() >= deadline {
            truncated = true;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if *entries_remaining == 0 || Instant::now() >= deadline {
                truncated = true;
                break;
            }
            *entries_remaining = entries_remaining.saturating_sub(1);
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_file() {
                bytes = bytes.saturating_add(meta.len());
                file_count = file_count.saturating_add(1);
            } else if meta.file_type().is_dir() {
                queue.push_back(path);
            }
        }
    }

    (bytes, file_count, truncated)
}

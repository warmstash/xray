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
    CacheDirInfo, CargoTimingsSummary, CompilerCacheStats, GitForensics, MtimeForensics,
    PhaseBucket, ProcessSpan, StepSummary, TelemetryLevel, ToolTraces, TurboTraceSummary,
    WarmstashCacheHandoff, WorkspaceForensics,
};

const GLOBAL_BUDGET: Duration = Duration::from_millis(100);
const GIT_DEPTH_BUDGET: Duration = Duration::from_millis(25);
const GIT_LS_FILES_BUDGET: Duration = Duration::from_millis(25);
const CACHE_WALK_BUDGET: Duration = Duration::from_millis(50);
const MAX_LS_FILES_BYTES: usize = 1024 * 1024;
const MAX_MTIME_SAMPLES: usize = 500;
const MAX_CACHE_ENTRIES: usize = 5_000;
const ESLINTCACHE_MAX_DEPTH: usize = 3;

/// Runs bounded read-only forensics on `workspace`, `home`, and optional `tool_cache`.
///
/// Always skips immediately in `TelemetryLevel::Minimal` or when `workspace` is absent.
#[must_use]
pub fn run_workspace_forensics(
    workspace: Option<&Path>,
    home: Option<&Path>,
    telemetry_level: TelemetryLevel,
) -> WorkspaceForensics {
    run_workspace_forensics_ext(
        workspace,
        home,
        None,
        telemetry_level,
        telemetry_level != TelemetryLevel::Minimal && telemetry_level != TelemetryLevel::Lite,
    )
}

/// Runs bounded read-only forensics with explicit group gate and optional `$RUNNER_TOOL_CACHE`.
#[must_use]
pub fn run_workspace_forensics_ext(
    workspace: Option<&Path>,
    home: Option<&Path>,
    tool_cache: Option<&Path>,
    telemetry_level: TelemetryLevel,
    enable_workspace: bool,
) -> WorkspaceForensics {
    if telemetry_level == TelemetryLevel::Minimal || !enable_workspace {
        return WorkspaceForensics {
            scanned: false,
            scan_duration_ms: 0,
            truncated: false,
            git: None,
            mtime: None,
            cache_dirs: Vec::new(),
            stack_tags: Vec::new(),
            tool_cache_versions: Vec::new(),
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
            stack_tags: Vec::new(),
            tool_cache_versions: Vec::new(),
        };
    };

    let start = Instant::now();
    let global_deadline = start + GLOBAL_BUDGET;
    let mut truncated = false;

    let (mut git, mtime, tracked_count) = if let Some(repo_root) = find_git_repo_root(ws) {
        let (git_info, git_trunc) = probe_git_depth(&repo_root, start, global_deadline);
        truncated |= git_trunc;

        let remaining_ms = global_deadline.saturating_duration_since(Instant::now());
        let (mtime_info, tracked, mtime_trunc) = if remaining_ms.is_zero() {
            truncated = true;
            (None, None, true)
        } else {
            let ls_deadline = (Instant::now() + GIT_LS_FILES_BUDGET).min(global_deadline);
            probe_mtime_uniformity(&repo_root, ls_deadline)
        };
        truncated |= mtime_trunc;
        (Some(git_info), mtime_info, tracked)
    } else {
        (
            Some(GitForensics {
                is_repo: false,
                is_shallow: false,
                commit_count_capped: None,
                fetch_depth_zero_suspected: false,
                checkout_step_ms: None,
                pack_bytes: None,
                lfs_bytes: None,
                has_submodules: false,
                tracked_file_count: None,
            }),
            None,
            None,
        )
    };
    if let (Some(ref mut g), Some(cnt)) = (&mut git, tracked_count) {
        g.tracked_file_count = Some(cnt);
    }

    let stack_tags = detect_stack_tags(ws);
    let tool_cache_versions = scan_tool_cache_versions(tool_cache);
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
        stack_tags,
        tool_cache_versions,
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
    let dot_git = repo_root.join(".git");
    let pack_bytes = sum_dir_shallow_bytes(&dot_git.join("objects/pack"), 256);
    let lfs_bytes = sum_dir_shallow_bytes(&dot_git.join("lfs"), 256);
    let has_submodules = repo_root.join(".gitmodules").exists();
    let is_shallow = is_git_shallow(repo_root);
    if is_shallow {
        return (
            GitForensics {
                is_repo: true,
                is_shallow: true,
                commit_count_capped: None,
                fetch_depth_zero_suspected: false,
                checkout_step_ms: None,
                pack_bytes,
                lfs_bytes,
                has_submodules,
                tracked_file_count: None,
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
            pack_bytes,
            lfs_bytes,
            has_submodules,
            tracked_file_count: None,
        },
        timed_out || cap_hit,
    )
}

fn sum_dir_shallow_bytes(dir: &Path, max_entries: usize) -> Option<u64> {
    if !dir.is_dir() {
        return None;
    }
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(dir) else {
        return None;
    };
    for entry in entries.flatten().take(max_entries) {
        if let Ok(meta) = fs::symlink_metadata(entry.path()) {
            if meta.file_type().is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Some(total)
}

fn probe_mtime_uniformity(
    repo_root: &Path,
    deadline: Instant,
) -> (Option<MtimeForensics>, Option<u64>, bool) {
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return (None, None, true);
    }

    let (maybe_bytes, timed_out, cap_hit) =
        run_git_bounded(repo_root, &["ls-files", "-z"], MAX_LS_FILES_BYTES, timeout);
    let Some(bytes) = maybe_bytes else {
        return (None, None, timed_out || cap_hit);
    };

    let paths: Vec<&[u8]> = bytes
        .split(|&b| b == 0)
        .filter(|seg| !seg.is_empty())
        .collect();
    if paths.is_empty() {
        return (None, Some(0), timed_out || cap_hit);
    }
    let tracked_count = paths.len() as u64;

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
        return (
            None,
            Some(tracked_count),
            timed_out || cap_hit || hit_deadline,
        );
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
        Some(tracked_count),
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
        (workspace.join(".nx/cache"), ".nx/cache", "nx_cache"),
        (workspace.join("target"), "target", "cargo_target"),
        (workspace.join("build"), "build", "cmake_build"),
        (
            workspace.join("node_modules/.cache"),
            "node_modules/.cache",
            "node_modules_cache",
        ),
        (workspace.join(".mypy_cache"), ".mypy_cache", "mypy_cache"),
        (workspace.join(".ruff_cache"), ".ruff_cache", "ruff_cache"),
        (
            workspace.join(".pytest_cache"),
            ".pytest_cache",
            "pytest_cache",
        ),
        (
            workspace.join("tsconfig.tsbuildinfo"),
            "tsconfig.tsbuildinfo",
            "tsbuildinfo",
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
        targets.push((home_dir.join(".cache/uv"), "~/.cache/uv", "uv_cache"));
        targets.push((home_dir.join(".cache/pip"), "~/.cache/pip", "pip_cache"));
        targets.push((
            home_dir.join(".gradle/caches"),
            "~/.gradle/caches",
            "gradle_cache",
        ));
        targets.push((
            home_dir.join(".m2/repository"),
            "~/.m2/repository",
            "maven_repo",
        ));
        targets.push((
            home_dir.join(".cache/bazel"),
            "~/.cache/bazel",
            "bazel_cache",
        ));
        targets.push((
            home_dir.join(".bun/install/cache"),
            "~/.bun/install/cache",
            "bun_cache",
        ));
        targets.push((
            home_dir.join(".cache/ms-playwright"),
            "~/.cache/ms-playwright",
            "playwright_cache",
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

fn detect_stack_tags(workspace: &Path) -> Vec<String> {
    const MARKERS: &[(&str, &str)] = &[
        ("Cargo.lock", "rust"),
        ("pnpm-lock.yaml", "pnpm"),
        ("package-lock.json", "npm"),
        ("yarn.lock", "yarn"),
        ("bun.lock", "bun"),
        ("bun.lockb", "bun"),
        ("uv.lock", "uv"),
        ("poetry.lock", "poetry"),
        ("pyproject.toml", "python"),
        ("go.sum", "go"),
        ("CMakeLists.txt", "cmake"),
        ("Dockerfile", "docker"),
        ("turbo.json", "turborepo"),
        ("nx.json", "nx"),
        ("MODULE.bazel", "bazel"),
        ("build.gradle", "gradle"),
        ("build.gradle.kts", "gradle"),
        ("pom.xml", "maven"),
    ];
    let mut tags = Vec::new();
    for &(file, tag) in MARKERS {
        if workspace.join(file).exists() && !tags.iter().any(|t: &String| t == tag) {
            tags.push(tag.to_string());
        }
    }
    tags
}

fn scan_tool_cache_versions(tool_cache: Option<&Path>) -> Vec<String> {
    let Some(root) = tool_cache.filter(|p| p.is_dir()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Ok(tools) = fs::read_dir(root) else {
        return out;
    };
    let mut tool_entries: Vec<_> = tools.flatten().collect();
    tool_entries.sort_by_key(std::fs::DirEntry::file_name);
    for tool_ent in tool_entries {
        if out.len() >= 64 {
            break;
        }
        let tool_name = tool_ent.file_name().to_string_lossy().into_owned();
        if !is_safe_cache_label(&tool_name) || tool_name.starts_with("warmstash") {
            continue;
        }
        let tool_path = tool_ent.path();
        if !fs::symlink_metadata(&tool_path).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let Ok(vers) = fs::read_dir(&tool_path) else {
            continue;
        };
        let mut ver_names: Vec<String> = vers
            .flatten()
            .filter_map(|v| {
                let s = v.file_name().to_string_lossy().into_owned();
                (is_safe_cache_label(&s)
                    && fs::symlink_metadata(v.path()).is_ok_and(|m| m.is_dir()))
                .then_some(s)
            })
            .collect();
        ver_names.sort();
        for ver in ver_names.into_iter().take(4) {
            if out.len() >= 64 {
                break;
            }
            out.push(format!("{tool_name}/{ver}"));
        }
    }
    out
}

fn is_safe_cache_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Collects opt-in build-tool internals (`tools` group): Turbo runs, Cargo timings count,
/// compiler cache stats (`ccache`/`sccache`), and optional `warmstash/cache` local handoff.
#[must_use]
pub fn run_tool_traces(
    workspace: Option<&Path>,
    runner_temp: Option<&Path>,
    process_spans: &[ProcessSpan],
    cache_dirs: &[CacheDirInfo],
    enabled: bool,
) -> Option<ToolTraces> {
    if !enabled {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(50);
    let mut traces = ToolTraces::default();
    let mut has_any = false;

    if let Some(ws) = workspace.filter(|p| p.is_dir()) {
        if let Some(turbo) = parse_turbo_runs(ws, deadline) {
            traces.turbo = Some(turbo);
            has_any = true;
        }
        if let Some(cargo) = scan_cargo_timings(ws) {
            traces.cargo_timings = Some(cargo);
            has_any = true;
        }
    }

    let saw_ccache = process_spans
        .iter()
        .any(|s| s.comm.eq_ignore_ascii_case("ccache"))
        || cache_dirs.iter().any(|d| d.kind == "ccache" && d.exists);
    if saw_ccache && Instant::now() < deadline {
        if let Some(stats) = run_compiler_cache_stats("ccache", &["--show-stats"], deadline) {
            traces.ccache = Some(stats);
            has_any = true;
        }
    }

    let saw_sccache = process_spans
        .iter()
        .any(|s| s.comm.eq_ignore_ascii_case("sccache"))
        || cache_dirs.iter().any(|d| d.kind == "sccache" && d.exists);
    if saw_sccache && Instant::now() < deadline {
        if let Some(stats) = run_compiler_cache_stats("sccache", &["--show-stats"], deadline) {
            traces.sccache = Some(stats);
            has_any = true;
        }
    }

    if let Some(tmp) = runner_temp.filter(|p| p.is_dir()) {
        let handoff_path = tmp.join("warmstash-cache-xray.json");
        if let Ok(meta) = fs::symlink_metadata(&handoff_path) {
            if meta.file_type().is_file() && meta.len() <= 16_384 {
                if let Ok(bytes) = fs::read(&handoff_path) {
                    if let Ok(h) = serde_json::from_slice::<WarmstashCacheHandoff>(&bytes) {
                        traces.warmstash_cache = Some(h);
                        has_any = true;
                    }
                }
            }
        }
    }

    has_any.then_some(traces)
}

fn parse_turbo_runs(workspace: &Path, deadline: Instant) -> Option<TurboTraceSummary> {
    let dir = workspace.join(".turbo/runs");
    if !dir.is_dir() {
        return None;
    }
    let Ok(rd) = fs::read_dir(&dir) else {
        return None;
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            (p.extension().is_some_and(|x| x == "json")
                && fs::symlink_metadata(&p)
                    .is_ok_and(|m| m.file_type().is_file() && m.len() <= 262_144))
            .then_some(p)
        })
        .collect();
    files.sort();
    files.reverse();

    let mut summary = TurboTraceSummary::default();
    for path in files.into_iter().take(8) {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let Some(tasks) = val.get("tasks").and_then(serde_json::Value::as_array) else {
            continue;
        };
        summary.runs_parsed += 1;
        for t in tasks {
            summary.total_tasks += 1;
            let cache = t.get("cache");
            let status = cache
                .and_then(|c| c.get("status"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let source = cache
                .and_then(|c| c.get("source"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if status.eq_ignore_ascii_case("HIT") {
                if source.eq_ignore_ascii_case("REMOTE") {
                    summary.remote_hits += 1;
                } else {
                    summary.local_hits += 1;
                }
            } else if status.eq_ignore_ascii_case("MISS") {
                summary.misses += 1;
            }
        }
    }
    (summary.runs_parsed > 0).then_some(summary)
}

fn scan_cargo_timings(workspace: &Path) -> Option<CargoTimingsSummary> {
    let dir = workspace.join("target/cargo-timings");
    if !dir.is_dir() {
        return None;
    }
    let count = fs::read_dir(&dir)
        .ok()?
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("cargo-timing")
                && Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
        })
        .count() as u32;
    (count > 0).then_some(CargoTimingsSummary {
        reports_found: count,
        units_compiled: None,
        total_duration_ms: None,
    })
}

fn run_compiler_cache_stats(
    tool: &str,
    args: &[&str],
    deadline: Instant,
) -> Option<CompilerCacheStats> {
    let timeout = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(20));
    if timeout.is_zero() {
        return None;
    }
    let Ok(mut child) = Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return None;
    };
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut stdout).take(16_384).read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let Ok(bytes) = rx.recv_timeout(timeout) else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let ok = child.wait().is_ok_and(|s| s.success());
    if !ok {
        return None;
    }
    parse_compiler_cache_stats_text(tool, &String::from_utf8_lossy(&bytes))
}

/// Parses aggregate hit/miss/size counters from `ccache --show-stats` or `sccache --show-stats`.
#[must_use]
pub fn parse_compiler_cache_stats_text(tool: &str, text: &str) -> Option<CompilerCacheStats> {
    let mut hits = None;
    let mut misses = None;
    let mut cache_size_mib = None;
    for line in text.lines() {
        let low = line.to_ascii_lowercase();
        if hits.is_none()
            && (low.contains("cache hits") || low.starts_with("hits:"))
            && !low.contains("rate")
        {
            hits = extract_first_u64(line);
        } else if misses.is_none() && (low.contains("cache misses") || low.starts_with("misses:")) {
            misses = extract_first_u64(line);
        } else if cache_size_mib.is_none() && low.contains("cache size") {
            cache_size_mib = extract_size_mib(line);
        }
    }
    let h = hits?;
    let m = misses.unwrap_or(0);
    let total = h.saturating_add(m);
    let hit_rate_pct = if total > 0 {
        ((h as f64 / total as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    Some(CompilerCacheStats {
        tool: tool.to_string(),
        hits: h,
        misses: m,
        hit_rate_pct,
        cache_size_mib,
    })
}

fn extract_first_u64(line: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|tok| tok.parse::<u64>().ok())
}

fn extract_size_mib(line: &str) -> Option<f64> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    for pair in cols.windows(2) {
        if let Ok(val) = pair[0].parse::<f64>() {
            match pair[1].to_ascii_lowercase().as_str() {
                "gib" | "gb" => return Some((val * 1024.0 * 100.0).round() / 100.0),
                "mib" | "mb" => return Some((val * 100.0).round() / 100.0),
                "kib" | "kb" => return Some((val / 1024.0 * 100.0).round() / 100.0),
                _ => {}
            }
        }
    }
    None
}

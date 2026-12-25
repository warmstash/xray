//! Strict allowlist-only `argv` redactor matching `docs/specs/xray-v1.md` section 3.3.

/// Maximum length retained for a normalized executable basename.
const MAX_BASENAME_LEN: usize = 32;
/// Maximum length retained for a general allowlisted token.
const MAX_TOKEN_LEN: usize = 40;
/// Maximum number of positional subcommands retained after `argv[0]`.
const MAX_SUBCOMMANDS: usize = 2;

/// Redacts raw NUL-separated `/proc/<pid>/cmdline` bytes strictly via allowlist.
#[must_use]
pub fn redact_cmdline_bytes(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let parts: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if parts.is_empty() {
        return None;
    }
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    redact_argv(&refs)
}

/// Redacts an `argv` slice strictly via allowlist.
///
/// Never retains URLs, credentials, arbitrary paths, inline scripts, or arguments after `--`.
#[must_use]
pub fn redact_argv(argv: &[&str]) -> Option<String> {
    let first = argv.first()?;
    let exe = normalize_basename(first)?;

    // Transfer tools never retain flags or URLs.
    if exe == "curl" || exe == "wget" {
        return Some(exe);
    }

    let Some(spec) = tool_spec(&exe) else {
        return Some(exe);
    };

    let mut out = Vec::with_capacity(6);
    out.push(exe.clone());
    let mut subcommands_kept = 0usize;
    let mut skip_next = false;

    for &tok in argv.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        // Everything after `--` is arbitrary user/test arguments.
        if tok == "--" {
            break;
        }
        if tok.is_empty() {
            continue;
        }

        // Check `=`-bearing allowlisted key=value flags before general drop rules.
        if let Some(allowed_kv) = match_allowlisted_eq_flag(&exe, tok) {
            out.push(allowed_kv);
            continue;
        }

        // Drop sensitive value-taking flags together with their following argument
        // unless the tool explicitly defines that short flag as a safe boolean flag.
        if is_sensitive_value_flag(&exe, tok) {
            skip_next = true;
            continue;
        }
        if is_sensitive_attached_flag(&exe, tok) {
            continue;
        }

        // Drop `-G` unless followed by an allowlisted generator name (handled via skip).
        if exe == "cmake" && tok == "-G" {
            // Look-ahead is handled cleanly by matching below; here just skip bare `-G`.
            skip_next = true;
            continue;
        }

        // Safe boolean flags with no value attached.
        if spec.safe_flags.contains(&tok) {
            out.push(tok.to_string());
            continue;
        }

        // Tool-specific compact numeric flags (`-j8`, `-T4`, `-19`).
        if is_allowlisted_compact_flag(&exe, tok) {
            out.push(tok.to_string());
            continue;
        }

        // Flags that take a value whose value must always be dropped (e.g. `--filter`, `-B`).
        if spec.drop_value_flags.contains(&tok) {
            skip_next = true;
            continue;
        }

        // General drop rules: URLs, emails/userinfos, assignments, paths, overly long tokens.
        if tok.contains("://")
            || tok.contains('@')
            || tok.contains('=')
            || tok.contains('/')
            || tok.len() > MAX_TOKEN_LEN
        {
            continue;
        }

        // Positional subcommands (strictly allowlisted, capped at MAX_SUBCOMMANDS).
        if subcommands_kept < MAX_SUBCOMMANDS && spec.subcommands.contains(&tok) {
            out.push(tok.to_string());
            subcommands_kept += 1;
        }
    }

    // Special handling for `cmake -G <Ninja|Unix Makefiles>` without weakening the main loop.
    if exe == "cmake" {
        if let Some(gen) = find_safe_cmake_generator(argv) {
            out.push("-G".to_string());
            out.push(gen.to_string());
        }
    }

    Some(out.join(" "))
}

/// Extracts an action `<owner>/<repo>` slug and sanitized `<ref>` from a JS action `/proc/<pid>/cmdline`.
///
/// Strictly parses `/_actions/<owner>/<repo>/<ref>/...` and discards paths and args.
/// 40-hex-character commit SHAs are normalized to `"sha-pinned"`.
#[must_use]
pub fn extract_action_slug_and_ref(cmdline: &[u8]) -> Option<(String, Option<String>)> {
    for part in cmdline.split(|&b| b == 0) {
        let s = std::str::from_utf8(part).ok()?;
        if let Some(idx) = s.find("/_actions/") {
            let rest = &s[idx + "/_actions/".len()..];
            let mut segs = rest.split('/');
            let owner = segs.next()?;
            let repo = segs.next()?;
            if is_safe_slug_part(owner) && is_safe_slug_part(repo) {
                let raw_ref = segs.next().and_then(sanitize_action_ref);
                return Some((format!("{owner}/{repo}"), raw_ref));
            }
        }
    }
    None
}

/// Extracts an action `<owner>/<repo>` slug from a JS action `/proc/<pid>/cmdline`.
#[must_use]
pub fn extract_action_slug(cmdline: &[u8]) -> Option<String> {
    extract_action_slug_and_ref(cmdline).map(|(slug, _)| slug)
}

fn sanitize_action_ref(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some("sha-pinned".to_string());
    }
    if matches!(trimmed, "main" | "master") {
        return Some(trimmed.to_string());
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && (trimmed.starts_with('v') || trimmed.as_bytes()[0].is_ascii_digit())
    {
        return Some(trimmed.to_string());
    }
    None
}

/// Returns `true` if `cmdline` belongs to `warmstash/xray` itself.
#[must_use]
pub fn is_xray_action_cmdline(cmdline: &[u8]) -> bool {
    extract_action_slug(cmdline).is_some_and(|slug| slug.eq_ignore_ascii_case("warmstash/xray"))
}

/// Returns `true` if a `Runner.Worker` direct child looks like a `run:` shell script wrapper.
#[must_use]
pub fn is_shell_run_wrapper(comm: &str, cmdline: &[u8]) -> bool {
    let low_comm = comm.to_ascii_lowercase();
    let is_shell = matches!(
        low_comm.as_str(),
        "bash" | "sh" | "dash" | "zsh" | "pwsh" | "powershell"
    );
    if !is_shell {
        return false;
    }
    cmdline.split(|&b| b == 0).any(|part| {
        let s = String::from_utf8_lossy(part);
        let lower = s.to_ascii_lowercase();
        let is_script = std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("sh") || ext.eq_ignore_ascii_case("ps1"));
        lower.contains("_temp/") && is_script
    })
}

fn is_safe_slug_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn normalize_basename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    if base.is_empty() {
        return None;
    }
    let lowered = base.to_ascii_lowercase();
    let stripped = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    if stripped.is_empty() {
        return None;
    }
    if tool_spec(stripped).is_some() || stripped == "curl" || stripped == "wget" {
        return Some(stripped.to_string());
    }
    if stripped.len() > MAX_BASENAME_LEN
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
    {
        return Some("custom-bin".to_string());
    }
    if looks_like_secret_name(stripped) {
        return Some("custom-bin".to_string());
    }
    Some(stripped.to_string())
}

pub fn looks_like_secret_name(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghs_",
        "ghu_",
        "github_pat_",
        "glpat-",
        "glc_",
        "akia",
        "asia",
        "aiza",
        "npm_",
        "pypi-",
        "whsec_",
        "bearer",
        "sk-",
        "xox",
        "eyj",
    ];
    let lower = s.to_ascii_lowercase();
    if PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    let hex_chars = s.bytes().filter(u8::is_ascii_hexdigit).count();
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    if s.len() >= 16 && hex_chars == s.len() {
        return true;
    }
    if s.len() >= 20 && has_digit && !s.contains('-') && !s.contains('_') && !s.contains('.') {
        return true;
    }
    // Base64url-style high-entropy tokens containing '-'/'_' (mixed case + digits, >= 28 chars).
    s.len() >= 28
        && has_digit
        && has_upper
        && has_lower
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn find_safe_cmake_generator<'a>(argv: &'a [&'a str]) -> Option<&'a str> {
    let mut iter = argv.iter().skip(1);
    while let Some(&tok) = iter.next() {
        if tok == "--" {
            break;
        }
        if tok == "-G" {
            if let Some(&gen) = iter.next() {
                if gen == "Ninja" || gen == "Unix Makefiles" {
                    return Some(gen);
                }
            }
        }
    }
    None
}

fn is_sensitive_value_flag(exe: &str, tok: &str) -> bool {
    if matches!(
        tok,
        "-H" | "--header"
            | "-u"
            | "--user"
            | "-p"
            | "--password"
            | "--token"
            | "-e"
            | "--env"
            | "--build-arg"
            | "--secret"
            | "--password-stdin"
    ) {
        return tok != "--password-stdin";
    }
    if tok == "-c" {
        return !matches!(
            exe,
            "tar" | "gcc" | "g++" | "clang" | "clang++" | "cc" | "c++"
        );
    }
    false
}

fn is_sensitive_attached_flag(_exe: &str, tok: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "--header=",
        "--user=",
        "--password=",
        "--token=",
        "--env=",
        "--build-arg=",
        "--secret=",
        "-H",
    ];
    PREFIXES
        .iter()
        .any(|p| tok.starts_with(p) && tok.len() > p.len())
}

fn match_allowlisted_eq_flag(exe: &str, tok: &str) -> Option<String> {
    match exe {
        "cargo" | "rustc" => {
            if let Some(ed) = tok.strip_prefix("--edition=") {
                if matches!(ed, "2015" | "2018" | "2021" | "2024") {
                    return Some(tok.to_string());
                }
            }
            if let Some(ct) = tok.strip_prefix("--crate-type=") {
                if matches!(
                    ct,
                    "bin" | "lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro"
                ) {
                    return Some(tok.to_string());
                }
            }
            None
        }
        "git" => {
            if let Some(depth) = tok.strip_prefix("--depth=") {
                if !depth.is_empty()
                    && depth.len() <= 6
                    && depth.bytes().all(|b| b.is_ascii_digit())
                {
                    return Some(tok.to_string());
                }
            }
            if let Some(filter) = tok.strip_prefix("--filter=") {
                if matches!(filter, "blob:none" | "tree:0") {
                    return Some(tok.to_string());
                }
            }
            None
        }
        "gcc" | "g++" | "clang" | "clang++" | "cc" | "c++" => {
            if let Some(ld) = tok.strip_prefix("-fuse-ld=") {
                if matches!(ld, "lld" | "mold" | "gold" | "bfd") {
                    return Some(tok.to_string());
                }
            }
            None
        }
        _ => None,
    }
}

fn is_allowlisted_compact_flag(exe: &str, tok: &str) -> bool {
    match exe {
        "ninja" | "make" | "cargo" | "cmake" => tok.strip_prefix("-j").is_some_and(|n| {
            !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit())
        }),
        "zstd" => {
            if let Some(n) = tok.strip_prefix("-T") {
                return !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit());
            }
            is_compression_level_flag(tok)
        }
        "gzip" | "pigz" | "xz" => is_compression_level_flag(tok),
        _ => false,
    }
}

fn is_compression_level_flag(tok: &str) -> bool {
    tok.strip_prefix('-')
        .and_then(|n| n.parse::<u8>().ok())
        .is_some_and(|lvl| (1..=19).contains(&lvl))
}

struct ToolSpec {
    subcommands: &'static [&'static str],
    safe_flags: &'static [&'static str],
    drop_value_flags: &'static [&'static str],
}

fn tool_spec(exe: &str) -> Option<ToolSpec> {
    match exe {
        "cargo" | "rustc" | "rustup" => Some(ToolSpec {
            subcommands: &[
                "build",
                "check",
                "test",
                "clippy",
                "doc",
                "bench",
                "run",
                "toolchain",
                "target",
                "install",
                "add",
                "update",
                "default",
                "component",
            ],
            safe_flags: &[
                "--release",
                "--debug",
                "--all-features",
                "--no-default-features",
                "--workspace",
                "--all-targets",
                "--locked",
                "--frozen",
                "--offline",
                "--lib",
                "--bins",
                "--tests",
                "--examples",
                "--timings",
            ],
            drop_value_flags: &["--manifest-path", "--target-dir", "--package"],
        }),
        "git" => Some(ToolSpec {
            subcommands: &[
                "clone",
                "fetch",
                "checkout",
                "status",
                "rev-parse",
                "rev-list",
                "ls-files",
                "submodule",
                "init",
                "config",
            ],
            safe_flags: &[
                "--single-branch",
                "--recurse-submodules",
                "--no-tags",
                "--bare",
                "--shallow-submodules",
                "--quiet",
                "-q",
            ],
            drop_value_flags: &["-C"],
        }),
        "apt-get" | "apt" | "dpkg" => Some(ToolSpec {
            subcommands: &[
                "update",
                "install",
                "upgrade",
                "dist-upgrade",
                "remove",
                "purge",
                "autoremove",
                "clean",
                "build-dep",
                "-i",
                "--configure",
            ],
            safe_flags: &[
                "-y",
                "--yes",
                "--no-install-recommends",
                "--no-install-suggests",
                "-qq",
                "-q",
                "--fix-broken",
            ],
            drop_value_flags: &["-o"],
        }),
        "pnpm" | "npm" | "yarn" | "bun" | "node" | "tsc" | "eslint" | "next" | "turbo" | "nx"
        | "vitest" | "jest" => Some(ToolSpec {
            subcommands: &[
                "install",
                "ci",
                "i",
                "build",
                "run",
                "exec",
                "test",
                "lint",
                "typecheck",
                "check",
                "store",
                "path",
                "cache",
                "dlx",
                "x",
            ],
            safe_flags: &[
                "--frozen-lockfile",
                "--prefer-offline",
                "--offline",
                "--immutable",
                "--no-emit",
                "--noEmit",
                "--cache",
                "--fix",
                "--build",
                "-b",
                "--force",
                "--production",
                "--dev",
            ],
            drop_value_flags: &["--filter", "-C", "--dir", "--config"],
        }),
        "cmake" | "ninja" | "make" | "ccache" | "sccache" | "gcc" | "g++" | "clang" | "clang++"
        | "cc" | "c++" | "ld" | "lld" | "mold" | "ar" => Some(ToolSpec {
            subcommands: &[
                "build",
                "install",
                "ctest",
                "configure",
                "--build",
                "--install",
                "--zero-stats",
                "--show-stats",
            ],
            safe_flags: &[
                "-O0",
                "-O1",
                "-O2",
                "-O3",
                "-Os",
                "-Oz",
                "-c",
                "-g",
                "-s",
                "--release",
            ],
            drop_value_flags: &["-B", "-S", "-o", "-C", "-I", "-L"],
        }),
        "go" | "python" | "python3" | "pytest" | "uv" | "pip" | "pip3" => Some(ToolSpec {
            subcommands: &[
                "build", "test", "mod", "download", "install", "sync", "venv", "run", "vet",
                "generate", "compile",
            ],
            safe_flags: &[
                "-race",
                "-v",
                "-q",
                "--frozen",
                "--offline",
                "--no-cache-dir",
                "--locked",
                "--no-deps",
                "--break-system-packages",
            ],
            drop_value_flags: &["-o", "-m", "--index-url", "--extra-index-url"],
        }),
        "docker" | "buildx" | "tar" | "zstd" | "gzip" | "gunzip" | "pigz" | "xz" | "unzip" => {
            Some(ToolSpec {
                subcommands: &[
                    "build", "pull", "push", "run", "compose", "load", "save", "login", "create",
                    "extract",
                ],
                safe_flags: &[
                    "--no-cache",
                    "--pull",
                    "--push",
                    "--load",
                    "-x",
                    "-c",
                    "-z",
                    "-J",
                    "-d",
                    "--decompress",
                    "--stdout",
                ],
                drop_value_flags: &["-f", "-C", "-o", "-t", "--tag"],
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_adversarial_secret_corpus() {
        let cases: &[(&[&str], &str, &[&str])] = &[
            (
                &[
                    "/usr/bin/git",
                    "clone",
                    "https://ghp_SECRET1234567890@github.com/org/private-repo.git",
                ],
                "git clone",
                &[
                    "ghp_SECRET1234567890",
                    "private-repo",
                    "https://",
                    "github.com",
                ],
            ),
            (
                &[
                    "curl",
                    "-fsSL",
                    "-H",
                    "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig",
                    "https://api.example.com/secret?sig=abc",
                ],
                "curl",
                &["Authorization", "eyJhbGciOi", "api.example.com", "sig=abc"],
            ),
            (
                &[
                    "docker",
                    "login",
                    "-u",
                    "admin",
                    "--password=supersecret",
                    "registry.internal.local",
                ],
                "docker login",
                &["admin", "supersecret", "registry.internal.local"],
            ),
            (
                &["node", "-e", "console.log('MY_API_KEY_VALUE')"],
                "node",
                &["MY_API_KEY_VALUE", "console.log"],
            ),
            (
                &["python3", "-c", "import os; print('TOP_SECRET_123')"],
                "python3",
                &["TOP_SECRET_123", "import"],
            ),
            (
                &["cargo", "test", "--", "--nocapture", "MY_TEST_TOKEN=xyz"],
                "cargo test",
                &["MY_TEST_TOKEN", "xyz", "--nocapture"],
            ),
            (
                &["apt-get", "install", "-y", "webkit2gtk-4.1"],
                "apt-get install -y",
                &["webkit2gtk"],
            ),
            (
                &[
                    "/home/user/private-customer-name/bin/aabbccddeeff001122334455",
                    "c2VjcmV0X2Jhc2U2NF9wYXlsb2Fk",
                ],
                "custom-bin",
                &["private-customer-name", "aabbccddeeff", "c2VjcmV0"],
            ),
            (
                &["/tmp/ghp_1234567890abcdef", "--token", "super-secret-value"],
                "custom-bin",
                &["ghp_", "super-secret-value"],
            ),
        ];

        for (argv, expected, forbidden) in cases {
            let redacted = redact_argv(argv).unwrap();
            assert_eq!(redacted, *expected, "argv={argv:?}");
            for secret in *forbidden {
                assert!(
                    !redacted.contains(secret),
                    "leaked '{secret}' in '{redacted}' for argv={argv:?}"
                );
            }
        }
    }

    #[test]
    fn preserves_allowlisted_flags_and_subcommands() {
        assert_eq!(
            redact_argv(&[
                "/usr/local/bin/cargo",
                "build",
                "--release",
                "--all-features",
                "--edition=2021",
                "--manifest-path",
                "/workspace/secret/Cargo.toml",
            ]),
            Some("cargo build --release --all-features --edition=2021".to_string())
        );
        assert_eq!(
            redact_argv(&[
                "git",
                "clone",
                "--depth=1",
                "--single-branch",
                "--filter=blob:none"
            ]),
            Some("git clone --depth=1 --single-branch --filter=blob:none".to_string())
        );
        assert_eq!(
            redact_argv(&["cmake", "-B", "build", "-G", "Ninja", "-DSECRET=foo",]),
            Some("cmake -G Ninja".to_string())
        );
        assert_eq!(
            redact_argv(&["tar", "-c", "-z", "-f", "/tmp/private.tar.gz"]),
            Some("tar -c -z".to_string())
        );
        assert_eq!(
            redact_argv(&["zstd", "-19", "-T4", "--stdout"]),
            Some("zstd -19 -T4 --stdout".to_string())
        );
        assert_eq!(
            redact_argv(&[
                "pnpm",
                "install",
                "--frozen-lockfile",
                "--prefer-offline",
                "--filter",
                "@org/secret"
            ]),
            Some("pnpm install --frozen-lockfile --prefer-offline".to_string())
        );
        assert_eq!(
            redact_argv(&["tsc", "--noEmit"]),
            Some("tsc --noEmit".to_string())
        );
        assert_eq!(
            redact_argv(&["gcc", "-O3", "-c", "-fuse-ld=mold", "/tmp/foo.c"]),
            Some("gcc -O3 -c -fuse-ld=mold".to_string())
        );
    }

    #[test]
    fn extracts_action_slug_and_detects_self_and_shell() {
        let checkout = b"/opt/runner/externals/node20/bin/node\0/opt/runner/_work/_actions/actions/checkout/v4/dist/index.js\0";
        assert_eq!(
            extract_action_slug(checkout),
            Some("actions/checkout".to_string())
        );
        assert_eq!(
            extract_action_slug_and_ref(checkout),
            Some(("actions/checkout".to_string(), Some("v4".to_string())))
        );
        let pinned = b"node\0/work/_actions/actions/checkout/3d3c42e5aac5ba805825da76410c181273ba90b1/dist/index.js\0";
        assert_eq!(
            extract_action_slug_and_ref(pinned),
            Some((
                "actions/checkout".to_string(),
                Some("sha-pinned".to_string())
            ))
        );
        assert!(!is_xray_action_cmdline(checkout));

        let self_cmd = b"node\0/work/_actions/warmstash/xray/v1/dist/pre.js\0";
        assert!(is_xray_action_cmdline(self_cmd));

        let shell_cmd =
            b"/usr/bin/bash\0--noprofile\0--norc\0-e\0-o\0pipefail\0/work/_temp/abc123.sh\0";
        assert!(is_shell_run_wrapper("bash", shell_cmd));
        assert!(!is_shell_run_wrapper("node", shell_cmd));
    }

    #[test]
    fn cmdline_nul_parsing_works() {
        let raw = b"/usr/bin/cargo\0test\0--workspace\0--locked\0";
        assert_eq!(
            redact_cmdline_bytes(raw),
            Some("cargo test --workspace --locked".to_string())
        );
        assert_eq!(redact_cmdline_bytes(b""), None);
    }
}

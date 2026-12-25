//! Linux hardware fingerprinting, `/proc` & PSI sampling, `Runner.Worker` step tracking,
//! and strict allowlist-only `argv` redaction for `warmstash/xray`.

pub mod daemon;
pub mod hardware;
pub mod proc_parsers;
pub mod process_tree;
pub mod redactor;

use std::path::PathBuf;

use thiserror::Error;

/// Errors returned by `xray-sampler` initialization and daemon routines.
#[derive(Debug, Error)]
pub enum SamplerError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported platform for Linux /proc sampler")]
    UnsupportedPlatform,
    #[error("failed to install signal handler: {0}")]
    Signal(std::io::Error),
}

pub use daemon::{run_sampler_daemon, DaemonConfig};
pub use hardware::{
    capture_init_state, capture_init_state_with_groups, load_init_state,
    read_allowed_whole_block_devs, write_json_atomic,
};
pub use process_tree::ProcessTreeTracker;
pub use redactor::{
    extract_action_slug, extract_action_slug_and_ref, redact_argv, redact_cmdline_bytes,
};

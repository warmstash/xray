//! Canonical `v1` telemetry schema and daemon handoff types for `warmstash/xray`.

pub mod schema;
pub mod state;

/// Current canonical JSON schema version (`"1.0"`).
pub const SCHEMA_VERSION: &str = "1.0";

pub use schema::{
    AmdahlBucket, AmdahlSummary, BottleneckBadge, CacheDirInfo, CollectorMeta, DiskTransport,
    FailureAutopsy, Finding, FindingSeverity, GitForensics, HardwareFingerprint, MountInfo,
    MtimeForensics, PhaseBucket, ProcessSpan, RunContext, Sample1Hz, StepNameSource, StepSummary,
    StepWindowKind, StorageTopology, TelemetryLevel, ToolRollup, WorkspaceForensics, XrayReport,
};
pub use state::{
    ApiStepRecord, ApiStepsInput, InitState, MountAvailEnd, PidIdentity, RunContextInput,
    SamplerRunOutput, StageMarker, StepWindow,
};

//! Canonical `v1` telemetry schema and daemon handoff types for `warmstash/xray`.

pub mod schema;
pub mod state;

/// Current canonical JSON schema version (`"1.0"`).
pub const SCHEMA_VERSION: &str = "1.0";

pub use schema::{
    effective_groups, has_group, preset_groups, resolve_collector_groups, ActionRefInfo,
    AmdahlBucket, AmdahlSummary, BottleneckBadge, CacheDirInfo, CargoTimingsSummary, CgroupLimits,
    CollectorGroup, CollectorMeta, CompilerCacheStats, DiskDevSample, DiskDevSummary,
    DiskTransport, FailureAutopsy, Finding, FindingSeverity, GitForensics, HardwareFingerprint,
    LinkerSummary, MachinePlacement, MountInfo, MtimeForensics, NetIfaceSample, NetIfaceSummary,
    NetworkHealthSummary, PassiveRttSample, PhaseBucket, ProcessSpan, RunContext, Sample1Hz,
    StepNameSource, StepSummary, StepWindowKind, StorageTopology, TelemetryLevel, ToolRollup,
    ToolTraces, TurboTraceSummary, WarmstashCacheHandoff, WorkspaceForensics, XrayReport,
};
pub use state::{
    AnnotationEntry, ApiStepRecord, ApiStepsInput, InitState, MountAvailEnd, PidIdentity,
    PlacementHintsInput, RunContextInput, SamplerRunOutput, StageMarker, StepWindow,
};

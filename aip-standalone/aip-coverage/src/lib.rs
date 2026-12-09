//! Live coverage monitor (Sniffer Dog S3).
//!
//! Answers "which sensors can vouch for this observer right now?" with one
//! of four statuses per sensor (live, degraded, lost, blinded) and a
//! [`VerdictCap`]: `CANNOT_PROVE` whenever an expected sensor is not live.
//! There is no output that raises a verdict, and nothing here is evidence
//! that an action executed: coverage says the observer could have seen it.
//!
//! Layout:
//! - [`status`], [`policy`], [`classify`]: pure rules, no clock, no IO.
//! - [`monitor`]: ordered admission of verified health records and
//!   evaluation at a caller-supplied time.
//! - [`snapshot`]: the signed statement and its offline verification.
//! - [`source`]: the only IO, a bounded tail of the collector's health
//!   archive.
//!
//! What "live" rests on: the collector's signed health (state, continuity,
//! attested coverage, the mechanisms declared live in every batch of the
//! epoch). The monitor cannot know more than the collector signed; in
//! particular `IntegrityUnknown` is observer-wide, so every sensor sharing
//! the perf tracepoint gate is reported blinded.

pub mod classify;
pub mod monitor;
pub mod policy;
pub mod snapshot;
pub mod source;
pub mod status;

pub use classify::{classify, live_window, verdict_cap, Basis, SensorReport};
pub use monitor::{Admission, AdmitError, LiveMonitor, MonitorError};
pub use policy::{
    parse_mechanism, MonitorPolicy, PolicyError, DEFAULT_MAX_COVERAGE_LAG_MS,
    DEFAULT_MAX_FUTURE_SKEW_MS, DEFAULT_MAX_HEALTH_AGE_MS,
};
pub use snapshot::{
    sign_snapshot, CoverageSnapshot, HealthBasis, SignedCoverageSnapshot, SnapshotError,
    COVERAGE_SNAPSHOT_DOMAIN, COVERAGE_SNAPSHOT_VERSION,
};
pub use source::{newest_complete_record, HealthArchiveTail, HealthSource, SourceError};
pub use status::{SensorReason, SensorStatus, VerdictCap};

//! The bounds under which the monitor calls a sensor live. Validated once at
//! construction; every bound is carried into the signed snapshot so a reader
//! sees exactly what "live" meant.

use aip_observe::SourceMechanism;
use serde::{Deserialize, Serialize};

/// The collector signs health every 30 s (`aip-collector` `HEALTH_INTERVAL`).
/// Three missed intervals and the observer's last word is too old to be
/// called live.
pub const DEFAULT_MAX_HEALTH_AGE_MS: u64 = 90_000;

/// The probe sends a batch every 2 s by default (`AIP_PROBE_BATCH_INTERVAL_MS`).
/// Coverage ending more than five intervals before the health was signed
/// means the collector is alive but the probe has stopped delivering.
pub const DEFAULT_MAX_COVERAGE_LAG_MS: u64 = 10_000;

/// How far ahead of the monitor's clock a record's `emitted_at_ms` may be
/// before it is refused. Covers ordinary disciplined-clock disagreement;
/// anything larger is not resolved in the record's favour.
pub const DEFAULT_MAX_FUTURE_SKEW_MS: u64 = 2_000;

/// Longest accepted observer id, matching the service's identifier bound.
pub const MAX_OBSERVER_ID_LEN: usize = 256;

/// Why a policy was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    EmptyObserverId,
    ObserverIdTooLong,
    NoExpectedSensors,
    ZeroBound(&'static str),
    /// A skew allowance at least as large as the age bound would let a
    /// future-dated record outlive the freshness check.
    SkewNotBelowAge,
    NegativeClockBudget,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::EmptyObserverId => write!(f, "observer id is empty"),
            PolicyError::ObserverIdTooLong => {
                write!(f, "observer id exceeds {MAX_OBSERVER_ID_LEN} bytes")
            }
            PolicyError::NoExpectedSensors => write!(f, "no expected sensors"),
            PolicyError::ZeroBound(name) => write!(f, "{name} must be greater than zero"),
            PolicyError::SkewNotBelowAge => {
                write!(f, "future skew must be smaller than the health age bound")
            }
            PolicyError::NegativeClockBudget => write!(f, "clock error budget is negative"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// What the monitor watches and the bounds it judges by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorPolicy {
    observer_id: String,
    key_version: u32,
    /// Canonically ordered by mechanism code, no duplicates, never empty.
    expected: Vec<SourceMechanism>,
    max_health_age_ms: u64,
    max_coverage_lag_ms: u64,
    max_future_skew_ms: u64,
    /// `Some(budget)`: the signed clock reading must be synchronized and
    /// within `budget` ms, or every sensor is at most `Degraded`. `None`:
    /// the clock reading is not consulted (recorded in the snapshot).
    max_clock_error_ms: Option<i64>,
}

impl MonitorPolicy {
    /// Build and validate a policy. Fails closed on any bound that would make
    /// "live" vacuous or contradictory.
    pub fn new(
        observer_id: &str,
        key_version: u32,
        expected: &[SourceMechanism],
        max_health_age_ms: u64,
        max_coverage_lag_ms: u64,
        max_future_skew_ms: u64,
        max_clock_error_ms: Option<i64>,
    ) -> Result<Self, PolicyError> {
        if observer_id.is_empty() {
            return Err(PolicyError::EmptyObserverId);
        }
        if observer_id.len() > MAX_OBSERVER_ID_LEN {
            return Err(PolicyError::ObserverIdTooLong);
        }
        if max_health_age_ms == 0 {
            return Err(PolicyError::ZeroBound("max_health_age_ms"));
        }
        if max_coverage_lag_ms == 0 {
            return Err(PolicyError::ZeroBound("max_coverage_lag_ms"));
        }
        if max_future_skew_ms >= max_health_age_ms {
            return Err(PolicyError::SkewNotBelowAge);
        }
        if matches!(max_clock_error_ms, Some(b) if b < 0) {
            return Err(PolicyError::NegativeClockBudget);
        }
        let expected = canonical_set(expected);
        if expected.is_empty() {
            return Err(PolicyError::NoExpectedSensors);
        }
        Ok(Self {
            observer_id: observer_id.to_string(),
            key_version,
            expected,
            max_health_age_ms,
            max_coverage_lag_ms,
            max_future_skew_ms,
            max_clock_error_ms,
        })
    }

    pub fn observer_id(&self) -> &str {
        &self.observer_id
    }
    pub fn key_version(&self) -> u32 {
        self.key_version
    }
    /// Expected sensors, ordered by mechanism code.
    pub fn expected(&self) -> &[SourceMechanism] {
        &self.expected
    }
    pub fn max_health_age_ms(&self) -> u64 {
        self.max_health_age_ms
    }
    pub fn max_coverage_lag_ms(&self) -> u64 {
        self.max_coverage_lag_ms
    }
    pub fn max_future_skew_ms(&self) -> u64 {
        self.max_future_skew_ms
    }
    pub fn max_clock_error_ms(&self) -> Option<i64> {
        self.max_clock_error_ms
    }
}

/// Order mechanisms by their stable code and drop duplicates, so the signed
/// encoding does not depend on the order a caller listed them in.
pub fn canonical_set(mechanisms: &[SourceMechanism]) -> Vec<SourceMechanism> {
    let mut v = mechanisms.to_vec();
    v.sort_by_key(|m| m.code());
    v.dedup();
    v
}

/// Parse a mechanism by its serialized name (`SchedTracepoint`, ...). The
/// names are the ones the collector writes in `covered_by`.
pub fn parse_mechanism(name: &str) -> Option<SourceMechanism> {
    serde_json::from_value(serde_json::Value::String(name.trim().to_string())).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use SourceMechanism::*;

    fn ok(expected: &[SourceMechanism]) -> Result<MonitorPolicy, PolicyError> {
        MonitorPolicy::new("obs", 1, expected, 90_000, 10_000, 2_000, None)
    }

    #[test]
    fn expected_sensors_are_ordered_and_deduplicated() {
        let p = ok(&[
            SockSendTracepoint,
            SchedTracepoint,
            ProcConnector,
            SchedTracepoint,
        ])
        .unwrap();
        assert_eq!(
            p.expected(),
            &[ProcConnector, SchedTracepoint, SockSendTracepoint]
        );
    }

    #[test]
    fn vacuous_or_contradictory_policies_are_refused() {
        assert_eq!(ok(&[]), Err(PolicyError::NoExpectedSensors));
        assert_eq!(
            MonitorPolicy::new("", 1, &[ProcConnector], 90_000, 10_000, 2_000, None),
            Err(PolicyError::EmptyObserverId)
        );
        assert_eq!(
            MonitorPolicy::new(&"x".repeat(257), 1, &[ProcConnector], 1, 1, 0, None),
            Err(PolicyError::ObserverIdTooLong)
        );
        assert_eq!(
            MonitorPolicy::new("o", 1, &[ProcConnector], 0, 10_000, 0, None),
            Err(PolicyError::ZeroBound("max_health_age_ms"))
        );
        assert_eq!(
            MonitorPolicy::new("o", 1, &[ProcConnector], 90_000, 0, 0, None),
            Err(PolicyError::ZeroBound("max_coverage_lag_ms"))
        );
        assert_eq!(
            MonitorPolicy::new("o", 1, &[ProcConnector], 2_000, 10_000, 2_000, None),
            Err(PolicyError::SkewNotBelowAge)
        );
        assert_eq!(
            MonitorPolicy::new("o", 1, &[ProcConnector], 90_000, 10_000, 2_000, Some(-1)),
            Err(PolicyError::NegativeClockBudget)
        );
    }

    #[test]
    fn mechanism_names_parse_as_the_collector_writes_them() {
        assert_eq!(parse_mechanism("SchedTracepoint"), Some(SchedTracepoint));
        assert_eq!(parse_mechanism(" ProcConnector "), Some(ProcConnector));
        assert_eq!(parse_mechanism("sched"), None);
        assert_eq!(parse_mechanism(""), None);
    }
}

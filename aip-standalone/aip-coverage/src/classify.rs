//! Pure classification: one admitted health record, a policy and a time in;
//! per-sensor status out. Reads no clock and no file.
//!
//! Order of the checks is part of the contract: an observer-wide reason that
//! applies is reported before any per-sensor one, and the first that applies
//! wins, so the reported reason is always the most fundamental one.

use aip_observe::{ContinuityStatus, ObserverState, SensorHealth, SourceMechanism};
use aip_types::CoverageWindow;
use serde::{Deserialize, Serialize};

use crate::policy::{canonical_set, MonitorPolicy};
use crate::status::{SensorReason, SensorStatus, VerdictCap};

/// One sensor's line in a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorReport {
    pub sensor: SourceMechanism,
    /// Whether the policy expects this sensor. Only expected sensors bear on
    /// the verdict cap; an unexpected one is reported, never relied on.
    pub expected: bool,
    pub status: SensorStatus,
    pub reason: SensorReason,
}

/// What the monitor knows about its source when it classifies.
#[derive(Debug, Clone, Copy)]
pub enum Basis<'a> {
    /// Nothing has been admitted.
    None,
    /// The last record the source offered was refused; nothing is trusted
    /// until a later valid record is admitted.
    Rejected,
    /// The newest admitted, verified record.
    Admitted(&'a SensorHealth),
}

/// Classify every expected sensor, plus any sensor the health declares that
/// the policy did not expect, at `now_ms` (the monitor's clock).
pub fn classify(policy: &MonitorPolicy, basis: Basis<'_>, now_ms: u64) -> Vec<SensorReport> {
    let mut sensors = policy.expected().to_vec();
    if let Basis::Admitted(h) = basis {
        sensors.extend_from_slice(&h.covered_by);
    }
    canonical_set(&sensors)
        .into_iter()
        .map(|sensor| {
            let reason = reason_for(policy, basis, sensor, now_ms);
            SensorReport {
                sensor,
                expected: policy.expected().contains(&sensor),
                status: reason.status(),
                reason,
            }
        })
        .collect()
}

/// The cap a set of reports imposes: `CannotProve` unless every expected
/// sensor is live. A policy always expects at least one sensor, so an empty
/// or all-unexpected report list cannot produce `NotCapped`.
pub fn verdict_cap(reports: &[SensorReport]) -> VerdictCap {
    let expected: Vec<&SensorReport> = reports.iter().filter(|r| r.expected).collect();
    if !expected.is_empty() && expected.iter().all(|r| r.status == SensorStatus::Live) {
        VerdictCap::NotCapped
    } else {
        VerdictCap::CannotProve
    }
}

/// The window the snapshot may name as live: the attested coverage, and
/// only when the cap is `NotCapped`. Never a window the observer did not
/// itself sign.
pub fn live_window(basis: Basis<'_>, cap: VerdictCap) -> Option<CoverageWindow> {
    match (basis, cap) {
        (Basis::Admitted(h), VerdictCap::NotCapped) => h.attested_coverage,
        _ => None,
    }
}

fn reason_for(
    policy: &MonitorPolicy,
    basis: Basis<'_>,
    sensor: SourceMechanism,
    now_ms: u64,
) -> SensorReason {
    let h = match basis {
        Basis::None => return SensorReason::NoHealthAdmitted,
        Basis::Rejected => return SensorReason::SourceRejected,
        Basis::Admitted(h) => h,
    };
    if let Some(r) = freshness(policy, h, now_ms) {
        return r;
    }
    if let Some(r) = observer_state(h, sensor) {
        return r;
    }
    if h.continuity != ContinuityStatus::Verified {
        return SensorReason::ContinuityNotVerified;
    }
    if let Some(budget) = policy.max_clock_error_ms() {
        if !h.clock.is_some_and(|c| c.within(budget)) {
            return SensorReason::ClockUndisciplined;
        }
    }
    let Some(window) = h.attested_coverage else {
        return SensorReason::NoAttestedCoverage;
    };
    // Lag is measured against the record's own emission time, not the
    // monitor's clock: the freshness check above already bounds how old the
    // record is, and this one bounds how long the probe had been silent when
    // the collector signed it. `saturating_sub`: coverage ending after the
    // emission (not expected) is zero lag, not an underflow.
    if h.emitted_at_ms.saturating_sub(window.to_ms) > policy.max_coverage_lag_ms() {
        return SensorReason::CoverageStale;
    }
    if !h.covered_by.contains(&sensor) {
        return SensorReason::NotInCoveredBy;
    }
    SensorReason::Live
}

/// Age bound in both directions. A record from the monitor's future is not
/// trusted beyond the skew allowance; one older than the age bound is the
/// past, however valid its signature.
fn freshness(policy: &MonitorPolicy, h: &SensorHealth, now_ms: u64) -> Option<SensorReason> {
    if h.emitted_at_ms > now_ms.saturating_add(policy.max_future_skew_ms()) {
        return Some(SensorReason::HealthFromFuture);
    }
    if now_ms.saturating_sub(h.emitted_at_ms) > policy.max_health_age_ms() {
        return Some(SensorReason::HealthStale);
    }
    None
}

/// The observer's own state. `IntegrityUnknown` is observer-wide in the
/// signed health; the monitor cannot tell which tracepoint was gated, so it
/// marks every gate-sharing sensor blinded and every other one degraded.
fn observer_state(h: &SensorHealth, sensor: SourceMechanism) -> Option<SensorReason> {
    match h.state {
        ObserverState::Active => None,
        ObserverState::Quarantined => Some(SensorReason::ObserverQuarantined),
        ObserverState::Degraded => Some(SensorReason::ObserverDegraded),
        ObserverState::Recovering => Some(SensorReason::ObserverRecovering),
        ObserverState::ContinuityUnverified => Some(SensorReason::ContinuityUnverified),
        ObserverState::IntegrityUnknown if sensor.shares_perf_tracepoint_gate() => {
            Some(SensorReason::IntegrityUnknownGateShared)
        }
        ObserverState::IntegrityUnknown => Some(SensorReason::IntegrityUnknownOther),
    }
}

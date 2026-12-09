//! Per-sensor status and the single reason behind it.
//!
//! Every reason maps to exactly one status ([`SensorReason::status`]), so the
//! status a caller reads can never disagree with the reason it is given.

use serde::{Deserialize, Serialize};

/// What the monitor can say about one sensor (one observation mechanism) at
/// the moment of evaluation. Only `Live` leaves a verdict uncapped; the other
/// three cap every verdict that depends on the sensor at `CANNOT_PROVE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorStatus {
    /// Fresh, verified health from an `Active` observer whose coverage epoch
    /// declared this sensor live in every batch, ending recently.
    Live,
    /// The observer is alive but cannot vouch for its window at full
    /// strength (a gap, a restart, an undisciplined clock, an unverified
    /// chain).
    Degraded,
    /// No usable statement exists: no health, stale health, a rejected
    /// record, a silent probe, or a sensor absent from the coverage epoch.
    Lost,
    /// The sensor shares the perf tracepoint submission gate and the observer
    /// reported it could not establish that gate was clear: its silence may
    /// be suppression, with no loss accounting.
    Blinded,
}

impl SensorStatus {
    /// Stable code for the canonical (signed) encoding.
    pub fn code(&self) -> u8 {
        match self {
            SensorStatus::Live => 0x01,
            SensorStatus::Degraded => 0x02,
            SensorStatus::Lost => 0x03,
            SensorStatus::Blinded => 0x04,
        }
    }
}

/// Why a sensor has the status it has. Each is a statement about the
/// observer, never about the workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensorReason {
    /// Every condition for `Live` held.
    Live,
    /// The monitor has admitted no health record for this observer.
    NoHealthAdmitted,
    /// The most recent record the source offered was refused (signature,
    /// identity, regression, equivocation, or a time ahead of the monitor).
    /// Fails closed until a later valid record is admitted.
    SourceRejected,
    /// The newest admitted health is older than the policy allows.
    HealthStale,
    /// The newest admitted health claims a time ahead of the monitor's clock
    /// beyond the allowed skew.
    HealthFromFuture,
    /// The observer's integrity failed arithmetically.
    ObserverQuarantined,
    /// The observer reported itself degraded.
    ObserverDegraded,
    /// The observer restarted and has not re-established continuity.
    ObserverRecovering,
    /// The observer resumed without a verifiable link to prior state.
    ContinuityUnverified,
    /// The observer reported `Active` but its chain status is not `Verified`;
    /// the monitor does not resolve the contradiction in its favour.
    ContinuityNotVerified,
    /// The policy requires a disciplined collector clock and the signed
    /// reading is absent or outside the budget.
    ClockUndisciplined,
    /// `IntegrityUnknown` and this sensor shares the perf tracepoint gate.
    IntegrityUnknownGateShared,
    /// `IntegrityUnknown` and this sensor does not share the gate; the
    /// observer as a whole still cannot vouch at full strength.
    IntegrityUnknownOther,
    /// The observer is `Active` but vouches for no coverage window.
    NoAttestedCoverage,
    /// The attested coverage ends too long before the health was emitted:
    /// the collector is alive but the probe has stopped delivering.
    CoverageStale,
    /// The sensor was not declared live in every batch of the coverage epoch.
    NotInCoveredBy,
}

impl SensorReason {
    /// The status this reason implies. The only place the mapping exists.
    pub fn status(&self) -> SensorStatus {
        match self {
            SensorReason::Live => SensorStatus::Live,
            SensorReason::ObserverDegraded
            | SensorReason::ObserverRecovering
            | SensorReason::ContinuityUnverified
            | SensorReason::ContinuityNotVerified
            | SensorReason::ClockUndisciplined
            | SensorReason::IntegrityUnknownOther => SensorStatus::Degraded,
            SensorReason::IntegrityUnknownGateShared => SensorStatus::Blinded,
            SensorReason::NoHealthAdmitted
            | SensorReason::SourceRejected
            | SensorReason::HealthStale
            | SensorReason::HealthFromFuture
            | SensorReason::ObserverQuarantined
            | SensorReason::NoAttestedCoverage
            | SensorReason::CoverageStale
            | SensorReason::NotInCoveredBy => SensorStatus::Lost,
        }
    }

    /// Stable code for the canonical (signed) encoding.
    pub fn code(&self) -> u8 {
        match self {
            SensorReason::Live => 0x01,
            SensorReason::NoHealthAdmitted => 0x02,
            SensorReason::SourceRejected => 0x03,
            SensorReason::HealthStale => 0x04,
            SensorReason::HealthFromFuture => 0x05,
            SensorReason::ObserverQuarantined => 0x06,
            SensorReason::ObserverDegraded => 0x07,
            SensorReason::ObserverRecovering => 0x08,
            SensorReason::ContinuityUnverified => 0x09,
            SensorReason::ContinuityNotVerified => 0x0a,
            SensorReason::ClockUndisciplined => 0x0b,
            SensorReason::IntegrityUnknownGateShared => 0x0c,
            SensorReason::IntegrityUnknownOther => 0x0d,
            SensorReason::NoAttestedCoverage => 0x0e,
            SensorReason::CoverageStale => 0x0f,
            SensorReason::NotInCoveredBy => 0x10,
        }
    }

    /// Every reason, for exhaustive tests.
    pub const ALL: [SensorReason; 16] = [
        SensorReason::Live,
        SensorReason::NoHealthAdmitted,
        SensorReason::SourceRejected,
        SensorReason::HealthStale,
        SensorReason::HealthFromFuture,
        SensorReason::ObserverQuarantined,
        SensorReason::ObserverDegraded,
        SensorReason::ObserverRecovering,
        SensorReason::ContinuityUnverified,
        SensorReason::ContinuityNotVerified,
        SensorReason::ClockUndisciplined,
        SensorReason::IntegrityUnknownGateShared,
        SensorReason::IntegrityUnknownOther,
        SensorReason::NoAttestedCoverage,
        SensorReason::CoverageStale,
        SensorReason::NotInCoveredBy,
    ];
}

/// The most a coverage snapshot allows a verdict to be. Coverage can lower a
/// verdict; there is no value that raises one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictCap {
    /// At least one expected sensor is not live: any verdict resting on the
    /// window is at most `CANNOT_PROVE`.
    CannotProve,
    /// Every expected sensor is live. The reconciler's verdict stands on its
    /// own evidence; this snapshot adds nothing to it.
    NotCapped,
}

impl VerdictCap {
    /// Stable code for the canonical (signed) encoding.
    pub fn code(&self) -> u8 {
        match self {
            VerdictCap::CannotProve => 0x01,
            VerdictCap::NotCapped => 0x02,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn reason_codes_are_distinct_and_cover_every_reason() {
        let codes: HashSet<u8> = SensorReason::ALL.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), SensorReason::ALL.len());
    }

    #[test]
    fn only_the_live_reason_is_live() {
        for r in SensorReason::ALL {
            assert_eq!(
                r.status() == SensorStatus::Live,
                r == SensorReason::Live,
                "{r:?}"
            );
        }
    }

    #[test]
    fn blinded_is_reserved_for_a_shared_gate() {
        for r in SensorReason::ALL {
            assert_eq!(
                r.status() == SensorStatus::Blinded,
                r == SensorReason::IntegrityUnknownGateShared,
                "{r:?}"
            );
        }
    }

    #[test]
    fn status_and_cap_codes_are_distinct() {
        let s: HashSet<u8> = [
            SensorStatus::Live,
            SensorStatus::Degraded,
            SensorStatus::Lost,
            SensorStatus::Blinded,
        ]
        .iter()
        .map(|s| s.code())
        .collect();
        assert_eq!(s.len(), 4);
        assert_ne!(VerdictCap::CannotProve.code(), VerdictCap::NotCapped.code());
    }
}

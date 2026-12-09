//! The classification rules, one condition at a time, with both sides of
//! every bound, and an exhaustive check that nothing but a fully healthy
//! record leaves a verdict uncapped.

mod common;

use aip_coverage::{
    classify, verdict_cap, Basis, MonitorPolicy, SensorReason, SensorReport, SensorStatus,
    VerdictCap,
};
use aip_observe::{AttestedClock, ContinuityStatus, ObserverState, SensorHealth, SourceMechanism};
use common::*;

fn reports(h: &SensorHealth, now: u64) -> Vec<SensorReport> {
    classify(&policy(), Basis::Admitted(h), now)
}

fn reason_of(r: &[SensorReport], m: SourceMechanism) -> SensorReason {
    r.iter().find(|x| x.sensor == m).unwrap().reason
}

fn all_expected(r: &[SensorReport], reason: SensorReason) {
    for x in r.iter().filter(|x| x.expected) {
        assert_eq!(x.reason, reason, "{:?}", x.sensor);
        assert_eq!(x.status, reason.status());
    }
}

#[test]
fn a_fresh_active_record_makes_every_declared_sensor_live() {
    let h = healthy(T0);
    let r = reports(&h, T0 + 5_000);
    assert_eq!(r.len(), EXPECTED.len());
    all_expected(&r, SensorReason::Live);
    assert_eq!(verdict_cap(&r), VerdictCap::NotCapped);
}

#[test]
fn nothing_admitted_or_a_rejected_source_is_lost_and_capped() {
    let none = classify(&policy(), Basis::None, T0);
    all_expected(&none, SensorReason::NoHealthAdmitted);
    assert_eq!(verdict_cap(&none), VerdictCap::CannotProve);
    let rej = classify(&policy(), Basis::Rejected, T0);
    all_expected(&rej, SensorReason::SourceRejected);
    assert_eq!(verdict_cap(&rej), VerdictCap::CannotProve);
}

#[test]
fn health_age_bound_is_inclusive_and_staleness_is_lost() {
    let h = healthy(T0);
    all_expected(&reports(&h, T0 + AGE), SensorReason::Live);
    let stale = reports(&h, T0 + AGE + 1);
    all_expected(&stale, SensorReason::HealthStale);
    assert_eq!(verdict_cap(&stale), VerdictCap::CannotProve);
}

#[test]
fn a_record_from_the_monitors_future_is_not_live() {
    let h = healthy(T0 + 2_001);
    all_expected(&reports(&h, T0), SensorReason::HealthFromFuture);
    // Within the skew allowance it is accepted.
    all_expected(&reports(&healthy(T0 + 2_000), T0), SensorReason::Live);
}

#[test]
fn observer_states_map_to_their_statuses() {
    for (state, reason) in [
        (ObserverState::Degraded, SensorReason::ObserverDegraded),
        (ObserverState::Recovering, SensorReason::ObserverRecovering),
        (
            ObserverState::ContinuityUnverified,
            SensorReason::ContinuityUnverified,
        ),
        (
            ObserverState::Quarantined,
            SensorReason::ObserverQuarantined,
        ),
    ] {
        let mut h = healthy(T0);
        h.state = state;
        let r = reports(&h, T0);
        all_expected(&r, reason);
        assert_eq!(verdict_cap(&r), VerdictCap::CannotProve, "{state:?}");
    }
}

#[test]
fn integrity_unknown_blinds_gate_sharing_sensors_and_degrades_the_rest() {
    let mut h = healthy(T0);
    h.state = ObserverState::IntegrityUnknown;
    let r = reports(&h, T0);
    assert_eq!(
        reason_of(&r, SourceMechanism::SchedTracepoint),
        SensorReason::IntegrityUnknownGateShared
    );
    assert_eq!(
        reason_of(&r, SourceMechanism::SockStateTracepoint),
        SensorReason::IntegrityUnknownGateShared
    );
    assert_eq!(
        reason_of(&r, SourceMechanism::ProcConnector),
        SensorReason::IntegrityUnknownOther
    );
    let blinded = r
        .iter()
        .filter(|x| x.status == SensorStatus::Blinded)
        .count();
    assert_eq!(blinded, 2);
    assert_eq!(verdict_cap(&r), VerdictCap::CannotProve);
}

#[test]
fn active_with_an_unverified_chain_is_not_resolved_in_its_favour() {
    for c in [
        ContinuityStatus::GapObserved,
        ContinuityStatus::Unverified,
        ContinuityStatus::Broken,
    ] {
        let mut h = healthy(T0);
        h.continuity = c;
        all_expected(&reports(&h, T0), SensorReason::ContinuityNotVerified);
    }
}

#[test]
fn a_clock_budget_requires_a_signed_disciplined_reading() {
    let p =
        MonitorPolicy::new(OBSERVER, KEY_VERSION, &EXPECTED, AGE, LAG, 2_000, Some(10)).unwrap();
    let mut h = healthy(T0);
    all_expected(&classify(&p, Basis::Admitted(&h), T0), SensorReason::Live);
    h.clock = None;
    all_expected(
        &classify(&p, Basis::Admitted(&h), T0),
        SensorReason::ClockUndisciplined,
    );
    h.clock = Some(AttestedClock {
        synchronized: false,
        max_error_us: 1,
        state: 5,
    });
    all_expected(
        &classify(&p, Basis::Admitted(&h), T0),
        SensorReason::ClockUndisciplined,
    );
    h.clock = Some(AttestedClock {
        synchronized: true,
        max_error_us: 10_001,
        state: 0,
    });
    all_expected(
        &classify(&p, Basis::Admitted(&h), T0),
        SensorReason::ClockUndisciplined,
    );
    // Without a budget the reading is not consulted.
    all_expected(&reports(&h, T0), SensorReason::Live);
}

#[test]
fn active_without_attested_coverage_is_lost() {
    let mut h = healthy(T0);
    h.attested_coverage = None;
    all_expected(&reports(&h, T0), SensorReason::NoAttestedCoverage);
}

#[test]
fn coverage_lag_bound_is_inclusive_and_a_silent_probe_is_lost() {
    let mut h = healthy(T0);
    h.attested_coverage = Some(aip_types::CoverageWindow {
        from_ms: T0 - 60_000,
        to_ms: T0 - LAG,
    });
    all_expected(&reports(&h, T0), SensorReason::Live);
    h.attested_coverage = Some(aip_types::CoverageWindow {
        from_ms: T0 - 60_000,
        to_ms: T0 - LAG - 1,
    });
    all_expected(&reports(&h, T0), SensorReason::CoverageStale);
}

#[test]
fn an_expected_sensor_missing_from_the_epoch_is_lost_and_caps() {
    let mut h = healthy(T0);
    h.covered_by = vec![
        SourceMechanism::SchedTracepoint,
        SourceMechanism::ProcConnector,
    ];
    let r = reports(&h, T0);
    assert_eq!(
        reason_of(&r, SourceMechanism::SockStateTracepoint),
        SensorReason::NotInCoveredBy
    );
    assert_eq!(
        reason_of(&r, SourceMechanism::SchedTracepoint),
        SensorReason::Live
    );
    assert_eq!(verdict_cap(&r), VerdictCap::CannotProve);
}

#[test]
fn an_unexpected_declared_sensor_is_reported_but_never_relied_on() {
    let mut h = healthy(T0);
    h.covered_by.push(SourceMechanism::SockSendTracepoint);
    let r = reports(&h, T0);
    let extra = r
        .iter()
        .find(|x| x.sensor == SourceMechanism::SockSendTracepoint)
        .unwrap();
    assert!(!extra.expected);
    assert_eq!(extra.status, SensorStatus::Live);
    assert_eq!(verdict_cap(&r), VerdictCap::NotCapped);
    // And it cannot stand in for a missing expected one.
    h.covered_by
        .retain(|m| *m != SourceMechanism::ProcConnector);
    assert_eq!(verdict_cap(&reports(&h, T0)), VerdictCap::CannotProve);
}

#[test]
fn reports_are_ordered_by_mechanism_code_whatever_the_declaration_order() {
    let mut h = healthy(T0);
    h.covered_by.reverse();
    let codes: Vec<u8> = reports(&h, T0).iter().map(|x| x.sensor.code()).collect();
    let mut sorted = codes.clone();
    sorted.sort_unstable();
    assert_eq!(codes, sorted);
}

/// Exhaustive over every observer state, chain status, coverage presence,
/// clock reading and age: `NotCapped` appears exactly when every condition
/// for live holds, and in no other combination. Coverage cannot raise a
/// verdict through any path the grid can reach.
#[test]
fn only_a_fully_healthy_fresh_record_leaves_a_verdict_uncapped() {
    let states = [
        ObserverState::Active,
        ObserverState::Degraded,
        ObserverState::Recovering,
        ObserverState::ContinuityUnverified,
        ObserverState::Quarantined,
        ObserverState::IntegrityUnknown,
    ];
    let chains = [
        ContinuityStatus::Verified,
        ContinuityStatus::GapObserved,
        ContinuityStatus::Unverified,
        ContinuityStatus::Broken,
    ];
    let p =
        MonitorPolicy::new(OBSERVER, KEY_VERSION, &EXPECTED, AGE, LAG, 2_000, Some(10)).unwrap();
    let mut uncapped = 0;
    let mut combos = 0;
    for state in states {
        for chain in chains {
            for has_cov in [true, false] {
                for synced in [true, false] {
                    for now in [T0, T0 + AGE + 1] {
                        let mut h = healthy(T0);
                        h.state = state;
                        h.continuity = chain;
                        if !has_cov {
                            h.attested_coverage = None;
                        }
                        h.clock.as_mut().unwrap().synchronized = synced;
                        let r = classify(&p, Basis::Admitted(&h), now);
                        let healthy_combo = state == ObserverState::Active
                            && chain == ContinuityStatus::Verified
                            && has_cov
                            && synced
                            && now == T0;
                        combos += 1;
                        if verdict_cap(&r) == VerdictCap::NotCapped {
                            uncapped += 1;
                            assert!(
                                healthy_combo,
                                "{state:?} {chain:?} {has_cov} {synced} {now}"
                            );
                        } else {
                            assert!(!healthy_combo);
                        }
                        if state != ObserverState::Active || now != T0 {
                            assert!(r.iter().all(|x| x.status != SensorStatus::Live));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(combos, 6 * 4 * 2 * 2 * 2);
    assert_eq!(uncapped, 1);
}

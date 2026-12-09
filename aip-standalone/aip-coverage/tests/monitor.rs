//! Admission: what the monitor accepts as its basis, what it refuses, and
//! that every refusal fails closed until a newer valid record arrives.

mod common;

use aip_coverage::{
    Admission, AdmitError, LiveMonitor, MonitorError, SensorReason, SensorStatus, VerdictCap,
};
use common::*;

fn monitor() -> LiveMonitor {
    LiveMonitor::new(policy(), &public_key(&SEED)).unwrap()
}

fn all_lost(m: &LiveMonitor, now: u64, reason: SensorReason) {
    let s = m.evaluate(now);
    assert_eq!(s.verdict_cap, VerdictCap::CannotProve);
    assert_eq!(s.live_window, None);
    for r in &s.sensors {
        assert_eq!(r.reason, reason, "{:?}", r.sensor);
        assert_eq!(r.status, SensorStatus::Lost);
    }
}

#[test]
fn a_monitor_needs_a_32_byte_anchor() {
    assert_eq!(
        LiveMonitor::new(policy(), &[0u8; 31]).err(),
        Some(MonitorError::PublicKeyLength(31))
    );
}

#[test]
fn before_any_record_every_sensor_is_lost() {
    all_lost(&monitor(), T0, SensorReason::NoHealthAdmitted);
}

#[test]
fn a_valid_record_is_admitted_and_evaluated_live() {
    let mut m = monitor();
    let rec = sign(healthy(T0));
    assert_eq!(m.admit(&rec, T0 + 10), Ok(Admission::New));
    let s = m.evaluate(T0 + 10);
    assert_eq!(s.verdict_cap, VerdictCap::NotCapped);
    assert_eq!(s.live_window, rec.health.attested_coverage);
    let b = s.basis.unwrap();
    assert_eq!(b.digest, rec.health.digest());
    assert_eq!(b.emitted_at_ms, T0);
    assert!(!s.source_rejected);
    assert_eq!(m.admit(&rec, T0 + 20), Ok(Admission::Unchanged));
}

#[test]
fn an_admitted_record_stops_being_live_as_it_ages() {
    let mut m = monitor();
    m.admit(&sign(healthy(T0)), T0).unwrap();
    assert_eq!(m.evaluate(T0 + AGE).verdict_cap, VerdictCap::NotCapped);
    all_lost(&m, T0 + AGE + 1, SensorReason::HealthStale);
}

#[test]
fn a_historical_record_offered_first_is_admitted_but_never_live() {
    // A replayed archive whose newest record is a day old: the signature is
    // valid, so it is admitted as the basis, and it is reported stale.
    let mut m = monitor();
    let day = 86_400_000;
    assert_eq!(m.admit(&sign(healthy(T0)), T0 + day), Ok(Admission::New));
    all_lost(&m, T0 + day, SensorReason::HealthStale);
}

#[test]
fn a_record_older_than_the_admitted_one_is_refused_and_fails_closed() {
    let mut m = monitor();
    m.admit(&sign(healthy(T0 + 30_000)), T0 + 30_000).unwrap();
    let err = m.admit(&sign(healthy(T0)), T0 + 31_000).unwrap_err();
    assert_eq!(
        err,
        AdmitError::Regressed {
            emitted_at_ms: T0,
            admitted_ms: T0 + 30_000
        }
    );
    all_lost(&m, T0 + 31_000, SensorReason::SourceRejected);
    // The basis is still reported, and held out.
    let s = m.evaluate(T0 + 31_000);
    assert!(s.source_rejected);
    assert_eq!(s.basis.unwrap().emitted_at_ms, T0 + 30_000);
}

#[test]
fn two_different_records_for_one_instant_are_equivocation() {
    let mut m = monitor();
    m.admit(&sign(healthy(T0)), T0).unwrap();
    let mut other = healthy(T0);
    other.sequence += 1;
    assert_eq!(
        m.admit(&sign(other), T0),
        Err(AdmitError::Equivocation { emitted_at_ms: T0 })
    );
    all_lost(&m, T0, SensorReason::SourceRejected);
}

#[test]
fn a_record_dated_ahead_of_the_monitor_is_refused() {
    let mut m = monitor();
    let err = m.admit(&sign(healthy(T0 + 2_001)), T0).unwrap_err();
    assert!(matches!(err, AdmitError::FromFuture { .. }));
    all_lost(&m, T0, SensorReason::SourceRejected);
}

#[test]
fn identity_and_signature_failures_are_refused() {
    let mut h = healthy(T0);
    h.observer_id = "someone-else".into();
    assert!(matches!(
        monitor().admit(&sign(h), T0),
        Err(AdmitError::WrongObserver { .. })
    ));

    let mut h = healthy(T0);
    h.key_version = 2;
    assert_eq!(
        monitor().admit(&sign(h), T0),
        Err(AdmitError::WrongKeyVersion { got: 2 })
    );

    // Signed by a key the monitor does not anchor.
    assert!(matches!(
        monitor().admit(&sign_with(&OTHER_SEED, healthy(T0)), T0),
        Err(AdmitError::Signature(_))
    ));

    // Edited after signing: a degraded record relabelled active.
    let mut h = healthy(T0);
    h.state = aip_observe::ObserverState::Degraded;
    let mut rec = sign(h);
    rec.health.state = aip_observe::ObserverState::Active;
    let mut m = monitor();
    assert!(matches!(m.admit(&rec, T0), Err(AdmitError::Signature(_))));
    all_lost(&m, T0, SensorReason::SourceRejected);
}

#[test]
fn a_rejection_holds_until_a_newer_valid_record_and_a_re_offer_does_not_clear_it() {
    let mut m = monitor();
    let good = sign(healthy(T0));
    m.admit(&good, T0).unwrap();
    m.admit(&sign_with(&OTHER_SEED, healthy(T0 + 1_000)), T0 + 1_000)
        .unwrap_err();
    assert_eq!(m.admit(&good, T0 + 1_000), Ok(Admission::Unchanged));
    all_lost(&m, T0 + 1_000, SensorReason::SourceRejected);
    assert_eq!(
        m.admit(&sign(healthy(T0 + 2_000)), T0 + 2_000),
        Ok(Admission::New)
    );
    assert!(m.rejection().is_none());
    assert_eq!(m.evaluate(T0 + 2_000).verdict_cap, VerdictCap::NotCapped);
}

#[test]
fn an_unreadable_source_fails_closed() {
    let mut m = monitor();
    m.admit(&sign(healthy(T0)), T0).unwrap();
    m.note_unreadable("permission denied");
    assert_eq!(
        m.rejection(),
        Some(&AdmitError::Unreadable("permission denied".into()))
    );
    all_lost(&m, T0, SensorReason::SourceRejected);
}

#[test]
fn evaluation_is_deterministic() {
    let mut m = monitor();
    m.admit(&sign(healthy(T0)), T0).unwrap();
    assert_eq!(m.evaluate(T0 + 7), m.evaluate(T0 + 7));
    assert_eq!(
        m.evaluate(T0 + 7).canonical_bytes(),
        m.evaluate(T0 + 7).canonical_bytes()
    );
}

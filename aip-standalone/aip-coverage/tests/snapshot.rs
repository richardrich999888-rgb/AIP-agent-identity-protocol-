//! The signed snapshot: verifies under the monitor's anchor only, binds every
//! field a reader acts on, and survives a JSON round trip.

mod common;

use aip_coverage::{sign_snapshot, LiveMonitor, SensorStatus, SnapshotError, VerdictCap};
use aip_crypto::custody::InMemoryCustodian;
use common::*;

const MONITOR_SEED: [u8; 32] = [11u8; 32];

/// One post-signing edit to a snapshot.
type Edit = Box<dyn Fn(&mut aip_coverage::CoverageSnapshot)>;

fn signer() -> InMemoryCustodian {
    InMemoryCustodian::new(&MONITOR_SEED, &public_key(&MONITOR_SEED)).unwrap()
}

fn live_snapshot() -> aip_coverage::SignedCoverageSnapshot {
    let mut m = LiveMonitor::new(policy(), &public_key(&SEED)).unwrap();
    m.admit(&sign(healthy(T0)), T0).unwrap();
    sign_snapshot(m.evaluate(T0 + 1), &signer()).unwrap()
}

#[test]
fn a_signed_snapshot_verifies_under_the_monitor_anchor() {
    let s = live_snapshot();
    assert_eq!(s.verify(&public_key(&MONITOR_SEED)), Ok(()));
}

#[test]
fn the_embedded_key_is_never_the_anchor() {
    let s = live_snapshot();
    assert_eq!(
        s.verify(&public_key(&OTHER_SEED)),
        Err(SnapshotError::UnexpectedSigner)
    );
}

#[test]
fn every_field_a_reader_acts_on_is_bound() {
    let anchor = public_key(&MONITOR_SEED);
    let edits: Vec<Edit> = vec![
        Box::new(|s| s.verdict_cap = VerdictCap::CannotProve),
        Box::new(|s| s.sensors[0].status = SensorStatus::Degraded),
        Box::new(|s| s.sensors[0].expected = false),
        Box::new(|s| s.evaluated_at_ms += 1),
        Box::new(|s| s.max_health_age_ms += 1),
        Box::new(|s| s.max_coverage_lag_ms += 1),
        Box::new(|s| s.max_clock_error_ms = Some(1)),
        Box::new(|s| s.source_rejected = true),
        Box::new(|s| s.live_window = None),
        Box::new(|s| s.basis.as_mut().unwrap().digest[0] ^= 1),
        Box::new(|s| s.basis.as_mut().unwrap().emitted_at_ms += 1),
        Box::new(|s| s.observer_id.push('x')),
        Box::new(|s| s.sensors.pop().map(|_| ()).unwrap()),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut s = live_snapshot();
        edit(&mut s.snapshot);
        assert_eq!(
            s.verify(&anchor),
            Err(SnapshotError::SignatureInvalid),
            "edit {i}"
        );
    }
}

#[test]
fn a_truncated_signature_is_refused() {
    let mut s = live_snapshot();
    s.signature.pop();
    assert_eq!(
        s.verify(&public_key(&MONITOR_SEED)),
        Err(SnapshotError::SignatureLength(63))
    );
}

#[test]
fn json_round_trip_preserves_the_signature() {
    let s = live_snapshot();
    let text = serde_json::to_string(&s).unwrap();
    let back: aip_coverage::SignedCoverageSnapshot = serde_json::from_str(&text).unwrap();
    assert_eq!(back, s);
    assert_eq!(back.verify(&public_key(&MONITOR_SEED)), Ok(()));
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["snapshot"]["verdict_cap"], "NOT_CAPPED");
    assert_eq!(v["snapshot"]["sensors"][0]["status"], "live");
}

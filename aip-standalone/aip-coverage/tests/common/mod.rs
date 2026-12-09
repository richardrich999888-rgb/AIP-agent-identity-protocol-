//! Shared fixtures: real `SensorHealth` records signed under a fixed key.
//! The key seed is a constant, so every test is reproducible; the signature
//! envelope's nonce comes from `aip_crypto::sign_ed25519` and does not
//! affect any outcome checked here.
#![allow(dead_code)]

use aip_coverage::{MonitorPolicy, DEFAULT_MAX_FUTURE_SKEW_MS};
use aip_observe::{
    AttestedClock, ContinuityStatus, ObserverState, ProbePolicy, SensorHealth, SignedSensorHealth,
    SourceMechanism, OBSERVE_PROTOCOL_VERSION,
};
use aip_types::CoverageWindow;

pub const OBSERVER: &str = "collector.test";
pub const KEY_VERSION: u32 = 1;
pub const SEED: [u8; 32] = [7u8; 32];
pub const OTHER_SEED: [u8; 32] = [9u8; 32];
pub const AGE: u64 = 90_000;
pub const LAG: u64 = 10_000;
/// A fixed epoch for every test: no wall clock is read.
pub const T0: u64 = 1_800_000_000_000;

pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    aip_crypto::public_key_from_private(seed).unwrap()
}

pub const EXPECTED: [SourceMechanism; 3] = [
    SourceMechanism::ProcConnector,
    SourceMechanism::SchedTracepoint,
    SourceMechanism::SockStateTracepoint,
];

pub fn policy() -> MonitorPolicy {
    MonitorPolicy::new(
        OBSERVER,
        KEY_VERSION,
        &EXPECTED,
        AGE,
        LAG,
        DEFAULT_MAX_FUTURE_SKEW_MS,
        None,
    )
    .unwrap()
}

/// A healthy record emitted at `at`: Active, chain verified, coverage ending
/// 1 s before emission, every expected sensor declared.
pub fn healthy(at: u64) -> SensorHealth {
    SensorHealth {
        version: OBSERVE_PROTOCOL_VERSION,
        observer_id: OBSERVER.into(),
        key_version: KEY_VERSION,
        state: ObserverState::Active,
        continuity: ContinuityStatus::Verified,
        probe_policy: ProbePolicy::RegisteredOnly,
        sequence: 42,
        head: [3u8; 32],
        last_batch_id: Some([4u8; 16]),
        attested_coverage: Some(CoverageWindow {
            from_ms: at - 60_000,
            to_ms: at - 1_000,
        }),
        covered_by: EXPECTED.to_vec(),
        emitted_at_ms: at,
        clock: Some(AttestedClock {
            synchronized: true,
            max_error_us: 5_000,
            state: 0,
        }),
    }
}

pub fn sign_with(seed: &[u8; 32], h: SensorHealth) -> SignedSensorHealth {
    let attestation = aip_crypto::sign_ed25519(seed, &h.observer_id, &h.canonical_bytes()).unwrap();
    SignedSensorHealth {
        health: h,
        attestation,
    }
}

pub fn sign(h: SensorHealth) -> SignedSensorHealth {
    sign_with(&SEED, h)
}

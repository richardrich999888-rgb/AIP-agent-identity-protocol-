//! The coverage snapshot and its signature.
//!
//! The snapshot is signed by the monitor (the service's key), not by the
//! collector: it is the monitor's statement of what the collector's newest
//! verified health supported at one instant, under stated bounds. It names
//! the digest of the health record it rests on, so a reader holding that
//! record can recompute every line. It is never evidence that anything
//! executed.

use aip_crypto::custody::{CustodyError, RawSigner};
use aip_crypto::verify_ed25519_raw;
use aip_observe::ObserverState;
use aip_types::canonical::{put_domain, put_str, put_u16, put_u32, put_u64, put_u8};
use aip_types::CoverageWindow;
use serde::{Deserialize, Serialize};

use crate::classify::SensorReport;
use crate::status::VerdictCap;

/// Domain tag leading the canonical encoding of [`CoverageSnapshot`].
pub const COVERAGE_SNAPSHOT_DOMAIN: &str = "SYNTRIASS/GHOST/COVERAGE_SNAPSHOT/v1";
/// Current snapshot encoding version.
pub const COVERAGE_SNAPSHOT_VERSION: u16 = 1;

/// The health record a snapshot rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthBasis {
    /// SHA-256 of the record's canonical bytes (`SensorHealth::digest`).
    #[serde(with = "hex32")]
    pub digest: [u8; 32],
    pub emitted_at_ms: u64,
    pub sequence: u64,
    pub state: ObserverState,
}

/// The monitor's statement at `evaluated_at_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSnapshot {
    pub version: u16,
    pub observer_id: String,
    pub key_version: u32,
    /// The monitor's clock when it evaluated. Freshness is judged against
    /// this, so a snapshot is a statement about this instant only.
    pub evaluated_at_ms: u64,
    /// The newest admitted record, also when `source_rejected` holds it out.
    pub basis: Option<HealthBasis>,
    /// The source's last offer was refused; every sensor is `Lost`.
    pub source_rejected: bool,
    pub max_health_age_ms: u64,
    pub max_coverage_lag_ms: u64,
    pub max_future_skew_ms: u64,
    pub max_clock_error_ms: Option<i64>,
    pub sensors: Vec<SensorReport>,
    pub verdict_cap: VerdictCap,
    /// The observer's own attested window, present only when not capped.
    pub live_window: Option<CoverageWindow>,
}

fn state_code(s: ObserverState) -> u8 {
    match s {
        ObserverState::Active => 0x01,
        ObserverState::Degraded => 0x02,
        ObserverState::Recovering => 0x03,
        ObserverState::ContinuityUnverified => 0x04,
        ObserverState::Quarantined => 0x05,
        ObserverState::IntegrityUnknown => 0x06,
    }
}

fn put_opt_u64(buf: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(x) => {
            put_u8(buf, 1);
            put_u64(buf, x);
        }
        None => put_u8(buf, 0),
    }
}

impl CoverageSnapshot {
    /// Canonical bytes: fixed field order, length-prefixed strings, explicit
    /// presence bytes. Every field a reader acts on is inside.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        put_domain(&mut buf, COVERAGE_SNAPSHOT_DOMAIN);
        put_u16(&mut buf, self.version);
        put_str(&mut buf, &self.observer_id);
        put_u32(&mut buf, self.key_version);
        put_u64(&mut buf, self.evaluated_at_ms);
        match &self.basis {
            Some(b) => {
                put_u8(&mut buf, 1);
                buf.extend_from_slice(&b.digest);
                put_u64(&mut buf, b.emitted_at_ms);
                put_u64(&mut buf, b.sequence);
                put_u8(&mut buf, state_code(b.state));
            }
            None => put_u8(&mut buf, 0),
        }
        put_u8(&mut buf, u8::from(self.source_rejected));
        put_u64(&mut buf, self.max_health_age_ms);
        put_u64(&mut buf, self.max_coverage_lag_ms);
        put_u64(&mut buf, self.max_future_skew_ms);
        // Two's complement, as `AttestedClock` encodes its signed field.
        put_opt_u64(&mut buf, self.max_clock_error_ms.map(|b| b as u64));
        put_u32(&mut buf, self.sensors.len() as u32);
        for s in &self.sensors {
            put_u8(&mut buf, s.sensor.code());
            put_u8(&mut buf, u8::from(s.expected));
            put_u8(&mut buf, s.status.code());
            put_u8(&mut buf, s.reason.code());
        }
        put_u8(&mut buf, self.verdict_cap.code());
        match &self.live_window {
            Some(w) => {
                put_u8(&mut buf, 1);
                put_u64(&mut buf, w.from_ms);
                put_u64(&mut buf, w.to_ms);
            }
            None => put_u8(&mut buf, 0),
        }
        buf
    }
}

/// A snapshot with the monitor's detached Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCoverageSnapshot {
    pub snapshot: CoverageSnapshot,
    #[serde(with = "hexvec")]
    pub signer_public_key: Vec<u8>,
    #[serde(with = "hexvec")]
    pub signature: Vec<u8>,
}

/// Why a signed snapshot did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    /// The embedded key is not the anchor the verifier holds.
    UnexpectedSigner,
    SignatureLength(usize),
    SignatureInvalid,
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::UnexpectedSigner => write!(f, "signer is not the anchored key"),
            SnapshotError::SignatureLength(n) => write!(f, "signature is {n} bytes"),
            SnapshotError::SignatureInvalid => write!(f, "signature does not verify"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// Sign `snapshot` with `signer`. The signer is a capability, not a key.
pub fn sign_snapshot(
    snapshot: CoverageSnapshot,
    signer: &dyn RawSigner,
) -> Result<SignedCoverageSnapshot, CustodyError> {
    let signature = signer.sign_raw(&snapshot.canonical_bytes())?;
    Ok(SignedCoverageSnapshot {
        signer_public_key: signer.public_key().to_vec(),
        signature: signature.to_vec(),
        snapshot,
    })
}

impl SignedCoverageSnapshot {
    /// Verify under `anchor`, the monitor public key the verifier obtained
    /// independently. The embedded key is a convenience, never the anchor.
    pub fn verify(&self, anchor: &[u8]) -> Result<(), SnapshotError> {
        if self.signer_public_key != anchor {
            return Err(SnapshotError::UnexpectedSigner);
        }
        let sig: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| SnapshotError::SignatureLength(self.signature.len()))?;
        if verify_ed25519_raw(anchor, &self.snapshot.canonical_bytes(), &sig) {
            Ok(())
        } else {
            Err(SnapshotError::SignatureInvalid)
        }
    }
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = hex::decode(&text).map_err(serde::de::Error::custom)?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
    }
}

mod hexvec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        hex::decode(&text).map_err(serde::de::Error::custom)
    }
}

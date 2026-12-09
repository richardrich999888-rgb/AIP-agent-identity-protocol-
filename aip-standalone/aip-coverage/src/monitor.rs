//! The live monitor: admits verified health records in order and evaluates
//! a snapshot at a time the caller supplies. Holds no clock and does no IO.
//!
//! Admission is where "a historical record is never served as live" is
//! enforced: a record must verify under the configured anchor, name the
//! configured observer and key version, not be dated ahead of the monitor,
//! and not move backwards from what was already admitted. Any refusal puts
//! the monitor in a rejected state that reports every sensor `Lost` until a
//! later valid record is admitted. Freshness is then applied on every
//! evaluation, so even an admitted record stops being live once it ages.

use aip_observe::{verify_signed_health, ObserverTrustAnchors, SignedSensorHealth};

use crate::classify::{classify, live_window, verdict_cap, Basis};
use crate::policy::MonitorPolicy;
use crate::snapshot::{CoverageSnapshot, HealthBasis, COVERAGE_SNAPSHOT_VERSION};

/// Ed25519 public key length.
pub const OBSERVER_PUBLIC_KEY_LEN: usize = 32;

/// The outcome of a successful admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// A newer record became the basis.
    New,
    /// The record is the one already admitted (same time, same digest).
    Unchanged,
}

/// Why a record, or the source itself, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmitError {
    WrongObserver {
        got: String,
    },
    WrongKeyVersion {
        got: u32,
    },
    /// Version, payload hash, signer or signature check failed.
    Signature(String),
    /// Dated beyond the allowed skew ahead of the monitor's clock.
    FromFuture {
        emitted_at_ms: u64,
        now_ms: u64,
    },
    /// Older than the record already admitted: a replayed or swapped-in
    /// earlier archive.
    Regressed {
        emitted_at_ms: u64,
        admitted_ms: u64,
    },
    /// Same emission time as the admitted record, different content: two
    /// signed statements for one instant.
    Equivocation {
        emitted_at_ms: u64,
    },
    /// The source could not be read or its newest record could not be
    /// parsed. Recorded by the caller through [`LiveMonitor::note_unreadable`].
    Unreadable(String),
}

impl std::fmt::Display for AdmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AdmitError::WrongObserver { got } => write!(f, "record names observer {got:?}"),
            AdmitError::WrongKeyVersion { got } => write!(f, "record names key version {got}"),
            AdmitError::Signature(e) => write!(f, "signature check failed: {e}"),
            AdmitError::FromFuture {
                emitted_at_ms,
                now_ms,
            } => write!(
                f,
                "record dated {emitted_at_ms} ms, monitor clock {now_ms} ms"
            ),
            AdmitError::Regressed {
                emitted_at_ms,
                admitted_ms,
            } => write!(
                f,
                "record dated {emitted_at_ms} ms precedes admitted {admitted_ms} ms"
            ),
            AdmitError::Equivocation { emitted_at_ms } => {
                write!(f, "two different records dated {emitted_at_ms} ms")
            }
            AdmitError::Unreadable(e) => write!(f, "source unreadable: {e}"),
        }
    }
}

impl std::error::Error for AdmitError {}

/// Why a monitor could not be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorError {
    PublicKeyLength(usize),
}

impl std::fmt::Display for MonitorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MonitorError::PublicKeyLength(n) => {
                write!(
                    f,
                    "observer public key is {n} bytes, expected {OBSERVER_PUBLIC_KEY_LEN}"
                )
            }
        }
    }
}

impl std::error::Error for MonitorError {}

/// Live coverage state for one observer under one policy.
pub struct LiveMonitor {
    policy: MonitorPolicy,
    anchors: ObserverTrustAnchors,
    latest: Option<SignedSensorHealth>,
    rejection: Option<AdmitError>,
}

impl LiveMonitor {
    /// A monitor that trusts exactly one key: `observer_public_key` for the
    /// policy's observer id and key version.
    pub fn new(policy: MonitorPolicy, observer_public_key: &[u8]) -> Result<Self, MonitorError> {
        if observer_public_key.len() != OBSERVER_PUBLIC_KEY_LEN {
            return Err(MonitorError::PublicKeyLength(observer_public_key.len()));
        }
        let anchors = ObserverTrustAnchors::new().trust(
            policy.observer_id(),
            policy.key_version(),
            observer_public_key,
        );
        Ok(Self {
            policy,
            anchors,
            latest: None,
            rejection: None,
        })
    }

    pub fn policy(&self) -> &MonitorPolicy {
        &self.policy
    }

    /// The newest admitted record, if any.
    pub fn latest(&self) -> Option<&SignedSensorHealth> {
        self.latest.as_ref()
    }

    /// The refusal currently holding every sensor at `Lost`, if any.
    pub fn rejection(&self) -> Option<&AdmitError> {
        self.rejection.as_ref()
    }

    /// Admit `record` as of `now_ms`. On refusal the monitor enters the
    /// rejected state; only a later [`Admission::New`] leaves it. Re-offering
    /// the already-admitted record does not clear a rejection: a source that
    /// once offered a bad record must produce a newer good one.
    pub fn admit(
        &mut self,
        record: &SignedSensorHealth,
        now_ms: u64,
    ) -> Result<Admission, AdmitError> {
        match self.check(record, now_ms) {
            Ok(Admission::New) => {
                self.latest = Some(record.clone());
                self.rejection = None;
                Ok(Admission::New)
            }
            Ok(Admission::Unchanged) => Ok(Admission::Unchanged),
            Err(e) => {
                self.rejection = Some(e.clone());
                Err(e)
            }
        }
    }

    /// Record that the source could not be read or parsed. Fails closed:
    /// every sensor is `Lost` until a later valid record is admitted.
    pub fn note_unreadable(&mut self, why: &str) {
        self.rejection = Some(AdmitError::Unreadable(why.to_string()));
    }

    fn check(&self, record: &SignedSensorHealth, now_ms: u64) -> Result<Admission, AdmitError> {
        let h = &record.health;
        if h.observer_id != self.policy.observer_id() {
            return Err(AdmitError::WrongObserver {
                got: h.observer_id.clone(),
            });
        }
        if h.key_version != self.policy.key_version() {
            return Err(AdmitError::WrongKeyVersion { got: h.key_version });
        }
        verify_signed_health(record, &self.anchors)
            .map_err(|e| AdmitError::Signature(format!("{e:?}")))?;
        if h.emitted_at_ms > now_ms.saturating_add(self.policy.max_future_skew_ms()) {
            return Err(AdmitError::FromFuture {
                emitted_at_ms: h.emitted_at_ms,
                now_ms,
            });
        }
        let Some(prev) = &self.latest else {
            return Ok(Admission::New);
        };
        let admitted_ms = prev.health.emitted_at_ms;
        match h.emitted_at_ms.cmp(&admitted_ms) {
            std::cmp::Ordering::Less => Err(AdmitError::Regressed {
                emitted_at_ms: h.emitted_at_ms,
                admitted_ms,
            }),
            std::cmp::Ordering::Equal if h.digest() == prev.health.digest() => {
                Ok(Admission::Unchanged)
            }
            std::cmp::Ordering::Equal => Err(AdmitError::Equivocation {
                emitted_at_ms: h.emitted_at_ms,
            }),
            std::cmp::Ordering::Greater => Ok(Admission::New),
        }
    }

    /// Evaluate the snapshot at `now_ms` (the monitor's clock, read by the
    /// caller at the IO boundary).
    pub fn evaluate(&self, now_ms: u64) -> CoverageSnapshot {
        let basis = match (&self.rejection, &self.latest) {
            (Some(_), _) => Basis::Rejected,
            (None, Some(r)) => Basis::Admitted(&r.health),
            (None, None) => Basis::None,
        };
        let sensors = classify(&self.policy, basis, now_ms);
        let cap = verdict_cap(&sensors);
        CoverageSnapshot {
            version: COVERAGE_SNAPSHOT_VERSION,
            observer_id: self.policy.observer_id().to_string(),
            key_version: self.policy.key_version(),
            evaluated_at_ms: now_ms,
            basis: self.latest.as_ref().map(|r| HealthBasis {
                digest: r.health.digest(),
                emitted_at_ms: r.health.emitted_at_ms,
                sequence: r.health.sequence,
                state: r.health.state,
            }),
            source_rejected: self.rejection.is_some(),
            max_health_age_ms: self.policy.max_health_age_ms(),
            max_coverage_lag_ms: self.policy.max_coverage_lag_ms(),
            max_future_skew_ms: self.policy.max_future_skew_ms(),
            max_clock_error_ms: self.policy.max_clock_error_ms(),
            sensors,
            verdict_cap: cap,
            live_window: live_window(basis, cap),
        }
    }
}

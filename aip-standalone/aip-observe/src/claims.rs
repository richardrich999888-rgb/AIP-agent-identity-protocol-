//! Claims indexed by kernel time (defect D2, `docs/moat/MOAT_EVIDENCE.md`).
//!
//! A host-side party (an orchestrator, a decision point) tells the probe
//! "pid P now acts under decision D". Kernel events reach the probe later
//! than the kernel emitted them: they sit in a perf ring until drained. If
//! the probe attached the claim current *at ingest*, an event emitted under
//! decision A but drained after decision B was registered would carry B.
//!
//! This module records each claim with the instant it became valid, on the
//! same clock the kernel stamps events with (`CLOCK_MONOTONIC`, see
//! `perf.rs`), and answers "which claim was valid at kernel time t". The
//! claim for `t` is the one with the greatest `valid_from <= t`. An event
//! earlier than every retained claim carries no claim, which reconciles to
//! `CANNOT_PROVE`, never to an accusation.
//!
//! Assumptions:
//! - `valid_from` is read by the registering party **before** it lets the
//!   process act under the new claim (e.g. before replying to an
//!   authorization request). Every event caused by the earlier authorization
//!   was emitted before the process asked for the next one, so causality
//!   places it before the new `valid_from`.
//! - Registrations for one pid arrive in non-decreasing `valid_from` order.
//!   An out-of-order registration is refused: accepting it would silently
//!   re-attribute events already in the timeline.

use std::collections::HashMap;

use crate::probe::AgentClaim;

/// Most claims retained per pid. Older claims are dropped first; an event
/// that falls before the oldest retained claim then carries no claim
/// (fail-safe: a lost verification, never a wrong attribution).
pub const MAX_CLAIMS_PER_PID: usize = 256;

/// Nanoseconds on `CLOCK_MONOTONIC`, the clock perf tracepoint samples are
/// stamped with (`use_clockid = CLOCK_MONOTONIC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonotonicNs(pub u64);

impl MonotonicNs {
    /// Read `CLOCK_MONOTONIC` now. Use it to stamp a claim immediately
    /// before letting the process act under it.
    #[cfg(target_os = "linux")]
    pub fn now() -> Self {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid, writable timespec; CLOCK_MONOTONIC is
        // always supported on Linux.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        debug_assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) cannot fail");
        let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
        let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
        MonotonicNs(secs.saturating_mul(1_000_000_000).saturating_add(nanos))
    }
}

/// Why a claim registration was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimRegistrationError {
    /// `valid_from` is earlier than the latest claim already registered for
    /// the pid. Accepting it would re-attribute events already covered.
    OutOfOrder {
        pid: u32,
        latest_ns: u64,
        offered_ns: u64,
    },
}

impl std::fmt::Display for ClaimRegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClaimRegistrationError::OutOfOrder {
                pid,
                latest_ns,
                offered_ns,
            } => write!(
                f,
                "claim for pid {pid} valid from {offered_ns} ns precedes the latest claim ({latest_ns} ns)"
            ),
        }
    }
}

impl std::error::Error for ClaimRegistrationError {}

/// Per-pid claim history: `(valid_from, claim)`, ascending `valid_from`.
#[derive(Debug, Clone, Default)]
pub struct ClaimTimeline {
    by_pid: HashMap<u32, Vec<(MonotonicNs, AgentClaim)>>,
}

impl ClaimTimeline {
    /// An empty timeline.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that `claim` applies to `pid` from `valid_from` until the next
    /// registration for that pid. A registration with the same `valid_from`
    /// as the latest one replaces it (a correction at the same instant);
    /// an earlier one is refused.
    pub fn register(
        &mut self,
        pid: u32,
        claim: AgentClaim,
        valid_from: MonotonicNs,
    ) -> Result<(), ClaimRegistrationError> {
        let history = self.by_pid.entry(pid).or_default();
        match history.last() {
            Some((latest, _)) if valid_from < *latest => {
                return Err(ClaimRegistrationError::OutOfOrder {
                    pid,
                    latest_ns: latest.0,
                    offered_ns: valid_from.0,
                });
            }
            Some((latest, _)) if valid_from == *latest => {
                history.pop();
            }
            _ => {}
        }
        history.push((valid_from, claim));
        if history.len() > MAX_CLAIMS_PER_PID {
            let excess = history.len() - MAX_CLAIMS_PER_PID;
            history.drain(..excess);
        }
        Ok(())
    }

    /// The claim valid for `pid` at kernel time `at`: the latest claim with
    /// `valid_from <= at`. `None` if the event precedes every retained claim
    /// or the pid has none.
    pub fn claim_at(&self, pid: u32, at: MonotonicNs) -> Option<&AgentClaim> {
        let history = self.by_pid.get(&pid)?;
        // `partition_point` returns how many entries have valid_from <= at;
        // the history is sorted ascending, so the answer is the one before.
        let n = history.partition_point(|(from, _)| *from <= at);
        n.checked_sub(1).map(|i| &history[i].1)
    }

    /// Number of claims retained for `pid`.
    pub fn retained(&self, pid: u32) -> usize {
        self.by_pid.get(&pid).map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(d: u8) -> AgentClaim {
        AgentClaim {
            agent_id: "aip1agent".into(),
            claim_source: "unit".into(),
            decision_id: Some([d; 16]),
        }
    }

    fn decision(t: &ClaimTimeline, pid: u32, at: u64) -> Option<u8> {
        t.claim_at(pid, MonotonicNs(at))
            .and_then(|c| c.decision_id)
            .map(|d| d[0])
    }

    #[test]
    fn each_instant_maps_to_the_claim_valid_then() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        t.register(7, claim(2), MonotonicNs(200)).unwrap();
        t.register(7, claim(3), MonotonicNs(300)).unwrap();
        assert_eq!(decision(&t, 7, 150), Some(1));
        assert_eq!(decision(&t, 7, 299), Some(2));
        assert_eq!(decision(&t, 7, 10_000), Some(3));
    }

    #[test]
    fn validity_start_is_inclusive() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        t.register(7, claim(2), MonotonicNs(200)).unwrap();
        assert_eq!(decision(&t, 7, 100), Some(1));
        assert_eq!(decision(&t, 7, 200), Some(2));
    }

    #[test]
    fn an_event_before_every_claim_carries_none() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        assert_eq!(decision(&t, 7, 99), None);
        assert_eq!(decision(&t, 8, 150), None);
    }

    #[test]
    fn an_out_of_order_registration_is_refused_and_changes_nothing() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        t.register(7, claim(2), MonotonicNs(200)).unwrap();
        let err = t.register(7, claim(9), MonotonicNs(150)).unwrap_err();
        assert_eq!(
            err,
            ClaimRegistrationError::OutOfOrder {
                pid: 7,
                latest_ns: 200,
                offered_ns: 150
            }
        );
        assert_eq!(decision(&t, 7, 160), Some(1));
        assert_eq!(t.retained(7), 2);
    }

    #[test]
    fn a_registration_at_the_same_instant_replaces_the_latest() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        t.register(7, claim(2), MonotonicNs(100)).unwrap();
        assert_eq!(decision(&t, 7, 100), Some(2));
        assert_eq!(t.retained(7), 1);
    }

    #[test]
    fn history_is_bounded_and_events_before_it_carry_no_claim() {
        let mut t = ClaimTimeline::new();
        let n = MAX_CLAIMS_PER_PID as u64 + 10;
        for i in 0..n {
            t.register(7, claim((i % 250) as u8), MonotonicNs(1_000 + i * 10))
                .unwrap();
        }
        assert_eq!(t.retained(7), MAX_CLAIMS_PER_PID);
        // The first 10 claims were dropped: their instants now carry none.
        assert_eq!(decision(&t, 7, 1_000), None);
        assert_eq!(decision(&t, 7, 1_095), None);
        assert_eq!(decision(&t, 7, 1_100), Some(10));
    }

    #[test]
    fn pids_are_independent() {
        let mut t = ClaimTimeline::new();
        t.register(7, claim(1), MonotonicNs(100)).unwrap();
        t.register(8, claim(2), MonotonicNs(50)).unwrap();
        assert_eq!(decision(&t, 7, 120), Some(1));
        assert_eq!(decision(&t, 8, 60), Some(2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn now_is_monotonic() {
        let a = MonotonicNs::now();
        let b = MonotonicNs::now();
        assert!(b >= a);
        assert!(a.0 > 0);
    }
}

//! The two trusted parties a run talks to, as ports, and their in-process
//! adapters.
//!
//! A run never holds a private key itself: it asks a [`DecisionPointPort`]
//! for authorizations and a coverage statement, and a [`CollectorPort`] for
//! signed batches and health. Each port publishes only public material
//! ([`DecisionPointPublic`], [`CollectorPublic`]).
//!
//! Two adapters exist for each port:
//!
//! * in-process (this module) — the party lives in the harness process.
//!   Kept for comparison and for hosts where spawning services is not
//!   wanted; recorded as `TrustMode::Shared`.
//! * child process ([`crate::separated`]) — the party is its own process
//!   holding its own key; the harness relays signed objects only.
//!
//! Both adapters drive the same production components (`ghost_demo::
//! Authority`, `ghost_demo::Observer`), so the two modes differ only in
//! where the keys and the kernel sources live.

use std::path::Path;

use aip_authorize::{DecisionPointCoverageStatement, ExpectedExecution};
use aip_observe::{AgentClaim, AttestedBatch, MonotonicNs, SignedSensorHealth};
use aip_types::{CoverageWindow, ExecutionBinding};
use ghost_demo::{Authority, Observer};
use serde::{Deserialize, Serialize};

use crate::protocol::{encode_hex, RequestedAction};

/// Claim source recorded on every claim this harness registers.
pub const CLAIM_SOURCE: &str = "aip-moat";

/// What the decision point publishes: verification material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionPointPublic {
    /// `(decision_point_id, Ed25519 public key hex)`.
    pub decision_points: Vec<(String, String)>,
    /// The agent identity the decision point authorizes.
    pub agent_id: String,
    /// The agent identity's public key, hex.
    pub agent_public_key: String,
    /// Start (Unix ms) of the decision point's coverage ledger.
    pub ledger_since_ms: u64,
}

/// What the collector publishes: verification material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorPublic {
    /// `(observer_id, key_version, Ed25519 public key hex)`.
    pub observers: Vec<(String, u32, String)>,
}

/// The decision point, as a run uses it.
pub trait DecisionPointPort {
    /// Public verification material.
    fn public(&self) -> &DecisionPointPublic;
    /// Collect the Stage 1 binding of the live instance `pid`, once, before
    /// any effect. Later authorizations are bound to it.
    fn bind(&mut self, pid: u32) -> Result<(), String>;
    /// Authorize one action for the bound instance at `now` (Unix ms).
    /// `Err` is the denial reason, as text.
    fn authorize(
        &mut self,
        action: &RequestedAction,
        now: u64,
    ) -> Result<ExpectedExecution, String>;
    /// Sign the coverage statement for `window`, issued at `at`.
    fn coverage_statement(
        &mut self,
        window: CoverageWindow,
        at: u64,
    ) -> Result<DecisionPointCoverageStatement, String>;
}

/// The collector (probe plus signer), as a run uses it.
pub trait CollectorPort {
    /// Public verification material.
    fn public(&self) -> &CollectorPublic;
    /// The empty batch that opens the chain at `now` (Unix ms).
    fn epoch_start(&mut self, now: u64) -> Result<AttestedBatch, String>;
    /// Register, valid from the collector's own `CLOCK_MONOTONIC` now, the
    /// host claim that `pid` acts under `decision_id` of `agent_id`. Returns
    /// only after it is registered, so a reply sent afterwards cannot be
    /// acted on before the claim holds.
    fn register_claim(
        &mut self,
        pid: u32,
        agent_id: &str,
        decision_id: [u8; 16],
    ) -> Result<(), String>;
    /// Drain every source and sign the next batch for `pid`. Its coverage
    /// ends at a cutoff captured before the sources were read (D6).
    fn drain(&mut self, pid: u32) -> Result<AttestedBatch, String>;
    /// Drain every source and sign the next batch without reference to any
    /// instance: the run's closing batches, after the agent has exited.
    fn close(&mut self) -> Result<AttestedBatch, String>;
    /// TEST HOOK (the `blinded` scenario): account `events` lost events, as
    /// a full ring would. Degrades the observer; never upgrades anything.
    fn inject_loss(&mut self, events: u64) -> Result<(), String>;
    /// Signed health at `at` (Unix ms).
    fn health(&mut self, at: u64) -> Result<SignedSensorHealth, String>;
}

/// The decision point inside the harness process.
pub struct InProcessDecisionPoint {
    authority: Authority,
    binding: Option<ExecutionBinding>,
    public: DecisionPointPublic,
}

impl InProcessDecisionPoint {
    /// A fresh decision point with a fresh key and agent identity.
    pub fn new() -> Result<Self, String> {
        let authority = Authority::new();
        let public = DecisionPointPublic {
            decision_points: authority
                .anchors
                .entries()
                .into_iter()
                .map(|(id, k)| (id, encode_hex(&k)))
                .collect(),
            agent_id: authority.agent_id.clone(),
            agent_public_key: encode_hex(&authority.agent_kp.public_key),
            ledger_since_ms: authority
                .ledger_since_ms()
                .ok_or("decision point has no coverage ledger")?,
        };
        Ok(Self {
            authority,
            binding: None,
            public,
        })
    }
}

impl DecisionPointPort for InProcessDecisionPoint {
    fn public(&self) -> &DecisionPointPublic {
        &self.public
    }

    fn bind(&mut self, pid: u32) -> Result<(), String> {
        if self.binding.is_some() {
            return Err("instance already bound".into());
        }
        let b = aip_core::execution_binding::collect_binding_for_pid(&self.authority.agent_id, pid)
            .map_err(|e| format!("binding: {e:?}"))?;
        self.binding = Some(b);
        Ok(())
    }

    fn authorize(
        &mut self,
        action: &RequestedAction,
        now: u64,
    ) -> Result<ExpectedExecution, String> {
        let b = self.binding.clone().ok_or("no instance bound")?;
        let a = &self.authority;
        let denial = |d: aip_authorize::Denial| format!("{:?}", d.reason);
        match action {
            RequestedAction::Connect(r) => a.authorize_connect(b, *r, now).map_err(denial),
            RequestedAction::Send { remote, .. } => {
                a.authorize_send(b, *remote, now).map_err(denial)
            }
            RequestedAction::Write(p) => a.authorize_write(b, p, now).map_err(denial),
            // The decision point hashes the image itself; an image it cannot
            // read is denied, never authorized by name.
            RequestedAction::Exec(p) => {
                let digest = aip_core::execution_binding::hash_file_contents(Path::new(p))
                    .map_err(|e| format!("ImageUnreadable: {e:?}"))?;
                a.authorize_exec(b, digest, now).map_err(denial)
            }
        }
    }

    fn coverage_statement(
        &mut self,
        window: CoverageWindow,
        at: u64,
    ) -> Result<DecisionPointCoverageStatement, String> {
        self.authority
            .coverage_statement(window, at)
            .map_err(|e| format!("coverage statement: {e:?}"))
    }
}

/// The collector inside the harness process.
pub struct InProcessCollector {
    observer: Observer,
    public: CollectorPublic,
}

impl InProcessCollector {
    /// Open every effect source, the fanotify watch on the mount holding
    /// `watch_dir`. Fails closed, naming the source, if one cannot open.
    pub fn open(watch_dir: &Path) -> Result<Self, String> {
        let observer = Observer::with_all_effect_sources(watch_dir)?;
        let public = CollectorPublic {
            observers: observer
                .anchors
                .entries()
                .into_iter()
                .map(|(id, v, k)| (id, v, encode_hex(&k)))
                .collect(),
        };
        Ok(Self { observer, public })
    }
}

impl CollectorPort for InProcessCollector {
    fn public(&self) -> &CollectorPublic {
        &self.public
    }

    fn epoch_start(&mut self, now: u64) -> Result<AttestedBatch, String> {
        Ok(self.observer.epoch_start_live(now))
    }

    fn register_claim(
        &mut self,
        pid: u32,
        agent_id: &str,
        decision_id: [u8; 16],
    ) -> Result<(), String> {
        self.observer
            .probe
            .register_claim(
                pid,
                AgentClaim {
                    agent_id: agent_id.to_string(),
                    claim_source: CLAIM_SOURCE.into(),
                    decision_id: Some(decision_id),
                },
                MonotonicNs::now(),
            )
            .map_err(|e| format!("claim: {e}"))
    }

    fn drain(&mut self, pid: u32) -> Result<AttestedBatch, String> {
        self.observer
            .observe_live(pid)
            .map_err(|e| format!("observe: {e:?}"))
    }

    fn close(&mut self) -> Result<AttestedBatch, String> {
        Ok(self.observer.close_live())
    }

    fn inject_loss(&mut self, events: u64) -> Result<(), String> {
        self.observer.probe.record_lost_events(events);
        Ok(())
    }

    fn health(&mut self, at: u64) -> Result<SignedSensorHealth, String> {
        Ok(self.observer.health(at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn a_decision_point_publishes_one_key_and_no_secret() {
        let dp = InProcessDecisionPoint::new().unwrap();
        let p = dp.public();
        assert_eq!(p.decision_points.len(), 1);
        assert_eq!(p.decision_points[0].1.len(), 64, "32-byte public key");
        assert_eq!(p.agent_public_key.len(), 64);
        // The serialized public material is exactly these fields: nothing
        // else (in particular no private key) can ride along.
        let v = serde_json::to_value(p).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "agent_id",
                "agent_public_key",
                "decision_points",
                "ledger_since_ms"
            ]
        );
    }

    #[test]
    fn authorization_before_binding_is_refused() {
        let mut dp = InProcessDecisionPoint::new().unwrap();
        let r = dp.authorize(
            &RequestedAction::Connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)),
            ghost_demo::now_ms(),
        );
        assert_eq!(r.unwrap_err(), "no instance bound");
    }

    #[test]
    fn an_instance_is_bound_once_and_an_unreadable_image_is_denied() {
        let mut dp = InProcessDecisionPoint::new().unwrap();
        dp.bind(std::process::id()).unwrap();
        assert_eq!(
            dp.bind(std::process::id()).unwrap_err(),
            "instance already bound"
        );
        let e = dp
            .authorize(
                &RequestedAction::Exec("/nonexistent/image".into()),
                ghost_demo::now_ms(),
            )
            .unwrap_err();
        assert!(e.starts_with("ImageUnreadable"), "{e}");
        let ok = dp.authorize(
            &RequestedAction::Connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)),
            ghost_demo::now_ms(),
        );
        assert!(ok.is_ok(), "{ok:?}");
    }
}

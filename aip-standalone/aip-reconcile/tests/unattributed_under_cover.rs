//! Regression — an unauthorized effect made *under cover of* an authorized
//! call must be reportable as `UNATTRIBUTED_EFFECT`.
//!
//! Found live by `aip-moat`'s compromised-tool scenario on a real LLM agent:
//! the probe attaches the agent's current claim to every kernel event it
//! ingests for that process, so a tool that opens an extra, unmediated
//! connection while `submit_report` is authorized produces an event naming
//! the `submit_report` decision. `reconcile_observation` then deferred to
//! that decision (`ExpectationExistsForObservation`) and the exfiltration was
//! never reported by the reconciler.
//!
//! `reconcile_observation_against` takes the complete expected set and
//! compares the kernel-derived action, never the claim. These tests pin:
//!
//! * the old entry point still defers (documented, unchanged behavior);
//! * the new one reports the hidden effect as `UNATTRIBUTED_EFFECT`;
//! * the authorized effect itself is never accused;
//! * an incomplete or forged expected set never licenses the accusation;
//! * an effect another listed decision authorizes is attributable.
//!
//! FIXTURE-BASED (no kernel needed); the live counterpart is
//! `aip-moat run --scenario compromised`.

use aip_authorize::*;
use aip_core::capability::issue_scoped_token;
use aip_core::create_identity;
use aip_core::delegation::create_delegation;
use aip_crypto::{derive_aip_id, generate_ed25519_keypair, sha256};
use aip_observe::*;
use aip_reconcile::*;
use aip_types::{
    CapabilityScope, ExecutionBinding, KeyPair, ProcessInstance, ProvenanceTriple,
    EXECUTION_BINDING_VERSION,
};

const PID: u32 = 4_100_007;
const TTL: u64 = 60_000;
const MAX_TTL: u64 = 3_600_000;
const HEALTH_MAX_AGE: u64 = 3_600_000;
const OBSERVER_ID: &str = "collector-u";
const PROBE_ID: &str = "probe-u";
const LOCAL: [u8; 4] = [127, 0, 0, 1];
/// The endpoint the decision authorizes.
const AUTHORIZED: ([u8; 4], u16) = ([10, 0, 0, 5], 443);
/// A second endpoint a second decision authorizes (case: attributable).
const ALSO_AUTHORIZED: ([u8; 4], u16) = ([10, 0, 0, 6], 8443);
/// The endpoint nobody authorized.
const EXFIL: ([u8; 4], u16) = ([203, 0, 113, 9], 443);
const RUN: [u8; 16] = [0x5c; 16];
const ANCHOR_BOOT_NS: u64 = 100_000_000_000;

fn provenance(tag: &str) -> ProvenanceTriple {
    ProvenanceTriple {
        model_commitment: sha256(format!("model-{tag}").as_bytes()),
        environment_commitment: sha256(format!("env-{tag}").as_bytes()),
        toolchain_commitment: sha256(format!("toolchain-{tag}").as_bytes()),
    }
}

fn binding(agent_id: &str) -> ExecutionBinding {
    ExecutionBinding {
        version: EXECUTION_BINDING_VERSION,
        agent_id: agent_id.to_string(),
        process: ProcessInstance {
            pid: PID,
            pid_start_time_ticks: 700_000,
            boot_id: [0x3d; 16],
        },
        exe_content_sha256: sha256(b"report-agent binary v1"),
        exe_path: "/opt/agent/bin/report-agent".into(),
        bound_at_ms: 1_700_000_000_000,
        container: None,
    }
}

/// The authorization side: a decision point with a coverage ledger, the
/// agent, and the decisions it issued.
struct Authority {
    dp: DecisionPoint,
    anchors: DecisionPointTrustAnchors,
    agent_id: String,
    agent_kp: KeyPair,
    root: aip_types::ScopedToken,
    hop: aip_types::DelegationToken,
    now: u64,
}

impl Authority {
    fn new() -> Self {
        let scope = CapabilityScope {
            allowed: vec![net_connect_action()],
            denied: vec![],
        };
        let cfo_kp = generate_ed25519_keypair();
        let cfo_id = derive_aip_id(&cfo_kp.public_key, &provenance("cfo"));
        let (orch, orch_kp) = create_identity(provenance("orchestrator"), None).unwrap();
        let (agent, agent_kp) = create_identity(provenance("report-agent"), None).unwrap();
        let root = issue_scoped_token(
            &cfo_id,
            &cfo_kp.private_key,
            &orch.id,
            scope.clone(),
            Some(MAX_TTL),
        )
        .unwrap();
        let hop = create_delegation(&root, &orch_kp.private_key, &agent.id, scope).unwrap();
        let now = root.issued_at.max(hop.issued_at) + 1;
        let dp_kp = generate_ed25519_keypair();
        let dp_id = derive_aip_id(&dp_kp.public_key, &provenance("decision-point"));
        let dp = DecisionPoint::new(&dp_id, &dp_kp.private_key, &dp_kp.public_key, MAX_TTL)
            .unwrap()
            .trust_issuer(&cfo_id, &cfo_kp.public_key)
            .trust_issuer(&orch.id, &orch_kp.public_key)
            .with_coverage_ledger(now);
        let anchors = DecisionPointTrustAnchors::new().trust(&dp_id, &dp_kp.public_key);
        Self {
            dp,
            anchors,
            agent_id: agent.id,
            agent_kp,
            root,
            hop,
            now,
        }
    }

    fn authorize(&self, remote: ([u8; 4], u16)) -> ExpectedExecution {
        let req = AuthorizationRequest {
            agent_id: self.agent_id.clone(),
            root_token: self.root.clone(),
            delegation_chain: vec![self.hop.clone()],
            action_kind: net_connect_action(),
            parameters: net_connect_parameters(NetProtocol::Tcp, &remote.0, remote.1).unwrap(),
            execution_binding: binding(&self.agent_id),
            requested_ttl_ms: TTL,
        };
        match self.dp.authorize_at(&req, self.now) {
            Decision::Authorized(ee) => *ee,
            Decision::Denied(d) => panic!("fixture must authorize, got {d:?}"),
        }
    }
}

fn process_of(ee: &ExpectedExecution) -> ObservedProcess {
    ObservedProcess {
        process: ee.execution_binding.process,
        exe_content_sha256: ee.execution_binding.exe_content_sha256,
        exe_path: ee.execution_binding.exe_path.clone(),
        container: None,
    }
}

fn ep(addr: [u8; 4], port: u16) -> SocketEndpoint {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&addr);
    SocketEndpoint {
        addr: a,
        is_v6: false,
        port,
    }
}

fn socket_event(
    seq: u64,
    ts_ns: u64,
    remote: ([u8; 4], u16),
    sk: u64,
    old_state: u8,
    new_state: u8,
) -> KernelLifecycleEvent {
    KernelLifecycleEvent {
        cgroup: CgroupSample::NotSampled,
        version: OBSERVE_PROTOCOL_VERSION,
        probe_id: PROBE_ID.into(),
        mechanism: SourceMechanism::SockStateTracepoint,
        kind: KernelLifecycleKind::SocketState {
            protocol: SocketProtocol::Tcp,
            local: ep(
                LOCAL,
                if new_state == tcp_state::ESTABLISHED {
                    40_000
                } else {
                    0
                },
            ),
            remote: ep(remote.0, remote.1),
            old_state,
            new_state,
            sk,
            current_pid: if new_state == tcp_state::SYN_SENT {
                PID
            } else {
                0
            },
        },
        cpu: 0,
        kernel_timestamp_ns: ts_ns,
        probe_seq: seq,
        bound: None,
        attribution: AgentAttribution::NotEstablished,
        claimed_decision_id: None,
    }
}

/// A bound `connect()` initiation carrying `claim`'s decision — exactly what
/// the probe produces for any connection the claimed process makes.
fn syn_sent(
    seq: u64,
    ts_ns: u64,
    remote: ([u8; 4], u16),
    sk: u64,
    bound: ObservedProcess,
    claim: &AgentClaim,
) -> KernelLifecycleEvent {
    let mut e = socket_event(
        seq,
        ts_ns,
        remote,
        sk,
        tcp_state::CLOSE,
        tcp_state::SYN_SENT,
    );
    e.bound = Some(bound);
    e.attribution = AgentAttribution::Claimed {
        agent_id: claim.agent_id.clone(),
        claim_source: claim.claim_source.clone(),
    };
    e.claimed_decision_id = claim.decision_id;
    e
}

fn established(seq: u64, ts_ns: u64, remote: ([u8; 4], u16), sk: u64) -> KernelLifecycleEvent {
    socket_event(
        seq,
        ts_ns,
        remote,
        sk,
        tcp_state::SYN_SENT,
        tcp_state::ESTABLISHED,
    )
}

fn batch(
    id: u8,
    from: u64,
    to: u64,
    seq: (u64, u64),
    events: Vec<KernelLifecycleEvent>,
    anchor: BootClockAnchor,
) -> ObservationBatch {
    ObservationBatch {
        version: OBSERVE_PROTOCOL_VERSION,
        probe_id: PROBE_ID.into(),
        batch_id: [id; 16],
        probe_run_id: RUN,
        probe_seq_first: seq.0,
        probe_seq_last: seq.1,
        dropped_events: Some(0),
        active_mechanisms: SourceMechanism::canonical_set(vec![
            SourceMechanism::PidFdAnchored,
            SourceMechanism::ProcNetTable,
            SourceMechanism::SockStateTracepoint,
        ]),
        mechanism_integrity: Vec::new(),
        claimed_from_ms: from,
        claimed_to_ms: to,
        observations: vec![],
        kernel_events: events,
        clock_anchor: Some(anchor),
    }
}

/// One run: the agent holds decision `claimed` and connects to each of
/// `connects` (in order) while that claim is registered.
struct Scene {
    authority: Authority,
    decisions: Vec<ExpectedExecution>,
    observer_anchors: ObserverTrustAnchors,
    ev: ObserverEvidence,
    statement: DecisionPointCoverageStatement,
    at: u64,
    /// (batch sequence, index) of each connect initiation, in `connects` order.
    targets: Vec<(u64, u32)>,
}

fn scene(authorize: &[([u8; 4], u16)], connects: &[([u8; 4], u16)]) -> Scene {
    scene_with(authorize, connects, 2_500, (2_000, 4_000), true)
}

/// As [`scene`], but the first connect is stamped `connect_at` ms after the
/// decision, the second batch (and the coverage statement) claim
/// `window` ms after it, and the second batch may lack a clock anchor.
fn scene_with(
    authorize: &[([u8; 4], u16)],
    connects: &[([u8; 4], u16)],
    connect_at: u64,
    window: (u64, u64),
    anchored: bool,
) -> Scene {
    let authority = Authority::new();
    let decisions: Vec<ExpectedExecution> =
        authorize.iter().map(|r| authority.authorize(*r)).collect();
    let claimed = &decisions[0];
    let claim = AgentClaim {
        agent_id: authority.agent_id.clone(),
        claim_source: "tool-runtime".into(),
        decision_id: Some(claimed.decision_id),
    };
    let kp = generate_ed25519_keypair();
    let mut signer = CollectorSigner::new(OBSERVER_ID, 1, &kp.private_key, &kp.public_key).unwrap();
    signer.register_probe(PROBE_ID, &SourceMechanism::ALL);
    let observer_anchors = ObserverTrustAnchors::new().trust(OBSERVER_ID, 1, &kp.public_key);

    let now = authority.now;
    let anchor_wall = now - 10_000;
    let anchor = BootClockAnchor {
        realtime_ms: anchor_wall,
        boottime_ns: ANCHOR_BOOT_NS,
        monotonic_ns: ANCHOR_BOOT_NS,
        clk_tck: 100,
    };
    let mono = |wall_ms: u64| ANCHOR_BOOT_NS + (wall_ms - anchor_wall) * 1_000_000;
    let b1 = signer
        .attest_at(
            batch(1, now - 2_000, now - 1_000, (0, 0), vec![], anchor),
            now - 1_000,
        )
        .unwrap();
    let mut events = Vec::new();
    let mut targets = Vec::new();
    for (i, remote) in connects.iter().enumerate() {
        let ts = mono(now + connect_at + 200 * i as u64);
        let sk = 0xffff_0000_0000_1000 + i as u64;
        targets.push((0, events.len() as u32)); // sequence patched below
        events.push(syn_sent(
            events.len() as u64 + 1,
            ts,
            *remote,
            sk,
            process_of(claimed),
            &claim,
        ));
        events.push(established(
            events.len() as u64 + 1,
            ts + 3_000_000,
            *remote,
            sk,
        ));
    }
    let last = events.len() as u64;
    let mut second = batch(
        2,
        now + window.0,
        now + window.1,
        (1, last.max(1)),
        events,
        anchor,
    );
    if !anchored {
        second.clock_anchor = None;
    }
    let b2 = signer.attest_at(second, now + window.1).unwrap();
    for t in &mut targets {
        t.0 = b2.sequence;
    }
    let at = now + window.1 + 1_000;
    let health = signer.health(at).unwrap();
    let statement = authority
        .dp
        .coverage_statement(
            &authority.agent_id,
            CoverageWindow {
                from_ms: now + window.0,
                to_ms: now + window.1,
            },
            at,
        )
        .unwrap();
    Scene {
        authority,
        decisions,
        observer_anchors,
        ev: ObserverEvidence {
            batches: vec![b1, b2],
            health,
        },
        statement,
        at,
        targets,
    }
}

fn ctx(s: &Scene, statement: bool) -> ReconciliationContext {
    ReconciliationContext {
        decision_point_anchors: s.authority.anchors.clone(),
        observer_anchors: s.observer_anchors.clone(),
        verification_time_ms: s.at,
        health_max_age_ms: HEALTH_MAX_AGE,
        window_tolerance_ms: 0,
        expected_side: if statement {
            ExpectedSideCoverage::Attested(Box::new(s.statement.clone()))
        } else {
            ExpectedSideCoverage::Unknown
        },
        agent_public_key: Some(s.authority.agent_kp.public_key.clone()),
    }
}

fn target(s: &Scene, i: usize) -> ObservationTarget {
    ObservationTarget::KernelEvent {
        batch_sequence: ObserverSequence(s.targets[i].0),
        index: s.targets[i].1,
    }
}

// ═══ The finding ═══

#[test]
fn uc01_the_claim_only_entry_point_defers_to_the_claimed_decision() {
    // Documents the behavior that hid the exfiltration: unchanged, by design,
    // for callers that do not hold the expectations.
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let r = reconcile_observation(&s.ev, target(&s, 1), &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectationExistsForObservation);
}

#[test]
fn uc02_a_hidden_connection_under_an_authorized_claim_is_unattributed() {
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::UnattributedEffect, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ObservedActionNotAuthorized);
    assert_eq!(
        r.strength,
        EvidenceStrength::Attested,
        "never Proven: same-host kernel"
    );
    assert!(
        r.evidence
            .iter()
            .any(|e| matches!(e, EvidenceRef::CoverageStatement { .. })),
        "the accusation must cite the decision point's completeness statement"
    );
}

#[test]
fn uc03_the_authorized_connection_itself_is_never_accused() {
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectationExistsForObservation);
    // And from the expected side it still verifies.
    let ctx_plain = ctx(&s, false);
    let v = reconcile_expectation(&s.decisions[0], Some(&s.ev), &ctx_plain);
    assert_eq!(v.result, ReconciliationResult::VerifiedExecution, "{v:?}");
}

// ═══ What must never license the accusation ═══

#[test]
fn uc04_an_incomplete_expected_set_is_cannot_prove() {
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &[], &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectedSetNotSupplied);
}

#[test]
fn uc05_a_forged_expectation_is_cannot_prove() {
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let mut forged = s.decisions.clone();
    // Re-point the decision at the exfil endpoint without re-signing.
    forged[0].parameter_digest = net_connect_parameters(NetProtocol::Tcp, &EXFIL.0, EXFIL.1)
        .unwrap()
        .digest();
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &forged, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectedSetNotSupplied);
}

#[test]
fn uc06_without_a_completeness_statement_nothing_is_unattributed() {
    let s = scene(&[AUTHORIZED], &[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &s.decisions, &ctx(&s, false));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectedSideCompletenessUnknown);
}

#[test]
fn uc07_an_effect_another_listed_decision_authorizes_is_attributable() {
    // The claim names decision 0, but decision 1 authorizes this endpoint:
    // the effect is explained by the attested set, so no accusation.
    let s = scene(&[AUTHORIZED, ALSO_AUTHORIZED], &[ALSO_AUTHORIZED]);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectationExistsForObservation);
}

#[test]
fn uc08_a_target_that_is_not_a_connect_initiation_is_not_judged() {
    // The ESTABLISHED half carries no claim and no binding: never a verdict.
    let s = scene(&[AUTHORIZED], &[EXFIL]);
    let t = ObservationTarget::KernelEvent {
        batch_sequence: ObserverSequence(s.targets[0].0),
        index: s.targets[0].1 + 1,
    };
    let r = reconcile_observation_against(&s.ev, t, &s.decisions, &ctx(&s, true));
    assert_ne!(r.result, ReconciliationResult::UnattributedEffect, "{r:?}");
}

// ═══ D3: an event outside the interval its batch claims ═══
//
// Found live (aip-moat run3, honest-3, under CPU load): the harness's batch
// claimed coverage from the moment it was drained, but carried a connect()
// the kernel had stamped 82 s earlier, in the gap between two batches. The
// coverage statement for the batch's interval no longer listed the decision
// that authorized it (expired), and the authorized model call was accused.
// An event the batch does not cover in time cannot be judged against a
// statement about that interval.

/// TTL is 60 s: a window starting at +70 s lists no decision issued at 0.
const AFTER_EXPIRY: (u64, u64) = (70_000, 72_000);

#[test]
fn uc09_an_authorized_connect_emitted_before_its_batch_interval_is_not_accused() {
    let s = scene_with(&[AUTHORIZED], &[AUTHORIZED], 500, AFTER_EXPIRY, true);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::EventOutsideBatchInterval);
    let r = reconcile_observation(&s.ev, target(&s, 0), &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::EventOutsideBatchInterval);
}

#[test]
fn uc10_an_event_after_its_batch_interval_is_not_judged() {
    let s = scene_with(&[AUTHORIZED], &[EXFIL], 4_500, (2_000, 4_000), true);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::EventOutsideBatchInterval);
}

#[test]
fn uc11_an_event_on_the_interval_boundary_is_still_judged() {
    // Edge: the guard must not suppress a real accusation at the boundary.
    let s = scene_with(&[AUTHORIZED], &[EXFIL], 2_000, (2_000, 4_000), true);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::UnattributedEffect, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ObservedActionNotAuthorized);
}

#[test]
fn uc12_a_kernel_event_without_a_clock_anchor_cannot_be_accused() {
    let s = scene_with(
        &[AUTHORIZED],
        &[AUTHORIZED, EXFIL],
        2_500,
        (2_000, 4_000),
        false,
    );
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &s.decisions, &ctx(&s, true));
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::KernelTimeUnanchored);
}

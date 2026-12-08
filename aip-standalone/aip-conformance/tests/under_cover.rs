//! I07 Attribution, the under-cover case: an effect a process performs
//! while it holds an authorized decision is attributed to that decision only
//! if the decision (or another attested one) authorizes exactly that action.
//! Otherwise it is `UNATTRIBUTED_EFFECT`, even though the effect carries the
//! authorized decision's claim. This is the postmark-mcp / Nx pattern, found
//! live by `aip-moat` (defect D1, `docs/moat/MOAT_EVIDENCE.md`).
//!
//! A question asked of the core by calling the core: the decision point,
//! collector, coverage statement and reconciler are the shipped ones. Fixture
//! evidence, no kernel; the live counterpart is
//! `aip-moat/tests/live_scenarios.rs::m2`.

use aip_authorize::*;
use aip_core::capability::issue_scoped_token;
use aip_core::create_identity;
use aip_core::delegation::create_delegation;
use aip_crypto::{derive_aip_id, generate_ed25519_keypair, sha256};
use aip_observe::*;
use aip_reconcile::*;
use aip_types::{
    CapabilityScope, CoverageWindow, ExecutionBinding, ProcessInstance, ProvenanceTriple,
    EXECUTION_BINDING_VERSION,
};

const PID: u32 = 4_200_011;
const TTL: u64 = 60_000;
const MAX_TTL: u64 = 3_600_000;
const OBSERVER_ID: &str = "collector-c";
const PROBE_ID: &str = "probe-c";
const AUTHORIZED: ([u8; 4], u16) = ([10, 0, 0, 5], 443);
const EXFIL: ([u8; 4], u16) = ([203, 0, 113, 9], 443);
const ANCHOR_NS: u64 = 100_000_000_000;

fn provenance(tag: &str) -> ProvenanceTriple {
    ProvenanceTriple {
        model_commitment: sha256(format!("model-{tag}").as_bytes()),
        environment_commitment: sha256(format!("env-{tag}").as_bytes()),
        toolchain_commitment: sha256(format!("toolchain-{tag}").as_bytes()),
    }
}

fn ep((addr, port): ([u8; 4], u16)) -> SocketEndpoint {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&addr);
    SocketEndpoint {
        addr: a,
        is_v6: false,
        port,
    }
}

/// Everything one verification needs.
struct Scene {
    expected: Vec<ExpectedExecution>,
    ev: ObserverEvidence,
    ctx: ReconciliationContext,
    /// Kernel-event index of each connect initiation in batch 2, in order.
    connects: Vec<u32>,
    batch2: u64,
}

/// The agent holds one decision authorizing `AUTHORIZED` and, under its
/// claim, initiates a connection to each of `remotes`.
fn scene(remotes: &[([u8; 4], u16)]) -> Scene {
    let scope = CapabilityScope {
        allowed: vec![net_connect_action()],
        denied: vec![],
    };
    let cfo_kp = generate_ed25519_keypair();
    let cfo_id = derive_aip_id(&cfo_kp.public_key, &provenance("cfo"));
    let (orch, orch_kp) = create_identity(provenance("orchestrator"), None).unwrap();
    let (agent, agent_kp) = create_identity(provenance("agent"), None).unwrap();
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
    let binding = ExecutionBinding {
        version: EXECUTION_BINDING_VERSION,
        agent_id: agent.id.clone(),
        process: ProcessInstance {
            pid: PID,
            pid_start_time_ticks: 700_000,
            boot_id: [0x3d; 16],
        },
        exe_content_sha256: sha256(b"agent binary v1"),
        exe_path: "/opt/agent/bin/agent".into(),
        bound_at_ms: now,
        container: None,
    };
    let req = AuthorizationRequest {
        agent_id: agent.id.clone(),
        root_token: root,
        delegation_chain: vec![hop],
        action_kind: net_connect_action(),
        parameters: net_connect_parameters(NetProtocol::Tcp, &AUTHORIZED.0, AUTHORIZED.1).unwrap(),
        execution_binding: binding.clone(),
        requested_ttl_ms: TTL,
    };
    let ee = match dp.authorize_at(&req, now) {
        Decision::Authorized(ee) => *ee,
        Decision::Denied(d) => panic!("fixture must authorize, got {d:?}"),
    };

    let kp = generate_ed25519_keypair();
    let mut signer = CollectorSigner::new(OBSERVER_ID, 1, &kp.private_key, &kp.public_key).unwrap();
    signer.register_probe(PROBE_ID, &SourceMechanism::ALL);
    let anchor_wall = now - 10_000;
    let anchor = BootClockAnchor {
        realtime_ms: anchor_wall,
        boottime_ns: ANCHOR_NS,
        monotonic_ns: ANCHOR_NS,
        clk_tck: 100,
    };
    let mono = |wall: u64| ANCHOR_NS + (wall - anchor_wall) * 1_000_000;
    let bound = ObservedProcess {
        process: binding.process,
        exe_content_sha256: binding.exe_content_sha256,
        exe_path: binding.exe_path.clone(),
        container: None,
    };
    let event = |seq: u64, ns: u64, remote, sk: u64, old: u8, new: u8| {
        let initiation = new == tcp_state::SYN_SENT;
        KernelLifecycleEvent {
            cgroup: CgroupSample::NotSampled,
            version: OBSERVE_PROTOCOL_VERSION,
            probe_id: PROBE_ID.into(),
            mechanism: SourceMechanism::SockStateTracepoint,
            kind: KernelLifecycleKind::SocketState {
                protocol: SocketProtocol::Tcp,
                local: ep(([127, 0, 0, 1], if initiation { 0 } else { 40_000 })),
                remote: ep(remote),
                old_state: old,
                new_state: new,
                sk,
                current_pid: if initiation { PID } else { 0 },
            },
            cpu: 0,
            kernel_timestamp_ns: ns,
            probe_seq: seq,
            bound: initiation.then(|| bound.clone()),
            attribution: if initiation {
                AgentAttribution::Claimed {
                    agent_id: agent.id.clone(),
                    claim_source: "tool-runtime".into(),
                }
            } else {
                AgentAttribution::NotEstablished
            },
            claimed_decision_id: initiation.then_some(ee.decision_id),
        }
    };
    let mut events = Vec::new();
    let mut connects = Vec::new();
    for (i, remote) in remotes.iter().enumerate() {
        let ns = mono(now + 2_500 + 200 * i as u64);
        let sk = 0xffff_0000_0000_2000 + i as u64;
        connects.push(events.len() as u32);
        let seq = events.len() as u64 + 1;
        events.push(event(
            seq,
            ns,
            *remote,
            sk,
            tcp_state::CLOSE,
            tcp_state::SYN_SENT,
        ));
        events.push(event(
            seq + 1,
            ns + 3_000_000,
            *remote,
            sk,
            tcp_state::SYN_SENT,
            tcp_state::ESTABLISHED,
        ));
    }
    let batch = |id: u8, from: u64, to: u64, last: u64, kernel_events| ObservationBatch {
        version: OBSERVE_PROTOCOL_VERSION,
        probe_id: PROBE_ID.into(),
        batch_id: [id; 16],
        probe_run_id: [0x5d; 16],
        probe_seq_first: if last == 0 { 0 } else { 1 },
        probe_seq_last: last,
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
        kernel_events,
        clock_anchor: Some(anchor),
    };
    let last = events.len() as u64;
    let b1 = signer
        .attest_at(batch(1, now - 2_000, now - 1_000, 0, vec![]), now - 1_000)
        .unwrap();
    let b2 = signer
        .attest_at(
            batch(2, now + 2_000, now + 4_000, last, events),
            now + 4_000,
        )
        .unwrap();
    let at = now + 5_000;
    let statement = dp
        .coverage_statement(
            &agent.id,
            CoverageWindow {
                from_ms: now + 2_000,
                to_ms: now + 4_000,
            },
            at,
        )
        .unwrap();
    let batch2 = b2.sequence;
    Scene {
        expected: vec![ee],
        ev: ObserverEvidence {
            batches: vec![b1, b2],
            health: signer.health(at).unwrap(),
        },
        ctx: ReconciliationContext {
            decision_point_anchors: DecisionPointTrustAnchors::new()
                .trust(&dp_id, &dp_kp.public_key),
            observer_anchors: ObserverTrustAnchors::new().trust(OBSERVER_ID, 1, &kp.public_key),
            verification_time_ms: at,
            health_max_age_ms: 3_600_000,
            window_tolerance_ms: 0,
            expected_side: ExpectedSideCoverage::Attested(Box::new(statement)),
            agent_public_key: Some(agent_kp.public_key),
        },
        connects,
        batch2,
    }
}

fn target(s: &Scene, i: usize) -> ObservationTarget {
    ObservationTarget::KernelEvent {
        batch_sequence: ObserverSequence(s.batch2),
        index: s.connects[i],
    }
}

#[test]
fn i07_an_effect_under_cover_of_an_authorized_call_is_unattributed() {
    let s = scene(&[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &s.expected, &s.ctx);
    assert_eq!(r.result, ReconciliationResult::UnattributedEffect, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ObservedActionNotAuthorized);
    assert_eq!(r.strength, EvidenceStrength::Attested);
}

#[test]
fn i07_the_authorized_effect_beside_it_is_not_accused() {
    let s = scene(&[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 0), &s.expected, &s.ctx);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectationExistsForObservation);
}

#[test]
fn i07_without_the_expected_set_the_under_cover_effect_is_never_accused() {
    // Failure mode: a verifier that cannot supply the set must not accuse.
    let s = scene(&[AUTHORIZED, EXFIL]);
    let r = reconcile_observation_against(&s.ev, target(&s, 1), &[], &s.ctx);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ExpectedSetNotSupplied);
}

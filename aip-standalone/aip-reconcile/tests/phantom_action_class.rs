//! PHANTOM_CLAIM needs coverage that could have seen the claimed action.
//!
//! `PHANTOM_CLAIM` says an authorized action did not happen. The reconciler
//! derives it from the absence of any reference to the authorized instance
//! over a window covered by a kernel-pushed source that a co-resident eBPF
//! program cannot silently gate (`is_gate_independent_kernel_pushed`: the
//! process connector, fanotify, the AF_PACKET tap, exec-permission).
//!
//! It also requires lifecycle coverage (the process connector) across the
//! window, so the instance's forks and execs would have been seen.
//!
//! Found while making the verdict reachable live (T5): neither requirement
//! looked at the action. A `ghost.net.connect.v1` or `ghost.fs.write.v1`
//! claim reached `PHANTOM_CLAIM` on process-connector coverage, which never
//! sees a connect or a write. Blind the socket tracepoints (the attack the
//! independence rule exists for), let the instance connect, and the record
//! said the connect did not happen: a false accusation.
//!
//! The rule now, for every action class the reconciler derives from kernel
//! evidence: some covering gate-independent mechanism must observe that
//! class **with the actor's identity**, so that the action, had it happened,
//! would be a reference to the instance:
//!
//! | class | witnesses |
//! |---|---|
//! | `ghost.fs.write.v1` | fanotify (the kernel hands over the writer's pidfd) |
//! | `ghost.process.exec.v1` | process connector, exec-permission |
//! | `ghost.net.connect.v1`, `ghost.net.send.v1` | none: the AF_PACKET tap sees packets, not processes |
//!
//! Action kinds outside these classes are not derived from kernel evidence
//! at all; for them the rule is unchanged (`adversarial.rs` t03).
//!
//! FIXTURE-BASED: signed by a real collector key, no kernel needed.

use aip_authorize::*;
use aip_core::capability::issue_scoped_token;
use aip_core::create_identity;
use aip_core::delegation::create_delegation;
use aip_crypto::{derive_aip_id, generate_ed25519_keypair, sha256};
use aip_observe::*;
use aip_reconcile::*;
use aip_types::{
    Action, CapabilityScope, ExecutionBinding, ProcessInstance, ProvenanceTriple, ScopeAction,
    EXECUTION_BINDING_VERSION,
};

const PID: u32 = 4_100_777;
const TTL: u64 = 60_000;
const MAX_TTL: u64 = 3_600_000;
const HEALTH_MAX_AGE: u64 = 3_600_000;
const OBSERVER_ID: &str = "collector-p";
const PROBE_ID: &str = "probe-p";
const RUN: [u8; 16] = [0x5a; 16];
/// Margin the covering batch claims on each side of the window.
const SLACK_MS: u64 = 1_000;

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
            boot_id: [0x3c; 16],
        },
        exe_content_sha256: sha256(b"report-agent binary v3"),
        exe_path: "/opt/agent/bin/report-agent".into(),
        bound_at_ms: 1_700_000_000_000,
        container: None,
    }
}

/// A signed expectation for `kind` with `parameters`, issued at `now`.
fn expected(
    kind: ScopeAction,
    parameters: ActionParameters,
) -> (ExpectedExecution, DecisionPointTrustAnchors, u64) {
    let scope = CapabilityScope {
        allowed: vec![kind.clone()],
        denied: vec![],
    };
    let cfo_kp = generate_ed25519_keypair();
    let cfo_id = derive_aip_id(&cfo_kp.public_key, &provenance("cfo"));
    let (orch_aid, orch_kp) = create_identity(provenance("orchestrator"), None).unwrap();
    let (agent_aid, _) = create_identity(provenance("report-agent"), None).unwrap();
    let root = issue_scoped_token(
        &cfo_id,
        &cfo_kp.private_key,
        &orch_aid.id,
        scope.clone(),
        Some(MAX_TTL),
    )
    .unwrap();
    let hop = create_delegation(&root, &orch_kp.private_key, &agent_aid.id, scope).unwrap();
    let now = root.issued_at.max(hop.issued_at) + 1;
    let dp_kp = generate_ed25519_keypair();
    let dp_id = derive_aip_id(&dp_kp.public_key, &provenance("decision-point"));
    let dp = DecisionPoint::new(&dp_id, &dp_kp.private_key, &dp_kp.public_key, MAX_TTL)
        .unwrap()
        .trust_issuer(&cfo_id, &cfo_kp.public_key)
        .trust_issuer(&orch_aid.id, &orch_kp.public_key);
    let anchors = DecisionPointTrustAnchors::new().trust(&dp_id, &dp_kp.public_key);
    let req = AuthorizationRequest {
        agent_id: agent_aid.id.clone(),
        root_token: root,
        delegation_chain: vec![hop],
        action_kind: kind,
        parameters,
        execution_binding: binding(&agent_aid.id),
        requested_ttl_ms: TTL,
    };
    match dp.authorize_at(&req, now) {
        Decision::Authorized(ee) => (*ee, anchors, now),
        Decision::Denied(d) => panic!("fixture must authorize, got {d:?}"),
    }
}

fn batch(id: u8, from: u64, to: u64, active: &[SourceMechanism]) -> ObservationBatch {
    ObservationBatch {
        version: OBSERVE_PROTOCOL_VERSION,
        probe_id: PROBE_ID.into(),
        batch_id: [id; 16],
        probe_run_id: RUN,
        probe_seq_first: 0,
        probe_seq_last: 0,
        dropped_events: Some(0),
        active_mechanisms: SourceMechanism::canonical_set(active.to_vec()),
        mechanism_integrity: Vec::new(),
        claimed_from_ms: from,
        claimed_to_ms: to,
        observations: vec![],
        kernel_events: vec![],
        clock_anchor: None,
    }
}

/// Reconcile `kind` against a gap-free, single-run, registered-probe chain
/// over its whole window, sourced by `active`, carrying nothing at all: the
/// instance was never referenced.
fn reconcile_unseen(
    kind: ScopeAction,
    params: ActionParameters,
    active: &[SourceMechanism],
) -> Reconciliation {
    let (ee, dp_anchors, now) = expected(kind, params);
    let kp = generate_ed25519_keypair();
    let mut signer = CollectorSigner::new(OBSERVER_ID, 1, &kp.private_key, &kp.public_key).unwrap();
    signer.register_probe(PROBE_ID, &SourceMechanism::ALL);
    let at = ee.valid_until + SLACK_MS;
    let b1 = signer
        .attest_at(
            batch(1, now - 2 * SLACK_MS, now - SLACK_MS, active),
            now - SLACK_MS,
        )
        .unwrap();
    let b2 = signer
        .attest_at(batch(2, now - SLACK_MS, at, active), at)
        .unwrap();
    let ev = ObserverEvidence {
        batches: vec![b1, b2],
        health: signer.health(at).unwrap(),
    };
    let ctx = ReconciliationContext {
        decision_point_anchors: dp_anchors,
        observer_anchors: ObserverTrustAnchors::new().trust(OBSERVER_ID, 1, &kp.public_key),
        verification_time_ms: at,
        health_max_age_ms: HEALTH_MAX_AGE,
        window_tolerance_ms: 0,
        expected_side: ExpectedSideCoverage::Unknown,
        agent_public_key: None,
    };
    reconcile_expectation(&ee, Some(&ev), &ctx)
}

use SourceMechanism as M;

fn connect() -> (ScopeAction, ActionParameters) {
    (
        net_connect_action(),
        net_connect_parameters(NetProtocol::Tcp, &[10, 0, 0, 9], 443).unwrap(),
    )
}

fn send() -> (ScopeAction, ActionParameters) {
    (
        net_send_action(),
        net_send_parameters(NetProtocol::Tcp, &[10, 0, 0, 9], 443).unwrap(),
    )
}

fn write() -> (ScopeAction, ActionParameters) {
    (
        fs_write_action(),
        fs_write_parameters("/srv/out/report.csv").unwrap(),
    )
}

fn exec() -> (ScopeAction, ActionParameters) {
    (
        process_exec_action(),
        process_exec_parameters(sha256(b"/usr/bin/sha256sum image")),
    )
}

fn assert_blind(r: &Reconciliation) {
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::CoverageBlindToActionClass, "{r:?}");
    assert_eq!(r.identity, IdentityComparison::NoReference);
    assert!(r.availability.is_covered(), "the window itself was covered");
}

fn assert_phantom(r: &Reconciliation) {
    assert_eq!(r.result, ReconciliationResult::PhantomClaim, "{r:?}");
    assert_eq!(r.reason, ReasonCode::KernelCoverageWithNoReference);
    assert_eq!(r.strength, EvidenceStrength::Attested);
}

// ═══ failure mode: the defect ═══

#[test]
fn pc01_a_connect_is_not_called_phantom_on_coverage_that_cannot_see_connects() {
    // Lifecycle (independent, processes only), socket tracepoints
    // (gate-able), fanotify (independent, files only).
    let (k, p) = connect();
    assert_blind(&reconcile_unseen(
        k,
        p,
        &[
            M::PidFdAnchored,
            M::ProcConnector,
            M::SockStateTracepoint,
            M::SockSendTracepoint,
            M::Fanotify,
        ],
    ));
}

#[test]
fn pc02_no_current_source_witnesses_the_absence_of_a_connect_or_send() {
    // Every mechanism, the tap included: the tap is gate-independent and
    // sees the packets, but not which process sent them, so an unseen
    // instance's connect would not be a reference to it.
    for (k, p) in [connect(), send()] {
        assert_blind(&reconcile_unseen(k, p, &SourceMechanism::ALL));
    }
}

#[test]
fn pc03_a_write_is_not_called_phantom_without_fanotify() {
    let (k, p) = write();
    assert_blind(&reconcile_unseen(
        k,
        p,
        &[M::PidFdAnchored, M::ProcConnector, M::SockStateTracepoint],
    ));
}

#[test]
fn pc04_without_lifecycle_coverage_the_class_check_is_never_reached() {
    // Fanotify alone witnesses a write, but not that the instance never ran:
    // the earlier requirement refuses first, with its own reason.
    let (k, p) = write();
    let r = reconcile_unseen(k, p, &[M::PidFdAnchored, M::Fanotify]);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::CoverageNotKernelPushed);
}

// ═══ happy path: a witness for the class covers the window ═══

#[test]
fn pc05_a_write_unseen_under_lifecycle_and_fanotify_coverage_is_phantom() {
    let (k, p) = write();
    assert_phantom(&reconcile_unseen(
        k,
        p,
        &[M::PidFdAnchored, M::ProcConnector, M::Fanotify],
    ));
}

#[test]
fn pc06_an_exec_unseen_under_lifecycle_coverage_is_phantom() {
    // The process connector is itself the witness for exec.
    let (k, p) = exec();
    assert_phantom(&reconcile_unseen(
        k,
        p,
        &[M::PidFdAnchored, M::ProcConnector],
    ));
}

#[test]
fn pc08_the_witness_table_is_exactly_the_documented_one() {
    assert_eq!(phantom_witnesses(&connect().0), Some(&[][..]));
    assert_eq!(phantom_witnesses(&send().0), Some(&[][..]));
    assert_eq!(phantom_witnesses(&write().0), Some(&[M::Fanotify][..]));
    assert_eq!(
        phantom_witnesses(&exec().0),
        Some(&[M::ProcConnector, M::ExecPermission][..])
    );
    assert_eq!(
        phantom_witnesses(&ScopeAction::Standard(Action::Write)),
        None
    );
}

// ═══ edge: kinds that are not derived from kernel evidence keep the rule ═══

#[test]
fn pc07_a_non_kernel_action_kind_keeps_the_class_agnostic_rule() {
    let params = ActionParameters::from_pairs([("invoice", b"INV-1".to_vec())]).unwrap();
    assert_phantom(&reconcile_unseen(
        ScopeAction::Standard(Action::Write),
        params,
        &[M::PidFdAnchored, M::ProcConnector],
    ));
}

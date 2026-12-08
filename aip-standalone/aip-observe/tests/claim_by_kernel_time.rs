//! Defect D2 (docs/moat/MOAT_EVIDENCE.md): the probe attached the claim
//! registered when it *ingested* an event, not the claim valid when the
//! kernel *emitted* it. Fixture reproduction, no kernel needed.

use aip_observe::*;

const AGENT_PID: u32 = 3_999_999; // not a live pid: the probe cannot anchor it
const DECISION_A: [u8; 16] = [0xA; 16];
const DECISION_B: [u8; 16] = [0xB; 16];

fn claim(decision: [u8; 16]) -> AgentClaim {
    AgentClaim {
        agent_id: "aip1agent".into(),
        claim_source: "fixture".into(),
        decision_id: Some(decision),
    }
}

fn connect_at(pid: u32, ns: u64) -> ProcEvent {
    let ep = |port| SocketEndpoint {
        addr: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        is_v6: false,
        port,
    };
    ProcEvent {
        kind: KernelLifecycleKind::SocketState {
            protocol: SocketProtocol::Tcp,
            local: ep(50_000),
            remote: ep(8_080),
            old_state: tcp_state::CLOSE,
            new_state: tcp_state::SYN_SENT,
            sk: 1,
            current_pid: pid,
        },
        cpu: 0,
        timestamp_ns: ns,
        cgroup: CgroupSample::NotSampled,
    }
}

fn probe_with_a_then_b() -> ProcfsProbe {
    let mut probe = ProcfsProbe::new("probe-d2");
    probe
        .register_claim(AGENT_PID, claim(DECISION_A), MonotonicNs(1_000))
        .unwrap();
    probe
        .register_claim(AGENT_PID, claim(DECISION_B), MonotonicNs(2_000))
        .unwrap();
    probe
}

/// Decision A authorized at t=1000, its connect() emitted at t=1500 but
/// still queued in the perf ring when decision B is registered at t=2000.
/// Before the fix the event carried B (the claim current at ingest), so A
/// could only reconcile to CANNOT_PROVE / ActionEvidenceUnclaimed.
#[test]
fn d2_an_event_queued_across_a_claim_change_keeps_the_claim_of_its_kernel_time() {
    let mut probe = probe_with_a_then_b();
    let ev = probe.ingest_socket_event(connect_at(AGENT_PID, 1_500));
    assert_eq!(ev.claimed_decision_id, Some(DECISION_A));
    assert!(matches!(ev.attribution, AgentAttribution::Claimed { .. }));
}

#[test]
fn d2_an_event_after_the_change_carries_the_new_claim() {
    let mut probe = probe_with_a_then_b();
    let ev = probe.ingest_socket_event(connect_at(AGENT_PID, 2_500));
    assert_eq!(ev.claimed_decision_id, Some(DECISION_B));
}

/// Edge: an event emitted before any claim was valid carries no claim, even
/// though claims exist when it is ingested. Fail-safe: CANNOT_PROVE.
#[test]
fn d2_an_event_before_every_claim_carries_none() {
    let mut probe = probe_with_a_then_b();
    let ev = probe.ingest_socket_event(connect_at(AGENT_PID, 999));
    assert_eq!(ev.claimed_decision_id, None);
    assert_eq!(ev.attribution, AgentAttribution::NotEstablished);
}

/// Failure mode: a registration that would rewrite the past is refused and
/// leaves attribution unchanged.
#[test]
fn d2_a_backdated_claim_is_refused() {
    let mut probe = probe_with_a_then_b();
    let err = probe
        .register_claim(AGENT_PID, claim([0xC; 16]), MonotonicNs(1_200))
        .unwrap_err();
    assert!(matches!(err, ClaimRegistrationError::OutOfOrder { .. }));
    let ev = probe.ingest_socket_event(connect_at(AGENT_PID, 1_500));
    assert_eq!(ev.claimed_decision_id, Some(DECISION_A));
}

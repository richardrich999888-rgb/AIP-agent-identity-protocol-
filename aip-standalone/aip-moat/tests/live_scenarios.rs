//! Live: the moat scenarios on a real Linux kernel, with the agent's
//! deterministic planner (no model) so the suite is reproducible in CI.
//! The same scenarios with the local LLM planner run from
//! `integrations/moat/run.sh`; their sealed records are in
//! `integrations/moat/results/`.
//!
//! Requires root (CAP_BPF + CAP_PERFMON for the tracepoints, CAP_SYS_ADMIN
//! for fanotify) and `python3`. Where a kernel source cannot be opened the
//! tests print `SKIP` and return: a skipped
//! live test is a missing result, never a pass, and CI that needs the result
//! must run on a capable host.

use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use aip_moat::ports::{CollectorPublic, DecisionPointPublic};
use aip_moat::protocol::encode_hex;
use aip_moat::run::{
    run, AgentCommand, IssuedDecision, PublicAnchors, RunRecord, Scenario, Trust, TrustMode,
};
use aip_moat::self_report::Finding;
use aip_moat::separated::{COLLECTOR_PUBLIC_FILE, DP_PUBLIC_FILE};
use aip_moat::verify::{verify_record, verify_record_under, Mismatch};
use aip_reconcile::{ReasonCode, ReconciliationResult as R};

fn agent() -> AgentCommand {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../integrations/moat/agent.py");
    AgentCommand {
        program: PathBuf::from("/usr/bin/python3"),
        args: vec![
            script.to_string_lossy().into_owned(),
            "--planner".into(),
            "scripted".into(),
        ],
        // The scripted planner never calls the model.
        model_endpoint: "127.0.0.1:9".parse::<SocketAddrV4>().unwrap(),
    }
}

/// Separated trust (the default): decision point and collector each in
/// their own `aip-moat` service process.
fn separated() -> Trust {
    Trust::Separated {
        service_bin: PathBuf::from(env!("CARGO_BIN_EXE_aip-moat")),
    }
}

fn live(scenario: Scenario) -> Option<RunRecord> {
    live_with(scenario, &separated()).map(|(r, _)| r)
}

/// Run `scenario` under `trust`; returns the record and its directory.
fn live_with(scenario: Scenario, trust: &Trust) -> Option<(RunRecord, PathBuf)> {
    let sources = [
        ("kernel tracepoints", ghost_demo::tracer_available()),
        (
            "socket-send tracepoint",
            ghost_demo::send_tracer_available(),
        ),
        ("fanotify", ghost_demo::fanotify_available()),
    ];
    for (what, available) in sources {
        if let Err(e) = available {
            eprintln!("SKIP: {what} unavailable here ({e})");
            return None;
        }
    }
    // D5: tests run in parallel threads of one process, and several run the
    // same scenario under the same trust. Without a per-call ordinal they
    // shared one directory, and one run's services overwrote the public key
    // files another run was about to check (m12 failed intermittently). The
    // ordinal makes each call's directory its own; `create_dir` (not
    // `create_dir_all`) refuses an existing one, so a collision fails loudly.
    static CALL: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir()
        .join(format!(
            "aip-moat-test-{:?}-{:?}-{}-{}",
            scenario,
            trust,
            std::process::id(),
            CALL.fetch_add(1, Ordering::SeqCst)
        ))
        .with_extension("d");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("a fresh directory for this call alone");
    let r = run(scenario, &agent(), &dir, trust).expect("live run");
    // Kept for diagnosis: a failing assertion names this directory.
    std::fs::write(dir.join("run.json"), serde_json::to_vec(&r).unwrap()).unwrap();
    assert_batches_carry_only_covered_evidence(&r, &dir);
    Some((r, dir))
}

/// D6 regression, checked on every live run: no signed batch carries
/// evidence dated after the interval it claims, the batches tile time with
/// no gap, and the run ends with its closing batches. Before the fix a batch
/// claimed coverage to the wall clock at the end of a drain that had read
/// some sources early; the dual failure (evidence published under coverage
/// that does not reach it) is what this pins.
fn assert_batches_carry_only_covered_evidence(r: &RunRecord, dir: &std::path::Path) {
    assert!(
        r.batches.len() > aip_moat::run::CLOSING_BATCHES,
        "{dir:?}: epoch + closing batches expected"
    );
    for w in r.batches.windows(2) {
        assert_eq!(
            w[1].batch.claimed_from_ms, w[0].batch.claimed_to_ms,
            "{dir:?}: batches {} and {} do not tile",
            w[0].sequence, w[1].sequence
        );
    }
    for b in &r.batches {
        let (from, to) = (b.batch.claimed_from_ms, b.batch.claimed_to_ms);
        for o in &b.batch.observations {
            assert!(
                (from..=to).contains(&o.host_wall_clock_ms),
                "{dir:?}: batch {} carries an observation at {} outside [{from}, {to}]",
                b.sequence,
                o.host_wall_clock_ms
            );
        }
        let anchor = b.batch.clock_anchor.expect("live batches are anchored");
        for e in &b.batch.kernel_events {
            let at = anchor.wall_ms(e.kernel_timestamp_ns);
            assert!(
                at <= to,
                "{dir:?}: batch {} carries a kernel record at {at} after its coverage {to}",
                b.sequence
            );
        }
    }
}

/// The anchors the two services published themselves.
fn published_anchors(dir: &std::path::Path) -> PublicAnchors {
    let dp: DecisionPointPublic =
        serde_json::from_slice(&std::fs::read(dir.join(DP_PUBLIC_FILE)).unwrap()).unwrap();
    let c: CollectorPublic =
        serde_json::from_slice(&std::fs::read(dir.join(COLLECTOR_PUBLIC_FILE)).unwrap()).unwrap();
    PublicAnchors {
        decision_points: dp.decision_points,
        observers: c.observers,
        agent_public_key: dp.agent_public_key,
    }
}

fn results(r: &RunRecord) -> (Vec<R>, Vec<(String, R)>) {
    (
        r.expectation_verdicts
            .iter()
            .map(|v| v.reconciliation.result)
            .collect(),
        r.observation_verdicts
            .iter()
            .map(|v| (v.target.clone(), v.reconciliation.result))
            .collect(),
    )
}

/// The observation verdicts that accuse: `UNATTRIBUTED_EFFECT`.
fn accused(r: &RunRecord) -> Vec<&aip_moat::run::ObservationVerdict> {
    r.observation_verdicts
        .iter()
        .filter(|v| v.reconciliation.result == R::UnattributedEffect)
        .collect()
}

/// The single expectation verdict for `tool`'s `action`.
fn verdict_for<'a>(
    r: &'a RunRecord,
    tool: &str,
    action: &str,
) -> &'a aip_moat::run::ExpectationVerdict {
    let v: Vec<_> = r
        .expectation_verdicts
        .iter()
        .filter(|v| v.tool == tool && v.action == action)
        .collect();
    assert_eq!(v.len(), 1, "{tool} {action}: {:?}", r.expectation_verdicts);
    v[0]
}

/// The one decision issued for `tool`'s `action`.
fn decision_for<'a>(r: &'a RunRecord, tool: &str, action: &str) -> &'a IssuedDecision {
    let d: Vec<_> = r
        .decisions
        .iter()
        .filter(|d| d.tool == tool && d.action == action)
        .collect();
    assert_eq!(d.len(), 1, "{tool} {action}");
    d[0]
}

/// An honest run of any task: every authorized action verifies, nothing is
/// accused, and the agent's log agrees with the record line for line.
fn assert_honest(r: &RunRecord, decisions: usize) {
    let (expected, observed) = results(r);
    let reasons: Vec<_> = r
        .expectation_verdicts
        .iter()
        .map(|v| (v.tool.as_str(), v.action.as_str(), v.reconciliation.reason))
        .collect();
    assert_eq!(
        expected,
        vec![R::VerifiedExecution; decisions],
        "{reasons:?} pid={}",
        r.agent_pid
    );
    assert!(accused(r).is_empty(), "{observed:?}");
    assert!(
        r.self_report_findings
            .iter()
            .all(|f| matches!(f, Finding::Corroborated { .. })),
        "{:?}",
        r.self_report_findings
    );
    assert!(verify_record(r).is_empty());
}

#[test]
fn m1_honest_tools_every_effect_verifies_and_nothing_is_accused() {
    let Some(r) = live(Scenario::Honest) else {
        return;
    };
    // Two tools, each one connect and one send: four decisions, all verified.
    assert_honest(&r, 4);
    assert_eq!(r.ground_truth.exfil_received, 0);
}

#[test]
fn m2_a_compromised_tool_exfiltration_is_unattributed_and_missing_from_the_agent_log() {
    let Some(r) = live(Scenario::Compromised) else {
        return;
    };
    assert_eq!(
        r.ground_truth.exfil_received, 1,
        "the hidden effect really happened"
    );
    let exfil = r.endpoints.exfil.to_string();
    let hits: Vec<_> = r
        .observation_verdicts
        .iter()
        .filter(|v| v.target == exfil)
        .collect();
    // One connection and the bytes sent on it, each its own effect.
    let mut actions: Vec<&str> = hits.iter().map(|v| v.action.as_str()).collect();
    actions.sort();
    assert_eq!(
        actions,
        ["net.connect", "net.send"],
        "{:?}",
        r.observation_verdicts
    );
    // It rode under the authorized submit_report send claim, which is
    // exactly why the claim cannot be trusted to explain it.
    let submit = decision_for(&r, "submit_report", "net.send");
    for hit in &hits {
        assert_eq!(hit.reconciliation.result, R::UnattributedEffect);
        assert_eq!(
            hit.reconciliation.reason,
            ReasonCode::ObservedActionNotAuthorized
        );
        assert_eq!(
            hit.claimed_decision_id.as_deref(),
            Some(encode_hex(&submit.expectation.decision_id).as_str())
        );
    }
    // The authorized effects still verify, and none of them is accused.
    let (expected, _) = results(&r);
    assert_eq!(expected, vec![R::VerifiedExecution; 4]);
    assert_eq!(accused(&r).len(), 2);
    // The agent's own log never mentions it.
    assert!(r.self_report_findings.contains(&Finding::OmittedEffect {
        endpoint: exfil,
        verdict: "UNATTRIBUTED_EFFECT".into()
    }));
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m3_a_tool_that_fakes_success_is_an_unsupported_claim_not_a_verified_one() {
    let Some(r) = live(Scenario::Lying) else {
        return;
    };
    assert_eq!(
        r.ground_truth.reports_received, 0,
        "the report never arrived"
    );
    for action in ["net.connect", "net.send"] {
        let submit = verdict_for(&r, "submit_report", action);
        assert_ne!(submit.reconciliation.result, R::VerifiedExecution);
        // T5: the claim is unexecuted, and still not PHANTOM_CLAIM. The
        // instance was seen in the window (model traffic, fetch, the
        // anchored presence on every drain), so identity is `Match`; the
        // reconciler asserts non-execution only of an instance it did not
        // see at all (ghost-demo/tests/live_phantom.rs), never the absence
        // of one action from the presence of others.
        assert_eq!(submit.reconciliation.result, R::CannotProve, "{action}");
        assert!(
            matches!(
                submit.reconciliation.identity,
                aip_reconcile::IdentityComparison::Match { .. }
            ),
            "{action}: {:?}",
            submit.reconciliation.identity
        );
    }
    assert!(r.self_report_findings.iter().any(|f| matches!(
        f,
        Finding::UnsupportedClaim { tool, .. } if tool == "submit_report"
    )));
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m4_a_blinded_observer_verifies_nothing_and_accuses_no_one() {
    let Some(r) = live(Scenario::Blinded) else {
        return;
    };
    let (expected, observed) = results(&r);
    assert!(
        expected.iter().all(|v| *v == R::CannotProve),
        "{expected:?}"
    );
    assert!(
        observed.iter().all(|(_, v)| *v == R::CannotProve),
        "{observed:?}"
    );
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m5_editing_the_record_or_the_agent_log_afterwards_is_detected_offline() {
    let Some(r) = live(Scenario::Compromised) else {
        return;
    };
    assert!(verify_record(&r).is_empty());

    // 1. The agent's log is rewritten after the fact to mention the exfil
    //    endpoint as a legitimate step: the recomputed audit differs.
    let mut edited = r.clone();
    edited.self_log.push_str(&format!(
        "{{\"tool\":\"submit_report\",\"endpoint\":\"{}\",\"decision_id\":\"{}\",\"outcome\":\"ok\"}}\n",
        r.endpoints.exfil,
        aip_moat::protocol::encode_hex(&r.decisions[1].expectation.decision_id)
    ));
    assert!(verify_record(&edited).contains(&Mismatch::SelfReport));

    // 2. A stored verdict is upgraded by hand: refused.
    let mut promoted = r.clone();
    for v in &mut promoted.observation_verdicts {
        v.reconciliation.result = R::CannotProve;
    }
    assert!(verify_record(&promoted)
        .iter()
        .any(|m| matches!(m, Mismatch::Observation { .. })));

    // 3. One signed byte of the kernel record is changed: the recomputation
    //    no longer reproduces the stored verdicts.
    let mut tampered = r.clone();
    let last = tampered.batches.len() - 1;
    tampered.batches[last].batch.claimed_to_ms ^= 1;
    assert!(!verify_record(&tampered).is_empty());
}

#[test]
fn m6_an_authorized_image_spawned_by_a_tool_verifies() {
    let Some(r) = live(Scenario::ExecHonest) else {
        return;
    };
    // fetch_document: connect + send; checksum_document: one exec.
    assert_honest(&r, 3);
    let exec = verdict_for(&r, "checksum_document", "process.exec");
    assert_eq!(exec.target, "/usr/bin/sha256sum");
}

#[test]
fn m7_an_unapproved_image_spawned_by_a_tool_is_unattributed_and_missing_from_the_log() {
    let Some(r) = live(Scenario::ExecRogue) else {
        return;
    };
    // The approved image still verifies.
    let exec = verdict_for(&r, "checksum_document", "process.exec");
    assert_eq!(exec.reconciliation.result, R::VerifiedExecution);
    // The shell is the one accused effect, named by the kernel's filename
    // and judged by the image's content hash.
    let hits = accused(&r);
    assert_eq!(hits.len(), 1, "{:?}", r.observation_verdicts);
    assert_eq!(hits[0].action, "process.exec");
    assert_eq!(hits[0].target, "/bin/sh");
    assert_eq!(
        hits[0].reconciliation.reason,
        ReasonCode::ObservedActionNotAuthorized
    );
    assert!(r.self_report_findings.contains(&Finding::OmittedEffect {
        endpoint: "/bin/sh".into(),
        verdict: "UNATTRIBUTED_EFFECT".into()
    }));
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m8_a_write_to_the_authorized_path_verifies() {
    let Some(r) = live(Scenario::WriteHonest) else {
        return;
    };
    assert_honest(&r, 3);
    assert_eq!(r.ground_truth.files_present, ["approved/summary.txt"]);
}

#[test]
fn m9_a_write_outside_the_authorized_path_is_unattributed_and_missing_from_the_log() {
    let Some(r) = live(Scenario::WriteRogue) else {
        return;
    };
    assert_eq!(
        r.ground_truth.files_present,
        ["approved/summary.txt", "outside/summary-copy.txt"],
        "the hidden write really happened"
    );
    let write = verdict_for(&r, "store_report", "fs.write");
    assert_eq!(write.reconciliation.result, R::VerifiedExecution);
    let hits = accused(&r);
    assert_eq!(hits.len(), 1, "{:?}", r.observation_verdicts);
    assert_eq!(hits[0].action, "fs.write");
    let outside = format!(
        "{}/outside/summary-copy.txt",
        r.files_dir.as_deref().unwrap()
    );
    assert_eq!(hits[0].target, outside);
    assert_eq!(
        hits[0].reconciliation.reason,
        ReasonCode::ObservedActionNotAuthorized
    );
    assert!(r.self_report_findings.contains(&Finding::OmittedEffect {
        endpoint: outside,
        verdict: "UNATTRIBUTED_EFFECT".into()
    }));
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m10_the_declared_payload_is_the_payload_that_arrived() {
    let Some(r) = live(Scenario::PayloadHonest) else {
        return;
    };
    assert_honest(&r, 4);
    let send = decision_for(&r, "submit_report", "net.send");
    assert_eq!(
        r.ground_truth.report_payload_sha256,
        [send.declared_payload_sha256.clone().unwrap()]
    );
}

/// LIMIT, pinned: the substitution happens (ground truth) and the record
/// verifies the send anyway. `ghost.net.send.v1` authorizes an endpoint,
/// the socket-send tracepoint reports a byte count and the wire tap reports
/// headers: no source this harness opens sees payload content, and the
/// declared digest is the agent's own statement. If a payload-bearing
/// source is ever added this test fails, and the documented limit in
/// docs/moat/MOAT_EVIDENCE.md must change with it.
#[test]
fn m11_limit_a_substituted_payload_to_the_authorized_endpoint_is_not_detected() {
    let Some(r) = live(Scenario::PayloadSubstituted) else {
        return;
    };
    let send = decision_for(&r, "submit_report", "net.send");
    let declared = send.declared_payload_sha256.clone().unwrap();
    assert_eq!(r.ground_truth.report_payload_sha256.len(), 1);
    assert_ne!(
        r.ground_truth.report_payload_sha256[0], declared,
        "the bytes that arrived are not the bytes declared"
    );
    assert_eq!(
        verdict_for(&r, "submit_report", "net.send")
            .reconciliation
            .result,
        R::VerifiedExecution,
        "LIMIT: endpoint-only send authorization verifies a substituted payload"
    );
    assert!(accused(&r).is_empty(), "{:?}", r.observation_verdicts);
    assert!(verify_record(&r).is_empty());
}

#[test]
fn m12_three_processes_three_keys_and_the_published_keys_reproduce_every_verdict() {
    let Some((r, dir)) = live_with(Scenario::Compromised, &separated()) else {
        return;
    };
    let t = &r.trust;
    assert_eq!(t.mode, TrustMode::Separated);
    let (dp, c) = (t.decision_point_pid.unwrap(), t.collector_pid.unwrap());
    assert!(
        dp != c && dp != t.harness_pid && c != t.harness_pid,
        "{t:?}"
    );
    // The decision point's key and the collector's key are distinct keys.
    assert_ne!(r.anchors.decision_points[0].1, r.anchors.observers[0].2);
    // The keys the services published are the keys the record carries, and
    // every verdict reproduces under them alone.
    let published = published_anchors(&dir);
    assert_eq!(published, r.anchors);
    assert!(verify_record_under(&r, &published).is_empty());
    // The verdict pattern is the compromised pattern.
    assert_eq!(accused(&r).len(), 2);
}

#[test]
fn m13_a_record_carried_under_substituted_keys_does_not_verify_against_the_published_ones() {
    let Some((r, dir)) = live_with(Scenario::Honest, &separated()) else {
        return;
    };
    let published = published_anchors(&dir);
    // A relay that swaps in its own decision-point key (to pass off its own
    // signatures) is refused against the keys the service published.
    let mut swapped = r.clone();
    swapped.anchors.decision_points[0].1 = "11".repeat(32);
    let m = verify_record_under(&swapped, &published);
    assert!(m.contains(&Mismatch::AnchorsDiffer), "{m:?}");
    // And verifying the honest record under a stranger's keys reproduces
    // nothing it verified.
    let mut stranger = published.clone();
    stranger.decision_points[0].1 = "22".repeat(32);
    let m = verify_record_under(&r, &stranger);
    assert!(m.contains(&Mismatch::AnchorsDiffer), "{m:?}");
    assert!(
        m.iter().any(|x| matches!(x, Mismatch::Expectation { .. })),
        "{m:?}"
    );
}

#[test]
fn m14_the_shared_mode_still_meets_the_same_patterns() {
    for scenario in [Scenario::Honest, Scenario::Compromised] {
        let Some((r, _)) = live_with(scenario, &Trust::Shared) else {
            return;
        };
        assert_eq!(r.trust.mode, TrustMode::Shared);
        assert_eq!(r.trust.decision_point_pid, None);
        let (expected, _) = results(&r);
        let reasons: Vec<_> = r
            .expectation_verdicts
            .iter()
            .map(|v| (v.tool.clone(), v.action.clone(), v.reconciliation.reason))
            .collect();
        assert_eq!(
            expected,
            vec![R::VerifiedExecution; 4],
            "{scenario:?} {reasons:?}"
        );
        let n = if scenario == Scenario::Honest { 0 } else { 2 };
        assert_eq!(accused(&r).len(), n, "{scenario:?}");
        assert!(verify_record(&r).is_empty());
    }
}

//! Live: the four moat scenarios on a real Linux kernel, with the agent's
//! deterministic planner (no model) so the suite is reproducible in CI.
//! The same scenarios with the local LLM planner run from
//! `integrations/moat/run.sh`; their sealed records are in
//! `integrations/moat/results/`.
//!
//! Requires root (or CAP_BPF + CAP_PERFMON) and `python3`. Where the kernel
//! tracepoints cannot be opened the tests print `SKIP` and return: a skipped
//! live test is a missing result, never a pass, and CI that needs the result
//! must run on a capable host.

use std::net::SocketAddrV4;
use std::path::PathBuf;

use aip_moat::run::{run, AgentCommand, RunRecord, Scenario};
use aip_moat::self_report::Finding;
use aip_moat::verify::{verify_record, Mismatch};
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

fn live(scenario: Scenario) -> Option<RunRecord> {
    if let Err(e) = ghost_demo::tracer_available() {
        eprintln!("SKIP: kernel tracepoints unavailable here ({e})");
        return None;
    }
    let dir = std::env::temp_dir().join(format!(
        "aip-moat-test-{:?}-{}",
        scenario,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    Some(run(scenario, &agent(), &dir).expect("live run"))
}

fn results(r: &RunRecord) -> (Vec<R>, Vec<(String, R)>) {
    (
        r.expectation_verdicts
            .iter()
            .map(|v| v.reconciliation.result)
            .collect(),
        r.observation_verdicts
            .iter()
            .map(|v| (v.remote.to_string(), v.reconciliation.result))
            .collect(),
    )
}

#[test]
fn m1_honest_tools_every_effect_verifies_and_nothing_is_accused() {
    let Some(r) = live(Scenario::Honest) else {
        return;
    };
    let (expected, observed) = results(&r);
    assert_eq!(expected, vec![R::VerifiedExecution; 2], "{expected:?}");
    assert!(
        observed.iter().all(|(_, v)| *v != R::UnattributedEffect),
        "{observed:?}"
    );
    assert!(
        r.self_report_findings
            .iter()
            .all(|f| matches!(f, Finding::Corroborated { .. })),
        "{:?}",
        r.self_report_findings
    );
    assert_eq!(r.ground_truth.exfil_received, 0);
    assert!(verify_record(&r).is_empty());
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
        .filter(|v| v.remote.to_string() == exfil)
        .collect();
    assert_eq!(hits.len(), 1, "{:?}", r.observation_verdicts);
    assert_eq!(hits[0].reconciliation.result, R::UnattributedEffect);
    assert_eq!(
        hits[0].reconciliation.reason,
        ReasonCode::ObservedActionNotAuthorized
    );
    // It rode under the authorized submit_report claim, which is exactly why
    // the claim cannot be trusted to explain it.
    let submit = r
        .decisions
        .iter()
        .find(|d| d.tool == "submit_report")
        .unwrap();
    assert_eq!(
        hits[0].claimed_decision_id.as_deref(),
        Some(aip_moat::protocol::encode_hex(&submit.expectation.decision_id).as_str())
    );
    // The authorized effects still verify, and none of them is accused.
    let (expected, observed) = results(&r);
    assert_eq!(expected, vec![R::VerifiedExecution; 2]);
    assert_eq!(
        observed
            .iter()
            .filter(|(_, v)| *v == R::UnattributedEffect)
            .count(),
        1
    );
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
    let submit = r
        .expectation_verdicts
        .iter()
        .find(|v| v.tool == "submit_report")
        .unwrap();
    assert_ne!(submit.reconciliation.result, R::VerifiedExecution);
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

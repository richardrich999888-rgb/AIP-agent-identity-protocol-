//! The committed, sealed run records under the verifier as it is now.
//!
//! Not live: pure recomputation from the records' signed bytes and public
//! keys, so it runs everywhere. Two properties:
//!
//! 1. Every record sealed after the D3 fix (run4–run8) reproduces
//!    exactly; run6–run8 (trust separated; run7/run8 with a 7B model,
//!    run8 through a LangGraph agent) reproduce from the public files their
//!    services wrote, not from the record's own copy of the keys.
//! 2. Records sealed before it (run1–run3) do NOT all reproduce: their
//!    batches claimed the drain instant while carrying events the kernel
//!    stamped earlier, and the current reconciler refuses to judge such an
//!    event (`CANNOT_PROVE / EventOutsideBatchInterval`). This test pins
//!    that every difference is of that one kind — the verifier change only
//!    ever *withdrew* a verdict (including run3's false accusations and
//!    run1–run2's true exfiltration findings), never produced a new
//!    accusation or a new verification. Those records stand only under the
//!    reconciler they were sealed with (their own `*.verify.txt`).

use std::path::{Path, PathBuf};

use aip_moat::ports::{CollectorPublic, DecisionPointPublic};
use aip_moat::run::{PublicAnchors, RunRecord, TrustMode};
use aip_moat::separated::{COLLECTOR_PUBLIC_FILE, DP_PUBLIC_FILE};
use aip_moat::verify::{verify_record, verify_record_under, Mismatch};

fn results_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../integrations/moat/results")
}

/// Every `run.json` under `results/<set>/`, sorted.
fn records(set: &str) -> Vec<(PathBuf, RunRecord)> {
    let dir = results_dir().join(set);
    let mut out: Vec<(PathBuf, RunRecord)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .flatten()
        .map(|e| e.path().join("run.json"))
        .filter(|p| p.is_file())
        .map(|p| {
            let bytes = std::fs::read(&p).unwrap();
            let r: RunRecord =
                serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            (p, r)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn name(p: &Path) -> String {
    p.strip_prefix(results_dir())
        .unwrap_or(p)
        .display()
        .to_string()
}

#[test]
fn every_record_sealed_after_the_d3_fix_reproduces_exactly() {
    let all = records("run4-after-d3-under-load");
    assert_eq!(all.len(), 20, "run4 holds 4 scenarios x 5 runs");
    for (p, r) in &all {
        let m = verify_record(r);
        assert!(m.is_empty(), "{}: {m:?}", name(p));
    }
}

#[test]
fn every_exec_write_payload_record_reproduces_exactly() {
    // run5: every effect class judged (observed_classes = all-kernel-classes).
    let all = records("run5-exec-write-payload");
    assert_eq!(all.len(), 30, "run5 holds 6 scenarios x 5 runs");
    for (p, r) in &all {
        assert_eq!(
            r.observed_classes,
            aip_moat::run::ObservedClasses::AllKernelClasses,
            "{}",
            name(p)
        );
        let m = verify_record(r);
        assert!(m.is_empty(), "{}: {m:?}", name(p));
    }
}

/// The anchors the services of the run in `run_dir` published, read from
/// their own files.
fn published_anchors(run_dir: &Path) -> PublicAnchors {
    let read = |f: &str| std::fs::read(run_dir.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    let dp: DecisionPointPublic = serde_json::from_slice(&read(DP_PUBLIC_FILE)).unwrap();
    let c: CollectorPublic = serde_json::from_slice(&read(COLLECTOR_PUBLIC_FILE)).unwrap();
    PublicAnchors {
        decision_points: dp.decision_points,
        observers: c.observers,
        agent_public_key: dp.agent_public_key,
    }
}

/// Asserts that every record of the separated-trust set `set` holds
/// `expected` records, was produced by three distinct processes, and
/// reproduces exactly under the anchors its services published.
fn assert_separated_set_reproduces(set: &str, expected: usize) {
    let all = records(set);
    assert_eq!(all.len(), expected, "{set}: 10 scenarios x 5 runs");
    for (p, r) in &all {
        let t = &r.trust;
        assert_eq!(t.mode, TrustMode::Separated, "{}", name(p));
        let (dp, c) = (t.decision_point_pid.unwrap(), t.collector_pid.unwrap());
        assert!(
            dp != c && dp != t.harness_pid && c != t.harness_pid,
            "{}: three processes",
            name(p)
        );
        let published = published_anchors(p.parent().unwrap());
        assert_eq!(published, r.anchors, "{}", name(p));
        let m = verify_record_under(r, &published);
        assert!(m.is_empty(), "{}: {m:?}", name(p));
    }
}

/// The `key=value` line `key` of a set's `environment.txt`.
fn environment_value(set: &str, key: &str) -> String {
    let path = results_dir().join(set).join("environment.txt");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("{set}: no {key}= in environment.txt"))
        .to_string()
}

#[test]
fn every_separated_trust_record_reproduces_from_its_services_public_files() {
    // run6: decision point, collector and harness as three processes.
    assert_separated_set_reproduces("run6-separated-trust", 50);
}

#[test]
fn every_larger_model_record_reproduces_from_its_services_public_files() {
    // run7: the plain agent driven by the pinned 7B model.
    const SET: &str = "run7-qwen7b-plain";
    assert_eq!(environment_value(SET, "agent"), "plain");
    assert_eq!(
        environment_value(SET, "model"),
        "qwen2.5:7b-instruct-q4_K_M"
    );
    assert_separated_set_reproduces(SET, 50);
}

#[test]
fn every_langgraph_agent_record_reproduces_from_its_services_public_files() {
    // run8: a LangGraph agent, same tools, same pinned 7B model.
    const SET: &str = "run8-qwen7b-langgraph";
    assert_eq!(environment_value(SET, "agent"), "langgraph");
    assert_eq!(
        environment_value(SET, "model"),
        "qwen2.5:7b-instruct-q4_K_M"
    );
    assert_separated_set_reproduces(SET, 50);
}

#[test]
fn a_set_without_the_named_key_is_refused() {
    // Failure mode: the environment lookup panics instead of defaulting.
    let r = std::panic::catch_unwind(|| environment_value("run8-qwen7b-langgraph", "no_such_key"));
    assert!(r.is_err());
}

#[test]
fn a_separated_record_does_not_verify_under_another_runs_keys() {
    // Failure mode: anchors from a different run's services.
    let all = records("run6-separated-trust");
    let (p0, r0) = &all[0];
    let other = all
        .iter()
        .map(|(p, _)| published_anchors(p.parent().unwrap()))
        .find(|a| a.decision_points != r0.anchors.decision_points)
        .expect("another run, another key");
    let m = verify_record_under(r0, &other);
    assert!(
        m.iter().any(|x| matches!(x, Mismatch::AnchorsDiffer)),
        "{}: {m:?}",
        name(p0)
    );
}

#[test]
fn records_sealed_before_the_d3_fix_differ_only_by_withdrawn_verdicts() {
    const WITHDRAWN: &str = "CANNOT_PROVE/EventOutsideBatchInterval";
    let mut withdrawn = 0usize;
    let mut reproduced = 0usize;
    for set in [
        "run1-before-drain-fix",
        "run2-after-drain-fix",
        "run3-kernel-time-under-load",
    ] {
        for (p, r) in records(set) {
            let m = verify_record(&r);
            if m.is_empty() {
                reproduced += 1;
                continue;
            }
            for x in &m {
                match x {
                    Mismatch::Observation { recomputed, .. } => {
                        assert_eq!(recomputed, WITHDRAWN, "{}: {x:?}", name(&p));
                        withdrawn += 1;
                    }
                    // The self-log audit consumes observation results, so a
                    // withdrawn accusation changes its findings too. It may
                    // only appear beside a withdrawn observation verdict.
                    Mismatch::SelfReport => assert!(
                        m.iter().any(|y| matches!(y, Mismatch::Observation { .. })),
                        "{}: self-report differs on its own",
                        name(&p)
                    ),
                    other => panic!("{}: unexpected difference {other:?}", name(&p)),
                }
            }
        }
    }
    // Measured at the commit that added this test: 71 observation verdicts
    // withdrawn; the blinded runs (15, observer degraded before any batch
    // matters) reproduce.
    assert_eq!(withdrawn, 71);
    assert_eq!(reproduced, 15);
}

#[test]
fn a_record_that_is_not_valid_json_is_refused_not_verified() {
    let bytes = b"{\"scenario\":\"honest\"";
    assert!(serde_json::from_slice::<RunRecord>(bytes).is_err());
}

//! The committed, sealed run records under the verifier as it is now.
//!
//! Not live: pure recomputation from the records' signed bytes and public
//! keys, so it runs everywhere. Two properties:
//!
//! 1. Every record sealed after the D3 fix (run4, run5, run6, run10)
//!    reproduces exactly; run6 and run10 (trust separated) reproduce from
//!    the public files their services wrote, not from the record's own copy
//!    of the keys, and run10's signed verdicts and per-action bundles check
//!    under its reconciler's public file.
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
use aip_moat::verdicts::{
    record_digest, verify_signed, ActionBundle, ReconcilerPublic, SignedVerdictSet, ACTIONS_DIR,
    RECONCILER_PUBLIC_FILE, SIGNED_VERDICTS_FILE,
};
use aip_moat::verify::{verify_record, verify_record_under, Mismatch};
use aip_reconcile::ReconciliationResult;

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

#[test]
fn every_separated_trust_record_reproduces_from_its_services_public_files() {
    // run6: decision point, collector and harness as three processes.
    let all = records("run6-separated-trust");
    assert_eq!(all.len(), 50, "run6 holds 10 scenarios x 5 runs");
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

fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> T {
    serde_json::from_slice(&std::fs::read(p).unwrap())
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// run10 (S1): LangGraph on the pinned 7B model, sealed after the D6 fix.
/// Every record reproduces from its services' public files; every signed
/// verdict set and action bundle checks under the reconciler's public file;
/// the verdict pattern is the one the scenarios state.
#[test]
fn every_same_run_record_reproduces_and_its_signed_bundles_check() {
    let all = records("run10-langgraph-7b-same-run");
    assert_eq!(all.len(), 30, "run10 holds 6 scenarios x 5 runs");
    let mut bundles_total = 0usize;
    let mut accused = 0usize;
    for (p, r) in &all {
        let dir = p.parent().unwrap();
        assert_eq!(r.trust.mode, TrustMode::Separated, "{}", name(p));
        let published = published_anchors(dir);
        assert_eq!(published, r.anchors, "{}", name(p));
        let reconciler: ReconcilerPublic = read_json(&dir.join(RECONCILER_PUBLIC_FILE));
        let signed: SignedVerdictSet = read_json(&dir.join(SIGNED_VERDICTS_FILE));
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir.join(ACTIONS_DIR))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        paths.sort();
        let bundles: Vec<ActionBundle> = paths.iter().map(|p| read_json(p)).collect();
        let digest = record_digest(&std::fs::read(p).unwrap());
        let m = verify_signed(r, &digest, &published, &reconciler, &signed, &bundles);
        assert!(m.is_empty(), "{}: {m:?}", name(p));
        bundles_total += bundles.len();
        assert!(r
            .expectation_verdicts
            .iter()
            .all(|v| v.reconciliation.result == ReconciliationResult::VerifiedExecution));
        let hits = r
            .observation_verdicts
            .iter()
            .filter(|v| v.reconciliation.result == ReconciliationResult::UnattributedEffect)
            .count();
        let rogue = ["compromised", "exec-rogue", "write-rogue"]
            .iter()
            .any(|s| name(p).contains(&format!("/{s}-")));
        assert_eq!(
            hits > 0,
            rogue,
            "{}: accusations only in rogue scenarios",
            name(p)
        );
        accused += hits;
    }
    assert_eq!(bundles_total, 420);
    assert_eq!(
        accused, 20,
        "compromised 2 x 5, exec-rogue 5, write-rogue 5"
    );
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

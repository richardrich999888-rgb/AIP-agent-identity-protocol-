//! The committed, sealed run records under the verifier as it is now.
//!
//! Not live: pure recomputation from the records' signed bytes and public
//! keys, so it runs everywhere. Two properties:
//!
//! 1. Every record sealed after the D3 fix (run4, run5) reproduces exactly.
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

use aip_moat::run::RunRecord;
use aip_moat::verify::{verify_record, Mismatch};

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

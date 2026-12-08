//! Signed verdicts and per-action bundles (`aip_moat::verdicts`).
//!
//! Not live: the input is a committed, sealed run6 record (decision point
//! and collector as separate processes), read only. The reconciler key is
//! derived from a fixed seed so every run of this test is identical.
//!
//! Properties pinned:
//! - the reconciler signs only verdicts it recomputed, and refuses a record
//!   whose stored verdicts do not reproduce;
//! - a verifier accepts the set and the bundles only if every signature
//!   verifies under the reconciler's public file AND every signed verdict
//!   equals the recomputation from the services' public files;
//! - every bundle must equal the one rebuilt from the record (signed
//!   `ExpectedExecution`, batch digests, health, coverage), each action has
//!   exactly one bundle, and a bundle claiming a gateway leg is refused.

use std::path::PathBuf;

use aip_moat::ports::{CollectorPublic, DecisionPointPublic};
use aip_moat::run::{PublicAnchors, RunRecord};
use aip_moat::separated::{COLLECTOR_PUBLIC_FILE, DP_PUBLIC_FILE};
use aip_moat::verdicts::{
    build_bundles, record_digest, sign_record, verify_signed, ActionBundle, BundleKind,
    ReconcilerPublic, SignedMismatch, SignedVerdictSet, RECONCILER_ID, RECONCILER_KEY_VERSION,
};
use aip_reconcile::{ReconcilerSigner, ReconciliationResult};

const FIXTURE: &str = "run6-separated-trust/compromised-1";
/// Fixed test seeds: deterministic keys, never used outside this file.
const SEED: [u8; 32] = [7u8; 32];
const OTHER_SEED: [u8; 32] = [9u8; 32];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/moat/results")
        .join(FIXTURE)
}

struct Fixture {
    record: RunRecord,
    digest: String,
    anchors: PublicAnchors,
}

fn load() -> Fixture {
    let dir = fixture_dir();
    let bytes = std::fs::read(dir.join("run.json")).unwrap();
    let record: RunRecord = serde_json::from_slice(&bytes).unwrap();
    let dp: DecisionPointPublic =
        serde_json::from_slice(&std::fs::read(dir.join(DP_PUBLIC_FILE)).unwrap()).unwrap();
    let c: CollectorPublic =
        serde_json::from_slice(&std::fs::read(dir.join(COLLECTOR_PUBLIC_FILE)).unwrap()).unwrap();
    Fixture {
        digest: record_digest(&bytes),
        record,
        anchors: PublicAnchors {
            decision_points: dp.decision_points,
            observers: c.observers,
            agent_public_key: dp.agent_public_key,
        },
    }
}

fn signer(seed: [u8; 32]) -> ReconcilerSigner {
    let public = aip_crypto::public_key_from_private(&seed).unwrap();
    ReconcilerSigner::new(RECONCILER_ID, RECONCILER_KEY_VERSION, &seed, &public).unwrap()
}

fn signed(f: &Fixture) -> (ReconcilerPublic, SignedVerdictSet, Vec<ActionBundle>) {
    let s = signer(SEED);
    let set = sign_record(&f.record, &f.digest, &f.anchors, &s).unwrap();
    let bundles = build_bundles(&f.record, &set).unwrap();
    (ReconcilerPublic::of(&s), set, bundles)
}

fn check(
    f: &Fixture,
    p: &ReconcilerPublic,
    set: &SignedVerdictSet,
    b: &[ActionBundle],
) -> Vec<SignedMismatch> {
    verify_signed(&f.record, &f.digest, &f.anchors, p, set, b)
}

#[test]
fn a_faithfully_signed_run_checks_out_with_one_bundle_per_action() {
    let f = load();
    let (p, set, bundles) = signed(&f);
    assert_eq!(check(&f, &p, &set, &bundles), vec![]);
    assert_eq!(set.expectation.len(), f.record.decisions.len());
    assert_eq!(set.observation.len(), f.record.observation_verdicts.len());
    assert_eq!(
        bundles.len(),
        14,
        "run6 compromised-1: 6 decisions + 8 effects"
    );
    for b in &bundles {
        assert!(!b.gateway.in_path && b.gateway.receipt.is_none());
        assert_eq!(b.observation_batches.len(), f.record.batches.len());
        match b.kind {
            BundleKind::Authorized => {
                let d = b.decision.as_ref().unwrap();
                assert_eq!(
                    serde_json::to_vec(&d.expectation).unwrap(),
                    serde_json::to_vec(&f.record.decisions[b.index].expectation).unwrap(),
                    "the bundle carries the decision point's signed ExpectedExecution"
                );
            }
            BundleKind::Observed => assert!(b.observed.is_some()),
        }
    }
    // The hidden copy stays an accusation once signed; signing never changes it.
    let exfil = f
        .record
        .observation_verdicts
        .iter()
        .position(|v| v.reconciliation.result == ReconciliationResult::UnattributedEffect)
        .unwrap();
    assert_eq!(
        set.observation[exfil].reconciliation().result,
        ReconciliationResult::UnattributedEffect
    );
}

#[test]
fn the_reconciler_refuses_to_sign_a_record_whose_stored_verdict_was_edited() {
    let mut f = load();
    let i = f
        .record
        .observation_verdicts
        .iter()
        .position(|v| v.reconciliation.result == ReconciliationResult::UnattributedEffect)
        .unwrap();
    f.record.observation_verdicts[i].reconciliation.result = ReconciliationResult::CannotProve;
    let err = sign_record(&f.record, &f.digest, &f.anchors, &signer(SEED)).unwrap_err();
    assert!(err.starts_with("refusing to sign"), "{err}");
}

#[test]
fn a_set_signed_by_another_key_is_refused() {
    let f = load();
    let (p, _, _) = signed(&f);
    let other = signer(OTHER_SEED);
    let set = sign_record(&f.record, &f.digest, &f.anchors, &other).unwrap();
    let bundles = build_bundles(&f.record, &set).unwrap();
    let m = check(&f, &p, &set, &bundles);
    assert!(!m.is_empty());
    assert!(
        m.iter()
            .all(|x| matches!(x, SignedMismatch::Signature { .. })),
        "{m:?}"
    );
}

#[test]
fn a_validly_signed_verdict_that_differs_from_the_recomputation_is_refused() {
    let f = load();
    let (p, mut set, _) = signed(&f);
    let s = signer(SEED);
    let mut forged = set.observation[0].reconciliation().clone();
    forged.result = ReconciliationResult::VerifiedExecution;
    set.observation[0] = s.sign(&forged).unwrap();
    let bundles = build_bundles(&f.record, &set).unwrap();
    let m = check(&f, &p, &set, &bundles);
    assert_eq!(
        m,
        vec![SignedMismatch::Verdict {
            what: "observation 0".into()
        }]
    );
}

#[test]
fn a_set_naming_other_record_bytes_is_refused() {
    let f = load();
    let s = signer(SEED);
    let set = sign_record(&f.record, &"00".repeat(32), &f.anchors, &s).unwrap();
    let bundles = build_bundles(&f.record, &set).unwrap();
    let m = check(&f, &ReconcilerPublic::of(&s), &set, &bundles);
    assert!(m.contains(&SignedMismatch::RecordDigest {
        what: "signed verdict set".into()
    }));
}

#[test]
fn a_missing_bundle_is_refused() {
    let f = load();
    let (p, set, mut bundles) = signed(&f);
    let gone = bundles.remove(3).file_name();
    let m = check(&f, &p, &set, &bundles);
    assert!(m.contains(&SignedMismatch::Count {
        what: "action bundles"
    }));
    assert!(m.contains(&SignedMismatch::Evidence {
        what: format!("{gone}: missing")
    }));
}

#[test]
fn a_bundle_claiming_a_gateway_leg_is_refused() {
    let f = load();
    let (p, set, mut bundles) = signed(&f);
    bundles[0].gateway.in_path = true;
    bundles[0].gateway.receipt = Some(serde_json::json!({"status": "Forwarded"}));
    let m = check(&f, &p, &set, &bundles);
    assert!(m.contains(&SignedMismatch::Gateway {
        what: "authorized-00.json".into()
    }));
}

#[test]
fn a_bundle_with_another_actions_expectation_is_refused() {
    let f = load();
    let (p, set, mut bundles) = signed(&f);
    bundles[0].decision = bundles[1].decision.clone();
    let m = check(&f, &p, &set, &bundles);
    assert_eq!(
        m,
        vec![SignedMismatch::Evidence {
            what: "authorized-00.json: differs from the record".into()
        }]
    );
}

#[test]
fn a_bundle_with_an_altered_batch_digest_is_refused() {
    let f = load();
    let (p, set, mut bundles) = signed(&f);
    let last = bundles.len() - 1;
    bundles[last].observation_batches[1].preimage_sha256 = "11".repeat(32);
    let m = check(&f, &p, &set, &bundles);
    assert_eq!(m.len(), 1, "{m:?}");
    assert!(
        matches!(&m[0], SignedMismatch::Evidence { what } if what.ends_with("differs from the record"))
    );
}

#[test]
fn a_malformed_reconciler_key_is_refused_not_skipped() {
    let f = load();
    let (mut p, set, bundles) = signed(&f);
    p.public_key = "abcd".into();
    let m = check(&f, &p, &set, &bundles);
    assert!(matches!(m.as_slice(), [SignedMismatch::BadKey(_)]), "{m:?}");
}

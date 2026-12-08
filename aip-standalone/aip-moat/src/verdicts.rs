//! Signed verdicts and per-action bundles for one run record.
//!
//! The reconciler is a fourth party, distinct from the agent, the decision
//! point and the collector. `aip-moat reconcile-service` runs it as its own
//! process: it reads a written `run.json`, **recomputes** every verdict from
//! the signed inputs under the services' public files (it never signs a
//! verdict it was handed), refuses the record if the stored verdicts differ,
//! and signs each recomputed verdict with a key generated in its own memory
//! that never touches disk. It writes:
//!
//! - `reconciler.public.json` — its public key ([`ReconcilerPublic`]);
//! - `signed-verdicts.json` — every verdict, signed ([`SignedVerdictSet`]);
//! - `actions/authorized-NN.json`, `actions/observed-NN.json` — one
//!   [`ActionBundle`] per authorized action and per kernel-observed effect.
//!
//! A bundle holds the action's signed `ExpectedExecution` (authorized
//! actions), the digests of the collector-signed observation batches, health
//! and coverage statement the verdict was computed over, the gateway leg,
//! and the signed verdict. The signed batches themselves stay once in
//! `run.json`, which the bundle binds by SHA-256; the run directory, sealed
//! by `SHA256SUMS`, is the unit a reviewer receives. Duplicating every batch
//! into every bundle would add no evidence, only bytes.
//!
//! Pure: key generation and file IO live in the binary. A signature here
//! attributes a verdict to the reconciler; it never strengthens it
//! (`aip_reconcile::attest`).

use aip_crypto::sha256;
use aip_reconcile::{
    ReconcilerSigner, ReconcilerTrustAnchors, Reconciliation, SignedReconciliation,
};
use serde::{Deserialize, Serialize};

use crate::protocol::encode_hex;
use crate::run::PublicAnchors;
use crate::run::{IssuedDecision, RunRecord};
use crate::verify::{decode_hex, verify_record_fresh, Mismatch};

/// File the reconciler service writes its public key to.
pub const RECONCILER_PUBLIC_FILE: &str = "reconciler.public.json";
/// File holding every signed verdict of a run.
pub const SIGNED_VERDICTS_FILE: &str = "signed-verdicts.json";
/// Directory holding one bundle per action.
pub const ACTIONS_DIR: &str = "actions";
/// Reconciler identity used by the moat harness.
pub const RECONCILER_ID: &str = "moat-reconciler";
/// The reconciler generates one key per run; there is no rotation to track.
pub const RECONCILER_KEY_VERSION: u32 = 1;
/// Bundle format version. Bumped only on a layout change.
pub const BUNDLE_VERSION: u16 = 1;
/// Recorded in every bundle of a harness with no gateway in the tool path.
pub const NO_GATEWAY_NOTE: &str = "no gateway in this path: each tool asks the decision point \
for authorization and then connects, spawns or writes directly; there is no gateway receipt to \
bind";

/// What the reconciler publishes: verification material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcilerPublic {
    pub reconciler_id: String,
    pub key_version: u32,
    /// Ed25519 public key, hex.
    pub public_key: String,
}

impl ReconcilerPublic {
    /// The public half of `signer`.
    pub fn of(signer: &ReconcilerSigner) -> Self {
        Self {
            reconciler_id: signer.reconciler_id().to_string(),
            key_version: signer.key_version(),
            public_key: encode_hex(signer.public_key()),
        }
    }

    /// Trust anchors holding exactly this key. A malformed key is refused.
    pub fn anchors(&self) -> Result<ReconcilerTrustAnchors, String> {
        match decode_hex(&self.public_key) {
            Some(k) if k.len() == 32 => {
                Ok(ReconcilerTrustAnchors::new().trust(&self.reconciler_id, self.key_version, &k))
            }
            _ => Err("reconciler public key is not 32 bytes of hex".into()),
        }
    }
}

/// Every verdict of one run, signed by the reconciler, in record order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVerdictSet {
    pub version: u16,
    /// SHA-256 (hex) of the exact `run.json` bytes the verdicts were
    /// computed from.
    pub run_record_sha256: String,
    pub expectation: Vec<SignedReconciliation>,
    pub observation: Vec<SignedReconciliation>,
}

/// A collector-signed batch, referenced by position and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchRef {
    pub sequence: u64,
    /// SHA-256 (hex) of the batch's signing preimage: every byte the
    /// collector's signature covers.
    pub preimage_sha256: String,
}

/// Whether an inline gateway carried the action, and its receipt if so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayLeg {
    pub in_path: bool,
    /// The gateway's signed receipt. Present iff `in_path`.
    pub receipt: Option<serde_json::Value>,
    pub note: String,
}

impl GatewayLeg {
    /// The leg of a run with no gateway in the tool path.
    pub fn absent() -> Self {
        Self {
            in_path: false,
            receipt: None,
            note: NO_GATEWAY_NOTE.to_string(),
        }
    }
}

/// What a bundle is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BundleKind {
    /// A decision the decision point issued (an authorized action).
    Authorized,
    /// An effect the kernel observed (authorized or not).
    Observed,
}

/// The observed effect a bundle is about (kernel-reported context).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedRef {
    pub action: String,
    pub target: String,
    pub batch_sequence: u64,
    pub index: u32,
    pub claimed_decision_id: Option<String>,
}

/// One action's evidence and signed verdict. Compared by its JSON encoding
/// (see [`same_bundle`]), since the decision type carries no equality.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionBundle {
    pub version: u16,
    pub kind: BundleKind,
    /// Index into the record's decisions (authorized) or observation
    /// verdicts (observed).
    pub index: usize,
    pub run_record_sha256: String,
    /// The decision with its decision-point-signed `ExpectedExecution`.
    pub decision: Option<IssuedDecision>,
    pub observed: Option<ObservedRef>,
    /// Every collector-signed batch the verdict was computed over, in order.
    pub observation_batches: Vec<BatchRef>,
    /// SHA-256 (hex) of the signed sensor health's JSON encoding in the record.
    pub health_sha256: String,
    /// SHA-256 (hex) of the signed coverage statement's JSON encoding.
    pub coverage_statement_sha256: String,
    pub gateway: GatewayLeg,
    pub signed_verdict: SignedReconciliation,
}

impl ActionBundle {
    /// File name under [`ACTIONS_DIR`].
    pub fn file_name(&self) -> String {
        let prefix = match self.kind {
            BundleKind::Authorized => "authorized",
            BundleKind::Observed => "observed",
        };
        format!("{prefix}-{:02}.json", self.index)
    }
}

/// Two bundles are the same iff they encode to the same JSON bytes.
pub fn same_bundle(a: &ActionBundle, b: &ActionBundle) -> bool {
    match (serde_json::to_vec(a), serde_json::to_vec(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    encode_hex(&sha256(bytes))
}

fn json_sha256<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_vec(value)
        .map(|b| hex_sha256(&b))
        .map_err(|e| e.to_string())
}

/// SHA-256 (hex) of `run.json` bytes.
pub fn record_digest(run_json: &[u8]) -> String {
    hex_sha256(run_json)
}

fn batch_refs(record: &RunRecord) -> Vec<BatchRef> {
    record
        .batches
        .iter()
        .map(|b| BatchRef {
            sequence: b.sequence,
            preimage_sha256: hex_sha256(&b.signing_preimage()),
        })
        .collect()
}

/// Recompute every verdict of `record` under `anchors`, refuse if any stored
/// verdict differs, and sign the recomputed verdicts. The record's stored
/// verdicts are never what gets signed.
pub fn sign_record(
    record: &RunRecord,
    run_record_sha256: &str,
    anchors: &PublicAnchors,
    signer: &ReconcilerSigner,
) -> Result<SignedVerdictSet, String> {
    let fresh = match verify_record_fresh(record, anchors) {
        (m, Some(fresh)) if m.is_empty() => fresh,
        (m, _) => {
            return Err(format!(
                "refusing to sign: the record does not reproduce: {m:?}"
            ))
        }
    };
    let sign = |r: &Reconciliation| signer.sign(r).map_err(|e| e.to_string());
    Ok(SignedVerdictSet {
        version: BUNDLE_VERSION,
        run_record_sha256: run_record_sha256.to_string(),
        expectation: fresh
            .expectation_verdicts
            .iter()
            .map(|v| sign(&v.reconciliation))
            .collect::<Result<_, _>>()?,
        observation: fresh
            .observation_verdicts
            .iter()
            .map(|v| sign(&v.reconciliation))
            .collect::<Result<_, _>>()?,
    })
}

/// One bundle per authorized action, then one per observed effect.
pub fn build_bundles(
    record: &RunRecord,
    signed: &SignedVerdictSet,
) -> Result<Vec<ActionBundle>, String> {
    if signed.expectation.len() != record.decisions.len()
        || signed.observation.len() != record.observation_verdicts.len()
    {
        return Err("signed verdict counts differ from the record".into());
    }
    let batches = batch_refs(record);
    let health = json_sha256(&record.health)?;
    let coverage = json_sha256(&record.coverage_statement)?;
    let base = |kind, index, signed_verdict: &SignedReconciliation| ActionBundle {
        version: BUNDLE_VERSION,
        kind,
        index,
        run_record_sha256: signed.run_record_sha256.clone(),
        decision: None,
        observed: None,
        observation_batches: batches.clone(),
        health_sha256: health.clone(),
        coverage_statement_sha256: coverage.clone(),
        gateway: GatewayLeg::absent(),
        signed_verdict: signed_verdict.clone(),
    };
    let mut out = Vec::new();
    for (i, (d, sv)) in record.decisions.iter().zip(&signed.expectation).enumerate() {
        let mut b = base(BundleKind::Authorized, i, sv);
        b.decision = Some(d.clone());
        out.push(b);
    }
    for (i, (o, sv)) in record
        .observation_verdicts
        .iter()
        .zip(&signed.observation)
        .enumerate()
    {
        let mut b = base(BundleKind::Observed, i, sv);
        b.observed = Some(ObservedRef {
            action: o.action.clone(),
            target: o.target.clone(),
            batch_sequence: o.batch_sequence,
            index: o.index,
            claimed_decision_id: o.claimed_decision_id.clone(),
        });
        out.push(b);
    }
    Ok(out)
}

/// One reason a signed verdict set or a bundle does not check out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedMismatch {
    /// The set or a bundle names other `run.json` bytes.
    RecordDigest {
        what: String,
    },
    Count {
        what: &'static str,
    },
    /// A signature did not verify under the reconciler's public file.
    Signature {
        what: String,
        error: String,
    },
    /// A signed verdict is not the verdict recomputed from public files.
    Verdict {
        what: String,
    },
    /// A bundle's evidence differs from the record.
    Evidence {
        what: String,
    },
    /// A bundle claims a gateway leg this verifier cannot check.
    Gateway {
        what: String,
    },
    /// The record itself does not reproduce.
    Record(Mismatch),
    BadKey(String),
}

fn check_signed(
    what: String,
    sv: &SignedReconciliation,
    recomputed: &Reconciliation,
    anchors: &ReconcilerTrustAnchors,
    out: &mut Vec<SignedMismatch>,
) {
    if let Err(e) = sv.verify(anchors) {
        out.push(SignedMismatch::Signature {
            what,
            error: e.to_string(),
        });
    } else if sv.reconciliation() != recomputed {
        out.push(SignedMismatch::Verdict { what });
    }
}

/// Check `signed` and `bundles` against `record` (whose bytes hash to
/// `run_record_sha256`), the services' public `anchors` and the
/// reconciler's public file. Every verdict is recomputed here; a signed
/// verdict counts only if it equals the recomputation and its signature
/// verifies. Empty result: everything checks out.
pub fn verify_signed(
    record: &RunRecord,
    run_record_sha256: &str,
    anchors: &PublicAnchors,
    reconciler: &ReconcilerPublic,
    signed: &SignedVerdictSet,
    bundles: &[ActionBundle],
) -> Vec<SignedMismatch> {
    let mut out = Vec::new();
    let rec_anchors = match reconciler.anchors() {
        Ok(a) => a,
        Err(e) => return vec![SignedMismatch::BadKey(e)],
    };
    let (record_mismatches, fresh) = verify_record_fresh(record, anchors);
    out.extend(record_mismatches.into_iter().map(SignedMismatch::Record));
    let Some(fresh) = fresh else {
        return out;
    };
    if signed.run_record_sha256 != run_record_sha256 {
        out.push(SignedMismatch::RecordDigest {
            what: "signed verdict set".into(),
        });
    }
    if signed.expectation.len() != fresh.expectation_verdicts.len()
        || signed.observation.len() != fresh.observation_verdicts.len()
    {
        out.push(SignedMismatch::Count {
            what: "signed verdicts",
        });
        return out;
    }
    for (i, (sv, v)) in signed
        .expectation
        .iter()
        .zip(&fresh.expectation_verdicts)
        .enumerate()
    {
        check_signed(
            format!("expectation {i}"),
            sv,
            &v.reconciliation,
            &rec_anchors,
            &mut out,
        );
    }
    for (i, (sv, v)) in signed
        .observation
        .iter()
        .zip(&fresh.observation_verdicts)
        .enumerate()
    {
        check_signed(
            format!("observation {i}"),
            sv,
            &v.reconciliation,
            &rec_anchors,
            &mut out,
        );
    }
    match build_bundles(record, signed) {
        Ok(expected) => check_bundles(&expected, bundles, &mut out),
        Err(e) => out.push(SignedMismatch::Evidence { what: e }),
    }
    out
}

/// Every expected bundle must be present exactly once and equal the one
/// rebuilt from the record; a bundle claiming a gateway leg is refused
/// (this harness has none, so there is no receipt this verifier could check).
fn check_bundles(expected: &[ActionBundle], got: &[ActionBundle], out: &mut Vec<SignedMismatch>) {
    if expected.len() != got.len() {
        out.push(SignedMismatch::Count {
            what: "action bundles",
        });
    }
    for b in got {
        let what = b.file_name();
        if b.gateway.in_path || b.gateway.receipt.is_some() {
            out.push(SignedMismatch::Gateway { what: what.clone() });
        }
        match expected
            .iter()
            .find(|e| e.kind == b.kind && e.index == b.index)
        {
            None => out.push(SignedMismatch::Evidence {
                what: format!("{what}: no such action in the record"),
            }),
            Some(e) if e.run_record_sha256 != b.run_record_sha256 => {
                out.push(SignedMismatch::RecordDigest { what })
            }
            Some(e) if !same_bundle(e, b) => out.push(SignedMismatch::Evidence {
                what: format!("{what}: differs from the record"),
            }),
            Some(_) => {}
        }
    }
    for e in expected {
        if !got.iter().any(|b| b.kind == e.kind && b.index == e.index) {
            out.push(SignedMismatch::Evidence {
                what: format!("{}: missing", e.file_name()),
            });
        }
    }
}

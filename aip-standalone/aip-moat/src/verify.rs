//! Offline re-verification of a run record from public keys alone.
//!
//! A reviewer who distrusts the live harness runs this in a separate process
//! on the written `run.json`. It rebuilds the trust anchors from the public
//! keys in the record (or from keys the reviewer supplies out of band),
//! re-runs the same reconciler over the same signed bytes, and refuses the
//! record if any verdict differs. It holds no private key and can sign
//! nothing, so it cannot manufacture a verdict.

use aip_authorize::DecisionPointTrustAnchors;
use aip_observe::ObserverTrustAnchors;
use aip_reconcile::Reconciliation;

use crate::run::{context_from_anchors, reconcile_record, PublicAnchors, RunRecord};

/// One disagreement between the stored record and the recomputation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mismatch {
    /// The stored and recomputed `result/reason` differ for one decision.
    Expectation {
        index: usize,
        stored: String,
        recomputed: String,
    },
    /// The stored and recomputed `result/reason` differ for one observation.
    Observation {
        index: usize,
        stored: String,
        recomputed: String,
    },
    Count {
        what: &'static str,
        stored: usize,
        recomputed: usize,
    },
    SelfReport,
    BadKey(&'static str),
    /// The record's embedded public keys are not the out-of-band anchors.
    AnchorsDiffer,
}

/// Decode lowercase/uppercase hex of any even length.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn same(a: &Reconciliation, b: &Reconciliation) -> bool {
    a == b
}

/// `RESULT/Reason`, enough for a reviewer to see what changed.
fn label(r: &Reconciliation) -> String {
    format!("{}/{:?}", r.result.as_str(), r.reason)
}

/// Trust anchors and the agent key, rebuilt from hex public keys alone.
type Anchors = (DecisionPointTrustAnchors, ObserverTrustAnchors, Vec<u8>);

/// Rebuild the trust anchors from public material. Every key must be 32
/// bytes of hex; anything else is refused, never skipped.
pub fn anchors_from_public(p: &PublicAnchors) -> Result<Anchors, Mismatch> {
    let mut dp = DecisionPointTrustAnchors::new();
    for (id, key) in &p.decision_points {
        match decode_hex(key) {
            Some(k) if k.len() == 32 => dp = dp.trust(id, &k),
            _ => return Err(Mismatch::BadKey("decision point")),
        }
    }
    let mut ob = ObserverTrustAnchors::new();
    for (id, version, key) in &p.observers {
        match decode_hex(key) {
            Some(k) if k.len() == 32 => ob = ob.trust(id, *version, &k),
            _ => return Err(Mismatch::BadKey("observer")),
        }
    }
    match decode_hex(&p.agent_public_key) {
        Some(k) if k.len() == 32 => Ok((dp, ob, k)),
        _ => Err(Mismatch::BadKey("agent")),
    }
}

/// Recompute every verdict of `record` in place from the public keys it
/// carries. The live run calls this too, so its verdicts never depend on a
/// key it could sign with.
pub fn recompute(record: &mut RunRecord) -> Result<(), Mismatch> {
    let anchors = record.anchors.clone();
    recompute_under(record, &anchors)
}

/// As [`recompute`], under `anchors` supplied by the caller (for example the
/// public files the services wrote) instead of the record's own copy.
pub fn recompute_under(record: &mut RunRecord, anchors: &PublicAnchors) -> Result<(), Mismatch> {
    let (dp, ob, agent_key) = anchors_from_public(anchors)?;
    let at = record.verification_time_ms;
    let ctx = context_from_anchors(dp.clone(), ob.clone(), agent_key.clone(), at, None);
    let ctx_stmt = context_from_anchors(
        dp,
        ob,
        agent_key,
        at,
        Some(record.coverage_statement.clone()),
    );
    reconcile_record(record, &ctx, &ctx_stmt);
    Ok(())
}

/// Recompute every verdict in `stored` and report every difference. An empty
/// result means the record reproduces exactly under its own public keys.
pub fn verify_record(stored: &RunRecord) -> Vec<Mismatch> {
    let anchors = stored.anchors.clone();
    verify_record_under(stored, &anchors)
}

/// Recompute every verdict in `stored` under `anchors` obtained out of band
/// and report every difference, including a record whose embedded keys are
/// not those anchors. A record re-signed with other keys, or carrying
/// objects signed by anyone else, does not reproduce.
pub fn verify_record_under(stored: &RunRecord, anchors: &PublicAnchors) -> Vec<Mismatch> {
    verify_record_fresh(stored, anchors).0
}

/// As [`verify_record_under`], also returning the recomputed record (absent
/// when the anchors themselves are refused), so a caller that needs the
/// fresh verdicts does not recompute a second time.
pub fn verify_record_fresh(
    stored: &RunRecord,
    anchors: &PublicAnchors,
) -> (Vec<Mismatch>, Option<RunRecord>) {
    let mut out = Vec::new();
    if &stored.anchors != anchors {
        out.push(Mismatch::AnchorsDiffer);
    }
    let mut fresh = stored.clone();
    if let Err(m) = recompute_under(&mut fresh, anchors) {
        out.push(m);
        return (out, None);
    }

    if fresh.expectation_verdicts.len() != stored.expectation_verdicts.len() {
        out.push(Mismatch::Count {
            what: "expectation verdicts",
            stored: stored.expectation_verdicts.len(),
            recomputed: fresh.expectation_verdicts.len(),
        });
    }
    if fresh.observation_verdicts.len() != stored.observation_verdicts.len() {
        out.push(Mismatch::Count {
            what: "observation verdicts",
            stored: stored.observation_verdicts.len(),
            recomputed: fresh.observation_verdicts.len(),
        });
    }
    for (i, (a, b)) in fresh
        .expectation_verdicts
        .iter()
        .zip(&stored.expectation_verdicts)
        .enumerate()
    {
        if !same(&a.reconciliation, &b.reconciliation) {
            out.push(Mismatch::Expectation {
                index: i,
                stored: label(&b.reconciliation),
                recomputed: label(&a.reconciliation),
            });
        }
    }
    for (i, (a, b)) in fresh
        .observation_verdicts
        .iter()
        .zip(&stored.observation_verdicts)
        .enumerate()
    {
        if !same(&a.reconciliation, &b.reconciliation) {
            out.push(Mismatch::Observation {
                index: i,
                stored: label(&b.reconciliation),
                recomputed: label(&a.reconciliation),
            });
        }
    }
    if fresh.self_report_findings != stored.self_report_findings {
        out.push(Mismatch::SelfReport);
    }
    (out, Some(fresh))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decoding_is_strict() {
        assert_eq!(decode_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("zz"), None);
    }
}

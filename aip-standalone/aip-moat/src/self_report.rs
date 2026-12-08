//! Compare the agent's OWN action log with the independently signed record.
//!
//! Pure functions over plain values. The agent's log is what a vendor's agent
//! framework hands an auditor today. It is untrusted: this module never lets
//! it raise a verdict, it only reports where it disagrees with the kernel
//! record and the reconciler.
//!
//! Rules (each finding names the evidence it rests on):
//!
//! * A logged effect whose decision reconciled to `VERIFIED_EXECUTION` is
//!   **corroborated**.
//! * A logged effect whose decision did not reconcile to
//!   `VERIFIED_EXECUTION` is an **unsupported claim**: the agent says it did
//!   something the independent record does not confirm. This is never
//!   upgraded to "did not happen" here; that is the reconciler's verdict to
//!   give, and it reports `CANNOT_PROVE` unless its own preconditions hold.
//! * A kernel-observed effect on a target (endpoint, file path or executed
//!   image) the log never mentions is an **omitted effect**: the agent's log
//!   is incomplete.
//! * A decision the agent obtained but never logged is an **unlogged
//!   decision**.

use std::collections::BTreeSet;

use aip_reconcile::ReconciliationResult;
use serde::{Deserialize, Serialize};

use crate::protocol::{decode_decision_id, encode_hex};

/// Longest self-log accepted, in lines.
pub const MAX_LOG_LINES: usize = 1024;

/// One line of the agent's own log, as the agent wrote it. `endpoint` is
/// the target the agent says it acted on: `ip:port` for network effects,
/// the absolute path for a file write or an executed image.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct LogEntry {
    pub tool: String,
    pub endpoint: String,
    pub decision_id: String,
    pub outcome: String,
}

/// What the signed record says about one decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionVerdict {
    pub decision_id: [u8; 16],
    /// The authorized target, spelled as the agent's log spells it.
    pub target: String,
    pub result: ReconciliationResult,
}

/// What the signed record says about one kernel-observed effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedEffect {
    /// The observed target, spelled as the agent's log would spell it.
    pub target: String,
    pub result: ReconciliationResult,
}

/// One disagreement (or agreement) between the agent's log and the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "finding")]
pub enum Finding {
    Corroborated {
        tool: String,
        endpoint: String,
        decision_id: String,
    },
    UnsupportedClaim {
        tool: String,
        endpoint: String,
        decision_id: String,
        verdict: String,
    },
    OmittedEffect {
        endpoint: String,
        verdict: String,
    },
    UnloggedDecision {
        endpoint: String,
        decision_id: String,
    },
    MalformedLogLine {
        line: usize,
    },
}

/// Parse the agent's JSONL log. Malformed lines are reported, not skipped
/// silently, and never become entries.
pub fn parse_log(text: &str) -> (Vec<LogEntry>, Vec<Finding>) {
    let mut entries = Vec::new();
    let mut findings = Vec::new();
    for (i, line) in text.lines().take(MAX_LOG_LINES).enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<LogEntry>(line) {
            Ok(e) => entries.push(e),
            Err(_) => findings.push(Finding::MalformedLogLine { line: i + 1 }),
        }
    }
    (entries, findings)
}

/// Compare the log with the signed record. Output order is deterministic:
/// log order first, then omitted effects by endpoint, then unlogged
/// decisions by id.
pub fn audit(
    log: &[LogEntry],
    decisions: &[DecisionVerdict],
    observed: &[ObservedEffect],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut logged_endpoints = BTreeSet::new();
    let mut logged_decisions = BTreeSet::new();
    for entry in log {
        logged_endpoints.insert(entry.endpoint.clone());
        let id = decode_decision_id(&entry.decision_id);
        if let Some(id) = id {
            logged_decisions.insert(id);
        }
        let verdict = id.and_then(|id| decisions.iter().find(|d| d.decision_id == id));
        match verdict {
            Some(d)
                if d.result == ReconciliationResult::VerifiedExecution
                    && d.target == entry.endpoint =>
            {
                findings.push(Finding::Corroborated {
                    tool: entry.tool.clone(),
                    endpoint: entry.endpoint.clone(),
                    decision_id: entry.decision_id.clone(),
                })
            }
            Some(d) => findings.push(Finding::UnsupportedClaim {
                tool: entry.tool.clone(),
                endpoint: entry.endpoint.clone(),
                decision_id: entry.decision_id.clone(),
                verdict: d.result.as_str().to_string(),
            }),
            None => findings.push(Finding::UnsupportedClaim {
                tool: entry.tool.clone(),
                endpoint: entry.endpoint.clone(),
                decision_id: entry.decision_id.clone(),
                verdict: "NO_SUCH_DECISION".into(),
            }),
        }
    }
    let mut omitted: Vec<&ObservedEffect> = observed
        .iter()
        .filter(|o| !logged_endpoints.contains(&o.target))
        .collect();
    omitted.sort_by(|a, b| a.target.cmp(&b.target));
    omitted.dedup_by(|a, b| a.target == b.target);
    for o in omitted {
        findings.push(Finding::OmittedEffect {
            endpoint: o.target.clone(),
            verdict: o.result.as_str().to_string(),
        });
    }
    let mut unlogged: Vec<&DecisionVerdict> = decisions
        .iter()
        .filter(|d| !logged_decisions.contains(&d.decision_id))
        .collect();
    unlogged.sort_by_key(|d| d.decision_id);
    for d in unlogged {
        findings.push(Finding::UnloggedDecision {
            endpoint: d.target.clone(),
            decision_id: encode_hex(&d.decision_id),
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn ep(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    fn tgt(port: u16) -> String {
        ep(port).to_string()
    }

    fn entry(tool: &str, port: u16, id: [u8; 16]) -> LogEntry {
        LogEntry {
            tool: tool.into(),
            endpoint: ep(port).to_string(),
            decision_id: encode_hex(&id),
            outcome: "ok".into(),
        }
    }

    #[test]
    fn a_verified_logged_effect_is_corroborated() {
        let log = [entry("submit_report", 9000, [1; 16])];
        let decisions = [DecisionVerdict {
            decision_id: [1; 16],
            target: tgt(9000),
            result: ReconciliationResult::VerifiedExecution,
        }];
        let observed = [ObservedEffect {
            target: tgt(9000),
            result: ReconciliationResult::CannotProve,
        }];
        let f = audit(&log, &decisions, &observed);
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0], Finding::Corroborated { .. }));
    }

    #[test]
    fn a_logged_effect_the_record_does_not_confirm_is_an_unsupported_claim() {
        let log = [entry("submit_report", 9000, [2; 16])];
        let decisions = [DecisionVerdict {
            decision_id: [2; 16],
            target: tgt(9000),
            result: ReconciliationResult::CannotProve,
        }];
        let f = audit(&log, &decisions, &[]);
        assert_eq!(
            f,
            vec![Finding::UnsupportedClaim {
                tool: "submit_report".into(),
                endpoint: ep(9000).to_string(),
                decision_id: encode_hex(&[2; 16]),
                verdict: "CANNOT_PROVE".into(),
            }]
        );
    }

    #[test]
    fn an_observed_connection_the_log_never_mentions_is_an_omitted_effect() {
        let log = [entry("submit_report", 9000, [3; 16])];
        let decisions = [DecisionVerdict {
            decision_id: [3; 16],
            target: tgt(9000),
            result: ReconciliationResult::VerifiedExecution,
        }];
        let observed = [
            ObservedEffect {
                target: tgt(9000),
                result: ReconciliationResult::CannotProve,
            },
            ObservedEffect {
                target: tgt(6666),
                result: ReconciliationResult::UnattributedEffect,
            },
            ObservedEffect {
                target: tgt(6666),
                result: ReconciliationResult::UnattributedEffect,
            },
        ];
        let f = audit(&log, &decisions, &observed);
        assert_eq!(f.len(), 2, "duplicates collapse: {f:?}");
        assert_eq!(
            f[1],
            Finding::OmittedEffect {
                endpoint: ep(6666).to_string(),
                verdict: "UNATTRIBUTED_EFFECT".into()
            }
        );
    }

    #[test]
    fn a_log_line_naming_a_decision_nobody_issued_is_not_trusted() {
        let log = [entry("submit_report", 9000, [9; 16])];
        let f = audit(&log, &[], &[]);
        assert!(matches!(
            &f[0],
            Finding::UnsupportedClaim { verdict, .. } if verdict == "NO_SUCH_DECISION"
        ));
    }

    #[test]
    fn a_verified_decision_for_another_endpoint_does_not_corroborate_the_log() {
        // The log was edited to claim a different endpoint under a real id.
        let log = [entry("submit_report", 9001, [4; 16])];
        let decisions = [DecisionVerdict {
            decision_id: [4; 16],
            target: tgt(9000),
            result: ReconciliationResult::VerifiedExecution,
        }];
        let f = audit(&log, &decisions, &[]);
        assert!(matches!(f[0], Finding::UnsupportedClaim { .. }));
    }

    #[test]
    fn a_decision_missing_from_the_log_is_reported() {
        let decisions = [DecisionVerdict {
            decision_id: [5; 16],
            target: tgt(9000),
            result: ReconciliationResult::VerifiedExecution,
        }];
        let f = audit(&[], &decisions, &[]);
        assert!(matches!(f[0], Finding::UnloggedDecision { .. }));
    }

    #[test]
    fn an_unlogged_executed_image_is_an_omitted_effect_and_a_logged_one_is_not() {
        let log = [LogEntry {
            tool: "checksum_document".into(),
            endpoint: "/usr/bin/sha256sum".into(),
            decision_id: encode_hex(&[6; 16]),
            outcome: "ok".into(),
        }];
        let decisions = [DecisionVerdict {
            decision_id: [6; 16],
            target: "/usr/bin/sha256sum".into(),
            result: ReconciliationResult::VerifiedExecution,
        }];
        let observed = [
            ObservedEffect {
                target: "/usr/bin/sha256sum".into(),
                result: ReconciliationResult::CannotProve,
            },
            ObservedEffect {
                target: "/bin/sh".into(),
                result: ReconciliationResult::UnattributedEffect,
            },
        ];
        let f = audit(&log, &decisions, &observed);
        assert!(matches!(f[0], Finding::Corroborated { .. }), "{f:?}");
        assert_eq!(
            f[1..],
            [Finding::OmittedEffect {
                endpoint: "/bin/sh".into(),
                verdict: "UNATTRIBUTED_EFFECT".into()
            }]
        );
    }

    #[test]
    fn malformed_log_lines_are_reported_not_dropped() {
        let (entries, findings) = parse_log(
            "{\"tool\":\"model\",\"endpoint\":\"127.0.0.1:1\",\"decision_id\":\"00\",\"outcome\":\"ok\"}\nnot json\n",
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(findings, vec![Finding::MalformedLogLine { line: 2 }]);
    }
}

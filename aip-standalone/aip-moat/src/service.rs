//! The wire protocol between a run and a trusted party in its own process,
//! and the serve loops those processes run.
//!
//! One JSON object per line in each direction. The service speaks first:
//! its public material ([`DecisionPointPublic`] or [`CollectorPublic`]).
//! Then each request gets exactly one reply, `{"ok": …}` or `{"err": "…"}`.
//! Requests are a closed set; an unknown or malformed request is answered
//! with an error and the service keeps no state from it. Only signed objects
//! and public keys cross this boundary, so the relaying run can drop or
//! delay messages but cannot forge one the verifier would accept.

use std::io::{BufRead, Read, Write};

use aip_types::CoverageWindow;
use serde::{Deserialize, Serialize};

use crate::ports::{CollectorPort, DecisionPointPort};
use crate::protocol::{decode_decision_id, RequestedAction};

/// Longest line a service reads (requests are small).
pub const MAX_REQUEST_BYTES: u64 = 64 * 1024;
/// Longest line a run reads from a service. A signed batch from host-wide
/// sources can be large; past this the run fails closed.
pub const MAX_REPLY_BYTES: u64 = 256 * 1024 * 1024;

/// A request to the decision-point service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecisionPointRequest {
    Bind { pid: u32 },
    Authorize { action: RequestedAction, now: u64 },
    Coverage { window: CoverageWindow, at: u64 },
}

/// A request to the collector service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum CollectorRequest {
    Epoch {
        now: u64,
    },
    Claim {
        pid: u32,
        agent_id: String,
        /// 32 hex digits.
        decision_id: String,
    },
    Drain {
        pid: u32,
    },
    /// See [`CollectorPort::close`].
    Close,
    /// TEST HOOK, see [`CollectorPort::inject_loss`].
    Loss {
        events: u64,
    },
    Health {
        at: u64,
    },
}

/// One reply line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reply<T> {
    Ok(T),
    Err(String),
}

impl<T> From<Result<T, String>> for Reply<T> {
    fn from(r: Result<T, String>) -> Self {
        match r {
            Ok(v) => Reply::Ok(v),
            Err(e) => Reply::Err(e),
        }
    }
}

/// Read one line of at most `max` bytes. `Ok(None)` at end of input; an
/// over-long line is an error, not a truncation.
pub fn read_bounded_line(r: &mut impl BufRead, max: u64) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    let n = r.by_ref().take(max + 1).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if n as u64 > max {
        return Err(std::io::Error::other(format!("line exceeds {max} bytes")));
    }
    Ok(Some(line))
}

/// Write one JSON value as a line and flush it.
pub fn write_line<T: Serialize>(w: &mut impl Write, value: &T) -> std::io::Result<()> {
    let text = serde_json::to_string(value).map_err(std::io::Error::other)?;
    writeln!(w, "{text}")?;
    w.flush()
}

/// Serve the decision point until end of input. Returns how many requests
/// were answered.
pub fn serve_decision_point(
    dp: &mut impl DecisionPointPort,
    r: &mut impl BufRead,
    w: &mut impl Write,
) -> std::io::Result<usize> {
    write_line(w, dp.public())?;
    let mut served = 0;
    while let Some(line) = read_bounded_line(r, MAX_REQUEST_BYTES)? {
        let req: Result<DecisionPointRequest, _> = serde_json::from_str(line.trim());
        match req {
            Err(e) => write_line(w, &Reply::<()>::Err(format!("bad request: {e}")))?,
            Ok(DecisionPointRequest::Bind { pid }) => write_line(w, &Reply::from(dp.bind(pid)))?,
            Ok(DecisionPointRequest::Authorize { action, now }) => {
                write_line(w, &Reply::from(dp.authorize(&action, now)))?
            }
            Ok(DecisionPointRequest::Coverage { window, at }) => {
                write_line(w, &Reply::from(dp.coverage_statement(window, at)))?
            }
        }
        served += 1;
    }
    Ok(served)
}

/// Serve the collector until end of input. Returns how many requests were
/// answered.
pub fn serve_collector(
    c: &mut impl CollectorPort,
    r: &mut impl BufRead,
    w: &mut impl Write,
) -> std::io::Result<usize> {
    write_line(w, c.public())?;
    let mut served = 0;
    while let Some(line) = read_bounded_line(r, MAX_REQUEST_BYTES)? {
        let req: Result<CollectorRequest, _> = serde_json::from_str(line.trim());
        match req {
            Err(e) => write_line(w, &Reply::<()>::Err(format!("bad request: {e}")))?,
            Ok(CollectorRequest::Epoch { now }) => write_line(w, &Reply::from(c.epoch_start(now)))?,
            Ok(CollectorRequest::Claim {
                pid,
                agent_id,
                decision_id,
            }) => {
                let r = match decode_decision_id(&decision_id) {
                    Some(id) => c.register_claim(pid, &agent_id, id),
                    None => Err("bad decision id".into()),
                };
                write_line(w, &Reply::from(r))?
            }
            Ok(CollectorRequest::Drain { pid }) => write_line(w, &Reply::from(c.drain(pid)))?,
            Ok(CollectorRequest::Close) => write_line(w, &Reply::from(c.close()))?,
            Ok(CollectorRequest::Loss { events }) => {
                write_line(w, &Reply::from(c.inject_loss(events)))?
            }
            Ok(CollectorRequest::Health { at }) => write_line(w, &Reply::from(c.health(at)))?,
        }
        served += 1;
    }
    Ok(served)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::{CollectorPublic, InProcessDecisionPoint};
    use aip_observe::{AttestedBatch, SignedSensorHealth};
    use std::io::Cursor;
    use std::net::{Ipv4Addr, SocketAddrV4};

    /// A collector with no kernel behind it: records what it was asked.
    struct Recording {
        public: CollectorPublic,
        claims: Vec<(u32, String, [u8; 16])>,
        lost: u64,
        closes: usize,
    }

    impl CollectorPort for Recording {
        fn public(&self) -> &CollectorPublic {
            &self.public
        }
        fn epoch_start(&mut self, _: u64) -> Result<AttestedBatch, String> {
            Err("no kernel in this test".into())
        }
        fn register_claim(&mut self, pid: u32, a: &str, d: [u8; 16]) -> Result<(), String> {
            self.claims.push((pid, a.into(), d));
            Ok(())
        }
        fn drain(&mut self, _: u32) -> Result<AttestedBatch, String> {
            Err("no kernel in this test".into())
        }
        fn close(&mut self) -> Result<AttestedBatch, String> {
            self.closes += 1;
            Err("no kernel in this test".into())
        }
        fn inject_loss(&mut self, n: u64) -> Result<(), String> {
            self.lost += n;
            Ok(())
        }
        fn health(&mut self, _: u64) -> Result<SignedSensorHealth, String> {
            Err("no kernel in this test".into())
        }
    }

    fn lines(out: &[u8]) -> Vec<serde_json::Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn the_decision_point_service_publishes_then_answers_each_request_once() {
        let mut dp = InProcessDecisionPoint::new().unwrap();
        let public = dp.public().clone();
        let reqs = [
            DecisionPointRequest::Bind {
                pid: std::process::id(),
            },
            DecisionPointRequest::Authorize {
                action: RequestedAction::Connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9)),
                now: ghost_demo::now_ms(),
            },
        ];
        let input: String = reqs
            .iter()
            .map(|r| serde_json::to_string(r).unwrap() + "\n")
            .collect();
        let mut out = Vec::new();
        let n = serve_decision_point(&mut dp, &mut Cursor::new(input), &mut out).unwrap();
        assert_eq!(n, 2);
        let l = lines(&out);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0], serde_json::to_value(&public).unwrap());
        assert_eq!(l[1], serde_json::json!({"ok": null}));
        let ee: aip_authorize::ExpectedExecution =
            serde_json::from_value(l[2]["ok"].clone()).unwrap();
        // The relayed expectation verifies under the published key alone.
        let key = crate::verify::decode_hex(&public.decision_points[0].1).unwrap();
        let anchors = aip_authorize::DecisionPointTrustAnchors::new()
            .trust(&public.decision_points[0].0, &key);
        assert!(aip_authorize::verify_expected_execution(&ee, &anchors).is_ok());
    }

    #[test]
    fn a_malformed_or_unknown_request_gets_an_error_and_changes_nothing() {
        let mut c = Recording {
            public: CollectorPublic { observers: vec![] },
            claims: vec![],
            lost: 0,
            closes: 0,
        };
        let input = "not json\n{\"op\":\"shutdown\"}\n{\"op\":\"claim\",\"pid\":1,\"agent_id\":\"a\",\"decision_id\":\"zz\"}\n";
        let mut out = Vec::new();
        serve_collector(&mut c, &mut Cursor::new(input), &mut out).unwrap();
        let l = lines(&out);
        assert_eq!(l.len(), 4);
        for reply in &l[1..] {
            assert!(reply.get("err").is_some(), "{reply}");
        }
        assert!(c.claims.is_empty());
    }

    #[test]
    fn a_claim_and_a_loss_injection_reach_the_collector() {
        let mut c = Recording {
            public: CollectorPublic { observers: vec![] },
            claims: vec![],
            lost: 0,
            closes: 0,
        };
        let id = crate::protocol::encode_hex(&[7u8; 16]);
        let input = format!(
            "{{\"op\":\"claim\",\"pid\":42,\"agent_id\":\"agent\",\"decision_id\":\"{id}\"}}\n{{\"op\":\"loss\",\"events\":1000}}\n"
        );
        let mut out = Vec::new();
        serve_collector(&mut c, &mut Cursor::new(input), &mut out).unwrap();
        assert_eq!(c.claims, vec![(42, "agent".to_string(), [7u8; 16])]);
        assert_eq!(c.lost, 1000);
    }

    /// D6: the run's closing batches need no live instance, so the request
    /// carries no pid and reaches the collector's `close`, once per line.
    #[test]
    fn a_close_request_reaches_the_collector_without_a_pid() {
        let mut c = Recording {
            public: CollectorPublic { observers: vec![] },
            claims: vec![],
            lost: 0,
            closes: 0,
        };
        let line = serde_json::to_string(&CollectorRequest::Close).unwrap();
        assert_eq!(line, "{\"op\":\"close\"}");
        let input = format!("{line}\n{line}\n");
        let mut out = Vec::new();
        assert_eq!(
            serve_collector(&mut c, &mut Cursor::new(input), &mut out).unwrap(),
            2
        );
        assert_eq!(c.closes, 2);
        let l = lines(&out);
        assert_eq!(l.len(), 3);
        assert!(l[1].get("err").is_some() && l[2].get("err").is_some());
    }

    #[test]
    fn an_over_long_line_is_an_error_not_a_truncated_request() {
        let long = format!("{}\n", "x".repeat(MAX_REQUEST_BYTES as usize + 10));
        let e = read_bounded_line(&mut Cursor::new(long), MAX_REQUEST_BYTES).unwrap_err();
        assert!(e.to_string().contains("exceeds"), "{e}");
        assert_eq!(
            read_bounded_line(&mut Cursor::new(""), MAX_REQUEST_BYTES).unwrap(),
            None
        );
    }
}

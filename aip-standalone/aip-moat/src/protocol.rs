//! The agent ↔ harness control channel: one JSON object per line.
//!
//! Pure parsing and rendering, no I/O. Every line from the agent is
//! untrusted input: it is bounded, parsed into a closed set of messages, and
//! anything else is refused. Nothing the agent says here is evidence — it
//! only tells the decision point what is being asked for and the observer
//! when to drain. The verdicts come from the kernel record.

use std::net::{Ipv4Addr, SocketAddrV4};

use serde::Deserialize;

/// Longest control line accepted from the agent, in bytes.
pub const MAX_LINE_BYTES: usize = 4096;
/// Longest tool name accepted, in bytes.
pub const MAX_TOOL_BYTES: usize = 64;

/// A message the agent sends to the harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentMessage {
    /// The agent process is up; the harness may now bind its instance.
    Ready,
    /// A request to authorize one outbound TCP connection for `tool`.
    Authorize {
        request_id: u64,
        tool: String,
        remote: SocketAddrV4,
    },
    /// The mediated effect for `decision_id` has completed.
    EffectDone { decision_id: [u8; 16] },
    /// The decision point refused an effect; the agent stopped.
    Denied,
    /// The agent loop has ended.
    Finished,
    /// The agent reported an internal error and stopped.
    Error(String),
}

/// Why a control line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    TooLong(usize),
    NotJson,
    UnknownType(String),
    MissingField(&'static str),
    UnsupportedAction(String),
    BadAddress(String),
    BadDecisionId,
    ToolNameTooLong,
}

impl std::fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Deserialize)]
struct Raw {
    #[serde(rename = "type")]
    kind: String,
    request_id: Option<u64>,
    tool: Option<String>,
    action: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    decision_id: Option<String>,
    error: Option<String>,
}

/// Parse one control line from the agent. Fails closed on anything outside
/// the closed message set.
pub fn parse_agent_line(line: &str) -> Result<AgentMessage, ProtocolError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ProtocolError::TooLong(line.len()));
    }
    let raw: Raw = serde_json::from_str(line.trim()).map_err(|_| ProtocolError::NotJson)?;
    match raw.kind.as_str() {
        "ready" => Ok(AgentMessage::Ready),
        "finished" => Ok(AgentMessage::Finished),
        "denied" => Ok(AgentMessage::Denied),
        "error" => Ok(AgentMessage::Error(raw.error.unwrap_or_default())),
        "authorize" => {
            let request_id = raw
                .request_id
                .ok_or(ProtocolError::MissingField("request_id"))?;
            let tool = raw.tool.ok_or(ProtocolError::MissingField("tool"))?;
            if tool.len() > MAX_TOOL_BYTES {
                return Err(ProtocolError::ToolNameTooLong);
            }
            let action = raw.action.ok_or(ProtocolError::MissingField("action"))?;
            if action != "net.connect" {
                return Err(ProtocolError::UnsupportedAction(action));
            }
            let host = raw.host.ok_or(ProtocolError::MissingField("host"))?;
            let port = raw.port.ok_or(ProtocolError::MissingField("port"))?;
            let ip: Ipv4Addr = host
                .parse()
                .map_err(|_| ProtocolError::BadAddress(host.clone()))?;
            if port == 0 {
                return Err(ProtocolError::BadAddress(format!("{host}:0")));
            }
            Ok(AgentMessage::Authorize {
                request_id,
                tool,
                remote: SocketAddrV4::new(ip, port),
            })
        }
        "effect_done" => {
            let text = raw
                .decision_id
                .ok_or(ProtocolError::MissingField("decision_id"))?;
            let id = decode_decision_id(&text).ok_or(ProtocolError::BadDecisionId)?;
            Ok(AgentMessage::EffectDone { decision_id: id })
        }
        other => Err(ProtocolError::UnknownType(other.to_string())),
    }
}

/// The harness's reply to an authorization request.
pub fn render_decision(request_id: u64, decision: Result<[u8; 16], &str>) -> String {
    let value = match decision {
        Ok(id) => serde_json::json!({
            "type": "decision", "request_id": request_id,
            "decision": "authorized", "decision_id": encode_hex(&id),
        }),
        Err(reason) => serde_json::json!({
            "type": "decision", "request_id": request_id,
            "decision": "denied", "reason": reason,
        }),
    };
    value.to_string()
}

/// The harness's acknowledgement that it drained the observer.
pub fn render_observed() -> String {
    serde_json::json!({"type": "observed"}).to_string()
}

/// Lowercase hex, no separators.
pub fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decode exactly 32 lowercase-or-uppercase hex digits into 16 bytes.
pub fn decode_decision_id(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let nibble = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 16];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_authorization_request() {
        let m = parse_agent_line(
            r#"{"type":"authorize","request_id":3,"tool":"submit_report","action":"net.connect","host":"127.0.0.1","port":8080}"#,
        )
        .unwrap();
        assert_eq!(
            m,
            AgentMessage::Authorize {
                request_id: 3,
                tool: "submit_report".into(),
                remote: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080),
            }
        );
    }

    #[test]
    fn refuses_an_unsupported_action() {
        let e = parse_agent_line(
            r#"{"type":"authorize","request_id":1,"tool":"t","action":"fs.write","host":"127.0.0.1","port":1}"#,
        )
        .unwrap_err();
        assert_eq!(e, ProtocolError::UnsupportedAction("fs.write".into()));
    }

    #[test]
    fn refuses_a_hostname_because_only_addresses_are_authorized() {
        let e = parse_agent_line(
            r#"{"type":"authorize","request_id":1,"tool":"t","action":"net.connect","host":"example.com","port":443}"#,
        )
        .unwrap_err();
        assert_eq!(e, ProtocolError::BadAddress("example.com".into()));
    }

    #[test]
    fn refuses_port_zero() {
        let e = parse_agent_line(
            r#"{"type":"authorize","request_id":1,"tool":"t","action":"net.connect","host":"127.0.0.1","port":0}"#,
        )
        .unwrap_err();
        assert!(matches!(e, ProtocolError::BadAddress(_)));
    }

    #[test]
    fn refuses_oversized_and_non_json_lines() {
        assert!(matches!(
            parse_agent_line(&"x".repeat(MAX_LINE_BYTES + 1)),
            Err(ProtocolError::TooLong(_))
        ));
        assert_eq!(parse_agent_line("not json"), Err(ProtocolError::NotJson));
        assert_eq!(
            parse_agent_line(r#"{"type":"shell"}"#),
            Err(ProtocolError::UnknownType("shell".into()))
        );
    }

    #[test]
    fn refuses_a_malformed_decision_id() {
        assert_eq!(
            parse_agent_line(r#"{"type":"effect_done","decision_id":"zz"}"#),
            Err(ProtocolError::BadDecisionId)
        );
    }

    #[test]
    fn hex_round_trips() {
        let id = [0xa5u8; 16];
        let text = encode_hex(&id);
        assert_eq!(text.len(), 32);
        assert_eq!(decode_decision_id(&text), Some(id));
        let m = parse_agent_line(&format!(
            r#"{{"type":"effect_done","decision_id":"{text}"}}"#
        ))
        .unwrap();
        assert_eq!(m, AgentMessage::EffectDone { decision_id: id });
    }

    #[test]
    fn decision_reply_is_valid_json_in_both_branches() {
        let ok: serde_json::Value =
            serde_json::from_str(&render_decision(7, Ok([1u8; 16]))).unwrap();
        assert_eq!(ok["decision"], "authorized");
        assert_eq!(ok["request_id"], 7);
        let no: serde_json::Value =
            serde_json::from_str(&render_decision(7, Err("scope"))).unwrap();
        assert_eq!(no["decision"], "denied");
        assert_eq!(no["reason"], "scope");
    }
}

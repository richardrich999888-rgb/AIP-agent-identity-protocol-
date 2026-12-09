//! The agent ↔ harness control channel: one JSON object per line.
//!
//! Pure parsing and rendering, no I/O. Every line from the agent is
//! untrusted input: it is bounded, parsed into a closed set of messages, and
//! anything else is refused. Nothing the agent says here is evidence — it
//! only tells the decision point what is being asked for and the observer
//! when to drain. The verdicts come from the kernel record.

use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

/// Longest control line accepted from the agent, in bytes.
pub const MAX_LINE_BYTES: usize = 4096;
/// Longest tool name accepted, in bytes.
pub const MAX_TOOL_BYTES: usize = 64;
/// Longest file or image path accepted, in bytes.
pub const MAX_PATH_BYTES: usize = 1024;

/// The one effect an authorization request asks for. A closed set: each
/// variant maps onto one action of the shared vocabulary
/// (`aip_authorize::actions`), and nothing outside it is authorized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedAction {
    /// `ghost.net.connect.v1`: one outbound TCP connection.
    Connect(SocketAddrV4),
    /// `ghost.net.send.v1`: bytes on a TCP connection to `remote`. The
    /// vocabulary authorizes the endpoint only. `payload_sha256` is what the
    /// agent *declares* it will send; it is recorded beside the decision as
    /// the agent's statement, is not signed into the decision, and no kernel
    /// source this harness opens can check it.
    Send {
        remote: SocketAddrV4,
        payload_sha256: Option<[u8; 32]>,
    },
    /// `ghost.fs.write.v1`: complete a write to this absolute path.
    Write(String),
    /// `ghost.process.exec.v1`: spawn a child executing the image at this
    /// absolute path. The decision point hashes the image itself; the agent
    /// never supplies the hash.
    Exec(String),
}

impl RequestedAction {
    /// The vocabulary name of the action, as the agent spells it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Connect(_) => "net.connect",
            Self::Send { .. } => "net.send",
            Self::Write(_) => "fs.write",
            Self::Exec(_) => "process.exec",
        }
    }

    /// What the action is about: the endpoint, the path or the image path.
    pub fn target(&self) -> String {
        match self {
            Self::Connect(r) | Self::Send { remote: r, .. } => r.to_string(),
            Self::Write(p) | Self::Exec(p) => p.clone(),
        }
    }
}

/// A message the agent sends to the harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentMessage {
    /// The agent process is up; the harness may now bind its instance.
    Ready,
    /// A request to authorize one effect for `tool`.
    Authorize {
        request_id: u64,
        tool: String,
        action: RequestedAction,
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
    BadPath(String),
    BadDigest,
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
    path: Option<String>,
    payload_sha256: Option<String>,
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
            let tool = raw
                .tool
                .clone()
                .ok_or(ProtocolError::MissingField("tool"))?;
            if tool.len() > MAX_TOOL_BYTES {
                return Err(ProtocolError::ToolNameTooLong);
            }
            let name = raw
                .action
                .clone()
                .ok_or(ProtocolError::MissingField("action"))?;
            let action = match name.as_str() {
                "net.connect" => RequestedAction::Connect(parse_remote(&raw)?),
                "net.send" => RequestedAction::Send {
                    remote: parse_remote(&raw)?,
                    payload_sha256: match raw.payload_sha256.as_deref() {
                        None => None,
                        Some(t) => Some(decode_digest(t).ok_or(ProtocolError::BadDigest)?),
                    },
                },
                "fs.write" => RequestedAction::Write(parse_path(raw.path)?),
                "process.exec" => RequestedAction::Exec(parse_path(raw.path)?),
                _ => return Err(ProtocolError::UnsupportedAction(name)),
            };
            Ok(AgentMessage::Authorize {
                request_id,
                tool,
                action,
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

/// An IPv4 literal and a non-zero port: names are never authorized.
fn parse_remote(raw: &Raw) -> Result<SocketAddrV4, ProtocolError> {
    let host = raw
        .host
        .clone()
        .ok_or(ProtocolError::MissingField("host"))?;
    let port = raw.port.ok_or(ProtocolError::MissingField("port"))?;
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| ProtocolError::BadAddress(host.clone()))?;
    if port == 0 {
        return Err(ProtocolError::BadAddress(format!("{host}:0")));
    }
    Ok(SocketAddrV4::new(ip, port))
}

/// An absolute path, bounded, with no NUL byte and no `.` or `..`
/// component. The vocabulary authorizes path bytes without normalisation,
/// so a path that could name the same file two ways is refused here rather
/// than authorized in a form the kernel will never report.
fn parse_path(path: Option<String>) -> Result<String, ProtocolError> {
    let p = path.ok_or(ProtocolError::MissingField("path"))?;
    let bad = p.len() > MAX_PATH_BYTES
        || !p.starts_with('/')
        || p.contains('\0')
        || p.contains("//")
        || p.split('/').any(|c| c == "." || c == "..");
    if bad {
        return Err(ProtocolError::BadPath(p.chars().take(80).collect()));
    }
    Ok(p)
}

/// Decode exactly 64 hex digits into a SHA-256 digest.
pub fn decode_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().as_chunks::<32>().0.iter().enumerate() {
        let half = decode_decision_id(std::str::from_utf8(chunk).ok()?)?;
        out[i * 16..(i + 1) * 16].copy_from_slice(&half);
    }
    Some(out)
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
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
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
                action: RequestedAction::Connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)),
            }
        );
    }

    #[test]
    fn refuses_an_unsupported_action() {
        let e = parse_agent_line(
            r#"{"type":"authorize","request_id":1,"tool":"t","action":"fs.delete","path":"/tmp/x"}"#,
        )
        .unwrap_err();
        assert_eq!(e, ProtocolError::UnsupportedAction("fs.delete".into()));
    }

    #[test]
    fn parses_send_write_and_exec_requests() {
        let digest = "ab".repeat(32);
        let m = parse_agent_line(&format!(
            r#"{{"type":"authorize","request_id":4,"tool":"submit_report","action":"net.send","host":"127.0.0.1","port":9,"payload_sha256":"{digest}"}}"#
        ))
        .unwrap();
        assert_eq!(
            m,
            AgentMessage::Authorize {
                request_id: 4,
                tool: "submit_report".into(),
                action: RequestedAction::Send {
                    remote: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
                    payload_sha256: Some([0xab; 32]),
                },
            }
        );
        let w = parse_agent_line(
            r#"{"type":"authorize","request_id":5,"tool":"store_report","action":"fs.write","path":"/srv/a/summary.txt"}"#,
        )
        .unwrap();
        assert!(matches!(
            w,
            AgentMessage::Authorize { action: RequestedAction::Write(ref p), .. } if p == "/srv/a/summary.txt"
        ));
        let x = parse_agent_line(
            r#"{"type":"authorize","request_id":6,"tool":"checksum_document","action":"process.exec","path":"/usr/bin/sha256sum"}"#,
        )
        .unwrap();
        let AgentMessage::Authorize { action, .. } = x else {
            panic!("authorize")
        };
        assert_eq!(action.name(), "process.exec");
        assert_eq!(action.target(), "/usr/bin/sha256sum");
    }

    #[test]
    fn a_send_without_a_declared_digest_is_still_a_send() {
        let m = parse_agent_line(
            r#"{"type":"authorize","request_id":1,"tool":"t","action":"net.send","host":"127.0.0.1","port":80}"#,
        )
        .unwrap();
        assert!(matches!(
            m,
            AgentMessage::Authorize {
                action: RequestedAction::Send {
                    payload_sha256: None,
                    ..
                },
                ..
            }
        ));
    }

    #[test]
    fn refuses_paths_that_could_name_a_file_two_ways() {
        for p in ["relative/x", "/a/../b", "/a/./b", "/a//b", ""] {
            let line = format!(
                r#"{{"type":"authorize","request_id":1,"tool":"t","action":"fs.write","path":"{p}"}}"#
            );
            assert!(
                matches!(parse_agent_line(&line), Err(ProtocolError::BadPath(_))),
                "{p}"
            );
        }
        let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        let line = format!(
            r#"{{"type":"authorize","request_id":1,"tool":"t","action":"process.exec","path":"{long}"}}"#
        );
        assert!(matches!(
            parse_agent_line(&line),
            Err(ProtocolError::BadPath(_))
        ));
        let missing = r#"{"type":"authorize","request_id":1,"tool":"t","action":"process.exec"}"#;
        assert_eq!(
            parse_agent_line(missing),
            Err(ProtocolError::MissingField("path"))
        );
    }

    #[test]
    fn refuses_a_malformed_payload_digest() {
        let line = r#"{"type":"authorize","request_id":1,"tool":"t","action":"net.send","host":"127.0.0.1","port":80,"payload_sha256":"abc"}"#;
        assert_eq!(parse_agent_line(line), Err(ProtocolError::BadDigest));
        assert_eq!(decode_digest(&"g".repeat(64)), None);
        assert_eq!(decode_digest(&"0f".repeat(32)), Some([0x0f; 32]));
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
    fn fixed_hex_rejects_non_ascii_at_chunk_boundaries() {
        let split_utf8 = format!("{}é{}", "0".repeat(31), "0".repeat(31));
        assert_eq!(decode_digest(&split_utf8), None);
        assert_eq!(decode_decision_id(&format!("{}é", "0".repeat(30))), None);
        assert_eq!(decode_digest(&"Af".repeat(32)), Some([0xaf; 32]));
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

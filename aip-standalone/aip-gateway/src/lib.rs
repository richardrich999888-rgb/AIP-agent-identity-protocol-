//! Versioned, bounded records for the external MCP decision point.
pub mod signed;
use aip_crypto::sha256;
use aip_mcp_gateway::canonical_json_bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Error, ErrorKind, Result};

pub const MAX_PARAMS: usize = 64 * 1024;
pub const MAX_RESULT: usize = 1024 * 1024;
pub const MAX_RECORD: usize = 256 * 1024;
pub type Digest = [u8; 32];
pub type DecisionId = [u8; 16];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Reason {
    Authorized,
    MissingIdentity,
    UnknownIdentity,
    MissingAuthority,
    InvalidAuthority,
    ExpiredAuthority,
    RevokedAuthority,
    WrongTool,
    WrongServer,
    ParamsMismatch,
    MalformedParams,
    OversizedParams,
    UnsupportedMethod,
    PolicyDenied,
    UnknownTool,
    FingerprintChanged,
    ScanRequired,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallRequestReceipt {
    pub decision_id: DecisionId,
    pub agent_id: Option<String>,
    pub authorization_ref: Option<Digest>,
    pub server: Option<String>,
    pub tool: Option<String>,
    pub method: String,
    pub params_sha256: Option<Digest>,
    pub verdict: Verdict,
    pub reason: Reason,
    pub policy_ref: Option<Digest>,
    pub time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallResponseReceipt {
    pub decision_id: DecisionId,
    pub result_sha256: Digest,
    pub time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolFingerprint {
    pub server: String,
    pub tool: String,
    pub sha256: Digest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanVerdict {
    Clean,
    Findings,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolApproval {
    pub fingerprint: ToolFingerprint,
    pub scanner_revision: String,
    pub verdict: ScanVerdict,
    pub rule_hits: Vec<String>,
    pub approver: String,
    pub time_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRule {
    pub agent_id: String,
    pub server: String,
    pub tool: String,
    pub verdict: Verdict,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub version: u64,
    pub approved_clean_only: bool,
    pub rules: Vec<ToolRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body", deny_unknown_fields)]
pub enum Record {
    #[serde(rename = "vanian.gateway.request.v1")]
    Request(ToolCallRequestReceipt),
    #[serde(rename = "vanian.gateway.request.v2")]
    PolicyRequest {
        #[serde(flatten)]
        request: ToolCallRequestReceipt,
        policy_verdict: Verdict,
    },
    #[serde(rename = "vanian.gateway.response.v2")]
    PolicyResponse {
        #[serde(flatten)]
        response: ToolCallResponseReceipt,
        policy_ref: Digest,
        policy_verdict: Verdict,
    },
    #[serde(rename = "vanian.gateway.response.v1")]
    Response(ToolCallResponseReceipt),
    #[serde(rename = "vanian.gateway.fingerprint.v1")]
    Fingerprint(ToolFingerprint),
    #[serde(rename = "vanian.gateway.approval.v1")]
    Approval(ToolApproval),
    #[serde(rename = "vanian.gateway.policy.v1")]
    Policy(ToolPolicy),
}

fn invalid(reason: &str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}

fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
}

impl ToolFingerprint {
    pub fn from_definition(
        server: &str,
        tool: &str,
        description: Option<&str>,
        input_schema: &Value,
    ) -> Result<Self> {
        if !label(server) || !label(tool) || !input_schema.is_object() {
            return Err(invalid("invalid tool definition"));
        }
        let definition = serde_json::json!({"description":description, "inputSchema":input_schema});
        let bytes = canonical_json_bytes(&definition);
        if bytes.len() > MAX_RESULT {
            return Err(invalid("oversized definition"));
        }
        Ok(Self {
            server: server.into(),
            tool: tool.into(),
            sha256: sha256(&bytes),
        })
    }
}

impl Record {
    fn validate(&self) -> Result<()> {
        if let Self::PolicyRequest {
            request,
            policy_verdict,
        } = self
        {
            if request.policy_ref.is_none()
                || (request.verdict == Verdict::Allow && *policy_verdict != Verdict::Allow)
            {
                return Err(invalid("inconsistent signed policy decision"));
            }
        }
        let valid = match self {
            Self::Request(r) | Self::PolicyRequest { request: r, .. } => {
                let identified = r.agent_id.as_deref().is_some_and(label)
                    && r.authorization_ref.is_some()
                    && r.server.is_some()
                    && r.tool.is_some()
                    && r.params_sha256.is_some()
                    && r.method == "tools/call";
                label(&r.method)
                    && [&r.agent_id, &r.server, &r.tool]
                        .into_iter()
                        .flatten()
                        .all(|s| label(s))
                    && match r.verdict {
                        Verdict::Allow => identified && r.reason == Reason::Authorized,
                        Verdict::Block => r.reason != Reason::Authorized,
                    }
            }
            Self::Response(_) | Self::PolicyResponse { .. } => true,
            Self::Fingerprint(r) => label(&r.server) && label(&r.tool),
            Self::Approval(r) => {
                label(&r.fingerprint.server)
                    && label(&r.fingerprint.tool)
                    && label(&r.approver)
                    && label(&r.scanner_revision)
                    && r.rule_hits.len() <= 1024
                    && r.rule_hits.iter().all(|s| label(s))
                    && r.rule_hits.windows(2).all(|p| p[0] < p[1])
                    && match r.verdict {
                        ScanVerdict::Clean => r.rule_hits.is_empty(),
                        ScanVerdict::Findings => !r.rule_hits.is_empty(),
                        ScanVerdict::Error => true,
                    }
            }
            Self::Policy(r) => {
                r.version > 0
                    && r.rules.len() <= 1024
                    && r.rules
                        .iter()
                        .all(|x| label(&x.agent_id) && label(&x.server) && label(&x.tool))
            }
        };
        if valid {
            Ok(())
        } else {
            Err(invalid("invalid gateway record"))
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = canonical_json_bytes(&serde_json::to_value(self)?);
        if bytes.len() > MAX_RECORD {
            return Err(invalid("oversized gateway record"));
        }
        Ok(bytes)
    }

    /// Accept only the exact canonical representation. This also rejects duplicate
    /// keys, omitted nullable fields, alternate tags and trailing whitespace.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD {
            return Err(invalid("oversized gateway record"));
        }
        let r: Self = serde_json::from_slice(bytes)?;
        if r.canonical_bytes()? != bytes {
            return Err(invalid("noncanonical gateway record"));
        }
        Ok(r)
    }
}

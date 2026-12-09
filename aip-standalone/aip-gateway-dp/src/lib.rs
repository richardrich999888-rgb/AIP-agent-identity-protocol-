pub mod wire {
    tonic::include_proto!("agentgateway.dev.ext_mcp");
}
pub mod authority;
pub mod inventory;
pub mod policy;
pub mod scanner;
pub mod store;
mod strict_json;

use aip_authorize::ExpectedExecution;
use aip_crypto::{custody::Custodian, sha256};
use aip_gateway::*;
use aip_mcp_gateway::{assurance::RunTrustConfig, canonical_json_bytes};
use prost_types::{value::Kind, Struct};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use store::{Fallible, Store};
use tonic::{Request, Response, Status};
use wire::{ext_mcp_server::ExtMcp, *};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub server: String,
    pub tool: String,
    pub expectation: ExpectedExecution,
    pub root: aip_types::ScopedToken,
    pub chain: Vec<aip_types::DelegationToken>,
}

pub struct DecisionPoint {
    pub store: Arc<Store>,
    pub trust: RunTrustConfig,
    pub signer: Box<dyn Custodian>,
    pub grants: Vec<Grant>,
    pub authority: authority::Authority,
    pub scanner: scanner::Scanner,
    pub policy_key: [u8; 32],
    pub measure_requests: bool,
}

pub fn tool_scope(server: &str, tool: &str) -> String {
    format!("{}:{server}{tool}", server.len())
}

fn field<'a>(metadata: &'a Option<Struct>, name: &str) -> Option<&'a str> {
    match metadata.as_ref()?.fields.get(name)?.kind.as_ref()? {
        Kind::StringValue(s)
            if !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control) =>
        {
            Some(s)
        }
        _ => None,
    }
}
fn now() -> Fallible<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
fn reject(reason: Reason) -> AuthorizationError {
    AuthorizationError {
        code: authorization_error::Code::PermissionDenied as i32,
        reason: serde_json::to_value(reason)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "UNAVAILABLE".into()),
        mcp_error: None,
    }
}
fn parse_params(raw: &[u8]) -> Result<Value, Reason> {
    if raw.len() > MAX_PARAMS {
        return Err(Reason::OversizedParams);
    }
    let value: Value = strict_json::parse(raw).map_err(|_| Reason::MalformedParams)?;
    let obj = value.as_object().ok_or(Reason::MalformedParams)?;
    if !obj
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control))
        || !obj.get("arguments").is_none_or(Value::is_object)
        || obj
            .keys()
            .any(|k| !matches!(k.as_str(), "name" | "arguments"))
    {
        return Err(Reason::MalformedParams);
    }
    Ok(value)
}

impl DecisionPoint {
    fn decide(&self, r: &mut ToolCallRequestReceipt, params: &Value) -> Result<(), Reason> {
        if r.method != "tools/call" {
            return Err(Reason::UnsupportedMethod);
        }
        let agent = r.agent_id.as_deref().ok_or(Reason::MissingIdentity)?;
        if self.trust.agent_id != agent {
            return Err(Reason::UnknownIdentity);
        }
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        self.authority
            .check(&self.trust, &self.store, &self.grants, r, &args)
            .map(|digest| r.authorization_ref = Some(digest))
    }

    fn request(&self, msg: McpRequest) -> Fallible<McpRequestResult> {
        let mut id = [0; 16];
        rand::rngs::OsRng.try_fill_bytes(&mut id)?;
        let mut r = ToolCallRequestReceipt {
            decision_id: id,
            agent_id: field(&msg.metadata_context, "agent").map(String::from),
            server: match msg.service_names.as_slice() {
                [s] if !s.is_empty() && s.len() <= 512 && !s.chars().any(char::is_control) => {
                    Some(s.clone())
                }
                _ => None,
            },
            authorization_ref: None,
            tool: None,
            method: msg.method,
            params_sha256: None,
            policy_ref: None,
            verdict: Verdict::Block,
            reason: Reason::MalformedParams,
            time_ms: now()?,
        };
        let parsed = msg
            .mcp_request
            .as_deref()
            .ok_or(Reason::MalformedParams)
            .and_then(parse_params);
        r.reason = match parsed {
            Ok(v) => {
                r.params_sha256 = Some(sha256(&canonical_json_bytes(&v)));
                r.tool = v["name"].as_str().map(String::from);
                match self.decide(&mut r, &v) {
                    Ok(()) => {
                        r.verdict = Verdict::Allow;
                        Reason::Authorized
                    }
                    Err(reason) => reason,
                }
            }
            Err(reason) => reason,
        };
        let reason = self.store.request(
            r,
            &self.policy_key,
            &self.trust.gateway_id,
            self.signer.as_ref(),
        )?;
        use mcp_request_result::Result as Outcome;
        if reason != Reason::Authorized {
            return Ok(McpRequestResult {
                result: Some(Outcome::Error(reject(reason))),
                ..Default::default()
            });
        }
        let id = hex::encode(id);
        let decision = prost_types::Value {
            kind: Some(Kind::StringValue(id.clone())),
        };
        Ok(McpRequestResult {
            result: Some(Outcome::Pass(Pass {})),
            header_mutation: Some(HeaderMutation {
                set: vec![McpHeader {
                    key: "x-vanian-decision".into(),
                    value: id.into_bytes(),
                }],
                remove: vec![],
            }),
            metadata: Some(Struct {
                fields: [("decision".into(), decision)].into(),
            }),
        })
    }

    fn response(&self, msg: McpResponse) -> Fallible<McpResponseResult> {
        if msg.method == "tools/list" {
            self.store
                .observe_list(&msg.service_names, &msg.mcp_response)?;
            let [server] = msg.service_names.as_slice() else {
                return Err("ambiguous list".into());
            };
            self.scanner.scan_new(&self.store, server, now()?)?;
            return Ok(McpResponseResult {
                result: Some(mcp_response_result::Result::Pass(Pass {})),
            });
        }
        if msg.method != "tools/call" || msg.mcp_response.len() > MAX_RESULT {
            return Err("invalid response boundary".into());
        }
        let id: DecisionId =
            hex::decode(field(&msg.metadata_context, "decision").ok_or("missing decision")?)?
                .try_into()
                .map_err(|_| "invalid decision")?;
        let [server] = msg.service_names.as_slice() else {
            return Err("ambiguous server".into());
        };
        let agent = field(&msg.metadata_context, "agent").ok_or("missing response identity")?;
        let result: Value = strict_json::parse(&msg.mcp_response)?;
        if !result.is_object() {
            return Err("invalid MCP result".into());
        }
        let r = ToolCallResponseReceipt {
            decision_id: id,
            result_sha256: sha256(&canonical_json_bytes(&result)),
            time_ms: now()?,
        };
        self.store.response(
            agent,
            server,
            r,
            &self.trust.gateway_id,
            self.signer.as_ref(),
        )?;
        Ok(McpResponseResult {
            result: Some(mcp_response_result::Result::Pass(Pass {})),
        })
    }
}

#[tonic::async_trait]
impl ExtMcp for DecisionPoint {
    async fn check_request(
        &self,
        request: Request<McpRequest>,
    ) -> Result<Response<McpRequestResult>, Status> {
        let started = self.measure_requests.then(std::time::Instant::now);
        let result = self.request(request.into_inner());
        if let Some(start) = started {
            eprintln!("request_ns {}", start.elapsed().as_nanos());
        }
        result
            .map(Response::new)
            .map_err(|_| Status::unavailable("GATEWAY_EVIDENCE_UNAVAILABLE"))
    }
    async fn check_response(
        &self,
        request: Request<McpResponse>,
    ) -> Result<Response<McpResponseResult>, Status> {
        self.response(request.into_inner())
            .map(Response::new)
            .map_err(|_| Status::failed_precondition("GATEWAY_RESPONSE_UNVERIFIED"))
    }
}

//! Trust anchors come from operator configuration independently of presented grants.
use crate::{
    store::{Fallible, Store},
    tool_scope, Grant,
};
use aip_authorize::{
    tool_invoke_action, tool_invoke_parameters, verify_authority_reference, AuthorityTrustAnchors,
    DecisionPointTrustAnchors, TemporalStatus,
};
use aip_crypto::sha256;
use aip_gateway::{Digest, Reason, ToolCallRequestReceipt};
use aip_mcp_gateway::{
    assurance::{public_key, RunTrustConfig},
    parameter_commitment,
};
use aip_protocol::revocation_list::{
    verify_revocation_list, RevocationListAnchors, SignedRevocationList,
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Fallible<T> {
    let mut buf = Vec::new();
    File::open(path)?.take(4_194_305).read_to_end(&mut buf)?;
    if buf.len() > 4_194_304 {
        return Err("oversized operator configuration".into());
    }
    Ok(serde_json::from_slice(&buf)?)
}

pub struct Authority {
    issuer: AuthorityTrustAnchors,
    point: DecisionPointTrustAnchors,
    lists: RevocationListAnchors,
    agent_key: [u8; 32],
    revocations: PathBuf,
}

impl Authority {
    pub fn new(
        trust: &RunTrustConfig,
        issuers: BTreeMap<String, String>,
        revocations: PathBuf,
    ) -> Fallible<Self> {
        let mut issuer = AuthorityTrustAnchors::new();
        let agent_key = public_key(&trust.agent_public_key_hex)?;
        let point_key = public_key(&trust.decision_point_public_key_hex)?;
        if issuers.is_empty() {
            return Err("no authority issuer configured".into());
        }
        for (name, value) in issuers {
            let key = public_key(&value)?;
            if key == agent_key || key == point_key {
                return Err("authority issuer must be independent".into());
            }
            issuer = issuer.trust_root(&name, &key).trust_delegator(&name, &key);
        }
        Ok(Self {
            issuer,
            agent_key,
            revocations,
            point: DecisionPointTrustAnchors::new().trust(&trust.decision_point_id, &point_key),
            lists: RevocationListAnchors::new().trust(&trust.decision_point_id, 1, &point_key),
        })
    }

    pub fn check(
        &self,
        trust: &RunTrustConfig,
        store: &Store,
        grants: &[Grant],
        request: &ToolCallRequestReceipt,
        args: &Value,
    ) -> Result<Digest, Reason> {
        let server = request.server.as_deref().ok_or(Reason::WrongServer)?;
        let tool = request.tool.as_deref().ok_or(Reason::WrongTool)?;
        let time = request.time_ms;
        if !grants.iter().any(|g| g.server == server) {
            return Err(Reason::WrongServer);
        }
        if !grants.iter().any(|g| g.server == server && g.tool == tool) {
            return Err(Reason::WrongTool);
        }
        let expected =
            tool_invoke_parameters(&tool_scope(server, tool), parameter_commitment(args))
                .map_err(|_| Reason::MalformedParams)?
                .digest();
        let mut matching = grants.iter().filter(|g| {
            g.server == server
                && g.tool == tool
                && g.expectation.agent_id == trust.agent_id
                && g.expectation.action_kind == tool_invoke_action()
                && g.expectation.parameter_digest == expected
        });
        let grant = matching.next().ok_or(Reason::ParamsMismatch)?;
        if matching.next().is_some() {
            return Err(Reason::InvalidAuthority);
        }
        let ee = &grant.expectation;
        verify_authority_reference(
            ee,
            &grant.root,
            &grant.chain,
            &self.point,
            &self.agent_key,
            &self.issuer,
        )
        .map_err(|_| Reason::InvalidAuthority)?;
        if ee.temporal_status_at(time) != TemporalStatus::Valid {
            return Err(Reason::ExpiredAuthority);
        }
        let signed: SignedRevocationList =
            read_json(&self.revocations).map_err(|_| Reason::Unavailable)?;
        let verified =
            verify_revocation_list(&signed, &self.lists, time).map_err(|_| Reason::Unavailable)?;
        if store
            .revoked(&verified, &ee.authority)
            .map_err(|_| Reason::Unavailable)?
        {
            return Err(Reason::RevokedAuthority);
        }
        Ok(sha256(&ee.signing_preimage()))
    }
}

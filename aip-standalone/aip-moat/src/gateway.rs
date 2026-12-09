//! Offline verification with operator-held public keys and an explicitly governed route.
use aip_authorize::{
    tool_invoke_action, tool_invoke_parameters, verify_expected_execution_for_agent,
    DecisionPointTrustAnchors, ExpectedExecution, TemporalStatus,
};
use aip_crypto::{sha256, verify_ed25519, verify_ed25519_raw};
use aip_gateway::{
    signed::{Fallible, SignedRecord},
    Reason, Record, Verdict,
};
use aip_mcp_gateway::{assurance::public_key, canonical_json_bytes, parameter_commitment};
use aip_observe::{AttestedBatch, SignedSensorHealth};
use aip_observe_verify::verify::{parse_jsonl, verify_archives};
use aip_reconcile::derive_transitions;
use aip_types::Signature;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::SocketAddrV4,
    path::Path,
};

fn read<T: DeserializeOwned>(path: &Path, max: u64) -> Fallible<T> {
    let mut b = Vec::new();
    File::open(path)?.take(max + 1).read_to_end(&mut b)?;
    if b.len() as u64 > max {
        return Err("oversized evidence".into());
    }
    Ok(serde_json::from_slice(&b)?)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    run_id: String,
    agent_id: String,
    agent_key: String,
    authority_id: String,
    authority_key: String,
    gateway_id: String,
    gateway_key: String,
    upstream_key: String,
    policy_key: String,
    approver_key: String,
    server: String,
    tool: String,
    gateway_only_endpoint: SocketAddrV4,
    observer: Option<(String, u32, String)>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    format: String,
    checkpoint: Checkpoint,
    upstream: Witness,
    expectation: ExpectedExecution,
    grants: Vec<ExpectedExecution>,
    declared_arguments: Value,
    received_params: Value,
    policies: Vec<SignedRecord>,
    batches: Vec<AttestedBatch>,
    health: Vec<SignedSensorHealth>,
}
#[derive(Deserialize)]
struct Checkpoint {
    snapshot: Value,
    signature: Signature,
}
#[derive(Deserialize)]
struct Witness {
    snapshot: Value,
    signature: String,
}
pub fn verify(path: &Path, anchors: &Path) -> Fallible<Value> {
    let trust: Trust = read(&anchors.join("gateway.json"), 65536)?;
    let b: Bundle = read(path, 64 << 20)?;
    let gateway = public_key(&trust.gateway_key)?;
    let agent = public_key(&trust.agent_key)?;
    let signer = public_key(&trust.upstream_key)?;
    let authority = public_key(&trust.authority_key)?;
    let policy_key = public_key(&trust.policy_key)?;
    let mut keys = BTreeSet::from([gateway, agent, signer, authority, policy_key]);
    if keys.len() != 5 || b.format != "vanian.gateway.bundle.v1" || trust.run_id.is_empty() {
        return Err("invalid anchors or format".into());
    }
    if b.checkpoint.snapshot["type"] != "vanian.gateway.checkpoint.v1"
        || b.checkpoint.snapshot["run_id"] != trust.run_id
        || b.checkpoint.signature.signer_id != trust.gateway_id
        || b.checkpoint.signature.payload_hash
            != sha256(&canonical_json_bytes(&b.checkpoint.snapshot))
        || !verify_ed25519(&gateway, &b.checkpoint.signature)?
    {
        return Err("invalid gateway checkpoint".into());
    }
    let upstream_sig: [u8; 64] = hex::decode(&b.upstream.signature)?
        .try_into()
        .map_err(|_| "bad upstream signature size")?;
    if b.upstream.snapshot["type"] != "vanian.gateway.upstream.v1"
        || b.upstream.snapshot["run_id"] != trust.run_id
        || b.upstream.snapshot["port"] != u64::from(trust.gateway_only_endpoint.port())
        || !verify_ed25519_raw(
            &signer,
            &canonical_json_bytes(&b.upstream.snapshot),
            &upstream_sig,
        )
    {
        return Err("invalid upstream witness".into());
    }
    let decisions = DecisionPointTrustAnchors::new().trust(&trust.authority_id, &authority);
    let ee = &b.expectation;
    verify_expected_execution_for_agent(ee, &decisions, &agent)?;
    let scope = format!("{}:{}{}", trust.server.len(), trust.server, trust.tool);
    if ee.agent_id != trust.agent_id
        || ee.action_kind != tool_invoke_action()
        || tool_invoke_parameters(&scope, parameter_commitment(&b.declared_arguments))
            .map_err(|_| "invalid tool binding")?
            .digest()
            != ee.parameter_digest
    {
        return Err("authority binding mismatch".into());
    }
    let approver = public_key(&trust.approver_key)?;
    if !keys.insert(approver) {
        return Err("approval key is not independent".into());
    }
    let mut authorities = BTreeMap::new();
    for grant in &b.grants {
        verify_expected_execution_for_agent(grant, &decisions, &agent)?;
        if grant.agent_id != trust.agent_id || grant.action_kind != tool_invoke_action() {
            return Err("invalid grant".into());
        }
        authorities.insert(sha256(&grant.signing_preimage()), grant);
    }
    let mut received = BTreeMap::new();
    let mut reply_digests = BTreeMap::new();
    let mut policies = BTreeSet::new();
    for p in &b.policies {
        p.verify(&trust.policy_key, &policy_key)?;
        if !matches!(p.record, Record::Policy(_)) {
            return Err("invalid policy".into());
        }
        policies.insert(sha256(&p.record.canonical_bytes()?));
    }
    let raw = b.checkpoint.snapshot["receipts"]
        .as_array()
        .ok_or("missing receipts")?;
    let mut requests = BTreeMap::new();
    let mut responses = BTreeSet::new();
    let actual = sha256(&canonical_json_bytes(&b.received_params));
    let declared = sha256(&canonical_json_bytes(
        &json!({"name":trust.tool,"arguments":b.declared_arguments}),
    ));
    let mut swaps = 0;
    for item in raw {
        let s: SignedRecord = serde_json::from_value(item.clone())?;
        s.verify(&trust.gateway_id, &gateway)?;
        match s.record {
            Record::PolicyRequest {
                request: r,
                policy_verdict,
            } => {
                if r.verdict == Verdict::Allow {
                    let grant = authorities
                        .get(&r.authorization_ref.ok_or("allow lacks authority")?)
                        .ok_or("missing granted authority")?;
                    if grant.temporal_status_at(r.time_ms) != TemporalStatus::Valid
                        || r.agent_id.as_ref() != Some(&trust.agent_id)
                        || r.server.as_ref() != Some(&trust.server)
                        || r.tool.as_ref() != Some(&trust.tool)
                    {
                        return Err("allow outside binding".into());
                    }
                    let approval: SignedRecord = serde_json::from_value(
                        b.checkpoint.snapshot["approvals"][hex::encode(r.decision_id)].clone(),
                    )?;
                    approval.verify(&trust.approver_key, &approver)?;
                    let Record::Approval(a) = approval.record else {
                        return Err("invalid approval".into());
                    };
                    if a.fingerprint.server != trust.server || a.fingerprint.tool != trust.tool {
                        return Err("unrelated tool approval".into());
                    }
                    let pol = b
                        .policies
                        .iter()
                        .find(|p| {
                            p.record
                                .canonical_bytes()
                                .ok()
                                .is_some_and(|v| Some(sha256(&v)) == r.policy_ref)
                        })
                        .ok_or("unknown applied policy")?;
                    let Record::Policy(p) = &pol.record else {
                        return Err("invalid policy".into());
                    };
                    let allowed = p
                        .rules
                        .iter()
                        .find(|v| {
                            Some(&v.agent_id) == r.agent_id.as_ref()
                                && v.server == trust.server
                                && v.tool == trust.tool
                        })
                        .is_some_and(|v| v.verdict == Verdict::Allow);
                    if !allowed
                        || (p.approved_clean_only && a.verdict != aip_gateway::ScanVerdict::Clean)
                    {
                        return Err("allow violates signed policy".into());
                    }
                    received.insert(
                        r.decision_id,
                        (
                            r.params_sha256.ok_or("missing params")?,
                            grant.parameter_digest,
                        ),
                    );
                }
                let digest = r.policy_ref.ok_or("missing policy")?;
                if !policies.contains(&digest)
                    || requests
                        .insert(r.decision_id, (r.verdict.clone(), digest, policy_verdict))
                        .is_some()
                {
                    return Err("duplicate decision or unknown policy".into());
                }
                if r.reason == Reason::ParamsMismatch
                    && r.verdict == Verdict::Block
                    && r.agent_id.as_ref() == Some(&trust.agent_id)
                    && r.server.as_ref() == Some(&trust.server)
                    && r.tool.as_ref() == Some(&trust.tool)
                    && ee.temporal_status_at(r.time_ms) == TemporalStatus::Valid
                    && b.received_params["name"] == trust.tool
                    && r.params_sha256 == Some(actual)
                    && actual != declared
                {
                    swaps += 1;
                }
            }
            Record::PolicyResponse {
                response: r,
                policy_ref,
                policy_verdict,
            } => {
                reply_digests.insert(r.decision_id, r.result_sha256);
                if requests.get(&r.decision_id)
                    != Some(&(Verdict::Allow, policy_ref, policy_verdict))
                    || !responses.insert(r.decision_id)
                {
                    return Err("unmatched or repeated response".into());
                }
            }
            _ => return Err("unexpected call record in v2 checkpoint".into()),
        }
    }
    let calls = b.upstream.snapshot["calls"]
        .as_array()
        .ok_or("missing upstream records")?;
    let mut direct = BTreeSet::new();
    let mut forwarded = BTreeSet::new();
    for call in calls {
        if call["decision"].is_null() {
            let peer: SocketAddrV4 = call["peer"]
                .as_str()
                .ok_or("missing upstream peer")?
                .parse()?;
            direct.insert(peer);
        } else {
            let id: [u8; 16] = hex::decode(call["decision"].as_str().ok_or("invalid decision")?)?
                .try_into()
                .map_err(|_| "invalid decision ID")?;
            let mut params = call["params"].clone();
            // The pinned gateway attaches this empty transport metadata after CheckRequest.
            if params.get("_meta") == Some(&json!({})) {
                params
                    .as_object_mut()
                    .ok_or("invalid upstream params")?
                    .remove("_meta");
            }
            let digest = tool_invoke_parameters(&scope, parameter_commitment(&params["arguments"]))
                .map_err(|_| "invalid argument binding")?
                .digest();
            if received.get(&id) != Some(&(sha256(&canonical_json_bytes(&params)), digest)) {
                return Err("upstream parameter digest mismatch".into());
            }
            if let Some(reply) = reply_digests.get(&id) {
                if reply != &sha256(&canonical_json_bytes(&call["result"])) {
                    return Err("upstream result digest mismatch".into());
                }
            }
            if !requests.get(&id).is_some_and(|r| r.0 == Verdict::Allow) || !forwarded.insert(id) {
                return Err("upstream call lacks unique allowed receipt".into());
            }
        }
    }
    let mut bypass = BTreeSet::new();
    let mut reconciliations = Vec::new();
    if let Some((id, version, hex)) = &trust.observer {
        let key = public_key(hex)?;
        if !keys.insert(key) || b.batches.is_empty() || b.health.is_empty() {
            return Err("observer evidence incomplete".into());
        }
        let jsonl = |items: Vec<String>| items.join("\n");
        let batches = jsonl(
            b.batches
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<_, _>>()?,
        );
        let health = jsonl(
            b.health
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<_, _>>()?,
        );
        if !verify_archives(
            id,
            *version,
            &key,
            Some(parse_jsonl(&batches)),
            Some(parse_jsonl(&health)),
        )
        .ok()
        {
            return Err("invalid observer archive".into());
        }
        let latest = b.health.last().ok_or("missing signed health")?;
        let ctx = super::run::context_from_anchors(
            decisions,
            aip_observe::ObserverTrustAnchors::new().trust(id, *version, &key),
            agent.to_vec(),
            latest.health.emitted_at_ms,
            None,
        );
        let observation = aip_reconcile::ObserverEvidence {
            batches: b.batches.clone(),
            health: latest.clone(),
        };
        for t in derive_transitions(&b.batches) {
            if t.completion.is_none()
                || t.bound.process != ee.execution_binding.process
                || t.bound.exe_content_sha256 != ee.execution_binding.exe_content_sha256
            {
                continue;
            }
            let Some(local) = t.local.as_ref().and_then(super::run::endpoint_v4) else {
                continue;
            };
            if super::run::endpoint_v4(&t.remote) == Some(trust.gateway_only_endpoint)
                && direct.contains(&local)
            {
                let target = aip_reconcile::ObservationTarget::KernelEvent {
                    batch_sequence: aip_reconcile::ObserverSequence(t.initiation.batch_sequence),
                    index: t.initiation.index,
                };
                let rec = aip_reconcile::reconcile_observation_against(
                    &observation,
                    target,
                    &b.grants,
                    &ctx,
                );
                reconciliations.push(rec.result);
                bypass.insert(local);
            }
        }
    } else if !b.batches.is_empty() || !b.health.is_empty() {
        return Err("unanchored observer evidence".into());
    }
    Ok(
        json!({"verified_requests":requests.len(),"verified_responses":responses.len(),"payload_digest_mismatches":swaps,
      "bypass":if bypass.is_empty(){"CANNOT_PROVE"}else{"UNAUTHORIZED_DIRECT_CALL"},"matched_direct_peers":bypass,"aip_reconciliation":reconciliations,
      "unanswered_allows":requests.values().filter(|r|r.0==Verdict::Allow).count()-responses.len()}),
    )
}

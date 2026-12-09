use aip_crypto::sha256;
use aip_gateway::*;
use aip_mcp_gateway::canonical_json_bytes;
use serde_json::json;

const REQUEST: &[u8] = include_bytes!("vectors/request.json");
const RESPONSE: &[u8] = include_bytes!("vectors/response.json");
const FP: &[u8] = include_bytes!("vectors/fingerprint.json");
const APPROVAL: &[u8] = include_bytes!("vectors/approval.json");
const POLICY: &[u8] = include_bytes!("vectors/policy.json");

#[test]
fn golden_request() {
    let Record::Request(r) = Record::decode(REQUEST).unwrap() else {
        panic!("wrong tag")
    };
    assert_eq!(
        r.params_sha256,
        Some(sha256(&canonical_json_bytes(
            &json!({"name":"quote","arguments":{"amount":5}})
        )))
    );
    assert_eq!(r.policy_ref, Some(sha256(POLICY)));
    assert_eq!(Record::Request(r).canonical_bytes().unwrap(), REQUEST);
}
#[test]
fn golden_response() {
    let Record::Response(r) = Record::decode(RESPONSE).unwrap() else {
        panic!("wrong tag")
    };
    assert_eq!(r.result_sha256, sha256(br#"{"content":[]}"#));
    assert_eq!(Record::Response(r).canonical_bytes().unwrap(), RESPONSE);
}
#[test]
fn golden_fingerprint() {
    let f = ToolFingerprint::from_definition(
        "payments",
        "quote",
        Some("Quote ₹"),
        &json!({"type":"object"}),
    )
    .unwrap();
    assert_eq!(Record::Fingerprint(f).canonical_bytes().unwrap(), FP);
    assert!(matches!(Record::decode(FP), Ok(Record::Fingerprint(_))));
}
#[test]
fn golden_approval() {
    let Record::Approval(a) = Record::decode(APPROVAL).unwrap() else {
        panic!("wrong tag")
    };
    assert_eq!(
        Record::Fingerprint(a.fingerprint.clone())
            .canonical_bytes()
            .unwrap(),
        FP
    );
    assert_eq!(Record::Approval(a).canonical_bytes().unwrap(), APPROVAL);
}
#[test]
fn golden_policy() {
    let Record::Policy(p) = Record::decode(POLICY).unwrap() else {
        panic!("wrong tag")
    };
    assert_eq!(p.version, 4);
    assert_eq!(p.rules[0].verdict, Verdict::Allow);
    assert_eq!(Record::Policy(p).canonical_bytes().unwrap(), POLICY);
}
#[test]
fn decoder_rejects_ambiguous_or_unbounded_records() {
    for bytes in [
        b"".as_slice(),
        b"null",
        &vec![b' '; MAX_RECORD + 1],
        &RESPONSE[..RESPONSE.len() - 1],
        &[RESPONSE, b" "].concat(),
    ] {
        assert!(Record::decode(bytes).is_err());
    }
    let source = std::str::from_utf8(RESPONSE).unwrap();
    for s in [
        source.replace("\"time_ms\":124", "\"time_ms\":123,\"time_ms\":124"),
        source.replace("response.v1", "response.v2"),
        source.replace("\"time_ms\":124", "\"extra\":1,\"time_ms\":124"),
    ] {
        assert!(Record::decode(s.as_bytes()).is_err());
    }
}
#[test]
fn missing_fields_can_only_be_signed_for_a_denial() {
    let Record::Request(mut r) = Record::decode(REQUEST).unwrap() else {
        panic!("wrong tag")
    };
    r.agent_id = None;
    assert!(Record::Request(r.clone()).canonical_bytes().is_err());
    r.verdict = Verdict::Block;
    r.reason = Reason::MissingIdentity;
    assert!(Record::Request(r).canonical_bytes().is_ok());
}

//! `GET /v1/coverage` through the deployable router with the live monitor
//! configured the way `main` configures it (`LiveCoverage::from_lookup`,
//! anchors from the institution's observer trust file).
//!
//! Records are real `SensorHealth` documents signed under a fixed key. The
//! service judges freshness against its own clock, so fresh records are
//! dated from the wall clock at the moment of the test and stale ones far in
//! the past; no test depends on a race.

use std::collections::HashMap;
use std::sync::Arc;

use aip_coverage::SignedCoverageSnapshot;
use aip_observe::{
    AttestedClock, ContinuityStatus, ObserverState, ProbePolicy, SensorHealth, SignedSensorHealth,
    SourceMechanism, OBSERVE_PROTOCOL_VERSION,
};
use airon_aip::{
    auth::ApiKeyStore,
    coverage::{parse_sensors, LiveCoverage, UNCONFIGURED_REASON},
    observations::ObserverTrustStore,
    store::JsonlEvidenceStore,
    AppState, ManagedSigning,
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::{json, Value};
use tower::ServiceExt;

mod support;

const READER_A: &str = "coverage-reader-a-not-production";
const READER_B: &str = "coverage-reader-b-not-production";
const OBSERVER: &str = "collector.coverage-test";
const SEED: [u8; 32] = [21u8; 32];
const OTHER_SEED: [u8; 32] = [22u8; 32];
const EXPECTED: &str = "ProcConnector,SchedTracepoint,SockStateTracepoint";
const DAY_MS: u64 = 86_400_000;

fn keys() -> ApiKeyStore {
    let path = std::env::temp_dir().join(format!("coverage_keys_{}.json", uuid::Uuid::new_v4()));
    let entries: Vec<Value> = [
        (READER_A, "reader-a", "tenant-a"),
        (READER_B, "reader-b", "tenant-b"),
    ]
    .into_iter()
    .map(|(secret, id, tenant)| {
        json!({"key_id":id,"tenant_id":tenant,"role":"reader",
            "secret_sha256":hex::encode(aip_crypto::sha256(secret.as_bytes()))})
    })
    .collect();
    std::fs::write(&path, json!({ "keys": entries }).to_string()).unwrap();
    let keys = ApiKeyStore::load(path.to_str().unwrap());
    std::fs::remove_file(path).unwrap();
    keys
}

fn trust() -> ObserverTrustStore {
    let pk = aip_crypto::public_key_from_private(&SEED).unwrap();
    ObserverTrustStore::from_json(
        &json!({"anchors":[{"tenant_id":"tenant-a","observer_id":OBSERVER,
            "key_version":1,"public_key_hex":hex::encode(pk)}]})
        .to_string(),
    )
    .unwrap()
}

fn health(at: u64) -> SensorHealth {
    SensorHealth {
        version: OBSERVE_PROTOCOL_VERSION,
        observer_id: OBSERVER.into(),
        key_version: 1,
        state: ObserverState::Active,
        continuity: ContinuityStatus::Verified,
        probe_policy: ProbePolicy::RegisteredOnly,
        sequence: 9,
        head: [1u8; 32],
        last_batch_id: Some([2u8; 16]),
        attested_coverage: Some(aip_types::CoverageWindow {
            from_ms: at - 60_000,
            to_ms: at - 500,
        }),
        covered_by: vec![
            SourceMechanism::ProcConnector,
            SourceMechanism::SockStateTracepoint,
            SourceMechanism::SchedTracepoint,
        ],
        emitted_at_ms: at,
        clock: Some(AttestedClock {
            synchronized: true,
            max_error_us: 1_000,
            state: 0,
        }),
    }
}

fn signed(seed: &[u8; 32], h: SensorHealth) -> SignedSensorHealth {
    let attestation = aip_crypto::sign_ed25519(seed, &h.observer_id, &h.canonical_bytes()).unwrap();
    SignedSensorHealth {
        health: h,
        attestation,
    }
}

fn archive_with(records: &[SignedSensorHealth]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("coverage_health_{}.jsonl", uuid::Uuid::new_v4()));
    let text: String = records
        .iter()
        .map(|r| serde_json::to_string(r).unwrap() + "\n")
        .collect();
    std::fs::write(&path, text).unwrap();
    path
}

fn config(archive: &std::path::Path) -> HashMap<String, String> {
    [
        ("AIP_COVERAGE_HEALTH_ARCHIVE", archive.to_str().unwrap()),
        ("AIP_COVERAGE_TENANT", "tenant-a"),
        ("AIP_COVERAGE_OBSERVER_ID", OBSERVER),
        ("AIP_COVERAGE_KEY_VERSION", "1"),
        ("AIP_COVERAGE_EXPECTED_SENSORS", EXPECTED),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// The router with a monitor reading `archive`, and the service's public key.
fn app(archive: Option<&std::path::Path>) -> (axum::Router, Vec<u8>) {
    let path = std::env::temp_dir().join(format!("coverage_vault_{}.jsonl", uuid::Uuid::new_v4()));
    let store = Arc::new(JsonlEvidenceStore::load(path.to_str().unwrap()));
    let state = support::app_state(store, keys(), ManagedSigning::Refused);
    let mut state: AppState = Arc::try_unwrap(state).ok().unwrap();
    state.observer_trust = trust();
    if let Some(a) = archive {
        let cfg = config(a);
        state.coverage = LiveCoverage::from_lookup(|k| cfg.get(k).cloned(), &state.observer_trust)
            .unwrap()
            .map(Arc::new);
        assert!(state.coverage.is_some());
    }
    let pk = state.signer.public_key().to_vec();
    (airon_aip::router(Arc::new(state)), pk)
}

async fn get(app: &axum::Router, secret: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder().method("GET").uri("/v1/coverage");
    if let Some(s) = secret {
        req = req.header("authorization", format!("Bearer {s}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The signed snapshot from a monitored answer, verified under the
/// service's key before any field is read.
fn verified_snapshot(body: &Value, service_key: &[u8]) -> SignedCoverageSnapshot {
    assert_eq!(body["status"], "monitored");
    assert_eq!(body["independent_execution_verified"], false);
    let s: SignedCoverageSnapshot =
        serde_json::from_value(body["signed_snapshot"].clone()).unwrap();
    s.verify(service_key).unwrap();
    s
}

fn reasons(s: &SignedCoverageSnapshot) -> Vec<&'static str> {
    s.snapshot
        .sensors
        .iter()
        .map(|r| match r.status {
            aip_coverage::SensorStatus::Live => "live",
            aip_coverage::SensorStatus::Degraded => "degraded",
            aip_coverage::SensorStatus::Lost => "lost",
            aip_coverage::SensorStatus::Blinded => "blinded",
        })
        .collect()
}

#[tokio::test]
async fn unconfigured_coverage_keeps_the_unavailable_contract() {
    let (app, _) = app(None);
    let (status, body) = get(&app, Some(READER_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"status":"unavailable","reason":UNCONFIGURED_REASON,
            "independent_execution_verified":false})
    );
}

#[tokio::test]
async fn coverage_requires_authentication() {
    let archive = archive_with(&[signed(&SEED, health(support::now_ms()))]);
    let (app, _) = app(Some(&archive));
    assert_eq!(get(&app, None).await.0, StatusCode::UNAUTHORIZED);
    std::fs::remove_file(archive).unwrap();
}

#[tokio::test]
async fn fresh_verified_health_is_served_live_and_signed() {
    let archive = archive_with(&[
        signed(&SEED, health(support::now_ms() - 30_000)),
        signed(&SEED, health(support::now_ms())),
    ]);
    let (app, key) = app(Some(&archive));
    let (status, body) = get(&app, Some(READER_A)).await;
    assert_eq!(status, StatusCode::OK);
    let s = verified_snapshot(&body, &key);
    assert_eq!(s.snapshot.verdict_cap, aip_coverage::VerdictCap::NotCapped);
    assert_eq!(reasons(&s), vec!["live"; 3]);
    assert_eq!(body["scope"], "live_sensor_coverage");
    assert!(body["limitations"].as_array().unwrap().len() >= 3);
    std::fs::remove_file(archive).unwrap();
}

#[tokio::test]
async fn another_tenant_gets_the_unconfigured_answer() {
    let archive = archive_with(&[signed(&SEED, health(support::now_ms()))]);
    let (app, _) = app(Some(&archive));
    let (status, body) = get(&app, Some(READER_B)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "unavailable");
    assert_eq!(body["reason"], UNCONFIGURED_REASON);
    assert!(body.get("signed_snapshot").is_none());
    std::fs::remove_file(archive).unwrap();
}

#[tokio::test]
async fn a_historical_archive_is_never_served_as_live() {
    // Valid signatures, day-old records: the monitor admits the newest and
    // reports it stale.
    let then = support::now_ms() - DAY_MS;
    let archive = archive_with(&[
        signed(&SEED, health(then - 30_000)),
        signed(&SEED, health(then)),
    ]);
    let (app, key) = app(Some(&archive));
    let (_, body) = get(&app, Some(READER_A)).await;
    let s = verified_snapshot(&body, &key);
    assert_eq!(
        s.snapshot.verdict_cap,
        aip_coverage::VerdictCap::CannotProve
    );
    assert_eq!(s.snapshot.live_window, None);
    for r in &s.snapshot.sensors {
        assert_eq!(r.reason, aip_coverage::SensorReason::HealthStale);
    }
    std::fs::remove_file(archive).unwrap();
}

#[tokio::test]
async fn an_older_archive_swapped_in_after_a_fresh_one_fails_closed() {
    let now = support::now_ms();
    let archive = archive_with(&[signed(&SEED, health(now))]);
    let (app, key) = app(Some(&archive));
    let (_, body) = get(&app, Some(READER_A)).await;
    assert_eq!(
        verified_snapshot(&body, &key).snapshot.verdict_cap,
        aip_coverage::VerdictCap::NotCapped
    );
    let older = serde_json::to_string(&signed(&SEED, health(now - 30_000))).unwrap() + "\n";
    std::fs::write(&archive, older).unwrap();
    let (_, body) = get(&app, Some(READER_A)).await;
    let s = verified_snapshot(&body, &key);
    assert!(s.snapshot.source_rejected);
    assert_eq!(
        s.snapshot.verdict_cap,
        aip_coverage::VerdictCap::CannotProve
    );
    assert_eq!(reasons(&s), vec!["lost"; 3]);
    std::fs::remove_file(archive).unwrap();
}

#[tokio::test]
async fn a_record_under_an_unanchored_key_or_a_garbled_archive_is_lost() {
    for content in [
        serde_json::to_string(&signed(&OTHER_SEED, health(support::now_ms()))).unwrap() + "\n",
        "not a health record\n".to_string(),
    ] {
        let path =
            std::env::temp_dir().join(format!("coverage_health_{}.jsonl", uuid::Uuid::new_v4()));
        std::fs::write(&path, content).unwrap();
        let (app, key) = app(Some(&path));
        let (_, body) = get(&app, Some(READER_A)).await;
        let s = verified_snapshot(&body, &key);
        assert!(s.snapshot.source_rejected);
        assert_eq!(
            s.snapshot.verdict_cap,
            aip_coverage::VerdictCap::CannotProve
        );
        std::fs::remove_file(path).unwrap();
    }
}

#[tokio::test]
async fn a_missing_archive_is_lost_not_an_error_page() {
    let path =
        std::env::temp_dir().join(format!("coverage_missing_{}.jsonl", uuid::Uuid::new_v4()));
    let (app, key) = app(Some(&path));
    let (status, body) = get(&app, Some(READER_A)).await;
    assert_eq!(status, StatusCode::OK);
    let s = verified_snapshot(&body, &key);
    assert_eq!(
        s.snapshot.verdict_cap,
        aip_coverage::VerdictCap::CannotProve
    );
    assert_eq!(reasons(&s), vec!["lost"; 3]);
}

#[test]
fn partial_or_invalid_configuration_refuses_start() {
    let archive = std::path::PathBuf::from("/nonexistent/health.jsonl");
    let full = config(&archive);
    // Nothing configured: no monitor.
    assert!(LiveCoverage::from_lookup(|_| None, &trust())
        .unwrap()
        .is_none());
    // Each required key missing in turn.
    for k in [
        "AIP_COVERAGE_TENANT",
        "AIP_COVERAGE_OBSERVER_ID",
        "AIP_COVERAGE_KEY_VERSION",
        "AIP_COVERAGE_EXPECTED_SENSORS",
    ] {
        let mut c = full.clone();
        c.remove(k);
        assert!(
            LiveCoverage::from_lookup(|x| c.get(x).cloned(), &trust()).is_err(),
            "{k}"
        );
    }
    for (k, v) in [
        ("AIP_COVERAGE_HEALTH_ARCHIVE", " "),
        ("AIP_COVERAGE_KEY_VERSION", "one"),
        ("AIP_COVERAGE_KEY_VERSION", "2"), // no anchor for version 2
        ("AIP_COVERAGE_TENANT", "tenant-b"), // no anchor for tenant-b
        ("AIP_COVERAGE_EXPECTED_SENSORS", "SchedTracepoint,sched"),
        ("AIP_COVERAGE_MAX_HEALTH_AGE_MS", "0"),
        ("AIP_COVERAGE_MAX_COVERAGE_LAG_MS", "-1"),
        ("AIP_COVERAGE_MAX_CLOCK_ERROR_MS", "-5"),
    ] {
        let mut c = full.clone();
        c.insert(k.into(), v.into());
        assert!(
            LiveCoverage::from_lookup(|x| c.get(x).cloned(), &trust()).is_err(),
            "{k}={v}"
        );
    }
    assert!(
        LiveCoverage::from_lookup(|x| full.get(x).cloned(), &trust())
            .unwrap()
            .is_some()
    );
}

#[test]
fn sensor_lists_parse_by_collector_names_only() {
    assert_eq!(
        parse_sensors("SchedTracepoint, ProcConnector").unwrap(),
        vec![
            SourceMechanism::SchedTracepoint,
            SourceMechanism::ProcConnector
        ]
    );
    assert!(parse_sensors("").is_err());
    assert!(parse_sensors(",,").is_err());
    assert!(parse_sensors("Sched").is_err());
}

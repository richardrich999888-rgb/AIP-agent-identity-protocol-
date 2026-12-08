//! The decision point as its own process, through `ChildDecisionPoint`.
//! Needs no kernel facility (no tracepoints, no fanotify), so it runs on
//! any Linux host.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};

use aip_authorize::{verify_expected_execution, DecisionPointTrustAnchors};
use aip_moat::ports::{DecisionPointPort, DecisionPointPublic};
use aip_moat::protocol::RequestedAction;
use aip_moat::separated::{ChildDecisionPoint, DP_PUBLIC_FILE};
use aip_moat::verify::decode_hex;
use aip_types::CoverageWindow;

fn service_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aip-moat"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("aip-moat-sep-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
        && !std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map(|s| s.contains(") Z "))
            .unwrap_or(true)
}

#[test]
fn the_service_publishes_its_key_and_signs_what_the_published_key_verifies() {
    let dir = scratch("happy");
    let mut dp = ChildDecisionPoint::start(&service_bin(), &dir).unwrap();
    assert_ne!(dp.pid(), std::process::id(), "a separate process");
    let file: DecisionPointPublic =
        serde_json::from_slice(&std::fs::read(dir.join(DP_PUBLIC_FILE)).unwrap()).unwrap();
    assert_eq!(&file, dp.public());

    dp.bind(std::process::id()).unwrap();
    let now = ghost_demo::now_ms().max(file.ledger_since_ms);
    let ee = dp
        .authorize(
            &RequestedAction::Connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)),
            now,
        )
        .unwrap();
    let (id, key) = &file.decision_points[0];
    let anchors = DecisionPointTrustAnchors::new().trust(id, &decode_hex(key).unwrap());
    assert!(verify_expected_execution(&ee, &anchors).is_ok());

    let stmt = dp
        .coverage_statement(
            CoverageWindow {
                from_ms: now,
                to_ms: now + 1,
            },
            now + 2,
        )
        .unwrap();
    assert!(stmt.verify(&anchors).is_ok());
    assert_eq!(stmt.decision_ids, vec![ee.decision_id]);
}

#[test]
fn a_denial_crosses_the_process_boundary_as_a_denial() {
    let dir = scratch("deny");
    let mut dp = ChildDecisionPoint::start(&service_bin(), &dir).unwrap();
    // Not yet bound: the service refuses, and says why.
    let e = dp
        .authorize(
            &RequestedAction::Write("/tmp/x".into()),
            ghost_demo::now_ms(),
        )
        .unwrap_err();
    assert_eq!(e, "no instance bound");
}

#[test]
fn a_missing_service_binary_fails_closed() {
    let dir = scratch("missing");
    let e = ChildDecisionPoint::start(Path::new("/nonexistent/aip-moat"), &dir)
        .err()
        .expect("no service");
    assert!(e.starts_with("spawn"), "{e}");
}

#[test]
fn dropping_the_adapter_ends_the_service_process() {
    let dir = scratch("drop");
    let dp = ChildDecisionPoint::start(&service_bin(), &dir).unwrap();
    let pid = dp.pid();
    assert!(alive(pid));
    drop(dp);
    assert!(!alive(pid), "service {pid} outlived its adapter");
}

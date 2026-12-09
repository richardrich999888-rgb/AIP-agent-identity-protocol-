//! Live: the monitor over signed health produced from real kernel-tracepoint
//! observation (the `sched` and `sock:inet_sock_set_state` tracepoints) and
//! the netlink process connector, signed by the real `CollectorSigner`,
//! written to a health archive and read back through the archive tail.
//!
//! Two transitions are driven by real elapsed time, not by editing records:
//! the probe stops delivering, so the collector's next signed health shows
//! coverage ending too long before it (lost: `CoverageStale`); then no
//! further health is signed, so the newest record ages out (lost:
//! `HealthStale`).
//!
//! Requires root (CAP_PERFMON for the tracepoints, CAP_NET_ADMIN for the
//! connector). Where a source cannot be opened the test prints `SKIP` and
//! returns: a skipped live test is a missing result, never a pass.

use std::io::Write;
use std::time::Duration;

use aip_coverage::{
    HealthArchiveTail, HealthSource, LiveMonitor, MonitorPolicy, SensorReason, SensorStatus,
    VerdictCap,
};
use aip_observe::{ObserverState, SourceMechanism};
use ghost_demo::{now_ms, Observer, OBSERVER_ID};

/// Short bounds so the transitions happen within seconds. The skew bound
/// stays below the age bound, as the policy requires.
const LAG_MS: u64 = 1_000;
const AGE_MS: u64 = 4_000;
const SKEW_MS: u64 = 500;

const EXPECTED: [SourceMechanism; 3] = [
    SourceMechanism::ProcConnector,
    SourceMechanism::SockStateTracepoint,
    SourceMechanism::SchedTracepoint,
];

fn append(path: &std::path::Path, rec: &aip_observe::SignedSensorHealth) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{}", serde_json::to_string(rec).unwrap()).unwrap();
}

#[test]
fn kernel_observed_health_goes_live_then_lost_as_the_probe_and_collector_fall_silent() {
    let mut obs = match Observer::with_tracer_no_tap().and_then(|o| o.with_process_connector()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("SKIP live coverage monitor: {e}");
            return;
        }
    };
    eprintln!("LIVE: kernel tracepoints and process connector opened");
    let observer_key = obs.anchors.get(OBSERVER_ID, 1).unwrap().to_vec();
    let policy =
        MonitorPolicy::new(OBSERVER_ID, 1, &EXPECTED, AGE_MS, LAG_MS, SKEW_MS, None).unwrap();
    let mut monitor = LiveMonitor::new(policy, &observer_key).unwrap();
    let dir = std::env::temp_dir().join(format!("aip-coverage-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let archive = dir.join("health.archive.jsonl");
    let tail = HealthArchiveTail::new(&archive);

    // Real kernel activity inside the covered window: a fork/exec/exit.
    obs.epoch_start_live(now_ms());
    std::process::Command::new(ghost_demo::TRUE_BIN)
        .status()
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    obs.close_live();
    std::thread::sleep(Duration::from_millis(200));
    obs.close_live();

    // Phase 1: the collector signs health right after the last batch.
    let h1 = obs.health(now_ms());
    assert_eq!(h1.health.state, ObserverState::Active, "{:?}", h1.health);
    for m in EXPECTED {
        assert!(
            h1.health.covered_by.contains(&m),
            "{m:?} not in {:?}",
            h1.health.covered_by
        );
    }
    append(&archive, &h1);
    let rec = tail.latest().unwrap().unwrap();
    assert_eq!(rec, h1);
    let now = now_ms();
    monitor.admit(&rec, now).unwrap();
    let s1 = monitor.evaluate(now);
    eprintln!("phase 1: {}", serde_json::to_string(&s1).unwrap());
    assert_eq!(s1.verdict_cap, VerdictCap::NotCapped);
    assert!(s1
        .sensors
        .iter()
        .filter(|r| r.expected)
        .all(|r| r.status == SensorStatus::Live));
    assert_eq!(s1.live_window, h1.health.attested_coverage);

    // Phase 2: the probe delivers nothing more; the collector, still alive,
    // signs health later. Its own coverage now ends too far behind it.
    std::thread::sleep(Duration::from_millis(LAG_MS + 300));
    let h2 = obs.health(now_ms());
    append(&archive, &h2);
    let now = now_ms();
    monitor
        .admit(&tail.latest().unwrap().unwrap(), now)
        .unwrap();
    let s2 = monitor.evaluate(now);
    eprintln!("phase 2: {}", serde_json::to_string(&s2).unwrap());
    assert_eq!(s2.verdict_cap, VerdictCap::CannotProve);
    assert_eq!(s2.live_window, None);
    for r in s2.sensors.iter().filter(|r| r.expected) {
        assert_eq!(r.reason, SensorReason::CoverageStale, "{:?}", r.sensor);
        assert_eq!(r.status, SensorStatus::Lost);
    }

    // Phase 3: nothing further is signed; the newest record ages out.
    std::thread::sleep(Duration::from_millis(AGE_MS + 300));
    let s3 = monitor.evaluate(now_ms());
    eprintln!("phase 3: {}", serde_json::to_string(&s3).unwrap());
    assert_eq!(s3.verdict_cap, VerdictCap::CannotProve);
    for r in s3.sensors.iter().filter(|r| r.expected) {
        assert_eq!(r.reason, SensorReason::HealthStale, "{:?}", r.sensor);
    }

    // Replaying the first record (an older archive swapped in) is refused.
    std::fs::write(&archive, serde_json::to_string(&h1).unwrap() + "\n").unwrap();
    assert!(monitor
        .admit(&tail.latest().unwrap().unwrap(), now_ms())
        .is_err());
    assert!(monitor.evaluate(now_ms()).source_rejected);

    std::fs::remove_dir_all(&dir).unwrap();
}

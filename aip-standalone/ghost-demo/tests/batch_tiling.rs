//! Defect D3, producer side: a batch must not claim an interval that starts
//! after events it carries. With a kernel-pushed source, batches tile time
//! (each claims from the previous batch's end); a polling-only observer
//! claims only the instant it polled. Live: real perf tracepoint, real
//! socket. Prints SKIP, never passes, when the facility is missing.

#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

use aip_observe::{KernelLifecycleKind, SourceMechanism};
use ghost_demo::{now_ms, tracer_available, Observer};

/// Long enough that an untiled batch would start visibly after the event.
const GAP: Duration = Duration::from_millis(300);

fn pushed_or_skip(test: &str) -> Option<Observer> {
    if let Err(why) = tracer_available() {
        eprintln!("{test}: SKIP — kernel socket-state source unavailable: {why}");
        return None;
    }
    Some(Observer::with_tracer_no_tap().expect("socket-state tracer"))
}

#[test]
fn bt01_with_a_pushed_source_a_connect_in_the_gap_lies_inside_its_batch() {
    let Some(mut o) = pushed_or_skip("bt01") else {
        return;
    };
    let b1 = o.epoch_start(now_ms());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::sleep(GAP);
    let _c = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    std::thread::sleep(GAP);
    let (b2, _) = o.observe_connections(std::process::id(), None).unwrap();
    assert_eq!(
        b2.batch.claimed_from_ms, b1.batch.claimed_to_ms,
        "batches must tile"
    );
    let anchor = b2.batch.clock_anchor.expect("pushed source anchors time");
    let connect = b2
        .batch
        .kernel_events
        .iter()
        .find(|e| {
            e.mechanism == SourceMechanism::SockStateTracepoint
                && matches!(&e.kind, KernelLifecycleKind::SocketState { remote, current_pid, .. }
                    if remote.port == port && *current_pid == std::process::id())
        })
        .expect("the connect() initiation is in the batch");
    let at = anchor.wall_ms(connect.kernel_timestamp_ns);
    assert!(
        at >= b2.batch.claimed_from_ms && at <= b2.batch.claimed_to_ms,
        "event at {at} outside [{}, {}]",
        b2.batch.claimed_from_ms,
        b2.batch.claimed_to_ms
    );
}

#[test]
fn bt02_successive_batches_stay_contiguous() {
    let Some(mut o) = pushed_or_skip("bt02") else {
        return;
    };
    let b1 = o.epoch_start(now_ms());
    let (b2, _) = o.observe_connections(std::process::id(), None).unwrap();
    std::thread::sleep(GAP);
    let (b3, _) = o.observe_connections(std::process::id(), None).unwrap();
    assert_eq!(b2.batch.claimed_from_ms, b1.batch.claimed_to_ms);
    assert_eq!(b3.batch.claimed_from_ms, b2.batch.claimed_to_ms);
}

#[test]
fn bt03_a_polling_only_observer_never_claims_the_gap() {
    // Failure mode guarded: claiming time a poller did not watch would let
    // silence in the gap read as attested silence.
    let mut o = Observer::new();
    let b1 = o.epoch_start(now_ms());
    std::thread::sleep(GAP);
    let (b2, _) = o.observe_connections(std::process::id(), None).unwrap();
    assert!(
        b2.batch.claimed_from_ms >= b1.batch.claimed_to_ms + GAP.as_millis() as u64,
        "from {} to {}",
        b2.batch.claimed_from_ms,
        b1.batch.claimed_to_ms
    );
}

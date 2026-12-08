//! `Observer::with_process_connector`: the lifecycle source `PHANTOM_CLAIM`
//! requires.
//!
//! Live where the host permits the netlink process connector
//! (`CAP_NET_ADMIN` in the initial network namespace); prints `SKIP` and
//! returns where it does not. A skipped test is a missing result, never a
//! pass.

#![cfg(target_os = "linux")]

use aip_observe::{KernelLifecycleKind, SourceMechanism};
use ghost_demo::{now_ms, Observer};

fn host_supports_connector() -> bool {
    match ghost_demo::process_connector_available() {
        Ok(()) => true,
        Err(e) => {
            eprintln!("SKIP: process connector unavailable here ({e})");
            false
        }
    }
}

#[test]
fn the_connector_is_declared_from_the_first_batch() {
    if !host_supports_connector() {
        return;
    }
    let mut o = Observer::new().with_process_connector().expect("connector");
    let b = o.epoch_start(now_ms());
    assert!(
        b.batch
            .active_mechanisms
            .contains(&SourceMechanism::ProcConnector),
        "{:?}",
        b.batch.active_mechanisms
    );
}

#[test]
fn a_child_started_after_the_epoch_is_reported_by_the_connector() {
    if !host_supports_connector() {
        return;
    }
    let mut o = Observer::new().with_process_connector().expect("connector");
    o.epoch_start(now_ms());
    let status = std::process::Command::new("/bin/true")
        .status()
        .expect("spawn /bin/true");
    assert!(status.success());
    let (b, _) = o
        .observe_connections(std::process::id(), None)
        .expect("drain");
    let lifecycle = b
        .batch
        .kernel_events
        .iter()
        .filter(|e| e.mechanism == SourceMechanism::ProcConnector)
        .filter(|e| {
            matches!(
                e.kind,
                KernelLifecycleKind::Fork { .. }
                    | KernelLifecycleKind::Exec { .. }
                    | KernelLifecycleKind::Exit { .. }
            )
        })
        .count();
    assert!(lifecycle > 0, "no fork/exec/exit from the connector");
}

#[test]
fn the_connector_cannot_be_added_after_the_first_batch() {
    // Coverage by a mechanism is intersected over the epoch: one added late
    // would cover nothing, so it is refused rather than silently useless.
    // Holds without the facility: the order is checked before opening.
    let mut o = Observer::new();
    o.epoch_start(now_ms());
    let e = o.with_process_connector().err().expect("refused");
    assert_eq!(e, "process connector: must be added before the first batch");
}

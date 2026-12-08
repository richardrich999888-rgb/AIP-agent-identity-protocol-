//! `Observer::with_all_effect_sources`: every effect source or none.
//!
//! Live where the host permits the sources (root: perf tracepoints and
//! fanotify); prints `SKIP` and returns where it does not. A skipped test is
//! a missing result, never a pass.

use ghost_demo::Observer;

/// `None` (with a SKIP line) unless every source this constructor needs can
/// be opened on this host.
fn host_supports_all() -> Option<()> {
    for (what, r) in [
        ("kernel tracepoints", ghost_demo::tracer_available()),
        (
            "socket-send tracepoint",
            ghost_demo::send_tracer_available(),
        ),
        ("fanotify", ghost_demo::fanotify_available()),
    ] {
        if let Err(e) = r {
            eprintln!("SKIP: {what} unavailable here ({e})");
            return None;
        }
    }
    Some(())
}

#[test]
fn every_source_opens_and_an_epoch_batch_declares_them() {
    if host_supports_all().is_none() {
        return;
    }
    let mut o = Observer::with_all_effect_sources(&std::env::temp_dir()).expect("all sources");
    let b = o.epoch_start(ghost_demo::now_ms());
    use aip_observe::SourceMechanism as M;
    for m in [
        M::SockStateTracepoint,
        M::SchedTracepoint,
        M::SockSendTracepoint,
        M::Fanotify,
    ] {
        assert!(b.batch.active_mechanisms.contains(&m), "{m:?}: {b:?}");
    }
    assert!(
        !b.batch.active_mechanisms.contains(&M::WireTapAfPacket),
        "no device tap by construction"
    );
}

#[test]
fn a_watch_directory_that_does_not_exist_fails_closed_naming_fanotify() {
    if host_supports_all().is_none() {
        return;
    }
    let missing = std::env::temp_dir().join("ghost-demo-no-such-dir-7f3a/inner");
    let e = Observer::with_all_effect_sources(&missing)
        .err()
        .expect("a missing directory must not yield an observer");
    assert!(e.starts_with("fanotify:"), "{e}");
}

#[test]
fn a_non_utf8_watch_directory_is_refused_before_any_mark() {
    use std::os::unix::ffi::OsStrExt;
    if host_supports_all().is_none() {
        return;
    }
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff"));
    let e = Observer::with_all_effect_sources(path)
        .err()
        .expect("non-UTF-8 path");
    assert_eq!(e, "fanotify: watch directory is not UTF-8");
}

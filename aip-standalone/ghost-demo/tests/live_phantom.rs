//! PHANTOM_CLAIM, live: the one regime in which the real kernel sources and
//! the real reconciler assert that an authorized action did NOT happen.
//!
//! The regime, each condition required by the reconciler:
//!
//! * The authorized instance is never referenced for the whole window. The
//!   collector's drains are anchored to a different process (this test), so
//!   the instance has no presence observation; every source is host-wide,
//!   so any fork, exec, connect, send or completed write by the instance
//!   would be a reference. None happens: the instance waits on stdin.
//! * The window is covered, gap-free, by one probe run with the netlink
//!   process connector live (process-lifecycle coverage).
//! * A covering source that a co-resident eBPF program cannot gate observes
//!   the claimed action class with the actor's identity
//!   (`aip_reconcile::phantom_witnesses`). For `ghost.fs.write.v1` that is
//!   fanotify. For `ghost.net.connect.v1` no current source qualifies, and
//!   the same window yields `CANNOT_PROVE / CoverageBlindToActionClass`.
//! * No process event the observer saw and could not bind lies in the
//!   window, anywhere on the host (`CoverageUnboundProcessEvent`): such an
//!   event could have been the authorized execution, unmeasured. On a host
//!   with any short-lived process or thread activity this condition fails.
//!   On the host this was first run on, it always did: the session's own
//!   agent runtime creates short-lived threads every few seconds, and the
//!   probe cannot bind a thread that has already exited. The test therefore
//!   asserts from the evidence: with such an event in the window, the
//!   verdict must be `CANNOT_PROVE / CoverageUnboundProcessEvent`; without
//!   one, it must be `PHANTOM_CLAIM`. It prints which held.
//! * The instance started before the collector's epoch. If the collector saw
//!   the instance's own fork/exec, that is a reference to the instance
//!   outside the window, and the reconciler declines with
//!   `CANNOT_PROVE / ObservationOutsideWindow`.
//!
//! Why a live LLM agent never reaches this regime (pinned in
//! `aip-moat/tests/live_scenarios.rs`, m3): the agent is observed in the
//! window (its model traffic, its other tools, the presence every drain
//! anchored to it records), so identity is `Match`, and a matched instance
//! without evidence of the claimed action is `CANNOT_PROVE`. The reconciler
//! asserts non-execution only of an instance it did not see at all; it never
//! infers the absence of one action from the presence of others.
//!
//! Each test costs one authorization window (`ghost_demo::TTL_MS`, 60 s) of
//! wall time: the verdict is a statement about the whole window, so the
//! window has to have ended, and been covered, before it can be made.
//!
//! Live where the host permits every source (root); prints `SKIP` and
//! returns otherwise. A skipped test is a missing result, never a pass.

#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use aip_authorize::ExpectedExecution;
use aip_observe::KernelLifecycleKind;
use aip_reconcile::{
    reconcile_expectation, EvidenceStrength, ExpectedSideCoverage, IdentityComparison,
    ObserverEvidence, ReasonCode, Reconciliation, ReconciliationContext, ReconciliationResult,
};
use ghost_demo::{now_ms, Agent, Authority, Observer, HEALTH_MAX_AGE_MS, TTL_MS};

const AGENT: &str = env!("CARGO_BIN_EXE_ghost-demo-agent");

/// Interval between drains while the window runs. A source that overflows
/// between drains is counted loss, which degrades the observer and turns
/// every verdict into `CANNOT_PROVE`: the test then fails, it does not pass
/// by accident.
const DRAIN_EVERY: Duration = Duration::from_secs(5);

/// Margin past the window's end before the last drain, so the chain's
/// claimed interval ends strictly after `valid_until`.
const AFTER_WINDOW_MS: u64 = 1_500;

/// An endpoint nothing listens on; the instance never connects to it.
fn unused_remote() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9)
}

/// `false` (with a SKIP line) unless every source opens here.
fn host_has_every_source() -> bool {
    for (what, r) in [
        ("kernel tracepoints", ghost_demo::tracer_available()),
        (
            "socket-send tracepoint",
            ghost_demo::send_tracer_available(),
        ),
        ("fanotify", ghost_demo::fanotify_available()),
        (
            "process connector",
            ghost_demo::process_connector_available(),
        ),
    ] {
        if let Err(e) = r {
            eprintln!("SKIP: {what} unavailable here ({e})");
            return false;
        }
    }
    true
}

/// Every effect source plus the process connector, the fanotify watch on
/// the mount holding `dir`.
fn open_observer(dir: &std::path::Path) -> Observer {
    Observer::with_all_effect_sources(dir)
        .and_then(Observer::with_process_connector)
        .expect("every source was available a moment ago")
}

fn context(a: &Authority, o: &Observer, at: u64) -> ReconciliationContext {
    ReconciliationContext {
        decision_point_anchors: a.anchors.clone(),
        observer_anchors: o.anchors.clone(),
        verification_time_ms: at,
        health_max_age_ms: HEALTH_MAX_AGE_MS,
        window_tolerance_ms: 0,
        expected_side: ExpectedSideCoverage::Unknown,
        agent_public_key: Some(a.agent_kp.public_key.clone()),
    }
}

/// How many process events (fork, spawn, exec) the observer saw and could
/// not bind, in the batches after the epoch batch: the same predicate the
/// reconciler applies to the batches that carry the window.
fn unbound_process_events(ev: &ObserverEvidence) -> usize {
    ev.batches
        .iter()
        .skip(1)
        .flat_map(|b| &b.batch.kernel_events)
        .filter(|e| {
            e.bound.is_none()
                && matches!(
                    e.kind,
                    KernelLifecycleKind::ProcessExec { .. }
                        | KernelLifecycleKind::ProcessSpawn { .. }
                        | KernelLifecycleKind::Exec { .. }
                        | KernelLifecycleKind::Fork { .. }
                )
        })
        .count()
}

/// When the bound instance starts relative to the collector.
#[derive(Clone, Copy)]
enum Start {
    /// The instance is running before the collector opens its sources: its
    /// own fork/exec is never in the evidence.
    BeforeCollector,
    /// The collector is running when the instance is spawned: its fork/exec
    /// is recorded, before the authorization window opens.
    UnderCollector,
}

/// A directory removed on drop.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One live window: two authorizations issued together for one idle
/// instance (a write and a connect), the evidence at the window's end, and
/// the evidence as it stood halfway through.
struct IdleWindow {
    a: Authority,
    o: Observer,
    write: ExpectedExecution,
    connect: ExpectedExecution,
    ev: ObserverEvidence,
    midway: ObserverEvidence,
    _dir: TempDir,
}

impl IdleWindow {
    /// Reconcile `ee` against `ev` at the evidence's own health time.
    fn reconcile(&self, ee: &ExpectedExecution, ev: &ObserverEvidence) -> Reconciliation {
        let at = ev.health.health.emitted_at_ms;
        reconcile_expectation(ee, Some(ev), &context(&self.a, &self.o, at))
    }
}

fn run_idle_window(start: Start) -> IdleWindow {
    let dir = TempDir(ghost_demo::demo_dir());
    std::fs::create_dir_all(&dir.0).unwrap();
    let a = Authority::new();
    let (agent, mut o) = match start {
        Start::BeforeCollector => {
            let agent = Agent::idle(AGENT);
            (agent, open_observer(&dir.0))
        }
        Start::UnderCollector => {
            let o = open_observer(&dir.0);
            (Agent::idle(AGENT), o)
        }
    };
    let binding = a.binding_for(agent.pid);
    let now = now_ms();
    let mut batches = vec![o.epoch_start(now)];
    let target = dir.0.join("never-written.txt");
    let write = a
        .authorize_write(binding.clone(), target.to_str().unwrap(), now)
        .expect("write authorized");
    let connect = a
        .authorize_connect(binding, unused_remote(), now)
        .expect("connect authorized");
    assert_eq!(write.valid_until - write.issued_at, TTL_MS);
    // Drains anchored to THIS process: the bound instance is never polled,
    // only watched by the host-wide sources.
    let anchor = std::process::id();
    let end = write.valid_until.max(connect.valid_until) + AFTER_WINDOW_MS;
    let half = write.issued_at + TTL_MS / 2;
    let mut midway: Option<ObserverEvidence> = None;
    while now_ms() < end {
        let left = Duration::from_millis(end.saturating_sub(now_ms()) + 1);
        std::thread::sleep(DRAIN_EVERY.min(left));
        let (b, _) = o.observe_connections(anchor, None).expect("drain");
        batches.push(b);
        if midway.is_none() && now_ms() >= half {
            let at = now_ms().max(batches.last().unwrap().batch.claimed_to_ms);
            midway = Some(ObserverEvidence {
                batches: batches.clone(),
                health: o.health(at),
            });
        }
    }
    let at = now_ms().max(batches.last().unwrap().batch.claimed_to_ms);
    let ev = ObserverEvidence {
        batches,
        health: o.health(at),
    };
    drop(agent);
    IdleWindow {
        a,
        o,
        write,
        connect,
        ev,
        midway: midway.expect("drained past half"),
        _dir: dir,
    }
}

/// One live window, judged several ways (a window costs 60 s).
#[test]
fn an_unseen_instance_is_phantom_for_a_write_only_on_a_quiet_host_never_for_a_connect() {
    if !host_has_every_source() {
        return;
    }
    let w = run_idle_window(Start::BeforeCollector);
    let unbound = unbound_process_events(&w.ev);

    let r = w.reconcile(&w.write, &w.ev);
    assert!(
        matches!(r.identity, IdentityComparison::NoReference),
        "{r:?}"
    );
    assert!(r.availability.is_covered(), "{r:?}");
    if unbound > 0 {
        // Found on this host: co-resident short-lived threads. The window
        // holds executions nobody can identify, so silence proves nothing.
        eprintln!("RESULT: {unbound} unbound process event(s) in the window -> CANNOT_PROVE");
        assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
        assert_eq!(r.reason, ReasonCode::CoverageUnboundProcessEvent);
    } else {
        // A quiet host: lifecycle and fanotify coverage, the instance never
        // seen, the authorized file never written.
        eprintln!("RESULT: no unbound process event in the window -> PHANTOM_CLAIM");
        assert_eq!(r.result, ReconciliationResult::PhantomClaim, "{r:?}");
        assert_eq!(r.strength, EvidenceStrength::Attested, "never Proven");
        assert_eq!(r.reason, ReasonCode::KernelCoverageWithNoReference);
    }

    // The same window and instance, a connect claim: never PHANTOM_CLAIM.
    // Nothing covering it would have tied a connect to the instance.
    let r = w.reconcile(&w.connect, &w.ev);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    let expected = if unbound > 0 {
        ReasonCode::CoverageUnboundProcessEvent
    } else {
        ReasonCode::CoverageBlindToActionClass
    };
    assert_eq!(r.reason, expected, "{r:?}");

    // Edge case: judged before the window ended. Nothing can be said about
    // the part not yet sampled.
    let r = w.reconcile(&w.write, &w.midway);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");

    // Failure mode: one batch from the middle of the window withheld.
    // Silence in a hole is not attested silence.
    let mut holed = w.ev.clone();
    assert!(holed.batches.len() >= 4, "drained across the window");
    holed.batches.remove(holed.batches.len() / 2);
    let r = w.reconcile(&w.write, &holed);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
}

/// The same idle instance, spawned while the collector runs: its own exec is
/// evidence of the instance outside the window, and the reconciler will not
/// call the window empty.
#[test]
fn an_instance_whose_own_start_was_observed_is_not_a_phantom() {
    if !host_has_every_source() {
        return;
    }
    let w = run_idle_window(Start::UnderCollector);
    let r = w.reconcile(&w.write, &w.ev);
    assert_eq!(r.result, ReconciliationResult::CannotProve, "{r:?}");
    assert_eq!(r.reason, ReasonCode::ObservationOutsideWindow);
    assert!(matches!(r.identity, IdentityComparison::NoReference));
}

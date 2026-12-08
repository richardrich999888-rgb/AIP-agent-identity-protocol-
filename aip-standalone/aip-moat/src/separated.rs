//! The trusted parties as their own processes: child-process adapters for
//! [`DecisionPointPort`] and [`CollectorPort`].
//!
//! Each adapter starts `aip-moat dp-service` or `aip-moat collector-service`.
//! The child generates its own Ed25519 key in its own address space, writes
//! its public material to a file it names (`--pub-out`), and speaks the
//! [`crate::service`] protocol on its stdin and stdout. The run that holds
//! the adapter never sees a private key. It relays signed objects, and
//! whatever it does to them is checked by a verifier that reads the public
//! files the services wrote, not the run's copy.
//!
//! NOT a host boundary: all three processes run on one host, as the same
//! user here. What this separates is key custody and address space (a bug
//! or compromise of the relaying run cannot sign), not the host's root.

use std::io::{BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use aip_authorize::{DecisionPointCoverageStatement, ExpectedExecution};
use aip_observe::{AttestedBatch, SignedSensorHealth};
use aip_types::CoverageWindow;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::ports::{CollectorPort, CollectorPublic, DecisionPointPort, DecisionPointPublic};
use crate::protocol::{encode_hex, RequestedAction};
use crate::service::{
    read_bounded_line, write_line, CollectorRequest, DecisionPointRequest, Reply, MAX_REPLY_BYTES,
};

/// File a decision-point service writes its public material to.
pub const DP_PUBLIC_FILE: &str = "decision-point.public.json";
/// File a collector service writes its public material to.
pub const COLLECTOR_PUBLIC_FILE: &str = "collector.public.json";

/// One running service child and its pipes.
struct ServiceChild {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl ServiceChild {
    /// Start `program` with `args`, environment cleared, stderr inherited.
    fn spawn(program: &Path, args: &[&std::ffi::OsStr]) -> Result<Self, String> {
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", program.display()))?;
        let stdin = child.stdin.take().ok_or("service stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("service stdout unavailable")?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
        })
    }

    /// Read and parse one line from the service.
    fn read<T: DeserializeOwned>(&mut self) -> Result<T, String> {
        let line = read_bounded_line(&mut self.stdout, MAX_REPLY_BYTES)
            .map_err(|e| format!("service read: {e}"))?
            .ok_or("service closed its output")?;
        serde_json::from_str(line.trim()).map_err(|e| format!("service reply: {e}"))
    }

    /// Send one request and wait for its reply.
    fn call<Q: Serialize, T: DeserializeOwned>(&mut self, req: &Q) -> Result<T, String> {
        let stdin = self.stdin.as_mut().ok_or("service input closed")?;
        write_line(stdin, req).map_err(|e| format!("service write: {e}"))?;
        match self.read::<Reply<T>>()? {
            Reply::Ok(v) => Ok(v),
            Reply::Err(e) => Err(e),
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for ServiceChild {
    fn drop(&mut self) {
        // Closing stdin ends the serve loop; a child that does not exit is
        // killed rather than left holding its key.
        if let Some(mut s) = self.stdin.take() {
            let _ = s.flush();
        }
        for _ in 0..50 {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The decision point in its own process.
pub struct ChildDecisionPoint {
    svc: ServiceChild,
    public: DecisionPointPublic,
}

impl ChildDecisionPoint {
    /// Start `service_bin dp-service --pub-out <out_dir>/DP_PUBLIC_FILE`.
    pub fn start(service_bin: &Path, out_dir: &Path) -> Result<Self, String> {
        let pub_out = out_dir.join(DP_PUBLIC_FILE);
        let mut svc = ServiceChild::spawn(
            service_bin,
            &[
                "dp-service".as_ref(),
                "--pub-out".as_ref(),
                pub_out.as_os_str(),
            ],
        )?;
        let public: DecisionPointPublic = svc.read()?;
        Ok(Self { svc, public })
    }

    /// The service's process id.
    pub fn pid(&self) -> u32 {
        self.svc.pid()
    }
}

impl DecisionPointPort for ChildDecisionPoint {
    fn public(&self) -> &DecisionPointPublic {
        &self.public
    }

    fn bind(&mut self, pid: u32) -> Result<(), String> {
        self.svc.call(&DecisionPointRequest::Bind { pid })
    }

    fn authorize(
        &mut self,
        action: &RequestedAction,
        now: u64,
    ) -> Result<ExpectedExecution, String> {
        self.svc.call(&DecisionPointRequest::Authorize {
            action: action.clone(),
            now,
        })
    }

    fn coverage_statement(
        &mut self,
        window: CoverageWindow,
        at: u64,
    ) -> Result<DecisionPointCoverageStatement, String> {
        self.svc
            .call(&DecisionPointRequest::Coverage { window, at })
    }
}

/// The collector in its own process.
pub struct ChildCollector {
    svc: ServiceChild,
    public: CollectorPublic,
}

impl ChildCollector {
    /// Start `service_bin collector-service --watch-dir <watch_dir> --pub-out
    /// <out_dir>/COLLECTOR_PUBLIC_FILE`.
    pub fn start(service_bin: &Path, watch_dir: &Path, out_dir: &Path) -> Result<Self, String> {
        let pub_out = out_dir.join(COLLECTOR_PUBLIC_FILE);
        let mut svc = ServiceChild::spawn(
            service_bin,
            &[
                "collector-service".as_ref(),
                "--watch-dir".as_ref(),
                watch_dir.as_os_str(),
                "--pub-out".as_ref(),
                pub_out.as_os_str(),
            ],
        )?;
        let public: CollectorPublic = svc.read()?;
        Ok(Self { svc, public })
    }

    /// The service's process id.
    pub fn pid(&self) -> u32 {
        self.svc.pid()
    }
}

impl CollectorPort for ChildCollector {
    fn public(&self) -> &CollectorPublic {
        &self.public
    }

    fn epoch_start(&mut self, now: u64) -> Result<AttestedBatch, String> {
        self.svc.call(&CollectorRequest::Epoch { now })
    }

    fn register_claim(
        &mut self,
        pid: u32,
        agent_id: &str,
        decision_id: [u8; 16],
    ) -> Result<(), String> {
        self.svc.call(&CollectorRequest::Claim {
            pid,
            agent_id: agent_id.to_string(),
            decision_id: encode_hex(&decision_id),
        })
    }

    fn drain(&mut self, pid: u32) -> Result<AttestedBatch, String> {
        self.svc.call(&CollectorRequest::Drain { pid })
    }

    fn close(&mut self) -> Result<AttestedBatch, String> {
        self.svc.call(&CollectorRequest::Close)
    }

    fn inject_loss(&mut self, events: u64) -> Result<(), String> {
        self.svc.call(&CollectorRequest::Loss { events })
    }

    fn health(&mut self, at: u64) -> Result<SignedSensorHealth, String> {
        self.svc.call(&CollectorRequest::Health { at })
    }
}

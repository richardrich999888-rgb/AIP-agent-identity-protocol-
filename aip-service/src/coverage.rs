//! `GET /v1/coverage` backed by the live coverage monitor (`aip-coverage`).
//!
//! Wiring only: configuration, the clock read, the source read off the async
//! runtime, and signing with the service's signer. Every rule about what is
//! live is in `aip-coverage`.
//!
//! What it never does:
//! - serve a monitor configured for one tenant to another (the other tenant
//!   gets the unconfigured answer, which reveals nothing);
//! - use a historical archive admitted through `/v1/observations`: the only
//!   input is the configured live health archive, judged for freshness
//!   against this service's clock on every request;
//! - report execution: `independent_execution_verified` is always false.

use std::sync::{Arc, Mutex};

use aip_coverage::{
    parse_mechanism, sign_snapshot, HealthArchiveTail, HealthSource, LiveMonitor, MonitorPolicy,
    SignedCoverageSnapshot, DEFAULT_MAX_COVERAGE_LAG_MS, DEFAULT_MAX_FUTURE_SKEW_MS,
    DEFAULT_MAX_HEALTH_AGE_MS,
};
use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;

use crate::{auth::Principal, models::ErrorBody, observations::ObserverTrustStore, AppState};

/// Reason reported when no monitor serves the caller's tenant. Kept from the
/// pre-monitor contract so existing clients read the same answer.
pub const UNCONFIGURED_REASON: &str = "collector_observation_pipeline_not_connected";

/// Most sensors a deployment may list; the mechanism enum is far smaller.
const MAX_EXPECTED_SENSORS: usize = 32;

/// What `/v1/coverage` says about its own scope, in every monitored answer.
const LIMITATIONS: [&str; 4] = [
    "Coverage states whether the observer could have seen an action now; it is never evidence that any action executed.",
    "A sensor is live only while the collector's newest signed health is fresh under this service's clock and the stated bounds; the snapshot is a statement about evaluated_at_ms only.",
    "Any expected sensor that is not live caps every verdict resting on this observer at CANNOT_PROVE; no status raises a verdict.",
    "The monitor reads the collector's health archive on this service's host; it cannot see more than the collector signed.",
];

/// A live monitor bound to one tenant and one health source.
pub struct LiveCoverage {
    tenant_id: String,
    source: Box<dyn HealthSource>,
    monitor: Mutex<LiveMonitor>,
}

impl LiveCoverage {
    pub fn new(tenant_id: &str, source: Box<dyn HealthSource>, monitor: LiveMonitor) -> Self {
        Self {
            tenant_id: tenant_id.to_string(),
            source,
            monitor: Mutex::new(monitor),
        }
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Read the source, admit what it offers, evaluate at `now_ms`. Any read,
    /// parse or admission failure leaves the monitor in its fail-closed state;
    /// the snapshot then reports every sensor lost.
    pub fn refresh(&self, now_ms: u64) -> aip_coverage::CoverageSnapshot {
        let mut m = self.monitor.lock().unwrap_or_else(|p| p.into_inner());
        match self.source.latest() {
            Ok(Some(rec)) => {
                if let Err(e) = m.admit(&rec, now_ms) {
                    tracing::warn!(error = %e, "coverage: health record refused");
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, "coverage: health source unreadable");
                m.note_unreadable(&e.to_string());
            }
        }
        m.evaluate(now_ms)
    }

    /// Build from configuration looked up through `get` (the environment in
    /// production). `Ok(None)`: no monitor configured. Any partial or invalid
    /// configuration is an error, so the service refuses to start rather
    /// than run a monitor that judges by bounds nobody chose.
    pub fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
        trust: &ObserverTrustStore,
    ) -> Result<Option<Self>, String> {
        let Some(path) = get("AIP_COVERAGE_HEALTH_ARCHIVE") else {
            return Ok(None);
        };
        if path.trim().is_empty() {
            return Err("AIP_COVERAGE_HEALTH_ARCHIVE must not be empty".into());
        }
        let need = |k: &str| {
            get(k)
                .filter(|v| !v.trim().is_empty())
                .ok_or(format!("{k} is required with AIP_COVERAGE_HEALTH_ARCHIVE"))
        };
        let tenant = need("AIP_COVERAGE_TENANT")?;
        let observer = need("AIP_COVERAGE_OBSERVER_ID")?;
        let key_version: u32 = need("AIP_COVERAGE_KEY_VERSION")?
            .parse()
            .map_err(|e| format!("AIP_COVERAGE_KEY_VERSION: {e}"))?;
        let expected = parse_sensors(&need("AIP_COVERAGE_EXPECTED_SENSORS")?)?;
        let num = |k: &str, default: u64| -> Result<u64, String> {
            match get(k) {
                None => Ok(default),
                Some(v) => v.trim().parse().map_err(|e| format!("{k}: {e}")),
            }
        };
        let clock = match get("AIP_COVERAGE_MAX_CLOCK_ERROR_MS") {
            None => None,
            Some(v) => Some(
                v.trim()
                    .parse::<i64>()
                    .map_err(|e| format!("AIP_COVERAGE_MAX_CLOCK_ERROR_MS: {e}"))?,
            ),
        };
        let policy = MonitorPolicy::new(
            &observer,
            key_version,
            &expected,
            num("AIP_COVERAGE_MAX_HEALTH_AGE_MS", DEFAULT_MAX_HEALTH_AGE_MS)?,
            num(
                "AIP_COVERAGE_MAX_COVERAGE_LAG_MS",
                DEFAULT_MAX_COVERAGE_LAG_MS,
            )?,
            num(
                "AIP_COVERAGE_MAX_FUTURE_SKEW_MS",
                DEFAULT_MAX_FUTURE_SKEW_MS,
            )?,
            clock,
        )
        .map_err(|e| format!("coverage policy: {e}"))?;
        // The observer key comes from the institution's trust file, the same
        // anchors archive admission uses; it is never configured separately.
        let key = trust
            .anchor(&tenant, &observer, key_version)
            .ok_or("no observer trust anchor for the coverage tenant, observer and key version")?;
        let monitor = LiveMonitor::new(policy, key).map_err(|e| e.to_string())?;
        Ok(Some(Self::new(
            &tenant,
            Box::new(HealthArchiveTail::new(path)),
            monitor,
        )))
    }
}

/// Parse a comma-separated sensor list by the collector's mechanism names.
/// Unknown names are an error, never ignored.
pub fn parse_sensors(text: &str) -> Result<Vec<aip_observe::SourceMechanism>, String> {
    let names: Vec<&str> = text.split(',').filter(|s| !s.trim().is_empty()).collect();
    if names.is_empty() || names.len() > MAX_EXPECTED_SENSORS {
        return Err(format!(
            "AIP_COVERAGE_EXPECTED_SENSORS must list 1..={MAX_EXPECTED_SENSORS} sensors"
        ));
    }
    names
        .into_iter()
        .map(|n| parse_mechanism(n).ok_or(format!("unknown sensor {:?}", n.trim())))
        .collect()
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum CoverageResponse {
    Unconfigured {
        status: &'static str,
        reason: &'static str,
        independent_execution_verified: bool,
    },
    Monitored {
        status: &'static str,
        scope: &'static str,
        independent_execution_verified: bool,
        signed_snapshot: Box<SignedCoverageSnapshot>,
        limitations: [&'static str; 4],
    },
}

fn unconfigured() -> CoverageResponse {
    CoverageResponse::Unconfigured {
        status: "unavailable",
        reason: UNCONFIGURED_REASON,
        independent_execution_verified: false,
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        // A clock before 1970 makes every record "from the future": lost.
        .unwrap_or(0)
}

/// `GET /v1/coverage`.
pub async fn coverage(
    State(state): State<Arc<AppState>>,
    principal: Principal,
) -> Result<Json<CoverageResponse>, (StatusCode, Json<ErrorBody>)> {
    let Some(live) = state.coverage.clone() else {
        return Ok(Json(unconfigured()));
    };
    if live.tenant_id() != principal.tenant_id {
        return Ok(Json(unconfigured()));
    }
    let snapshot = tokio::task::spawn_blocking(move || live.refresh(now_ms()))
        .await
        .map_err(|_| unavailable("coverage evaluation failed"))?;
    let signed = sign_snapshot(snapshot, state.signer.as_ref())
        .map_err(|_| unavailable("coverage snapshot could not be signed"))?;
    Ok(Json(CoverageResponse::Monitored {
        status: "monitored",
        scope: "live_sensor_coverage",
        independent_execution_verified: false,
        signed_snapshot: Box::new(signed),
        limitations: LIMITATIONS,
    }))
}

fn unavailable(message: &str) -> (StatusCode, Json<ErrorBody>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorBody {
            error: message.into(),
        }),
    )
}

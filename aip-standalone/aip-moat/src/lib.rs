//! aip-moat — a reproducible test of the one claim VANIAN's moat rests on:
//! **an independent, signed record of what an AI agent actually did, that
//! the agent cannot write or edit, catches what the agent's own log misses.**
//!
//! NOT_PRODUCTION_CAPABILITY. A test harness around production components
//! (`aip-authorize`, `aip-observe`, `aip-reconcile`). By default the decision
//! point and the collector run as their own processes (`aip-moat dp-service`,
//! `aip-moat collector-service`), each generating and holding only its own
//! key; the run relays signed objects and the verifier (`aip-moat verify`,
//! another process) holds public keys only. All of them share one host and
//! one user: this separates key custody and address space, not the host.
//!
//! ```text
//!  real LLM agent ──authorize?──▶ decision point ──signed ExpectedExecution
//!        │                                              │
//!        │ real TCP effects                             ▼
//!        ▼                                         reconciler ──▶ verdicts
//!  Linux kernel ──tracepoints──▶ probe ──▶ collector ───┘            │
//!        (agent cannot see or edit this path)  signed batches        ▼
//!  agent's own log ───────────────────────────────────────▶ self-report audit
//! ```
//!
//! Modules: [`protocol`] (agent control channel, pure), [`ports`] (the two
//! trusted parties as ports, in-process adapters), [`service`] (the wire
//! protocol and serve loops of the service processes), [`separated`]
//! (child-process adapters), [`self_report`] (log vs record, pure),
//! [`servers`] (loopback endpoints), [`run`] (orchestration), [`verify`]
//! (offline recomputation from public keys).

pub mod ports;
pub mod protocol;
pub mod run;
pub mod self_report;
pub mod separated;
pub mod servers;
pub mod service;
pub mod verdicts;
pub mod verify;

pub mod gateway;

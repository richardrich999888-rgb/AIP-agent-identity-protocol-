//! aip-moat — a reproducible test of the one claim VANIAN's moat rests on:
//! **an independent, signed record of what an AI agent actually did, that
//! the agent cannot write or edit, catches what the agent's own log misses.**
//!
//! NOT_PRODUCTION_CAPABILITY. A test harness around production components
//! (`aip-authorize`, `aip-observe`, `aip-reconcile`), in the style of
//! `ghost-demo`: decision point, collector and verifier share one process
//! here, which production must not do.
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
//! Modules: [`protocol`] (control channel, pure), [`self_report`] (log vs
//! record, pure), [`servers`] (loopback endpoints), [`run`] (orchestration),
//! [`verify`] (offline recomputation from public keys).

pub mod protocol;
pub mod run;
pub mod self_report;
pub mod servers;
pub mod verify;

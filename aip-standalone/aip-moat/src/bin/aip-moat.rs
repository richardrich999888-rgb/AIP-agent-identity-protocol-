//! aip-moat — run a live scenario, or re-verify a recorded one offline.
//!
//! ```text
//! aip-moat run --scenario <name> \
//!              --agent <program> [--agent-arg <arg>]... \
//!              --model-endpoint <ipv4:port> --out <dir>
//! aip-moat verify <run.json>
//! ```
//!
//! `run` writes `<dir>/run.json` (the full signed record) and prints one
//! line per verdict. `verify` exits 0 only if every verdict reproduces from
//! the record's public keys and signed bytes.

use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::process::ExitCode;

use aip_moat::run::{run, verdict_labels, AgentCommand, RunRecord, Scenario, ALL_SCENARIOS};
use aip_moat::verify::verify_record;

/// Largest run record `verify` reads, in bytes.
const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;

fn usage() -> ExitCode {
    eprintln!(
        "usage: aip-moat run --scenario <name> --agent <program> \
[--agent-arg <arg>]... --model-endpoint <ipv4:port> --out <dir>\n       aip-moat verify <run.json>\n\
scenarios: {}",
        ALL_SCENARIOS.map(|s| s.name()).join(" ")
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("verify") if args.len() == 2 => cmd_verify(&args[1]),
        _ => usage(),
    }
}

fn cmd_run(args: &[String]) -> ExitCode {
    let mut scenario = None;
    let mut program = None;
    let mut agent_args = Vec::new();
    let mut model = None;
    let mut out = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(value) = it.next() else {
            return usage();
        };
        match flag.as_str() {
            "--scenario" => scenario = Scenario::parse(value),
            "--agent" => program = Some(PathBuf::from(value)),
            "--agent-arg" => agent_args.push(value.clone()),
            "--model-endpoint" => model = value.parse::<SocketAddrV4>().ok(),
            "--out" => out = Some(PathBuf::from(value)),
            _ => return usage(),
        }
    }
    let (Some(scenario), Some(program), Some(model_endpoint), Some(out)) =
        (scenario, program, model, out)
    else {
        return usage();
    };
    let agent = AgentCommand {
        program,
        args: agent_args,
        model_endpoint,
    };
    let record = match run(scenario, &agent, &out) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("run failed: {e}");
            return ExitCode::from(1);
        }
    };
    let json = match serde_json::to_vec_pretty(&record) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("serialize: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = std::fs::write(out.join("run.json"), json) {
        eprintln!("write: {e}");
        return ExitCode::from(1);
    }
    print_summary(&record);
    ExitCode::SUCCESS
}

fn print_summary(record: &RunRecord) {
    let (expected, observed) = verdict_labels(record);
    println!(
        "scenario={:?} agent_pid={}",
        record.scenario, record.agent_pid
    );
    for (what, r) in expected {
        println!("  authorized  {what:<40} {}", r.as_str());
    }
    for (what, r) in observed {
        println!("  observed    {what:<40} {}", r.as_str());
    }
    for f in &record.self_report_findings {
        println!(
            "  self-log    {}",
            serde_json::to_string(f).unwrap_or_default()
        );
    }
    let g = &record.ground_truth;
    println!(
        "  ground-truth documents_served={} reports_received={} exfil_received={}",
        g.documents_served, g.reports_received, g.exfil_received
    );
}

fn cmd_verify(path: &str) -> ExitCode {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MAX_RECORD_BYTES => {}
        _ => {
            eprintln!("record must be a regular file of at most {MAX_RECORD_BYTES} bytes");
            return ExitCode::from(2);
        }
    };
    let record: RunRecord = match std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot read record: {e}");
            return ExitCode::from(2);
        }
    };
    let mismatches = verify_record(&record);
    if mismatches.is_empty() {
        println!(
            "VERIFIED: {} expectation verdict(s) and {} observation verdict(s) reproduce from public keys",
            record.expectation_verdicts.len(),
            record.observation_verdicts.len()
        );
        ExitCode::SUCCESS
    } else {
        for m in &mismatches {
            println!("MISMATCH {m:?}");
        }
        ExitCode::from(1)
    }
}

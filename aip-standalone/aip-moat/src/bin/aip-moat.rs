//! aip-moat — run a live scenario, or re-verify a recorded one offline.
//!
//! ```text
//! aip-moat run --scenario <name> [--trust separated|shared] \
//!              --agent <program> [--agent-arg <arg>]... \
//!              --model-endpoint <ipv4:port> --out <dir>
//! aip-moat verify <run.json> [--anchors-from <dir> [--require-signed]]
//! aip-moat reconcile-service --record <run.json> --anchors-from <dir> --out <dir>
//! aip-moat dp-service --pub-out <file>
//! aip-moat collector-service --watch-dir <dir> --pub-out <file>
//! ```
//!
//! `run --trust separated` (the default) starts the decision point and the
//! collector as their own `dp-service` / `collector-service` processes, each
//! generating and holding only its own key and writing its public material
//! to `<out>/decision-point.public.json` / `<out>/collector.public.json`.
//! `verify --anchors-from <dir>` recomputes every verdict under those files
//! instead of the record's embedded keys.
//!
//! `reconcile-service` is the reconciler as its own process: it recomputes
//! every verdict of a written record under the services' public files,
//! refuses a record whose stored verdicts differ, signs the recomputed
//! verdicts with a key generated in its own memory (never written), and
//! writes `reconciler.public.json`, `signed-verdicts.json` and one bundle
//! per action under `actions/` (see `aip_moat::verdicts`).
//! `verify --anchors-from <dir> --require-signed` additionally checks those
//! files: every signature under the reconciler's public file, every signed
//! verdict equal to the recomputation, every bundle equal to the record.
//!
//! `run` writes `<dir>/run.json` (the full signed record) and prints one
//! line per verdict. `verify` exits 0 only if every verdict reproduces from
//! the record's public keys and signed bytes.

use std::net::SocketAddrV4;
use std::path::PathBuf;
use std::process::ExitCode;

use aip_moat::ports::{
    CollectorPublic, DecisionPointPublic, InProcessCollector, InProcessDecisionPoint,
};
use aip_moat::run::{
    run, verdict_labels, AgentCommand, PublicAnchors, RunRecord, Scenario, Trust, ALL_SCENARIOS,
};
use aip_moat::separated::{COLLECTOR_PUBLIC_FILE, DP_PUBLIC_FILE};
use aip_moat::service::{serve_collector, serve_decision_point};
use aip_moat::verdicts::{
    build_bundles, record_digest, sign_record, verify_signed, ActionBundle, ReconcilerPublic,
    SignedVerdictSet, ACTIONS_DIR, RECONCILER_ID, RECONCILER_KEY_VERSION, RECONCILER_PUBLIC_FILE,
    SIGNED_VERDICTS_FILE,
};
use aip_moat::verify::{verify_record, verify_record_under};
use aip_reconcile::ReconcilerSigner;

/// Largest run record `verify` reads, in bytes.
const MAX_RECORD_BYTES: u64 = 64 * 1024 * 1024;
/// Largest public-material file `verify --anchors-from` reads, in bytes.
const MAX_PUBLIC_FILE_BYTES: u64 = 64 * 1024;
/// Largest signed-verdict set or action bundle read, in bytes.
const MAX_SIGNED_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// Most action bundles one run directory may hold (the agent's control
/// channel is capped at 256 messages; observed effects are fewer still).
const MAX_BUNDLES: usize = 1024;

fn usage() -> ExitCode {
    eprintln!(
        "usage: aip-moat run --scenario <name> [--trust separated|shared] --agent <program> \
[--agent-arg <arg>]... --model-endpoint <ipv4:port> --out <dir>\n       \
aip-moat verify <run.json> [--anchors-from <dir> [--require-signed]]\n       \
aip-moat reconcile-service --record <run.json> --anchors-from <dir> --out <dir>\n       \
aip-moat dp-service --pub-out <file>\n       \
aip-moat collector-service --watch-dir <dir> --pub-out <file>\n\
scenarios: {}",
        ALL_SCENARIOS.map(|s| s.name()).join(" ")
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args[1..]),
        Some("verify")
            if args.len() == 5 && args[1] == "--gateway" && args[3] == "--anchors-from" =>
        {
            match aip_moat::gateway::verify(
                std::path::Path::new(&args[2]),
                std::path::Path::new(&args[4]),
            ) {
                Ok(report) => {
                    println!("{}", report);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("GATEWAY_EVIDENCE_INVALID: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("verify") if args.len() == 2 => cmd_verify(&args[1], None),
        Some("verify") if args.len() == 4 && args[2] == "--anchors-from" => {
            cmd_verify(&args[1], Some(PathBuf::from(&args[3])))
        }
        Some("verify")
            if args.len() == 5 && args[2] == "--anchors-from" && args[4] == "--require-signed" =>
        {
            // One recomputation covers both the record and the signed files.
            cmd_verify_signed(&args[1], &PathBuf::from(&args[3]))
        }
        Some("reconcile-service")
            if args.len() == 7
                && args[1] == "--record"
                && args[3] == "--anchors-from"
                && args[5] == "--out" =>
        {
            cmd_reconcile_service(
                &PathBuf::from(&args[2]),
                &PathBuf::from(&args[4]),
                &PathBuf::from(&args[6]),
            )
        }
        Some("dp-service") if args.len() == 3 && args[1] == "--pub-out" => {
            cmd_dp_service(&PathBuf::from(&args[2]))
        }
        Some("collector-service")
            if args.len() == 5 && args[1] == "--watch-dir" && args[3] == "--pub-out" =>
        {
            cmd_collector_service(&PathBuf::from(&args[2]), &PathBuf::from(&args[4]))
        }
        _ => usage(),
    }
}

fn cmd_run(args: &[String]) -> ExitCode {
    let mut scenario = None;
    let mut program = None;
    let mut agent_args = Vec::new();
    let mut model = None;
    let mut out = None;
    let mut separated = true;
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
            "--trust" => match value.as_str() {
                "separated" => separated = true,
                "shared" => separated = false,
                _ => return usage(),
            },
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
    let trust = if separated {
        match std::env::current_exe() {
            Ok(service_bin) => Trust::Separated { service_bin },
            Err(e) => {
                eprintln!("cannot locate this binary for the services: {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        Trust::Shared
    };
    let record = match run(scenario, &agent, &out, &trust) {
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
        "scenario={:?} agent_pid={} trust={:?}",
        record.scenario, record.agent_pid, record.trust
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

/// Write `value` as JSON to `path`, readable by anyone, created fresh.
fn publish<T: serde::Serialize>(path: &std::path::Path, value: &T) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn cmd_dp_service(pub_out: &std::path::Path) -> ExitCode {
    let mut dp = match InProcessDecisionPoint::new() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("dp-service: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = publish(pub_out, aip_moat::ports::DecisionPointPort::public(&dp)) {
        eprintln!("dp-service: {e}");
        return ExitCode::from(1);
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match serve_decision_point(&mut dp, &mut stdin.lock(), &mut stdout.lock()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dp-service: {e}");
            ExitCode::from(1)
        }
    }
}

fn cmd_collector_service(watch_dir: &std::path::Path, pub_out: &std::path::Path) -> ExitCode {
    let mut c = match InProcessCollector::open(watch_dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("collector-service: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = publish(pub_out, aip_moat::ports::CollectorPort::public(&c)) {
        eprintln!("collector-service: {e}");
        return ExitCode::from(1);
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match serve_collector(&mut c, &mut stdin.lock(), &mut stdout.lock()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("collector-service: {e}");
            ExitCode::from(1)
        }
    }
}

/// Read the public files the services wrote into `dir` and assemble the
/// anchors a verifier trusts.
fn anchors_from_dir(dir: &std::path::Path) -> Result<PublicAnchors, String> {
    let read = |name: &str| -> Result<Vec<u8>, String> {
        let p = dir.join(name);
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() && m.len() <= MAX_PUBLIC_FILE_BYTES => {}
            _ => return Err(format!("{}: missing or too large", p.display())),
        }
        std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
    };
    let dp: DecisionPointPublic =
        serde_json::from_slice(&read(DP_PUBLIC_FILE)?).map_err(|e| e.to_string())?;
    let c: CollectorPublic =
        serde_json::from_slice(&read(COLLECTOR_PUBLIC_FILE)?).map_err(|e| e.to_string())?;
    Ok(PublicAnchors {
        decision_points: dp.decision_points,
        observers: c.observers,
        agent_public_key: dp.agent_public_key,
    })
}

fn cmd_verify(path: &str, anchors_dir: Option<PathBuf>) -> ExitCode {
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
    let (mismatches, source) = match &anchors_dir {
        None => (
            verify_record(&record),
            "the record's embedded public keys".to_string(),
        ),
        Some(dir) => match anchors_from_dir(dir) {
            Ok(a) => (
                verify_record_under(&record, &a),
                format!("the services' public files in {}", dir.display()),
            ),
            Err(e) => {
                eprintln!("cannot read anchors: {e}");
                return ExitCode::from(2);
            }
        },
    };
    if mismatches.is_empty() {
        println!(
            "VERIFIED: {} expectation verdict(s) and {} observation verdict(s) reproduce from {source}",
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

/// Read a regular file of at most `max` bytes.
fn read_bounded(p: &std::path::Path, max: u64) -> Result<Vec<u8>, String> {
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() && m.len() <= max => {}
        _ => {
            return Err(format!(
                "{}: missing, not a file, or over {max} bytes",
                p.display()
            ))
        }
    }
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

fn read_json<T: serde::de::DeserializeOwned>(p: &std::path::Path, max: u64) -> Result<T, String> {
    serde_json::from_slice(&read_bounded(p, max)?).map_err(|e| format!("{}: {e}", p.display()))
}

/// The reconciler as its own process. Generates its key in memory; the key
/// is dropped when the process exits and is never written anywhere.
fn cmd_reconcile_service(
    record_path: &std::path::Path,
    anchors_dir: &std::path::Path,
    out: &std::path::Path,
) -> ExitCode {
    let result = (|| -> Result<usize, String> {
        let bytes = read_bounded(record_path, MAX_RECORD_BYTES)?;
        let record: RunRecord = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let anchors = anchors_from_dir(anchors_dir)?;
        let kp = aip_crypto::generate_ed25519_keypair();
        let signer = ReconcilerSigner::new(
            RECONCILER_ID,
            RECONCILER_KEY_VERSION,
            &kp.private_key,
            &kp.public_key,
        )
        .map_err(|e| e.to_string())?;
        drop(kp);
        let signed = sign_record(&record, &record_digest(&bytes), &anchors, &signer)?;
        let bundles = build_bundles(&record, &signed)?;
        let actions = out.join(ACTIONS_DIR);
        if actions.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                actions.display()
            ));
        }
        std::fs::create_dir_all(&actions).map_err(|e| e.to_string())?;
        publish(
            &out.join(RECONCILER_PUBLIC_FILE),
            &ReconcilerPublic::of(&signer),
        )?;
        publish(&out.join(SIGNED_VERDICTS_FILE), &signed)?;
        for b in &bundles {
            publish(&actions.join(b.file_name()), b)?;
        }
        Ok(bundles.len())
    })();
    match result {
        Ok(n) => {
            println!("SIGNED: {n} action bundle(s) written by reconciler {RECONCILER_ID}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("reconcile-service: {e}");
            ExitCode::from(1)
        }
    }
}

/// Check the reconciler's files in `dir` against the record at `path`.
fn cmd_verify_signed(path: &str, dir: &std::path::Path) -> ExitCode {
    let loaded = (|| -> Result<_, String> {
        let bytes = read_bounded(std::path::Path::new(path), MAX_RECORD_BYTES)?;
        let record: RunRecord = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let anchors = anchors_from_dir(dir)?;
        let reconciler: ReconcilerPublic =
            read_json(&dir.join(RECONCILER_PUBLIC_FILE), MAX_PUBLIC_FILE_BYTES)?;
        let signed: SignedVerdictSet =
            read_json(&dir.join(SIGNED_VERDICTS_FILE), MAX_SIGNED_FILE_BYTES)?;
        let mut paths: Vec<_> = std::fs::read_dir(dir.join(ACTIONS_DIR))
            .map_err(|e| format!("{}: {e}", dir.join(ACTIONS_DIR).display()))?
            .map(|e| e.map(|e| e.path()).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        if paths.len() > MAX_BUNDLES {
            return Err(format!("more than {MAX_BUNDLES} action bundles"));
        }
        paths.sort();
        let bundles: Vec<ActionBundle> = paths
            .iter()
            .map(|p| read_json(p, MAX_SIGNED_FILE_BYTES))
            .collect::<Result<_, _>>()?;
        Ok((
            record_digest(&bytes),
            record,
            anchors,
            reconciler,
            signed,
            bundles,
        ))
    })();
    let (digest, record, anchors, reconciler, signed, bundles) = match loaded {
        Ok(v) => v,
        Err(e) => {
            eprintln!("cannot read signed verdicts: {e}");
            return ExitCode::from(2);
        }
    };
    let mismatches = verify_signed(&record, &digest, &anchors, &reconciler, &signed, &bundles);
    if mismatches.is_empty() {
        println!(
            "VERIFIED: {} expectation verdict(s) and {} observation verdict(s) reproduce from \
the services' public files in {}",
            record.expectation_verdicts.len(),
            record.observation_verdicts.len(),
            dir.display()
        );
        println!(
            "VERIFIED-SIGNED: {} signed verdict(s) and {} action bundle(s) check out under {} \
(reconciler {}), every signed verdict equal to its recomputation",
            signed.expectation.len() + signed.observation.len(),
            bundles.len(),
            dir.join(RECONCILER_PUBLIC_FILE).display(),
            reconciler.reconciler_id
        );
        ExitCode::SUCCESS
    } else {
        for m in &mismatches {
            println!("MISMATCH {m:?}");
        }
        ExitCode::from(1)
    }
}

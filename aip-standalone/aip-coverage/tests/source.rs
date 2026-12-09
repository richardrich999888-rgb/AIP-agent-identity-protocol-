//! The archive tail: newest complete record only, bounded read, partial
//! final line ignored, malformed and missing input reported, never guessed.

mod common;

use aip_coverage::{newest_complete_record, HealthArchiveTail, HealthSource, SourceError};
use common::*;
use std::io::Write;

fn line(at: u64) -> String {
    serde_json::to_string(&sign(healthy(at))).unwrap() + "\n"
}

fn temp_file(name: &str) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("aip-coverage-source-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn empty_input_holds_no_record() {
    assert_eq!(newest_complete_record(b""), Ok(None));
    assert_eq!(newest_complete_record(b"\n\n  \n"), Ok(None));
}

#[test]
fn a_line_still_being_written_is_ignored() {
    assert_eq!(
        newest_complete_record(b"{\"health\":"),
        Err(SourceError::NoCompleteRecord)
    );
    let text = format!("{}{}{{\"health\":", line(T0), line(T0 + 30_000));
    let rec = newest_complete_record(text.as_bytes()).unwrap().unwrap();
    assert_eq!(rec.health.emitted_at_ms, T0 + 30_000);
}

#[test]
fn a_malformed_newest_line_is_an_error_not_a_fallback() {
    let text = format!("{}not json\n", line(T0));
    assert!(matches!(
        newest_complete_record(text.as_bytes()),
        Err(SourceError::Malformed(_))
    ));
}

#[test]
fn the_tail_returns_the_newest_record_of_an_archive_larger_than_its_window() {
    let path = temp_file("large.jsonl");
    let mut f = std::fs::File::create(&path).unwrap();
    let mut written = 0usize;
    let mut i = 0u64;
    while written < 3 * aip_coverage::source::MAX_TAIL_BYTES as usize {
        let l = line(T0 + i * 30_000);
        written += l.len();
        f.write_all(l.as_bytes()).unwrap();
        i += 1;
    }
    drop(f);
    let rec = HealthArchiveTail::new(&path).latest().unwrap().unwrap();
    assert_eq!(rec.health.emitted_at_ms, T0 + (i - 1) * 30_000);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn an_empty_file_holds_no_record_and_a_missing_one_is_an_io_error() {
    let path = temp_file("empty.jsonl");
    std::fs::File::create(&path).unwrap();
    assert_eq!(HealthArchiveTail::new(&path).latest(), Ok(None));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    assert!(matches!(
        HealthArchiveTail::new(&path).latest(),
        Err(SourceError::Io(_))
    ));
}

#[test]
fn a_single_line_longer_than_the_window_is_not_a_record() {
    let path = temp_file("huge.jsonl");
    let big = "x".repeat(aip_coverage::source::MAX_TAIL_BYTES as usize + 10);
    std::fs::write(&path, format!("{}{big}\n", line(T0))).unwrap();
    // The tail ends in a complete line, but it is not a health record.
    assert!(matches!(
        HealthArchiveTail::new(&path).latest(),
        Err(SourceError::Malformed(_))
    ));
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

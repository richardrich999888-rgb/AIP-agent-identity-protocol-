//! Where live health comes from. The port is [`HealthSource`]; the one
//! adapter reads the newest complete record of the collector's
//! `health.archive.jsonl`, which the collector appends to on its health timer.
//!
//! The adapter reads a bounded tail, never the whole archive, and ignores a
//! final line without its newline (a record the collector is still writing).
//! It makes no freshness judgement: that is the monitor's, on every
//! evaluation, against the monitor's clock.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use aip_observe::SignedSensorHealth;

/// Largest tail read. A signed health record is well under 2 KiB; 64 KiB
/// holds dozens, so a complete newest record is always inside it, while a
/// corrupted archive with no newline cannot make the monitor read gigabytes.
pub const MAX_TAIL_BYTES: u64 = 64 * 1024;

/// Why the source offered nothing usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    Io(String),
    /// The tail holds bytes but no complete line.
    NoCompleteRecord,
    /// The newest complete line is not a signed health record.
    Malformed(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceError::Io(e) => write!(f, "io: {e}"),
            SourceError::NoCompleteRecord => {
                write!(f, "no complete record in the last {MAX_TAIL_BYTES} bytes")
            }
            SourceError::Malformed(e) => write!(f, "newest record malformed: {e}"),
        }
    }
}

impl std::error::Error for SourceError {}

/// A source of the observer's newest signed health record.
pub trait HealthSource: Send + Sync {
    /// The newest complete record, or `None` when the source holds none yet.
    fn latest(&self) -> Result<Option<SignedSensorHealth>, SourceError>;
}

/// Tail of the collector's health archive on a local path.
#[derive(Debug, Clone)]
pub struct HealthArchiveTail {
    path: PathBuf,
}

impl HealthArchiveTail {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl HealthSource for HealthArchiveTail {
    fn latest(&self) -> Result<Option<SignedSensorHealth>, SourceError> {
        let mut f = File::open(&self.path).map_err(|e| SourceError::Io(e.to_string()))?;
        let len = f
            .metadata()
            .map_err(|e| SourceError::Io(e.to_string()))?
            .len();
        if len == 0 {
            return Ok(None);
        }
        let start = len.saturating_sub(MAX_TAIL_BYTES);
        f.seek(SeekFrom::Start(start))
            .map_err(|e| SourceError::Io(e.to_string()))?;
        let mut tail = Vec::with_capacity((len - start) as usize);
        f.take(MAX_TAIL_BYTES)
            .read_to_end(&mut tail)
            .map_err(|e| SourceError::Io(e.to_string()))?;
        newest_complete_record(&tail)
    }
}

/// The newest complete record in `tail`. Pure, so the line logic is tested
/// without a file. `Ok(None)` only when `tail` holds nothing but newlines.
pub fn newest_complete_record(tail: &[u8]) -> Result<Option<SignedSensorHealth>, SourceError> {
    // Everything after the last newline is a record still being written.
    let Some(end) = tail.iter().rposition(|&b| b == b'\n') else {
        return if tail.is_empty() {
            Ok(None)
        } else {
            Err(SourceError::NoCompleteRecord)
        };
    };
    let complete = &tail[..end];
    let line = complete
        .rsplit(|&b| b == b'\n')
        .find(|l| !l.iter().all(u8::is_ascii_whitespace));
    match line {
        None => Ok(None),
        Some(l) => serde_json::from_slice(l)
            .map(Some)
            .map_err(|e| SourceError::Malformed(e.to_string())),
    }
}

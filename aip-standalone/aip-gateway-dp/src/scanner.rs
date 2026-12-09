use crate::store::{Fallible, SignedRecord, Store};
use aip_crypto::{custody::Custodian, sha256};
use aip_gateway::{Record, ScanVerdict, ToolApproval, ToolFingerprint};
use rand::RngCore;
use rusqlite::params;
use serde::Deserialize;
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

pub const SCANNER_REVISION: &str = "d755830b5c1d707ab8cec01322f0f42819278a34";
pub struct Scanner {
    pub spool: PathBuf,
    pub signer: Box<dyn Custodian>,
    pub approver: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scan {
    revision: String,
    digest: String,
    verdict: ScanVerdict,
    hits: Vec<String>,
}
impl Scanner {
    fn scan(&self, raw: &[u8]) -> Fallible<Scan> {
        let mut id = [0; 16];
        rand::rngs::OsRng.try_fill_bytes(&mut id)?;
        let base = self.spool.join(hex::encode(id));
        let draft = base.with_extension("creating");
        let req = base.with_extension("request");
        let reply = base.with_extension("response");
        let result = (|| -> Fallible<Vec<u8>> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&draft)?;
            f.write_all(raw)?;
            drop(f);
            fs::rename(&draft, &req)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                match fs::File::open(&reply) {
                    Ok(file) => {
                        let mut bytes = Vec::new();
                        file.take(65537).read_to_end(&mut bytes)?;
                        if bytes.len() > 65536 {
                            return Err("oversized scan reply".into());
                        }
                        return Ok(bytes);
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        })();
        for p in [draft, req, reply] {
            let _ = fs::remove_file(p);
        }
        let line = result?;
        let scan: Scan = serde_json::from_slice(&line)?;
        if scan.revision != SCANNER_REVISION || scan.digest != hex::encode(sha256(raw)) {
            return Err("scanner provenance mismatch".into());
        }
        Ok(scan)
    }

    pub fn scan_new(&self, store: &Store, server: &str, now: u64) -> Fallible<()> {
        let definitions = {
            let db = store.0.lock().map_err(|_| "store unavailable")?;
            let mut stmt=db.prepare("SELECT tool,digest,definition FROM tools WHERE server=? AND present=1 AND (scan IS NULL OR scan_verdict='error') ORDER BY tool")?;
            let rows = stmt.query_map([server], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, [u8; 32]>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (tool, digest, raw) in definitions {
            let (verdict, rule_hits) = match self.scan(&raw) {
                Ok(s) => (s.verdict, s.hits),
                Err(_) => (ScanVerdict::Error, Vec::new()),
            };
            let verdict_text = match verdict {
                ScanVerdict::Clean => "clean",
                ScanVerdict::Findings => "findings",
                ScanVerdict::Error => "error",
            };
            let approval = ToolApproval {
                fingerprint: ToolFingerprint {
                    server: server.into(),
                    tool: tool.clone(),
                    sha256: digest,
                },
                scanner_revision: SCANNER_REVISION.into(),
                approver: self.approver.clone(),
                time_ms: now,
                verdict,
                rule_hits,
            };
            let signed = SignedRecord::issue(
                Record::Approval(approval),
                &self.approver,
                self.signer.as_ref(),
            )?;
            let mut db = store.0.lock().map_err(|_| "store unavailable")?;
            let tx = db.transaction()?;
            let bytes = serde_json::to_vec(&signed)?;
            let n=tx.execute("UPDATE tools SET scan=?,scan_verdict=? WHERE server=? AND tool=? AND digest=? AND definition=? AND present=1",
                params![bytes,verdict_text,server,tool,digest,raw])?;
            if n == 1 {
                tx.execute(
                    "INSERT INTO scan_history(server,tool,approval) VALUES(?,?,?)",
                    params![server, tool, bytes],
                )?;
            }
            tx.commit()?;
        }
        Ok(())
    }
}

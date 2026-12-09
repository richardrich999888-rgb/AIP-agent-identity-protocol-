use aip_crypto::{custody::Custodian, sha256, verify_ed25519};
use aip_gateway::{DecisionId, Record, Verdict};
use aip_types::Signature;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{error::Error, path::Path, sync::Mutex};

pub type Fallible<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRecord {
    pub record: Record,
    pub signature: Signature,
}

impl SignedRecord {
    pub fn issue(record: Record, id: &str, key: &dyn Custodian) -> Fallible<Self> {
        let signature = key.sign(id, &record.canonical_bytes()?)?;
        Ok(Self { record, signature })
    }

    pub fn verify(&self, id: &str, public: &[u8]) -> Fallible<()> {
        if self.signature.signer_id != id
            || self.signature.payload_hash != sha256(&self.record.canonical_bytes()?)
            || !verify_ed25519(public, &self.signature)?
        {
            return Err("invalid record signature".into());
        }
        Ok(())
    }
}

pub struct Store(pub Mutex<Connection>);

impl Store {
    pub fn open(path: &Path) -> Fallible<Self> {
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS calls (
            id BLOB PRIMARY KEY NOT NULL, agent TEXT, server TEXT, allowed INTEGER NOT NULL,
            request BLOB NOT NULL, response BLOB, result_hash BLOB
          ) STRICT;",
        )?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn request(&self, signed: &SignedRecord) -> Fallible<()> {
        let Record::Request(r) = &signed.record else {
            return Err("expected request".into());
        };
        let db = self.0.lock().map_err(|_| "evidence store unavailable")?;
        db.execute(
            "INSERT INTO calls (id,agent,server,allowed,request) VALUES (?1,?2,?3,?4,?5)",
            params![
                r.decision_id,
                r.agent_id,
                r.server,
                r.verdict == Verdict::Allow,
                serde_json::to_vec(signed)?
            ],
        )?;
        Ok(())
    }

    pub fn response(
        &self,
        id: DecisionId,
        agent: &str,
        server: &str,
        signed: &SignedRecord,
    ) -> Fallible<()> {
        let Record::Response(r) = &signed.record else {
            return Err("expected response".into());
        };
        let mut db = self.0.lock().map_err(|_| "evidence store unavailable")?;
        let tx = db.transaction()?;
        let affected=tx.execute("UPDATE calls SET response=?1,result_hash=?2 WHERE id=?3 AND agent=?4 AND server=?5 AND allowed=1 AND response IS NULL",
          params![serde_json::to_vec(signed)?,r.result_sha256,id,agent,server])?;
        if affected != 1 {
            let previous: Option<Vec<u8>>=tx.query_row("SELECT result_hash FROM calls WHERE id=?1 AND agent=?2 AND server=?3 AND allowed=1 AND response IS NOT NULL",
              params![id,agent,server],|row|row.get(0)).optional()?;
            if previous.as_deref() != Some(r.result_sha256.as_slice()) {
                return Err("unmatched or conflicting response".into());
            }
        }
        tx.commit()?;
        Ok(())
    }
}

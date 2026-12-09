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
          CREATE TABLE IF NOT EXISTS tools(server TEXT NOT NULL,tool TEXT NOT NULL,digest BLOB NOT NULL,definition BLOB NOT NULL,present INTEGER NOT NULL,approved BLOB,changed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(server,tool)) STRICT;
          CREATE TABLE IF NOT EXISTS crl (issuer TEXT,version INTEGER,seq INTEGER NOT NULL,digest BLOB NOT NULL,PRIMARY KEY(issuer,version)) STRICT;
          CREATE TABLE IF NOT EXISTS revoked (jti BLOB PRIMARY KEY NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS calls (
            id BLOB PRIMARY KEY NOT NULL, agent TEXT, server TEXT, allowed INTEGER NOT NULL,
            request BLOB NOT NULL, response BLOB, result_hash BLOB
          ) STRICT;",
        )?;
        // Existing G4 databases already contain inventory and pins.
        let has_scan: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('tools') WHERE name='scan')",
            [],
            |r| r.get(0),
        )?;
        if !has_scan {
            db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE tools ADD COLUMN scan BLOB; ALTER TABLE tools ADD COLUMN scan_verdict TEXT; COMMIT;")?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS scan_history(id INTEGER PRIMARY KEY,server TEXT NOT NULL,tool TEXT NOT NULL,approval BLOB NOT NULL) STRICT;")?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn request(
        &self,
        mut request: aip_gateway::ToolCallRequestReceipt,
        clean_only: bool,
        id: &str,
        key: &dyn Custodian,
    ) -> Fallible<aip_gateway::Reason> {
        use aip_gateway::Reason;
        let mut db = self.0.lock().map_err(|_| "evidence store unavailable")?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if request.verdict == Verdict::Allow {
            let state: Option<(bool,Option<String>)> = tx
                .query_row(
                    "SELECT changed,scan_verdict FROM tools WHERE server=? AND tool=? AND present=1",
                    params![request.server, request.tool],
                    |row| Ok((row.get(0)?,row.get(1)?)),
                )
                .optional()?;
            let decision = match state {
                None => Some(Reason::UnknownTool),
                Some((true, _)) => Some(Reason::FingerprintChanged),
                Some((_, v)) if clean_only && v.as_deref() != Some("clean") => {
                    Some(Reason::ScanRequired)
                }
                _ => None,
            };
            if let Some(reason) = decision {
                request.verdict = Verdict::Block;
                request.reason = reason;
            }
        }
        let reason = request.reason;
        let signed = SignedRecord::issue(Record::Request(request), id, key)?;
        let Record::Request(r) = &signed.record else {
            return Err("invalid request record".into());
        };
        tx.execute(
            "INSERT INTO calls (id,agent,server,allowed,request) VALUES (?1,?2,?3,?4,?5)",
            params![
                r.decision_id,
                r.agent_id,
                r.server,
                r.verdict == Verdict::Allow,
                serde_json::to_vec(&signed)?
            ],
        )?;
        tx.commit()?;
        Ok(reason)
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

impl Store {
    /// Persist the highest accepted snapshot and every previously observed
    /// revocation across restarts. An older list cannot reinstate a token.
    pub fn revoked(
        &self,
        list: &aip_protocol::revocation_list::VerifiedRevocationList,
        authority: &aip_authorize::AuthorityRef,
    ) -> Fallible<bool> {
        let list = list.list();
        let sequence = i64::try_from(list.sequence)?;
        let mut conn = self.0.lock().map_err(|_| "store unavailable")?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prior: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT seq,digest FROM crl WHERE issuer=? AND version=?",
                params![list.issuer_id, list.key_version],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let digest = list.digest();
        if prior
            .as_ref()
            .is_some_and(|(s, d)| *s > sequence || (*s == sequence && d.as_slice() != digest))
        {
            return Err("revocation snapshot rollback or conflict".into());
        }
        if prior.as_ref().is_none_or(|(s, _)| *s < sequence) {
            tx.execute(
                "INSERT OR REPLACE INTO crl VALUES(?,?,?,?)",
                params![list.issuer_id, list.key_version, sequence, digest],
            )?;
            for e in &list.entries {
                tx.execute("INSERT OR IGNORE INTO revoked VALUES(?)", [e.jti])?;
            }
        }
        let mut denied = false;
        for id in std::iter::once(&authority.root_jti).chain(&authority.chain_jtis) {
            denied |= tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM revoked WHERE jti=?)",
                [id],
                |r| r.get::<_, bool>(0),
            )?;
        }
        tx.commit()?;
        Ok(denied)
    }
}

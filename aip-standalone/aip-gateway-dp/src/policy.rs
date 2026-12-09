use crate::store::{Fallible, SignedRecord, Store};
use aip_crypto::sha256;
use aip_gateway::{Digest, Record, ToolCallRequestReceipt, ToolPolicy, Verdict};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
pub fn verified<'a>(
    signed: &'a SignedRecord,
    public: &[u8; 32],
) -> Fallible<(&'a ToolPolicy, Digest)> {
    signed.verify(&hex::encode(public), public)?;
    let Record::Policy(policy) = &signed.record else {
        return Err("expected signed tool policy".into());
    };
    Ok((policy, sha256(&signed.record.canonical_bytes()?)))
}
pub fn evaluate(policy: &ToolPolicy, r: &ToolCallRequestReceipt, clean: bool) -> Verdict {
    if policy.approved_clean_only && !clean {
        return Verdict::Block;
    }
    policy
        .rules
        .iter()
        .find(|rule| {
            r.agent_id.as_ref() == Some(&rule.agent_id)
                && r.server.as_ref() == Some(&rule.server)
                && r.tool.as_ref() == Some(&rule.tool)
        })
        .map(|rule| rule.verdict.clone())
        .unwrap_or(Verdict::Block)
}
pub fn active(db: &Connection) -> Fallible<SignedRecord> {
    let bytes:Vec<u8>=db.query_row("SELECT signed FROM policies WHERE version=(SELECT version FROM policy_history ORDER BY id DESC LIMIT 1)",[],|r|r.get(0))?;
    Ok(serde_json::from_slice(&bytes)?)
}
#[derive(Serialize)]
pub struct Simulation {
    pub considered: u64,
    pub would_allow: u64,
    pub would_block: u64,
    pub policy_verdict_changes: u64,
    pub historical_unassessed: u64,
}
impl Store {
    pub fn simulate(&self, signed: &SignedRecord, key: &[u8; 32]) -> Fallible<Simulation> {
        let (policy, _) = verified(signed, key)?;
        let db = self.0.lock().map_err(|_| "store unavailable")?;
        let mut stmt = db.prepare("SELECT request,scan_clean FROM calls ORDER BY rowid")?;
        let mut rows = stmt.query([])?;
        let mut s = Simulation {
            considered: 0,
            would_allow: 0,
            would_block: 0,
            policy_verdict_changes: 0,
            historical_unassessed: 0,
        };
        while let Some(row) = rows.next()? {
            let bytes: Vec<u8> = row.get(0)?;
            let clean: Option<bool> = row.get(1)?;
            let record: SignedRecord = serde_json::from_slice(&bytes)?;
            let Record::PolicyRequest {
                request,
                policy_verdict,
            } = record.record
            else {
                s.historical_unassessed += 1;
                continue;
            };
            let verdict = evaluate(policy, &request, clean.unwrap_or(false));
            s.considered += 1;
            if verdict == Verdict::Allow {
                s.would_allow += 1
            } else {
                s.would_block += 1
            }
            if verdict != policy_verdict {
                s.policy_verdict_changes += 1
            }
        }
        Ok(s)
    }

    pub fn activate(&self, signed: &SignedRecord, key: &[u8; 32]) -> Fallible<()> {
        let (policy, digest) = verified(signed, key)?;
        let version = i64::try_from(policy.version)?;
        let mut db = self.0.lock().map_err(|_| "store unavailable")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let latest: Option<i64> =
            tx.query_row("SELECT MAX(version) FROM policies", [], |r| r.get(0))?;
        if latest.is_some_and(|v| version <= v) {
            return Err("policy version must increase".into());
        }
        tx.execute(
            "INSERT INTO policies VALUES(?,?,?)",
            params![version, digest, serde_json::to_vec(signed)?],
        )?;
        tx.execute("INSERT INTO policy_history(version) VALUES(?)", [version])?;
        tx.commit()?;
        Ok(())
    }

    pub fn rollback(&self, version: i64, key: &[u8; 32]) -> Fallible<()> {
        let mut db = self.0.lock().map_err(|_| "store unavailable")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: i64 = tx.query_row(
            "SELECT version FROM policy_history ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        if version >= current {
            return Err("rollback requires an earlier version".into());
        }
        let bytes: Vec<u8> = tx
            .query_row(
                "SELECT signed FROM policies WHERE version=?",
                [version],
                |r| r.get(0),
            )
            .optional()?
            .ok_or("unknown policy version")?;
        let prev: SignedRecord = serde_json::from_slice(&bytes)?;
        let (policy, _) = verified(&prev, key)?;
        if i64::try_from(policy.version)? != version {
            return Err("policy version mismatch".into());
        }
        tx.execute("INSERT INTO policy_history(version) VALUES(?)", [version])?;
        tx.commit()?;
        Ok(())
    }
}

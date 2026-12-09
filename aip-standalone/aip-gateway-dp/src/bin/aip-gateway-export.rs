//! Seal the full isolated run database in one read transaction.
use aip_crypto::sign_ed25519;
use aip_gateway_dp::store::Fallible;
use aip_mcp_gateway::{assurance::public_key, canonical_json_bytes};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::env;
fn main() -> Fallible<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [db, run_id, signer] = args.as_slice() else {
        return Err("usage: aip-gateway-export DB RUN_ID SIGNER".into());
    };
    let mut db = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let mut receipts = Vec::new();
    let mut stmt = tx.prepare("SELECT request,response FROM calls ORDER BY rowid")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        for n in 0..2 {
            if let Some(b) = row.get::<_, Option<Vec<u8>>>(n)? {
                receipts.push(serde_json::from_slice::<Value>(&b)?);
            }
        }
    }
    let mut approvals = std::collections::BTreeMap::new();
    let mut attested =
        tx.prepare("SELECT hex(decision),signed FROM call_approvals ORDER BY decision")?;
    let mut rows = attested.query([])?;
    while let Some(row) = rows.next()? {
        approvals.insert(
            row.get::<_, String>(0)?.to_lowercase(),
            serde_json::from_slice::<Value>(&row.get::<_, Vec<u8>>(1)?)?,
        );
    }
    let snapshot = json!({"type":"vanian.gateway.checkpoint.v1","run_id":run_id,"receipts":receipts,"approvals":approvals});
    let sig = sign_ed25519(
        &public_key(&env::var("VANIAN_GATEWAY_KEY")?)?,
        signer,
        &canonical_json_bytes(&snapshot),
    )?;
    println!("{}", json!({"snapshot":snapshot,"signature":sig}));
    Ok(())
}

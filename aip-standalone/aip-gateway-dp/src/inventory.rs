//! The gateway knows a definition only after its single-target list response.
use crate::{
    store::{Fallible, Store},
    strict_json,
};
use aip_gateway::{Digest, ToolFingerprint, MAX_RESULT};
use aip_mcp_gateway::canonical_json_bytes;
use rusqlite::{params, TransactionBehavior};
use serde_json::Value;
use std::collections::BTreeMap;

fn definitions(server: &str, result: &[u8]) -> Fallible<BTreeMap<String, (Digest, Vec<u8>)>> {
    if result.len() > MAX_RESULT {
        return Err("oversized tool list".into());
    }
    let v = strict_json::parse(result)?;
    if v.get("nextCursor").is_some_and(|v| !v.is_null()) {
        return Err("incomplete tool inventory".into());
    }
    let tools = v
        .get("tools")
        .and_then(Value::as_array)
        .ok_or("invalid tools list")?;
    let mut items = BTreeMap::new();
    for item in tools {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or("invalid tool name")?;
        let description = item
            .get("description")
            .map(|v| v.as_str().ok_or("invalid tool description"))
            .transpose()?;
        let fp = ToolFingerprint::from_definition(
            server,
            name,
            description,
            item.get("inputSchema").ok_or("missing schema")?,
        )?;
        if items
            .insert(name.to_owned(), (fp.sha256, canonical_json_bytes(item)))
            .is_some()
        {
            return Err("duplicate tool in inventory".into());
        }
    }
    Ok(items)
}

impl Store {
    pub fn observe_list(&self, servers: &[String], result: &[u8]) -> Fallible<()> {
        let items = match servers {
            [s] if !s.is_empty() && s.len() <= 512 => definitions(s, result),
            _ => Err("ambiguous tool provenance".into()),
        };
        let mut db = self.0.lock().map_err(|_| "store unavailable")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (server, items) = match (servers, items) {
            ([server], Ok(items)) => (server, items),
            (_, err) => {
                for s in servers {
                    tx.execute("DELETE FROM server_lists WHERE server=?", [s])?;
                    tx.execute("UPDATE tools SET present=0 WHERE server=?", [s])?;
                }
                tx.commit()?;
                return Err(err.err().unwrap_or_else(|| "ambiguous tool list".into()));
            }
        };
        tx.execute(
            "INSERT OR REPLACE INTO server_lists(server,observed_ms) VALUES(?,?)",
            params![server, i64::try_from(crate::now()?)?],
        )?;
        // Mark the old snapshot first. Only missing entries at the end count as removed.
        tx.execute("UPDATE tools SET present=0 WHERE server=?", [server])?;
        for (tool, (digest, definition)) in items {
            tx.execute("INSERT INTO tools(server,tool,digest,definition,present) VALUES(?,?,?,?,1)
                ON CONFLICT(server,tool) DO UPDATE SET
                changed=(tools.changed OR (tools.approved IS NOT NULL AND tools.approved != excluded.digest)),
                scan=CASE WHEN tools.definition=excluded.definition THEN tools.scan END,
                scan_verdict=CASE WHEN tools.definition=excluded.definition THEN tools.scan_verdict END,
                digest=excluded.digest,definition=excluded.definition,present=1", params![server,tool,digest,definition])?;
        }
        tx.execute(
            "UPDATE tools SET changed=1 WHERE server=? AND present=0 AND approved IS NOT NULL",
            [server],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn pin_fingerprint(&self, server: &str, tool: &str, fingerprint: Digest) -> Fallible<()> {
        let db = self.0.lock().map_err(|_| "store unavailable")?;
        if db.execute("UPDATE tools SET approved=digest,changed=0 WHERE server=? AND tool=? AND present=1 AND digest=?",params![server,tool,fingerprint])?!=1{
            return Err("fingerprint changed or absent".into())
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn list(description: &str) -> Vec<u8> {
        serde_json::to_vec(
            &json!({"tools":[{"name":"echo","description":description,"inputSchema":{}}]}),
        )
        .unwrap()
    }
    #[test]
    fn returning_to_original_description_still_requires_review() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let servers = ["echo".to_string()];
        let a = list("a");
        store.observe_list(&servers, &a).unwrap();
        let hash = definitions("echo", &a).unwrap()["echo"].0;
        store.pin_fingerprint("echo", "echo", hash).unwrap();
        store.observe_list(&servers, &list("b")).unwrap();
        assert!(store.pin_fingerprint("echo", "echo", hash).is_err());
        store.observe_list(&servers, &a).unwrap();
        let db = store.0.lock().unwrap();
        assert!(db
            .query_row("SELECT changed FROM tools", [], |r| r.get::<_, bool>(0))
            .unwrap());
    }
    #[test]
    fn ambiguous_or_partial_refresh_invalidates_previous_inventory() {
        let store = Store::open(std::path::Path::new(":memory:")).unwrap();
        let servers = ["echo".to_string()];
        let a = list("a");
        for (targets, body) in [
            (vec!["echo".into(), "other".into()], a.as_slice()),
            (
                servers.to_vec(),
                br#"{"tools":[],"nextCursor":"more"}"#.as_slice(),
            ),
        ] {
            store.observe_list(&servers, &a).unwrap();
            assert!(store.observe_list(&targets, body).is_err());
            assert!(!store
                .0
                .lock()
                .unwrap()
                .query_row("SELECT present FROM tools", [], |r| r.get::<_, bool>(0))
                .unwrap());
        }
    }
}

//! Offline operator command. Reads the uncompromised authority key from the environment.
use aip_gateway_dp::store::Fallible;
use aip_mcp_gateway::assurance::public_key;
use aip_protocol::revocation_list::{RevocationReason, RevokedEntry, SignedRevocationList};
use std::{
    env,
    time::{SystemTime, UNIX_EPOCH},
};
fn main() -> Fallible<()> {
    let mut args = env::args().skip(1);
    let issuer = args
        .next()
        .ok_or("usage: aip-gateway-crl ISSUER SEQUENCE VALID_UNTIL_MS [JTI ...]")?;
    let seq = args.next().ok_or("missing sequence")?.parse()?;
    let end = args.next().ok_or("missing expiry")?.parse()?;
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?;
    let mut entries = Vec::new();
    for arg in args {
        entries.push(RevokedEntry {
            jti: hex::decode(arg)?.try_into().map_err(|_| "invalid JTI")?,
            revoked_at_ms: time,
            reason: RevocationReason::AuthorityEnded,
        });
    }
    let key = public_key(env::var("VANIAN_REVOCATION_KEY")?.trim())?;
    println!(
        "{}",
        SignedRevocationList::issue(&issuer, 1, &key, seq, time, end, entries)?.to_json()?
    );
    Ok(())
}

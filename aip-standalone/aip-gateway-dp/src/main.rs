use aip_crypto::{custody::InMemoryCustodian, public_key_from_private};
use aip_gateway_dp::{
    store::{Fallible, Store},
    wire::ext_mcp_server::ExtMcpServer,
    DecisionPoint, Grant,
};
use aip_mcp_gateway::assurance::{public_key, RunTrustConfig};
use serde::de::DeserializeOwned;
use std::{env, fs::File, io::Read, net::SocketAddr, path::Path, sync::Arc};

fn load<T: DeserializeOwned>(path: &str) -> Fallible<T> {
    let mut buf = Vec::new();
    File::open(path)?.take(4_194_305).read_to_end(&mut buf)?;
    if buf.len() > 4_194_304 {
        return Err("oversized operator configuration".into());
    }
    Ok(serde_json::from_slice(&buf)?)
}

#[tokio::main]
async fn main() -> Fallible<()> {
    let trust: RunTrustConfig = load(&env::var("VANIAN_TRUST")?)?;
    trust.validate()?;
    let key = public_key(env::var("VANIAN_GATEWAY_KEY")?.trim())?;
    let public = public_key_from_private(&key)?;
    if public != public_key(&trust.gateway_public_key_hex)? {
        return Err("gateway signing key mismatch".into());
    }
    let grants: Vec<Grant> = load(&env::var("VANIAN_GRANTS")?)?;
    let addr: SocketAddr = env::var("VANIAN_DP_ADDR")?.parse()?;
    if !addr.ip().is_loopback() {
        return Err("DP requires a private loopback listener".into());
    }
    let server = DecisionPoint {
        signer: Box::new(InMemoryCustodian::new(&key, &public)?),
        store: Arc::new(Store::open(Path::new(&env::var("VANIAN_DB")?))?),
        trust,
        grants,
    };
    tonic::transport::Server::builder()
        .add_service(
            ExtMcpServer::new(server).max_decoding_message_size(aip_gateway::MAX_RESULT + 65536),
        )
        .serve(addr)
        .await?;
    Ok(())
}

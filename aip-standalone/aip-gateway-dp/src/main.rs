use aip_crypto::{custody::InMemoryCustodian, public_key_from_private};
use aip_gateway_dp::authority::{read_json, Authority};
use aip_gateway_dp::{
    store::{Fallible, Store},
    wire::ext_mcp_server::ExtMcpServer,
    DecisionPoint, Grant,
};
use aip_mcp_gateway::assurance::{public_key, RunTrustConfig};
use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tonic::transport::{Certificate, Identity, ServerTlsConfig};

#[tokio::main]
async fn main() -> Fallible<()> {
    let trust: RunTrustConfig = read_json(Path::new(&env::var("VANIAN_TRUST")?))?;
    trust.validate()?;
    let key = public_key(env::var("VANIAN_GATEWAY_KEY")?.trim())?;
    let public = public_key_from_private(&key)?;
    if public != public_key(&trust.gateway_public_key_hex)? {
        return Err("gateway signing key mismatch".into());
    }
    let grants: Vec<Grant> = read_json(Path::new(&env::var("VANIAN_GRANTS")?))?;
    let addr: SocketAddr = env::var("VANIAN_DP_ADDR")?.parse()?;
    if !addr.ip().is_loopback() {
        return Err("DP requires a private loopback listener".into());
    }
    let authority = Authority::new(
        &trust,
        read_json(Path::new(&env::var("VANIAN_ISSUERS")?))?,
        PathBuf::from(env::var("VANIAN_CRL")?),
    )?;
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            fs::read(env::var("VANIAN_DP_CERT")?)?,
            fs::read(env::var("VANIAN_DP_TLS_KEY")?)?,
        ))
        .client_ca_root(Certificate::from_pem(fs::read(env::var(
            "VANIAN_CLIENT_CA",
        )?)?));
    let server = DecisionPoint {
        measure_requests: env::var("VANIAN_MEASURE_REQUESTS").as_deref() == Ok("1"),
        scanner: {
            let key = public_key(&env::var("VANIAN_APPROVER_KEY")?)?;
            let public = public_key_from_private(&key)?;
            aip_gateway_dp::scanner::Scanner {
                spool: env::var("VANIAN_SCANNER_SPOOL")?.into(),
                approver: hex::encode(public),
                signer: Box::new(InMemoryCustodian::new(&key, &public)?),
            }
        },
        policy_key: public_key(&env::var("VANIAN_POLICY_PUBLIC")?)?,
        authority,
        signer: Box::new(InMemoryCustodian::new(&key, &public)?),
        store: Arc::new(Store::open(Path::new(&env::var("VANIAN_DB")?))?),
        trust,
        grants,
    };
    tonic::transport::Server::builder()
        .tls_config(tls)?
        .add_service(
            ExtMcpServer::new(server).max_decoding_message_size(aip_gateway::MAX_RESULT + 65536),
        )
        .serve(addr)
        .await?;
    Ok(())
}

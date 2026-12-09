//! Demo integration driver. Uses the isolated demo CA to exercise the hook RPC itself.
use aip_gateway::MAX_PARAMS;
use aip_gateway_dp::{
    store::Fallible,
    wire::{ext_mcp_client::ExtMcpClient, mcp_request_result, McpHeader, McpRequest},
};
use prost_types::{value::Kind, Struct, Value};
use std::{env, fs, path::PathBuf};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
#[tokio::main]
async fn main() -> Fallible<()> {
    let mut args = env::args().skip(1);
    let work = PathBuf::from(args.next().ok_or("missing TLS directory")?);
    let port = args.next().ok_or("missing port")?;
    let agent = args.next().ok_or("missing agent")?;
    let tls = ClientTlsConfig::new()
        .domain_name("dp")
        .ca_certificate(Certificate::from_pem(fs::read(work.join("ca.pem"))?));
    let endpoint = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))?;
    if let Ok(channel) = endpoint.clone().tls_config(tls.clone())?.connect().await {
        if ExtMcpClient::new(channel)
            .check_request(McpRequest::default())
            .await
            .is_ok()
        {
            return Err("client certificate was not required".into());
        }
    }
    let identity = Identity::from_pem(
        fs::read(work.join("gateway.pem"))?,
        fs::read(work.join("gateway.key"))?,
    );
    let mut client = ExtMcpClient::new(
        endpoint
            .tls_config(tls.identity(identity))?
            .connect()
            .await?,
    );
    let good = br#"{"name":"echo","arguments":{"message":"authorized echo"}}"#.as_slice();
    let large = vec![b' '; MAX_PARAMS + 1];
    for (reason, sub, server, raw) in [
        ("MISSING_IDENTITY", None, "echo", good),
        ("UNKNOWN_IDENTITY", Some("unknown"), "echo", good),
        ("WRONG_SERVER", Some(agent.as_str()), "other", good),
        (
            "WRONG_TOOL",
            Some(agent.as_str()),
            "echo",
            br#"{"name":"other","arguments":{}}"#.as_slice(),
        ),
        (
            "EXPIRED_AUTHORITY",
            Some(agent.as_str()),
            "echo",
            br#"{"name":"expired","arguments":{"message":"authorized echo"}}"#.as_slice(),
        ),
        ("MALFORMED_PARAMS", Some(agent.as_str()), "echo", b"{"),
        (
            "MALFORMED_PARAMS",
            Some(agent.as_str()),
            "echo",
            br#"{"name":"echo","arguments":{"x":1,"x":2}}"#.as_slice(),
        ),
        (
            "OVERSIZED_PARAMS",
            Some(agent.as_str()),
            "echo",
            large.as_slice(),
        ),
    ] {
        let metadata_context = sub.map(|s| Struct {
            fields: [(
                "agent".into(),
                Value {
                    kind: Some(Kind::StringValue(s.into())),
                },
            )]
            .into(),
        });
        let msg = McpRequest {
            service_names: vec![server.into()],
            method: "tools/call".into(),
            mcp_request: Some(raw.into()),
            metadata_context,
            headers: vec![McpHeader {
                key: "x-agent-id".into(),
                value: agent.as_bytes().to_vec(),
            }],
        };
        let res = client.check_request(msg).await?.into_inner();
        match res.result {
            Some(mcp_request_result::Result::Error(e)) if e.reason == reason => {
                println!("{reason} BLOCK")
            }
            _ => return Err(format!("expected {reason}, got {res:?}").into()),
        }
    }
    Ok(())
}

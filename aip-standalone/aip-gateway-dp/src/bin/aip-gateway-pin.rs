//! Explicit local operator acknowledgement of one observed tool fingerprint.
use aip_gateway_dp::store::{Fallible, Store};
use std::{env, path::Path};
fn main() -> Fallible<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    let [path, server, tool, digest] = a.as_slice() else {
        return Err("usage: aip-gateway-pin DB SERVER TOOL SHA256".into());
    };
    let digest = hex::decode(digest)?
        .try_into()
        .map_err(|_| "invalid digest")?;
    Store::open(Path::new(path))?.pin_fingerprint(server, tool, digest)
}

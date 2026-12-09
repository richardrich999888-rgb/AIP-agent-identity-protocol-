use aip_crypto::{custody::InMemoryCustodian, public_key_from_private};
use aip_gateway::{Record, ToolPolicy};
use aip_gateway_dp::{
    authority::read_json,
    store::{Fallible, SignedRecord, Store},
};
use aip_mcp_gateway::assurance::public_key;
use std::{env, path::Path};
fn main() -> Fallible<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if let [cmd, path] = args.as_slice() {
        if cmd != "sign" {
            return Err("expected sign POLICY.json".into());
        }
        let policy: ToolPolicy = read_json(Path::new(path))?;
        let key = public_key(&env::var("VANIAN_POLICY_KEY")?)?;
        let public = public_key_from_private(&key)?;
        let signed = SignedRecord::issue(
            Record::Policy(policy),
            &hex::encode(public),
            &InMemoryCustodian::new(&key, &public)?,
        )?;
        println!("{}", serde_json::to_string(&signed)?);
        return Ok(());
    }
    let [cmd, db, arg] = args.as_slice() else {
        return Err("expected simulate|activate DB SIGNED.json or rollback DB VERSION".into());
    };
    let key = public_key(&env::var("VANIAN_POLICY_PUBLIC")?)?;
    let store = Store::open(Path::new(db))?;
    match cmd.as_str() {
        "rollback" => store.rollback(arg.parse()?, &key)?,
        "simulate" => println!(
            "{}",
            serde_json::to_string(&store.simulate(&read_json(Path::new(arg))?, &key)?)?
        ),
        "activate" => store.activate(&read_json(Path::new(arg))?, &key)?,
        _ => return Err("invalid policy command".into()),
    }
    Ok(())
}

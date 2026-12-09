use crate::Record;
use aip_crypto::{custody::Custodian, sha256, verify_ed25519};
use aip_types::Signature;
use serde::{Deserialize, Serialize};
pub type Fallible<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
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

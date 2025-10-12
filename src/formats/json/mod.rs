use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Deserialize, Serialize)]
pub struct Claim {
    pub key: String,
    pub value: serde_json::Value,
}

#[derive(Deserialize, Serialize)]
pub struct JsonBlob {
    claims: Vec<Claim>,
}

impl JsonBlob {
    pub fn new() -> JsonBlob {
        JsonBlob { claims: vec![] }
    }

    pub fn add_claim(&mut self, claim: Claim) {
        self.claims.push(claim);
    }

    pub fn add_key_value(&mut self, key: String, value: serde_json::Value) {
        self.claims.push(Claim { key, value });
    }

    pub fn encode(&self) -> Result<Vec<u8>, serde_json::error::Error> {
        match serde_json::to_string(&self) {
            Ok(result) => Ok(result.into_bytes()),
            Err(err) => Err(err),
        }
    }
}


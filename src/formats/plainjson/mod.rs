use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use chrono::naive::NaiveDateTime;
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::time::SystemTime;

use crate::formats;

#[derive(Deserialize, Serialize)]
pub struct PlainJsonBlob {
    // Using IndexMap rather than HashMap so that the insertion order is preserved.
    // Otherwise (using HashMap), the output order of the claims is totally random (based on the hash value of the entry).
    /// An array of json (key: String, value: serde_json::Value) pairs.
    pub claims: IndexMap<String, serde_json::Value>,
    // TODO: To support PkixAttest Entities, probably need to make an enum which contains serde_json and an IndexMap, or something.
    // TODO: serde_json::Value supports the Array type, which is probably the thing I want.
    /// A detatched base64-encoded signature over the raw JSON-encoded contents of the claims.
    pub signature: Option<String>,

    /// An array of base64-encoded certificates needed to verify the signature.
    /// By convention, the first certificate is the signer's certificate, followed by a chain up to a trusted root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certs: Option<Vec<String>>,
}

impl PlainJsonBlob {
    pub fn new() -> PlainJsonBlob {
        // PlainJsonBlob { claims: IndexMap::new(), signature: Some(String::new()), certs: Some(Vec::new()) }
        PlainJsonBlob {
            claims: IndexMap::new(),
            signature: None,
            certs: None,
        }
    }

    pub fn add_key_value(&mut self, key: String, value: serde_json::Value) {
        self.claims.insert(key, value);

        // TODO: once this supports .sign(), probably want to clear the signature any time you're making changes to the claims.
    }

    /// JSON does not natively handle binary values.
    /// This helper function will base64 encode the binary value and add it to the claims as a String.
    pub fn add_binary_value(&mut self, key: String, value: &[u8]) {
        // self.claims.insert(key, serde_json::Value::String(BASE64_STANDARD::encode(value)));
        self.claims
            .insert(key, serde_json::Value::String(BASE64_STANDARD.encode(value)));

        // TODO: once this supports .sign(), probably want to clear the signature any time you're making changes to the claims.
    }

    /// JSON does not natively handle binary values.
    /// This helper function will base64 encode the binary value and add it to the claims as a String.
    // pub fn decode_binary_value(value: serde_json::Value) -> Result<Vec<u8>, base64::DecodeError> {
    //     // TODO: finish this
    //      match value {
    //         serde_json::Value::String(s) => Ok(BASE64_STANDARD::decode(s)),
    //         _ => Err(base64::DecodeError::,
    //     }
    // }

    /// Private function that
    // fn sign(&mut self, privkey, certchain) {
    //     // TODO
    //     // TODO: do a serde_json encode of the claims, and sign that,
    //     // TODO: placing the signature and certchain into the structure
    // }

    /// Encodes the PlainJson object, including performing a cryptographic signature.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::error::Error> {
        // TODO:
        // TODO: this will require &mut self
        // self.sign(privkey, certchain);

        match serde_json::to_string(&self) {
            Ok(result) => Ok(result.into_bytes()),
            Err(err) => Err(err),
        }
    }
}

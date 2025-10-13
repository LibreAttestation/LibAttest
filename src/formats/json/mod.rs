use std::collections::HashMap;
use std::time::SystemTime;
use base64::Engine;
use chrono::{DateTime, Utc};
use chrono::naive::NaiveDateTime;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use base64::prelude::BASE64_STANDARD;

use crate::formats;

#[derive(Deserialize, Serialize)]
pub struct JsonBlob {
    // Using IndexMap rather than HashMap so that the insertion order is preserved.
    // Otherwise (using HashMap), the output order of the claims is totally random (based on the hash value of the entry).
    pub claims: IndexMap<String, serde_json::Value>,
    // TODO: To support PkixAttest Entities, probably need to make an enum which contains serde_json and an IndexMap, or something.
}

impl JsonBlob {
    pub fn new() -> JsonBlob {
        JsonBlob { claims: IndexMap::new() }
    }

    pub fn add_key_value(&mut self, key: String, value: serde_json::Value) {
        self.claims.insert(key, value);
    }

    /// JSON does not natively handle binary values.
    /// This helper function will base64 encode the binary value and add it to the claims as a String.
    pub fn add_binary_value(&mut self, key: String, value: &[u8]) {
        // self.claims.insert(key, serde_json::Value::String(BASE64_STANDARD::encode(value)));
        self.claims.insert(key, serde_json::Value::String(BASE64_STANDARD.encode(value)));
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

    pub fn encode(&self) -> Result<Vec<u8>, serde_json::error::Error> {
        match serde_json::to_string(&self) {
            Ok(result) => Ok(result.into_bytes()),
            Err(err) => Err(err),
        }
    }
}


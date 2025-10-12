use std::collections::HashMap;
use std::time::SystemTime;
use chrono::{DateTime, Utc};
use chrono::naive::NaiveDateTime;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;


use crate::formats;

#[derive(Deserialize, Serialize)]
pub struct JsonBlob {
    // Using IndexMap rather that HashMap so that insertion order is preserved.
    // Otherwise (using HashMap), the output order of the claims is totally random (based on the hash value of the entry).
    claims: IndexMap<String, serde_json::Value>,
}

impl JsonBlob {
    pub fn new() -> JsonBlob {
        JsonBlob { claims: IndexMap::new() }
    }

    pub fn add_key_value(&mut self, key: String, value: serde_json::Value) {
        if key == formats::eat::EAT_IAT_NAME {
            let dt: DateTime<Utc> = DateTime::from_timestamp(value.as_i64().unwrap(), 0)
                .expect("Invalid timestamp");
            self.claims.insert(key, serde_json::Value::String(dt.to_rfc2822()));
            return;
        }
        self.claims.insert(key, value);
    }

    pub fn encode(&self) -> Result<Vec<u8>, serde_json::error::Error> {
        match serde_json::to_string(&self) {
            Ok(result) => Ok(result.into_bytes()),
            Err(err) => Err(err),
        }
    }
}


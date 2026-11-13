//! Parser for the PkixAttest-specific structured JSON form, in which elements are explicit:
//!
//! ```json
//! {
//!   "platform":    { "hwmodel": "..." },
//!   "transaction": { "nonce": "<base64>" },
//!   "key": [ { "key_identifier": "17", "key_spki": "<base64>" }, { ... } ]
//! }
//! ```
//!
//! Every element is optional, and `key` may repeat. Unlike the flat generic form, this form is
//! strict: unknown fields, unknown claim names and unsupported value types are errors.

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

use super::{Element, PkixAttest};
use crate::formats::{ClaimValue, FormatError};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StructuredJson {
    platform: Option<IndexMap<String, Value>>,
    transaction: Option<IndexMap<String, Value>>,
    key: Option<Vec<IndexMap<String, Value>>>,
}

/// The elements parsed from structured JSON.
pub struct StructuredElements {
    pub elements: Vec<Element>,

    /// True if the JSON itself supplied an `iat` claim, so none should be added automatically.
    pub has_iat: bool,
}

fn to_claim_value(name: &str, value: &Value) -> Result<ClaimValue, FormatError> {
    match value {
        Value::String(s) => Ok(ClaimValue::String(s.clone())),
        Value::Bool(b) => Ok(ClaimValue::Bool(*b)),
        Value::Null => Ok(ClaimValue::Null),
        Value::Number(n) => n
            .as_i64()
            .map(ClaimValue::Int)
            .ok_or_else(|| FormatError::EncodingError(format!("claim \"{name}\": number is not an integer"))),
        _ => Err(FormatError::EncodingError(format!(
            "claim \"{name}\": arrays and objects are not supported as claim values"
        ))),
    }
}

fn to_claims(map: &IndexMap<String, Value>) -> Result<Vec<(String, ClaimValue)>, FormatError> {
    map.iter()
        .map(|(name, value)| Ok((name.clone(), to_claim_value(name, value)?)))
        .collect()
}

/// Parses structured PkixAttest JSON into elements, in the order platform, transaction, keys.
pub fn parse_structured(json: &str) -> Result<StructuredElements, FormatError> {
    let parsed: StructuredJson =
        serde_json::from_str(json).map_err(|error| FormatError::EncodingError(error.to_string()))?;
    let pkix = PkixAttest::new();
    let mut elements = Vec::new();
    let mut has_iat = false;

    let mut push = |name: &str, map: &IndexMap<String, Value>| -> Result<(), FormatError> {
        if map.contains_key(crate::formats::eat::EAT_IAT_NAME) {
            has_iat = true;
        }
        elements.push(pkix.new_element_with_claims(name, to_claims(map)?)?);
        Ok(())
    };
    if let Some(platform) = &parsed.platform {
        push("platform", platform)?;
    }
    if let Some(transaction) = &parsed.transaction {
        push("transaction", transaction)?;
    }
    for key in parsed.key.iter().flatten() {
        push("key", key)?;
    }
    Ok(StructuredElements { elements, has_iat })
}

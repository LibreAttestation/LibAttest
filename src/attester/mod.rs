use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::formats;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub t: ClaimType,
    pub v: ClaimValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimType {
    String(String),
    BinTag(Vec<u8>),
    PkixAttribute(rasn::types::ObjectIdentifier),
    // PkixEntity(pkixattest::Entity), // this is not right. Needs something that holds a list of attributes.
}

/// A measurement value of NULL means that this measurement carries no value;
/// IE it is a flag.
/// The exact semantic will vary depending on the format being encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValue {
    String(String),
    Bytes(Vec<u8>),
    Bool(bool),
    Int(i64),
    Time(u64), // unix time -- is there a more rust-native way to handle time?
    Null,
    // PkixAttestEntity(PkixAttestEntity),
}

pub struct Attester {
    claims: Vec<Claim>,
    add_timestamp: bool, // signing key
}

impl Attester {
    /// Creates a new empty instance.
    pub fn new() -> Self {
        Self {
            claims: Vec::new(),
            add_timestamp: true,
        }
    }

    // TODO: wrap this is a plainjson cargo feature so that the `use base64` can be compiled out when you don't need plainjson support.
    /// Instantiate a new Attester from a plainjson blob of measurements
    pub fn from_json(json: String) -> Attester {
        let mut attester: Attester = Attester::new();
        let serdejson: formats::plainjson::PlainJsonBlob = serde_json::from_str(&json).unwrap();
        for (key, value) in serdejson.claims.iter() {
            let claim_value: ClaimValue = match &value {
                serde_json::Value::String(value) => ClaimValue::String(value.to_string()),
                serde_json::Value::Number(value) => ClaimValue::Int(value.as_i64().unwrap()),
                serde_json::Value::Bool(value) => ClaimValue::Bool(*value),
                // serde_json::Value::Array()  // TODO -- I'll need this for PkixAttest Entities
                serde_json::Value::Null => ClaimValue::Null,
                _ => {
                    /* skip / ignore */
                    continue;
                }
            };

            // TODO: By default, JSON keys are always Strings.
            // TODO: When adding support for PkixAttestation, check if this is an OID literal, or one of the named OIDs.
            attester.add_claim(Claim {
                t: ClaimType::String(key.clone()),
                v: claim_value,
            });
        }

        attester
    }

    pub fn add_claim(&mut self, claim: Claim) {
        // If the user is explicitly adding a timestamp, then disable the auto timestamp.
        match &claim.t {
            ClaimType::String(s) => {
                if s == formats::eat::EAT_IAT_NAME {
                    self.add_timestamp = false;
                }
            }
            _ => { /* do nothing */ }
        }

        self.claims.push(claim);
    }

    /// Disables the automatic adding of a timestamp on .encode().
    pub fn no_auto_timestamp(&mut self) {
        self.add_timestamp = false;
    }

    pub fn set_signing_key(&mut self /*private key*/) {
        // TODO
    }

    /// Encodes to the requested format.
    /// If a signing key has been set, then the data will be signed.
    pub fn encode(&mut self, format: &formats::SupportedFormat) -> Result<Vec<u8>, formats::FormatError> {
        if self.add_timestamp {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
            let timestamp_claim = Claim {
                t: ClaimType::String(String::from(formats::eat::EAT_IAT_NAME)),
                v: ClaimValue::Time(now),
            };
            self.claims.push(timestamp_claim);
        }

        return match format {
            formats::SupportedFormat::PlainJSON => {
                let mut json = formats::plainjson::PlainJsonBlob::new();
                for claim in &self.claims {
                    match &claim.t {
                        ClaimType::String(t) => {
                            match &claim.v {
                                ClaimValue::String(v) => {
                                    json.add_key_value(t.clone(), serde_json::Value::String(v.clone()))
                                }
                                ClaimValue::Bytes(v) => json.add_binary_value(t.clone(), v),
                                ClaimValue::Bool(v) => json.add_key_value(t.clone(), serde_json::Value::Bool(*v)),
                                ClaimValue::Int(v) => json
                                    .add_key_value(t.clone(), serde_json::Value::Number(serde_json::Number::from(*v))),
                                ClaimValue::Time(v) => json
                                    .add_key_value(t.clone(), serde_json::Value::Number(serde_json::Number::from(*v))), // unix time -- is there a more rust-native way to handle time?
                                ClaimValue::Null => json.add_key_value(t.clone(), serde_json::Value::Null),
                            }
                        }
                        _ => {
                            return Err(formats::FormatError::EncodingError(
                                "Unsupported claim type for Json".to_string(),
                            ));
                        }
                    }
                }
                match json.encode() {
                    Ok(bytes) => Ok(bytes),
                    Err(e) => Err(formats::FormatError::EncodingError(e.to_string())),
                }
            }

            _ => Err(formats::FormatError::FormatNotSupportedError),
        };
    }
}

// pub struct PkixAttestEntity {
//     t: pkixattest::Entity,
//     v: Vec<ClaimValue>,
// }

// impl PkixAttestEntity {
//     pub fn add_attribute(&mut self, value: ClaimValue) {
//         // block recursive PkixAttestEntity
//     }
// }

// TODO: add tests; possibly hard-code the hsm_sim manual calls and JSON blob.

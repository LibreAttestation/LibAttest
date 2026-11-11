use std::time::{SystemTime, UNIX_EPOCH};

use crate::formats;
pub use crate::formats::{Claim, ClaimType, ClaimValue};

#[cfg(test)]
mod tests;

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
                // serde_json::Value::Array()  // TODO -- I'll need this for PkixAttest elements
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
        // Add a timestamp if there isn't already one.
        if self.add_timestamp && !self.claims.iter().any(|claim| {
            matches!(&claim.t, ClaimType::String(name) if name == formats::eat::EAT_IAT_NAME)
        })
        {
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
                                // TODO: support arrays
                                _ => return Err(formats::FormatError::EncodingError("Unsupported claim data type for Json".to_string())),
                            }
                        }
                        _ => {
                            return Err(formats::FormatError::EncodingError(
                                "Unsupported claim type for Json".to_string(),
                            ));
                        }

                        // plain json carries no signature
                    }
                }
                match json.encode() {
                    Ok(bytes) => Ok(bytes),
                    Err(e) => Err(formats::FormatError::EncodingError(e.to_string())),
                }
            }
            formats::SupportedFormat::PkixAttest => {
                // TODO: if there was a config file provided, then feed it in first.

                let mut pkixattest = formats::pkixattest::PkixAttest::new();
                for claim in &self.claims {
                    let result = match &claim.t {
                        ClaimType::String(t) => {
                            match pkixattest.add_claim_by_name(t.clone(), Some(claim.v.clone())) {
                                Ok(()) => Ok(()),
                                Err(formats::pkixattest::PkixAttestErrorCode::ClaimTypeUnknown) => {
                                    // Try it as a dotted OID string instead
                                    if t.contains('.') {
                                        formats::pkixattest::parse_oid(t).and_then(|oid| {
                                            pkixattest.add_claim_by_oid(
                                                &oid,
                                                Some(claim.v.clone()),
                                            )
                                        })
                                    } else {
                                        Err(formats::pkixattest::PkixAttestErrorCode::ClaimTypeUnknown)
                                    }
                                }
                                Err(error) => Err(error),
                            }
                        }
                        ClaimType::PkixClaim(oid) => {
                            pkixattest.add_claim_by_oid(
                                oid,
                                Some(claim.v.clone()),
                            )
                        }
                        ClaimType::PkixElement(element) => {
                            pkixattest.add_element(element.clone())
                        },
                        _ => { return Err(formats::FormatError::EncodingError("Claim not supported".to_string())) }
                    };
                    if let Err(error) = result {
                        return Err(error.into());
                    }
                }

                // TODO DEBUG
                let tbs = pkixattest.to_tbs_evidence()?;
                rasn::der::encode(&tbs)
                    .map_err(|error| formats::FormatError::EncodingError(error.to_string()))

                // sign it
                // todo

                // return it
            } // pkixattest
        } // match format
    } // fn encode()
} // impl Attester

// pub struct PkixAttestElement {
//     t: pkixattest::Element,
//     v: Vec<ClaimValue>,
// }

// impl PkixAttestElement {
//     pub fn add_claim(&mut self, value: ClaimValue) {
//         // block recursive PkixAttestElement
//     }
// }

// TODO: add tests; possibly hard-code the hsm_sim manual calls and JSON blob.

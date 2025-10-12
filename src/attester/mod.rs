pub use crate::formats;
use base64::prelude::BASE64_STANDARD;
use base64::Engine;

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
    Int(u64),
    Time(u64), // unix time -- is there a more rust-native way to handle time?
    Null,
    // PkixAttestEntity(PkixAttestEntity),
}

pub struct Attester {
    claims: Vec<Claim>,
    // signing key
}

impl Attester {

    /// Creates a new empty instance.
    pub fn new() -> Self {
        Self {
            claims: Vec::new(),
        }
    }
    
    /// Instantiate a new Attester from a json blob of measurements
    pub fn from_json(json: String) -> Attester {
        let mut attester: Attester = Attester::new();
        // TODO
        attester
    }
    
    pub fn add_claim(&mut self, claim: Claim) {
        self.claims.push(claim);
    }
    
    pub fn set_signing_key(&mut self, /*private key*/) {
        // TODO
    }
    
    /// Encodes to the requested format.
    /// If a signing key has been set, then the data will be signed.
    pub fn encode(&self, format: formats::SupportedFormat) -> Result<Vec<u8>, formats::FormatError> {
        return match format {
            formats::SupportedFormat::JSON => {
                let mut json = formats::json::JsonBlob::new();
                for claim in &self.claims {
                    match &claim.t {
                        ClaimType::String(t) => {
                            match &claim.v {
                                ClaimValue::String(v) => json.add_key_value(t.clone(), serde_json::Value::String(v.clone())),
                                ClaimValue::Bytes(v) => {
                                    let bytes = BASE64_STANDARD.encode(&v);
                                    json.add_key_value(t.clone(), serde_json::Value::String(bytes));
                                },
                                ClaimValue::Bool(v) => json.add_key_value(t.clone(), serde_json::Value::Bool(*v)),
                                ClaimValue::Int(v) => json.add_key_value(t.clone(), serde_json::Value::Number(serde_json::Number::from(*v))),
                                // Time(u64), // unix time -- is there a more rust-native way to handle time?
                                ClaimValue::Null => json.add_key_value(t.clone(), serde_json::Value::Null),
                                _ => return Err(formats::FormatError::EncodingError("Cannot encode a claim of type for Json".to_string())),
                            }
                        },

                        _ => return Err(formats::FormatError::EncodingError("Unsupported claim type for Json".to_string())),
                    }
                }
                match json.encode() {
                    Ok(bytes) => Ok(bytes),
                    Err(e) => Err(formats::FormatError::EncodingError(e.to_string())),
                }
            },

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
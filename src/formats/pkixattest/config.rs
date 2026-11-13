//! Holds additional configuration for PKIX attestation.
//! Could be provided programatically or read from a json blob, for example from a config file.

use rasn::prelude::ObjectIdentifier;
use serde::{Deserialize, Serialize};
use serde_json;

struct CustomElement {
    /// The name to associate with the custom Element for lookup purposes.
    /// Will usually be the string name of the OID.
    pub name: String,

    /// The OID for the custom Element.
    pub oid: ObjectIdentifier,

    /// Whether this Element is allowed to appear multiple times.
    pub duplicates_allowed: bool,
}

struct CustomClaim {
    /// The name to associate with the custom Claim for lookup purposes.
    /// Will usually be the string name of the OID.
    pub name: String,

    /// The OID for the custom Claim.
    pub oid: ObjectIdentifier,

    /// The data type of this custom claim.
    pub value_type: ClaimValueType,

    /// Whether this Claim is allowed to appear multiple times.
    pub duplicates_allowed: bool,
}

pub enum ClaimValueType {
    Bytes,
    Utf8String,
    Bool,
    Time,
    Int,
    Oid,
    Null,
}

struct Config {
    pub custom_elements: Option<Vec<CustomElement>>,

    pub custom_claims: Option<Vec<CustomClaim>>,
}

impl Config {
    pub fn new() -> Self {
        Config {
            custom_elements: Some(Vec::new()),
            custom_claims: Some(Vec::new()),
        }
    }

    pub fn from_json(json: String) -> Result<Self, serde_json::error::Error> {
        // TODO
        Ok(Self::new())
    }

    pub fn to_json(&self) -> Result<String, serde_json::error::Error> {
        // TODO: will need to implement a json serializer for rasn::ObjectIdentifier.
        // serde_json::to_string(self)
        Ok(String::new())
    }

    // TODO: manually implement Debug trait either calling ::to_json() if #[cfg(json)], or else using default Debug trait
}

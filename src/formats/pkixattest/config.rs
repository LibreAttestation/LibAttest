//! Holds additional configuration for PKIX attestation.
//! Could be provided programatically or read from a json blob, for example from a config file.

use rasn::prelude::ObjectIdentifier;
use serde::{Deserialize, Serialize};
use serde_json;

struct CustomEntity {
    /// The name to associate with the custom Entity for lookup purposes.
    /// Will usually be the string name of the OID.
    pub name: String,

    /// The OID for the custom Entity.
    pub oid: ObjectIdentifier,

    /// Whether this Entity is allowed to appear multiple times.
    pub duplicates_allowed: bool,
}

struct CustomAttribute {
    /// The name to associate with the custom Attribute for lookup purposes.
    /// Will usually be the string name of the OID.
    pub name: String,

    /// The OID for the custom Attribute.
    pub oid: ObjectIdentifier,

    /// The data type of this custom attribute.
    pub value_type: AttributeValueType,

    /// Whether this Attribute is allowed to appear multiple times.
    pub duplicates_allowed: bool,
}

pub enum AttributeValueType {
    Bytes,
    Utf8String,
    Bool,
    Time,
    Int,
    Oid,
    Null,
}


struct Config {
    pub custom_entities: Option<Vec<CustomEntity>>,

    pub custom_attributes: Option<Vec<CustomAttribute>>,
}

impl Config {

    pub fn new() -> Self {
        Config {
            custom_entities: Some(Vec::new()),
            custom_attributes: Some(Vec::new()),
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
//! Report types for decoding received PKIX Evidence, which is done by
//! [`PkixEvidence::from_der`](super::PkixEvidence::from_der).

use std::fmt;

use rasn::prelude::ObjectIdentifier;
use serde::ser::{Serialize, SerializeStruct, Serializer};


/// Something in received Evidence that this module's decoders do not recognize, and that a decoding
/// mode may skip.
///
/// It is shown with dotted OIDs, as `Display` text and as JSON, for example
/// `{"type": "signed_attribute", "oid": "1.2.840.113549.1.9.5"}` or
/// `{"type": "claim", "element_type": "...", "claim_type": "..."}`.
///
/// There is no signer in the attribute variants: the Evidence has exactly one `SignerInfo`, and the
/// attributes of a countersignature's `SignerInfo` are never reported (they are exempt in every
/// mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecognizedItem {
    /// An element type that the registry does not know.
    Element(ObjectIdentifier),
    /// A claim type that the registry does not know, in a known element.
    Claim {
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
    },
    /// A signed attribute of the `SignerInfo` other than `content-type`, `message-digest` and
    /// `signing-certificate-v2`. That includes `signing-time`, which the draft forbids but which
    /// LibAttest never reads.
    SignedAttribute(ObjectIdentifier),
    /// An unsigned attribute of the `SignerInfo` other than `countersignature`.
    UnsignedAttribute(ObjectIdentifier),
}

impl fmt::Display for UnrecognizedItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Element(element_type) => write!(formatter, "element {element_type}"),
            Self::Claim { element_type, claim_type } => {
                write!(formatter, "claim {claim_type} in element {element_type}")
            }
            Self::SignedAttribute(oid) => write!(formatter, "signed attribute {oid}"),
            Self::UnsignedAttribute(oid) => write!(formatter, "unsigned attribute {oid}"),
        }
    }
}

impl Serialize for UnrecognizedItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (kind, fields): (&str, Vec<(&str, String)>) = match self {
            Self::Element(element_type) => ("element", vec![("element_type", element_type.to_string())]),
            Self::Claim { element_type, claim_type } => (
                "claim",
                vec![("element_type", element_type.to_string()), ("claim_type", claim_type.to_string())],
            ),
            Self::SignedAttribute(oid) => ("signed_attribute", vec![("oid", oid.to_string())]),
            Self::UnsignedAttribute(oid) => ("unsigned_attribute", vec![("oid", oid.to_string())]),
        };
        let mut item = serializer.serialize_struct("UnrecognizedItem", fields.len() + 1)?;
        item.serialize_field("type", kind)?;
        for (name, value) in &fields {
            item.serialize_field(name, value)?;
        }
        item.end()
    }
}

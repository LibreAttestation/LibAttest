//! Report types for decoding received PKIX Evidence, which is done by
//! [`PkixEvidence::from_der`](super::PkixEvidence::from_der).

use std::fmt;

use rasn::prelude::ObjectIdentifier;
use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::formats::pkixattest_cms::known_claims::KnownClaimTypes;
use crate::formats::pkixattest_cms::known_elements::KnownElementTypes;
use crate::formats::pkixattest_cms::{asn1, oids};

/// Something in received Evidence that this module's decoders do not recognize, and that a decoding mode may skip.
///
/// It is shown with dotted OIDs, as `Display` text and as JSON, for example
/// `{"type": "signed_attribute", "oid": "1.2.840.113549.1.9.5"}` or
/// `{"type": "claim", "element_type": "...", "claim_type": "..."}`.
///
/// There is no signer in the attribute variants: the Evidence has exactly one `SignerInfo`, and the attributes of
/// a countersignature's `SignerInfo` are never reported (they are exempt in every mode).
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
    /// `signing-certificate-v2`. That includes `signing-time`, which the draft forbids but which LibAttest never
    /// reads.
    SignedAttribute(ObjectIdentifier),
    /// An unsigned attribute of the `SignerInfo` other than `countersignature`.
    UnsignedAttribute(ObjectIdentifier),
    /// An entry of `SignedData.digestAlgorithms` that is not the digest algorithm of the `SignerInfo`. The draft
    /// says it SHOULD NOT be there; every decoding mode accepts it.
    DigestAlgorithm(ObjectIdentifier),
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
            Self::DigestAlgorithm(oid) => write!(formatter, "digest algorithm {oid}"),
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
            Self::DigestAlgorithm(oid) => ("digest_algorithm", vec![("oid", oid.to_string())]),
        };
        let mut item = serializer.serialize_struct("UnrecognizedItem", fields.len() + 1)?;
        item.serialize_field("type", kind)?;
        for (name, value) in &fields {
            item.serialize_field(name, value)?;
        }
        item.end()
    }
}

/// The elements and claims of `payload` that the registries do not recognize, in document order. The claims of an
/// unrecognized element are not listed separately.
pub(super) fn unrecognized_payload_items<'t>(
    payload: &'t asn1::PkixEvidence,
    known_element_types: &'t KnownElementTypes,
    known_claim_types: &'t KnownClaimTypes,
) -> impl Iterator<Item = UnrecognizedItem> + 't {
    payload.reported_elements.iter().flat_map(move |element| {
        let element_known = known_element_types.get_by_oid(&element.element_type).is_some();
        let element_item = (!element_known).then(|| UnrecognizedItem::Element(element.element_type.clone()));
        let claims = element_known.then_some(&element.claims[..]).unwrap_or(&[]);
        let claim_items = claims
            .iter()
            .filter(move |claim| known_claim_types.get_by_oid(&claim.claim_type).is_none())
            .map(move |claim| UnrecognizedItem::Claim {
                element_type: element.element_type.clone(),
                claim_type: claim.claim_type.clone(),
            });
        element_item.into_iter().chain(claim_items)
    })
}

/// The attributes of `signer_info` that this module does not recognize: first the signed ones, then the unsigned
/// ones, each in the order they were read. A countersignature is recognized by its OID alone; its value is never
/// looked at.
pub(super) fn unrecognized_attribute_items(signer_info: &asn1::SignerInfo) -> impl Iterator<Item = UnrecognizedItem> + '_ {
    let signed = signer_info
        .signed_attrs
        .iter()
        .flat_map(|attributes| attributes.to_vec())
        .filter(|attribute| !is_recognized_signed_attribute(&attribute.attr_type))
        .map(|attribute| UnrecognizedItem::SignedAttribute(attribute.attr_type.clone()));
    let unsigned = signer_info
        .unsigned_attrs
        .iter()
        .flat_map(|attributes| attributes.to_vec())
        .filter(|attribute| attribute.attr_type != *oids::ID_COUNTERSIGNATURE)
        .map(|attribute| UnrecognizedItem::UnsignedAttribute(attribute.attr_type.clone()));
    signed.chain(unsigned)
}

// TODO: (review question 3) Should there be a note when the older ESS `signing-certificate` (v1) attribute is used
//   without `signing-certificate-v2`?
//   The plan asks for the report to say that v2 is absent in that case.
//   Today: v1 is an unrecognized signed attribute like any other, so Strict rejects it, and Lenient accepts it and
//   lists only its OID (1.2.840.113549.1.9.16.2.12). Nothing says that v2 is missing.
//   Suggestion: add the note to the verification result's `status_msg` in Phase 3, along with review question 2.
/// The signed attributes that the profile lists: `content-type`, `message-digest` and `signing-certificate-v2`.
/// `signing-time` is deliberately not one of them: the draft forbids it.
fn is_recognized_signed_attribute(attr_type: &ObjectIdentifier) -> bool {
    *attr_type == *oids::ID_CONTENT_TYPE
        || *attr_type == *oids::ID_MESSAGE_DIGEST
        || *attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2
}

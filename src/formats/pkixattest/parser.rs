//! Report types for decoding received PKIX Evidence, which is done by
//! [`SignedPkixEvidence::from_der`](super::SignedPkixEvidence::from_der).

use std::fmt;

use rasn::prelude::ObjectIdentifier;
use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::formats::pkixattest::asn1;
use crate::formats::pkixattest::known_claims::KnownClaimTypes;
use crate::formats::pkixattest::known_elements::KnownElementTypes;

/// An element or claim that the decoder's registries do not recognize.
///
/// It is shown with dotted OIDs, as `Display` text and as JSON:
/// `{"type": "element", "element_type": "1.3.6.1.4.1.99999.1"}` or
/// `{"type": "claim", "element_type": "...", "claim_type": "..."}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecognizedItem {
    Element(ObjectIdentifier),
    Claim {
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
    },
}

impl fmt::Display for UnrecognizedItem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Element(element_type) => write!(formatter, "element {element_type}"),
            Self::Claim { element_type, claim_type } => {
                write!(formatter, "claim {claim_type} in element {element_type}")
            }
        }
    }
}

impl Serialize for UnrecognizedItem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Element(element_type) => {
                let mut item = serializer.serialize_struct("UnrecognizedItem", 2)?;
                item.serialize_field("type", "element")?;
                item.serialize_field("element_type", &element_type.to_string())?;
                item.end()
            }
            Self::Claim { element_type, claim_type } => {
                let mut item = serializer.serialize_struct("UnrecognizedItem", 3)?;
                item.serialize_field("type", "claim")?;
                item.serialize_field("element_type", &element_type.to_string())?;
                item.serialize_field("claim_type", &claim_type.to_string())?;
                item.end()
            }
        }
    }
}

/// The elements and claims of `tbs` that the registries do not recognize, in document order. The claims of an
/// unrecognized element are not listed separately.
///
/// Strict decoding takes the first item and fails with it; the decoders that accept unrecognized items list them
/// all.
pub(super) fn unrecognized_items<'t>(
    tbs: &'t asn1::TbsEvidence,
    known_element_types: &'t KnownElementTypes,
    known_claim_types: &'t KnownClaimTypes,
) -> impl Iterator<Item = UnrecognizedItem> + 't {
    tbs.reported_elements.iter().flat_map(move |element| {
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

#[cfg(test)]
#[path = "tests/parser_tests.rs"]
mod tests;

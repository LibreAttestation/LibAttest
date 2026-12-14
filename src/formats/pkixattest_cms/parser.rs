//! Report types for decoding received PKIX Evidence.

use rasn::prelude::ObjectIdentifier;

/// An element or claim that this module's registries do not recognize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnrecognizedItem {
    Element(ObjectIdentifier),
    Claim {
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
    },
}
